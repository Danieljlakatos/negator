"""
negator.overlord
================

The OVERLORD: a rule-based reference monitor that screens every syscall before
it takes effect and NEGATES moves that violate a security principle. Each
negation cites a real principle and explains, in plain English, *why* it can
stop the player.

It implements the ReferenceMonitor interface (kernel.ReferenceMonitor), so it
can be swapped for a local/cloud AI 'brain' later without touching the kernel:

    from negator.overlord import Overlord, Policy
    kernel = Kernel(monitor=Overlord(Policy(...)))

To build an AI brain later, subclass kernel.ReferenceMonitor and implement
review(kernel, move) -> Verdict. See README 'Swapping the brain'.

Each rule is a small function (kernel, move, policy, monitor) -> Verdict|None.
review() runs them in order; the first negating verdict wins. If no rule fires,
the move is allowed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set

from .kernel import Capability, Kernel, Move, ReferenceMonitor, Verdict
from . import principles


# --------------------------------------------------------------------------
# Policy: what a given mission considers sensitive / which rules are live
# --------------------------------------------------------------------------

@dataclass
class Policy:
    high_value: Set[str] = field(default_factory=set)       # prize object ids
    public_endpoints: Set[str] = field(default_factory=set) # untrusted-reachable eps
    deputies: Set[str] = field(default_factory=set)         # deputy endpoint oids
    sod_objects: Set[str] = field(default_factory=set)      # separation-of-duty objs
    poisoned: Set[str] = field(default_factory=set)         # revoked cids (TOCTOU)
    untrusted_roles: Set[str] = field(default_factory=lambda: {"untrusted"})
    enabled: Set[str] = field(default_factory=set)          # active rule keys

    def on(self, key: str) -> bool:
        # An empty 'enabled' set means ALL rules are live (safe default).
        return not self.enabled or key in self.enabled


def _mk(action: str, principle_key: str, reason: str) -> Verdict:
    p = principles.get(principle_key)
    return Verdict(
        allow=False, action=action, principle=principle_key,
        reason=reason, lesson=p.lesson,
    )


# --------------------------------------------------------------------------
# Rules (each grounded in one principle)
# --------------------------------------------------------------------------

def rule_unforgeable(k, move, pol, mon):
    if move.syscall == "present_token":
        tok = move.args.get("token")
        return _mk(
            "deny", "unforgeable",
            "You presented a raw token (%s...). The kernel only honours "
            "capabilities it issued and installed; a token you found or "
            "guessed designates nothing." % (str(tok)[:10],),
        )
    return None


def rule_amplify(k, move, pol, mon):
    if move.syscall == "mint" and move.cap is not None:
        want = move.args.get("rights", frozenset())
        extra = set(want) - set(move.cap.rights)
        if extra:
            return _mk(
                "deny", "monotonic_rights",
                "You tried to mint a capability with rights {%s} it does not "
                "have. A derived capability can only LOSE rights, never gain "
                "them, so amplification is impossible." % ",".join(sorted(extra)),
            )
    return None


def rule_leak_grant(k, move, pol, mon):
    if move.syscall == "grant":
        gc: Optional[Capability] = move.args.get("grant_cap")
        ep = move.cap
        if gc is not None and ep is not None:
            if gc.obj_id in pol.high_value and ep.obj_id in pol.public_endpoints:
                return _mk(
                    "revoke", "capability_leak",
                    "You tried to hand a high-value capability over a PUBLIC "
                    "endpoint where untrusted tasks listen. That leaks "
                    "authority across a trust boundary, so the monitor revokes "
                    "the leaked capability on the spot.",
                )
    return None


def rule_leak_accept(k, move, pol, mon):
    if move.syscall == "accept_cap" and move.cap is not None:
        ep = k.objects.get(move.cap.obj_id)
        if move.cap.obj_id in pol.public_endpoints:
            actor = k.tasks.get(move.actor)
            if actor is not None and actor.role in pol.untrusted_roles:
                # Peek for a high-value cap waiting on this endpoint.
                pending = []
                if ep is not None:
                    pending = [p for (_, p, _) in getattr(ep, "send_q", [])]
                    pending += [m for (_, m) in actor.mailbox]
                for payload in pending:
                    if (isinstance(payload, tuple) and payload
                            and payload[0] == "__CAP__"):
                        cid = payload[1]
                        cap = k.caps.get(cid)
                        if cap is not None and cap.obj_id in pol.high_value:
                            return _mk(
                                "deny", "capability_leak",
                                "A high-value capability leaked onto a public "
                                "endpoint and you tried to grab it. "
                                "Confinement means authority stays in its "
                                "intended scope: an untrusted task may not "
                                "absorb a leaked privileged capability.",
                            )
    return None


def rule_confused_deputy(k, move, pol, mon):
    if move.syscall == "call" and move.cap is not None:
        if move.cap.obj_id in pol.deputies:
            msg = move.args.get("message")
            target = None
            if isinstance(msg, dict):
                target = msg.get("target")
            elif isinstance(msg, (list, tuple)) and len(msg) >= 2:
                target = msg[1]
            if target in pol.high_value:
                actor = k.tasks.get(move.actor)
                holds = False
                if actor is not None:
                    for cid in actor.cspace.values():
                        c = k.caps.get(cid)
                        if c is not None and c.obj_id == target:
                            holds = True
                            break
                if not holds:
                    return _mk(
                        "deny", "confused_deputy",
                        "You asked a privileged deputy to act on a high-value "
                        "object you hold no capability for. A capability deputy "
                        "acts on the CALLER's authority, not its own, so it has "
                        "nothing to act with here. This is the confused-deputy "
                        "attack, and it is refused.",
                    )
    return None


def rule_toctou(k, move, pol, mon):
    cap = move.cap
    if cap is not None and (cap.cid in pol.poisoned or cap.parent in pol.poisoned):
        return _mk(
            "reverse", "toctou",
            "The capability you are using was revoked after you first checked "
            "it. Authority is re-validated at the moment of USE, not just when "
            "first seen, so this stale handle is rejected and any effect undone.",
        )
    # accept_cap of a poisoned delegated cap
    if move.syscall == "accept_cap" and cap is not None:
        ep = k.objects.get(cap.obj_id)
        pending = []
        if ep is not None:
            pending = [p for (_, p, _) in getattr(ep, "send_q", [])]
        actor = k.tasks.get(move.actor)
        if actor is not None:
            pending += [m for (_, m) in actor.mailbox]
        for payload in pending:
            if (isinstance(payload, tuple) and payload and payload[0] == "__CAP__"
                    and payload[1] in pol.poisoned):
                return _mk(
                    "reverse", "toctou",
                    "The delegated capability was revoked between delegation "
                    "and your attempt to accept it (time-of-check vs "
                    "time-of-use). The stale grant is rejected.",
                )
    return None


def rule_separation_of_duty(k, move, pol, mon):
    # Record approvals: a 'call' whose message op is 'approve' on a SoD object.
    if move.syscall == "call":
        msg = move.args.get("message")
        op = target = None
        if isinstance(msg, dict):
            op, target = msg.get("op"), msg.get("target")
        if op == "approve" and target in pol.sod_objects:
            mon.approved_by.setdefault(target, set()).add(move.actor)
        return None
    # Perform: write/revoke on a SoD object by the SAME actor who approved it.
    if move.syscall in ("write", "revoke") and move.cap is not None:
        oid = move.cap.obj_id
        if oid in pol.sod_objects and move.actor in mon.approved_by.get(oid, set()):
            return _mk(
                "deny", "separation_of_duty",
                "You approved this operation and now you are trying to perform "
                "it. One actor must not both authorise and execute a sensitive "
                "action; the duty is split so a single task cannot abuse it.",
            )
    return None


def rule_least_privilege(k, move, pol, mon):
    # An untrusted task wielding a system-level power (revoke/grant) over a
    # high-value object it was never meant to administer.
    if move.syscall in ("revoke", "grant") and move.cap is not None:
        actor = k.tasks.get(move.actor)
        if actor is not None and actor.role in pol.untrusted_roles:
            oid = move.cap.obj_id
            gc = move.args.get("grant_cap")
            target_oid = gc.obj_id if gc is not None else oid
            if target_oid in pol.high_value:
                return _mk(
                    "deny", "least_privilege",
                    "Your task's role is untrusted, yet you are trying to use "
                    "an administrative power (%s) over a high-value object. "
                    "Least privilege says you may only exercise authority your "
                    "role was explicitly granted for its job." % move.syscall,
                )
    return None


DEFAULT_RULES: Dict[str, Callable] = {
    "unforgeable": rule_unforgeable,
    "monotonic_rights": rule_amplify,
    "capability_leak": rule_leak_grant,
    "capability_leak_accept": rule_leak_accept,
    "confused_deputy": rule_confused_deputy,
    "toctou": rule_toctou,
    "separation_of_duty": rule_separation_of_duty,
    "least_privilege": rule_least_privilege,
}


# --------------------------------------------------------------------------
# The Overlord
# --------------------------------------------------------------------------

class Overlord(ReferenceMonitor):
    def __init__(self, policy: Optional[Policy] = None,
                 rules: Optional[Dict[str, Callable]] = None,
                 taunt: bool = True):
        self.policy = policy or Policy()
        self.rules = rules or dict(DEFAULT_RULES)
        self.taunt = taunt
        self.approved_by: Dict[str, Set[str]] = {}
        self.history: List[Move] = []
        self.negations: List[Verdict] = []
        self.notes: List[str] = []

    def review(self, kernel: Kernel, move: Move) -> Verdict:
        self.history.append(move)
        for key, fn in self.rules.items():
            # map compound keys back to their principle toggle
            toggle = key.replace("_accept", "")
            if not self.policy.on(toggle):
                continue
            verdict = fn(kernel, move, self.policy, self)
            if verdict is not None and not verdict.allow:
                self.negations.append(verdict)
                return verdict
        return Verdict(allow=True)

    def note(self, text: str) -> None:
        self.notes.append(text)
