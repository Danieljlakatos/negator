"""
negator.kernel
==============

A small, faithful capability-based microkernel *simulator* (seL4 / Minix
school). Pure CPython standard library only: no network, no native deps, no
root. Designed to run natively under Termux's python.

Design in one breath:
  * Everything is an OBJECT the kernel owns (endpoints, memory regions, tasks).
  * A TASK reaches an object only by presenting a CAPABILITY it holds.
  * A capability is an unforgeable token (secrets.token_hex) bound to one
    object and a set of RIGHTS.
  * Tasks hold capabilities in a CSPACE: slot (int) -> capability id.
  * Communication is message-passing IPC over endpoints.
  * Every syscall is screened by a pluggable REFERENCE MONITOR (the Overlord)
    *before* it takes effect, so the monitor can deny / revoke / quarantine /
    reverse it.

This module knows nothing about the game or the Overlord's rules; it just
exposes a clean syscall surface and the monitor hook.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple


# --------------------------------------------------------------------------
# Rights
# --------------------------------------------------------------------------

# The full universe of rights a capability can carry.
ALL_RIGHTS: Set[str] = {
    "SEND", "RECV", "GRANT", "READ", "WRITE", "REVOKE", "CALL", "REPLY",
}


class KernelError(Exception):
    """Raised for an illegal syscall that the KERNEL itself rejects.

    This is distinct from an Overlord *negation*: a KernelError means the
    request is malformed or structurally impossible (bad slot, wrong object
    type, forged token). A negation means the request was well-formed but
    policy forbids it.
    """


# --------------------------------------------------------------------------
# Objects
# --------------------------------------------------------------------------

@dataclass
class Endpoint:
    oid: str
    name: str
    # Pending senders waiting for a receiver: (sender_tid, message, is_call)
    send_q: List[Tuple[str, Any, bool]] = field(default_factory=list)
    # Pending receivers waiting for a sender: list of receiver tids
    recv_q: List[str] = field(default_factory=list)


@dataclass
class Region:
    oid: str
    name: str
    data: Any = None
    secret: bool = False


@dataclass
class TaskObject:
    oid: str
    name: str


# --------------------------------------------------------------------------
# Capability
# --------------------------------------------------------------------------

@dataclass
class Capability:
    cid: str                      # unforgeable token
    obj_id: str                   # object this points at
    obj_type: str                 # 'endpoint' | 'region' | 'task'
    rights: frozenset             # subset of ALL_RIGHTS
    parent: Optional[str] = None  # cid of the cap this was derived from
    badge: Optional[str] = None   # optional identity stamp on endpoint caps

    def has(self, right: str) -> bool:
        return right in self.rights


# --------------------------------------------------------------------------
# Task
# --------------------------------------------------------------------------

@dataclass
class Task:
    tid: str
    name: str
    role: str = "untrusted"
    cspace: Dict[int, str] = field(default_factory=dict)  # slot -> cid
    quarantined: bool = False
    mailbox: List[Any] = field(default_factory=list)      # delivered messages
    _next_slot: int = 0

    def install(self, cid: str) -> int:
        slot = self._next_slot
        self._next_slot += 1
        self.cspace[slot] = cid
        return slot

    def slot_of(self, cid: str) -> Optional[int]:
        for s, c in self.cspace.items():
            if c == cid:
                return s
        return None


# --------------------------------------------------------------------------
# Monitor hook (the Overlord plugs in here)
# --------------------------------------------------------------------------

@dataclass
class Move:
    """A well-formed syscall request handed to the monitor for review."""
    actor: str            # tid issuing the syscall
    syscall: str          # 'send', 'grant', ...
    slot: Optional[int]   # primary capability slot used (if any)
    cap: Optional[Capability]
    args: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Verdict:
    """The monitor's decision about a Move."""
    allow: bool
    action: str = "allow"        # 'allow'|'deny'|'revoke'|'quarantine'|'reverse'
    principle: Optional[str] = None
    reason: str = ""
    lesson: str = ""


class ReferenceMonitor:
    """Base class / interface for the adversary 'brain'.

    Swap this out for a local or cloud AI later: implement review() and hand an
    instance to Kernel(monitor=...). The kernel only ever calls review().
    """

    def review(self, kernel: "Kernel", move: Move) -> Verdict:  # pragma: no cover
        return Verdict(allow=True)

    def note(self, text: str) -> None:  # optional event sink
        pass


class _AllowAll(ReferenceMonitor):
    def review(self, kernel: "Kernel", move: Move) -> Verdict:
        return Verdict(allow=True)


# --------------------------------------------------------------------------
# Kernel
# --------------------------------------------------------------------------

class Kernel:
    def __init__(self, monitor: Optional[ReferenceMonitor] = None):
        self.objects: Dict[str, Any] = {}
        self.caps: Dict[str, Capability] = {}
        self.tasks: Dict[str, Task] = {}
        self.children: Dict[str, Set[str]] = {}   # parent cid -> child cids
        self.monitor: ReferenceMonitor = monitor or _AllowAll()
        self.log: List[str] = []

    # ---- id helpers ----
    def _oid(self, prefix: str) -> str:
        return prefix + "-" + secrets.token_hex(4)

    def _cid(self) -> str:
        return "cap-" + secrets.token_hex(8)

    # ---- construction (used by missions to build the scenario) ----
    def create_task(self, name: str, role: str = "untrusted") -> Task:
        tid = self._oid("task")
        t = Task(tid=tid, name=name, role=role)
        self.tasks[tid] = t
        self.objects[tid] = TaskObject(oid=tid, name=name)
        return t

    def create_endpoint(self, name: str) -> str:
        oid = self._oid("ep")
        self.objects[oid] = Endpoint(oid=oid, name=name)
        return oid

    def create_region(self, name: str, data: Any = None, secret: bool = False) -> str:
        oid = self._oid("mem")
        self.objects[oid] = Region(oid=oid, name=name, data=data, secret=secret)
        return oid

    def mint_root(self, obj_id: str, obj_type: str, rights, badge=None) -> Capability:
        """Create a fresh root capability (no parent). Scenario setup only."""
        cap = Capability(
            cid=self._cid(), obj_id=obj_id, obj_type=obj_type,
            rights=frozenset(rights), parent=None, badge=badge,
        )
        self.caps[cap.cid] = cap
        self.children[cap.cid] = set()
        return cap

    def give(self, task: Task, cap: Capability) -> int:
        """Install an existing capability into a task's cspace. Setup helper."""
        return task.install(cap.cid)

    # ---- internal lookups ----
    def _cap_in_slot(self, task: Task, slot: int) -> Capability:
        if slot not in task.cspace:
            raise KernelError(
                "empty capability slot %r in task %s" % (slot, task.name))
        cid = task.cspace[slot]
        cap = self.caps.get(cid)
        if cap is None:
            raise KernelError("dangling capability in slot %r" % slot)
        return cap

    def _endpoint(self, cap: Capability) -> Endpoint:
        if cap.obj_type != "endpoint":
            raise KernelError("capability does not refer to an endpoint")
        return self.objects[cap.obj_id]

    def _region(self, cap: Capability) -> Region:
        if cap.obj_type != "region":
            raise KernelError("capability does not refer to a memory region")
        return self.objects[cap.obj_id]

    # ---- the monitor gate ----
    def _review(self, actor: Task, syscall: str, slot, cap, **args) -> Verdict:
        move = Move(actor=actor.tid, syscall=syscall, slot=slot, cap=cap, args=args)
        verdict = self.monitor.review(self, move)
        if verdict.allow:
            return verdict
        # Apply the negation side effects.
        if verdict.action == "revoke" and cap is not None:
            self.revoke_cap(cap.cid)
        elif verdict.action == "quarantine":
            actor.quarantined = True
        # 'deny' and 'reverse' need no extra state change here; the syscall
        # simply does not run. ('reverse' is used when a side effect must be
        # undone; those syscalls undo explicitly before raising.)
        return verdict

    # ---- revocation (transitive) ----
    def revoke_cap(self, cid: str) -> List[str]:
        """Revoke a capability and every capability derived from it."""
        removed: List[str] = []
        stack = [cid]
        while stack:
            c = stack.pop()
            if c not in self.caps:
                continue
            removed.append(c)
            stack.extend(self.children.get(c, set()))
            # detach from every cspace
            for t in self.tasks.values():
                for s, held in list(t.cspace.items()):
                    if held == c:
                        del t.cspace[s]
            self.children.pop(c, None)
            self.caps.pop(c, None)
        # detach from any parent's child set
        for kids in self.children.values():
            kids.difference_update(removed)
        return removed


# Negation raised to the CLI/mission layer so a move visibly fails.
class Negated(Exception):
    def __init__(self, verdict: Verdict):
        self.verdict = verdict
        super().__init__(verdict.reason)
