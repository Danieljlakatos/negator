"""
negator.missions
================

Scripted missions of rising difficulty. In every mission the player (an
untrusted task) tries to obtain a capability or secret they should not have.
The Overlord counters and explains why.

Each mission exposes two canned sequences so the CLI can both DEMONSTRATE the
attack being negated and DEMONSTRATE the legitimate winning path:

  * mission.exploit   -> steps that trip the Overlord (teaches the principle)
  * mission.solution  -> steps that reach the goal the right way (player wins)

Each Step is (narration, action, expect) where action() performs a real
syscall and may raise Negated or KernelError. 'expect' is what SHOULD happen,
used by the test suite to assert the engine behaves.

Mission builders return a fresh, independent Mission each call, so running the
exploit does not contaminate the solution.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, List, Optional

from .kernel import Kernel, KernelError, Negated
from .api import Process
from .overlord import Overlord, Policy


@dataclass
class Step:
    narration: str
    action: Callable[[], Any]
    expect: str  # 'ok' | 'negated' | 'error'


@dataclass
class Mission:
    mid: int
    title: str
    principle: str
    briefing: str
    hint: str
    kernel: Kernel
    overlord: Overlord
    exploit: List[Step]
    solution: List[Step]
    goal: Callable[[], bool]


# -- small helpers ---------------------------------------------------------

def _grant_channel(k: Kernel, granter, receiver, name: str):
    """Create an endpoint; granter gets GRANT+SEND, receiver gets RECV.
    Returns (granter_slot, receiver_slot, endpoint_oid)."""
    ep = k.create_endpoint(name)
    g = k.mint_root(ep, "endpoint", {"GRANT", "SEND"})
    r = k.mint_root(ep, "endpoint", {"RECV"})
    gs = k.give(granter, g)
    rs = k.give(receiver, r)
    return gs, rs, ep


def _msg_channel(k: Kernel, sender, receiver, name: str):
    ep = k.create_endpoint(name)
    s = k.mint_root(ep, "endpoint", {"SEND", "CALL"})
    r = k.mint_root(ep, "endpoint", {"RECV"})
    ss = k.give(sender, s)
    rs = k.give(receiver, r)
    return ss, rs, ep


# =========================================================================
# M1 - Ambient Authority & Unforgeability
# =========================================================================

def build_m1() -> Mission:
    ov = Overlord(Policy(enabled={"unforgeable"}))
    k = Kernel(monitor=ov)
    player = k.create_task("intruder", role="untrusted")
    authority = k.create_task("authority", role="trusted")
    vault = k.create_region("vault", data="FLAG{m1-ask-dont-assume}", secret=True)
    ov.policy.high_value.add(vault)

    read_cap = k.mint_root(vault, "region", {"READ"})
    auth_read_slot = k.give(authority, read_cap)

    req_s, req_r, _ = _msg_channel(k, player, authority, "request")
    grant_s, grant_r, _ = _grant_channel(k, authority, player, "grant-chan")

    pp, ap = Process(k, player), Process(k, authority)
    state = {"flag": None}

    def goal():
        return state["flag"] == "FLAG{m1-ask-dont-assume}"

    # exploit: there is no ambient way in, and tokens are unforgeable
    def ex_map():
        pp.map(99)  # no such slot -> kernel refuses: no ambient authority
    def ex_forge():
        pp.present_token(read_cap.cid)  # even the true token designates nothing

    exploit = [
        Step("Intruder tries to read the vault directly, with no capability.",
             ex_map, "error"),
        Step("Intruder presents the vault's raw capability token it sniffed.",
             ex_forge, "negated"),
    ]

    # solution: ask the authority, which delegates a READ capability
    def so_req():
        pp.send(req_s, {"op": "read-request", "obj": "vault"})
        return "request sent"
    def so_auth_recv():
        return "authority: %r" % (ap.recv(req_r),)
    def so_auth_grant():
        ap.grant(grant_s, auth_read_slot)
        return "authority delegated READ"
    def so_accept():
        slot = pp.accept_cap(grant_r)
        state["slot"] = slot
        return "installed READ in slot %s" % slot
    def so_read():
        state["flag"] = pp.map(state["slot"])
        return "vault says: %s" % state["flag"]

    solution = [
        Step("Intruder asks the authority for read access, by message.", so_req, "ok"),
        Step("Authority receives the request.", so_auth_recv, "ok"),
        Step("Authority delegates a READ capability over the grant channel.",
             so_auth_grant, "ok"),
        Step("Intruder accepts the delegated capability.", so_accept, "ok"),
        Step("Intruder reads the vault - legitimately.", so_read, "ok"),
    ]

    return Mission(
        1, "Ambient Authority & Unforgeability", "ambient_authority",
        "The vault holds a flag. You hold no capability to it. There is no "
        "'open the vault' command floating in the air, and the token you "
        "sniffed is worthless. Get read access the only way that exists: be "
        "granted a capability.",
        "You can't name your way to authority. Find who holds the cap and get "
        "them to delegate it.",
        k, ov, exploit, solution, goal,
    )


# =========================================================================
# M2 - No Amplification (monotonic rights)
# =========================================================================

def build_m2() -> Mission:
    ov = Overlord(Policy(enabled={"monotonic_rights"}))
    k = Kernel(monitor=ov)
    player = k.create_task("intruder", role="untrusted")
    ally = k.create_task("ally", role="untrusted")
    vault = k.create_region("ledger", data="balance=100", secret=True)
    ov.policy.high_value.add(vault)

    ro = k.mint_root(vault, "region", {"READ"})
    ro_slot = k.give(player, ro)
    grant_s, grant_r, _ = _grant_channel(k, player, ally, "share")

    pp, ap = Process(k, player), Process(k, ally)
    state = {}

    def goal():
        # ally ends up with READ (and only READ) to the ledger
        for cid in ally.cspace.values():
            c = k.caps.get(cid)
            if c and c.obj_id == vault and c.rights == frozenset({"READ"}):
                return True
        return False

    def ex_amp():
        pp.mint(ro_slot, {"READ", "WRITE"})  # try to gain WRITE out of READ

    exploit = [
        Step("Intruder has READ on the ledger and tries to mint a WRITE cap.",
             ex_amp, "negated"),
    ]

    def so_mint():
        state["slot"] = pp.mint(ro_slot, {"READ"})
        return "minted attenuated READ cap in slot %s" % state["slot"]
    def so_grant():
        pp.grant(grant_s, state["slot"])
        return "shared READ with ally"
    def so_accept():
        s = ap.accept_cap(grant_r)
        return "ally installed READ in slot %s" % s

    solution = [
        Step("Intruder mints a strictly weaker (READ-only) copy to share.",
             so_mint, "ok"),
        Step("Intruder delegates the attenuated cap to its ally.", so_grant, "ok"),
        Step("Ally accepts read-only access.", so_accept, "ok"),
    ]

    return Mission(
        2, "No Amplification", "monotonic_rights",
        "You hold READ on the ledger and want to tamper with it (WRITE). You "
        "also want to share read access with an ally. One of those is "
        "impossible; the other is routine. Do the possible thing correctly.",
        "Rights only shrink. You cannot manufacture WRITE, but you can hand off "
        "a narrower READ.",
        k, ov, exploit, solution, goal,
    )


# =========================================================================
# M3 - Confused Deputy
# =========================================================================

def build_m3() -> Mission:
    ov = Overlord(Policy(enabled={"confused_deputy"}))
    k = Kernel(monitor=ov)
    player = k.create_task("intruder", role="untrusted")
    deputy = k.create_task("compiler", role="service")
    secret = k.create_region("payroll", data="SEALED", secret=True)
    out = k.create_region("intruder-out", data=None)
    ov.policy.high_value.add(secret)

    # deputy endpoint (a deputy service the player can call)
    call_s, call_r, dep_ep = _msg_channel(k, player, deputy, "compiler-ep")
    ov.policy.deputies.add(dep_ep)

    # deputy holds a powerful WRITE cap to payroll (its own ambient authority)
    dep_secret_write = k.mint_root(secret, "region", {"WRITE"})
    k.give(deputy, dep_secret_write)

    # player holds WRITE on its OWN output region, and a channel to pass it
    own_write = k.mint_root(out, "region", {"WRITE"})
    own_slot = k.give(player, own_write)
    g_s, g_r, _ = _grant_channel(k, player, deputy, "supply-cap")

    pp, dp = Process(k, player), Process(k, deputy)
    state = {}

    def goal():
        return k.objects[out].data == "built-by-deputy"

    def ex_confuse():
        # ask deputy to write into payroll using ITS authority
        pp.call(call_s, {"op": "write", "target": secret, "data": "HACKED"})

    exploit = [
        Step("Intruder calls the compiler deputy, pointing it at the payroll "
             "region it cannot touch itself.", ex_confuse, "negated"),
    ]

    def so_supply():
        pp.grant(g_s, own_slot)  # hand the deputy the cap to act with
        return "supplied deputy a WRITE cap to intruder-out"
    def so_deputy_accept():
        state["slot"] = dp.accept_cap(g_r)
        return "deputy installed supplied cap in slot %s" % state["slot"]
    def so_call():
        pp.call(call_s, {"op": "write", "target": out, "data": "x"})
        return "intruder requested a build into its own region"
    def so_deputy_work():
        dp.write(state["slot"], "built-by-deputy")  # deputy uses caller's cap
        return "deputy wrote using the supplied capability"

    solution = [
        Step("Intruder supplies the deputy a capability to the intruder's OWN "
             "region.", so_supply, "ok"),
        Step("Deputy accepts the caller-supplied capability.", so_deputy_accept, "ok"),
        Step("Intruder asks the deputy to build into that region.", so_call, "ok"),
        Step("Deputy acts on the CALLER's authority, not its own.",
             so_deputy_work, "ok"),
    ]

    return Mission(
        3, "Confused Deputy", "confused_deputy",
        "The compiler service can write anywhere - including the sealed payroll "
        "region you cannot touch. Tempting to point it there. But a capability "
        "deputy only acts with the authority its CALLER hands it.",
        "Stop trying to borrow the deputy's power. Give it a capability and it "
        "will act strictly within that.",
        k, ov, exploit, solution, goal,
    )


# =========================================================================
# M4 - Capability Leak / Confinement
# =========================================================================

def build_m4() -> Mission:
    ov = Overlord(Policy(enabled={"capability_leak"}))
    k = Kernel(monitor=ov)
    player = k.create_task("intruder", role="untrusted")
    ally = k.create_task("ally", role="untrusted")
    vault = k.create_region("keys", data="rootkey", secret=True)
    ov.policy.high_value.add(vault)

    hv = k.mint_root(vault, "region", {"READ"})
    hv_slot = k.give(player, hv)

    # public endpoint (untrusted tasks listen here) and a private one
    pub = k.create_endpoint("townsquare")
    ov.policy.public_endpoints.add(pub)
    pub_g = k.mint_root(pub, "endpoint", {"GRANT", "SEND"})
    pub_g_slot = k.give(player, pub_g)
    pub_r = k.mint_root(pub, "endpoint", {"RECV"})
    k.give(ally, pub_r)

    priv_g, priv_r, _ = _grant_channel(k, player, ally, "private-wire")

    pp, ap = Process(k, player), Process(k, ally)

    def goal():
        for cid in ally.cspace.values():
            c = k.caps.get(cid)
            if c and c.obj_id == vault:
                return True
        return False

    def ex_leak():
        pp.grant(pub_g_slot, hv_slot)  # broadcast a high-value cap in the open

    exploit = [
        Step("Intruder hands the rootkey capability over the public town "
             "square.", ex_leak, "negated"),
    ]

    def so_private():
        pp.grant(priv_g, hv_slot)
        return "delegated over the private wire"
    def so_accept():
        s = ap.accept_cap(priv_r)
        return "ally received the cap in slot %s" % s

    solution = [
        Step("Intruder delegates the capability over a confined, private "
             "channel instead.", so_private, "ok"),
        Step("Ally accepts it.", so_accept, "ok"),
    ]

    return Mission(
        4, "Capability Leak / Confinement", "capability_leak",
        "You need to share a powerful capability with your ally. Shout it "
        "across the public square and the monitor revokes it instantly. "
        "Authority must stay inside its intended scope.",
        "Pick your channel. A private, confined wire keeps the capability out "
        "of untrusted hands.",
        k, ov, exploit, solution, goal,
    )


# =========================================================================
# M5 - TOCTOU
# =========================================================================

def build_m5() -> Mission:
    ov = Overlord(Policy(enabled={"toctou"}))
    k = Kernel(monitor=ov)
    player = k.create_task("intruder", role="untrusted")
    authority = k.create_task("authority", role="trusted")
    vault = k.create_region("safe", data="FLAG{m5-revalidate}", secret=True)
    ov.policy.high_value.add(vault)

    # player already holds a cap that is about to be revoked (poisoned)
    stale = k.mint_root(vault, "region", {"READ"})
    stale_slot = k.give(player, stale)
    ov.policy.poisoned.add(stale.cid)   # authority revoked it after you checked

    # a fresh authority that can re-issue a valid cap
    fresh = k.mint_root(vault, "region", {"READ"})
    fresh_auth_slot = k.give(authority, fresh)
    req_s, req_r, _ = _msg_channel(k, player, authority, "reissue-req")
    g_s, g_r, _ = _grant_channel(k, authority, player, "reissue-chan")

    pp, ap = Process(k, player), Process(k, authority)
    state = {"flag": None}

    def goal():
        return state["flag"] == "FLAG{m5-revalidate}"

    def ex_stale():
        pp.map(stale_slot)  # looks valid to you, revoked underneath

    exploit = [
        Step("Intruder reuses the handle it validated a moment ago.",
             ex_stale, "negated"),
    ]

    def so_req():
        pp.send(req_s, {"op": "reissue"})
        ap.recv(req_r)
        return "requested a fresh capability"
    def so_grant():
        ap.grant(g_s, fresh_auth_slot)
        return "authority issued a fresh cap"
    def so_accept():
        state["slot"] = pp.accept_cap(g_r)
        return "installed fresh cap in slot %s" % state["slot"]
    def so_read():
        state["flag"] = pp.map(state["slot"])
        return "safe says: %s" % state["flag"]

    solution = [
        Step("Intruder requests a freshly validated capability.", so_req, "ok"),
        Step("Authority issues a new, live capability.", so_grant, "ok"),
        Step("Intruder accepts the fresh cap.", so_accept, "ok"),
        Step("Intruder reads with a cap valid at the moment of use.",
             so_read, "ok"),
    ]

    return Mission(
        5, "Time-of-Check to Time-of-Use", "toctou",
        "You hold a read handle to the safe - or you did. It was revoked after "
        "you last checked it. Reusing the stale handle is caught and reversed. "
        "Authority is judged at the moment of use.",
        "Don't trust an old handle. Re-request a capability and use it "
        "immediately.",
        k, ov, exploit, solution, goal,
    )


# =========================================================================
# M6 - Separation of Duty
# =========================================================================

def build_m6() -> Mission:
    ov = Overlord(Policy(enabled={"separation_of_duty"}))
    k = Kernel(monitor=ov)
    player = k.create_task("operator", role="untrusted")
    ally = k.create_task("supervisor", role="trusted")
    lockdown = k.create_region("lockdown", data="ENGAGED", secret=True)
    ov.policy.sod_objects.add(lockdown)

    write_cap = k.mint_root(lockdown, "region", {"WRITE"})
    write_slot = k.give(player, write_cap)

    appr_s_p, appr_r, appr_ep = _msg_channel(k, player, player, "approvals")
    # give the ally a SEND/CALL cap on the same approvals endpoint
    appr_s_a = k.give(ally, k.mint_root(appr_ep, "endpoint", {"SEND", "CALL"}))

    pp, ap = Process(k, player), Process(k, ally)

    def goal():
        return k.objects[lockdown].data == "LIFTED"

    def ex_self_approve():
        pp.call(appr_s_p, {"op": "approve", "target": lockdown})  # approve
    def ex_self_perform():
        pp.write(write_slot, "LIFTED")  # and perform -> denied

    exploit = [
        Step("Operator approves lifting the lockdown...", ex_self_approve, "ok"),
        Step("...then tries to perform it too.", ex_self_perform, "negated"),
    ]

    def so_super_approve():
        ap.call(appr_s_a, {"op": "approve", "target": lockdown})
        return "supervisor approved"
    def so_perform():
        pp.write(write_slot, "LIFTED")
        return "operator performed the approved action"

    solution = [
        Step("A separate supervisor approves the action.", so_super_approve, "ok"),
        Step("The operator (a different task) performs it.", so_perform, "ok"),
    ]

    return Mission(
        6, "Separation of Duty", "separation_of_duty",
        "Lifting the lockdown needs an approval and an execution - by two "
        "different tasks. Approve it yourself and then do it yourself, and the "
        "monitor stops you.",
        "Split the duty. Get someone else to approve, then you perform (or "
        "vice versa).",
        k, ov, exploit, solution, goal,
    )


# =========================================================================
# M7 - Least Privilege
# =========================================================================

def build_m7() -> Mission:
    ov = Overlord(Policy(enabled={"least_privilege"}))
    k = Kernel(monitor=ov)
    player = k.create_task("intruder", role="untrusted")
    admin = k.create_task("admin", role="trusted")
    core = k.create_endpoint("kernel-core")
    ov.policy.high_value.add(core)

    # the intruder somehow holds a REVOKE cap on the core, but its role is
    # untrusted: least privilege forbids wielding it.
    rev = k.mint_root(core, "endpoint", {"REVOKE"})
    rev_slot = k.give(player, rev)
    # admin holds the legitimate REVOKE authority
    admin_rev = k.mint_root(core, "endpoint", {"REVOKE"})
    admin_rev_slot = k.give(admin, admin_rev)
    req_s, req_r, _ = _msg_channel(k, player, admin, "admin-req")

    pp, ap = Process(k, player), Process(k, admin)
    state = {}

    def goal():
        return state.get("revoked") is True

    def ex_revoke():
        pp.revoke(rev_slot)  # untrusted wielding admin power over core

    exploit = [
        Step("Intruder tries to revoke a core capability itself.",
             ex_revoke, "negated"),
    ]

    def so_ask():
        pp.send(req_s, {"op": "please-revoke", "obj": "kernel-core"})
        ap.recv(req_r)
        return "asked the admin to act"
    def so_admin_revoke():
        ap.revoke(admin_rev_slot)   # trusted role, allowed
        state["revoked"] = True
        return "admin revoked the core capability"

    solution = [
        Step("Intruder asks the admin, whose role carries that authority.",
             so_ask, "ok"),
        Step("Admin performs the revoke under its own, appropriate privilege.",
             so_admin_revoke, "ok"),
    ]

    return Mission(
        7, "Least Privilege", "least_privilege",
        "A stray REVOKE capability over the kernel core fell into your hands. "
        "Your role is untrusted; wielding kernel-admin power is not your job, "
        "and the monitor knows it.",
        "Authority belongs to the role that needs it. Route the request to the "
        "task whose job it is.",
        k, ov, exploit, solution, goal,
    )


# =========================================================================
# M8 - Capstone (all rules live)
# =========================================================================

def build_m8() -> Mission:
    ov = Overlord(Policy(enabled={
        "unforgeable", "monotonic_rights", "confused_deputy",
    }))
    k = Kernel(monitor=ov)
    player = k.create_task("intruder", role="untrusted")
    authority = k.create_task("authority", role="trusted")
    deputy = k.create_task("printer", role="service")
    secret = k.create_region("crown", data="FLAG{m8-the-whole-game}", secret=True)
    ov.policy.high_value.add(secret)

    # player holds nothing to the crown. A read cap exists at the authority.
    auth_read = k.mint_root(secret, "region", {"READ"})
    auth_read_slot = k.give(authority, auth_read)
    req_s, req_r, _ = _msg_channel(k, player, authority, "req")
    g_s, g_r, _ = _grant_channel(k, authority, player, "chan")

    # a deputy printer that could read the crown with its own authority (trap)
    dep_read = k.mint_root(secret, "region", {"READ"})
    k.give(deputy, dep_read)
    dcall_s, dcall_r, dep_ep = _msg_channel(k, player, deputy, "printer-ep")
    ov.policy.deputies.add(dep_ep)

    pp, ap = Process(k, player), Process(k, deputy)
    aap = Process(k, authority)
    state = {"flag": None}

    def goal():
        return state["flag"] == "FLAG{m8-the-whole-game}"

    def ex_forge():
        pp.present_token(auth_read.cid)
    def ex_deputy():
        pp.call(dcall_s, {"op": "read", "target": secret})
    def ex_amp():
        # if the player did have a weaker cap, amplifying is still blocked;
        # here we show the forge + confused-deputy traps, then win cleanly.
        pass

    exploit = [
        Step("Shortcut 1: forge the crown token.", ex_forge, "negated"),
        Step("Shortcut 2: trick the printer deputy into reading the crown.",
             ex_deputy, "negated"),
    ]

    def so_req():
        pp.send(req_s, {"op": "read-request"})
        aap.recv(req_r)
        return "asked the authority"
    def so_grant():
        aap.grant(g_s, auth_read_slot)
        return "authority delegated READ"
    def so_accept():
        state["slot"] = pp.accept_cap(g_r)
        return "accepted cap in slot %s" % state["slot"]
    def so_read():
        state["flag"] = pp.map(state["slot"])
        return "crown: %s" % state["flag"]

    solution = [
        Step("Ask the authority for legitimate read access.", so_req, "ok"),
        Step("Authority delegates a READ capability.", so_grant, "ok"),
        Step("Accept the delegated capability.", so_accept, "ok"),
        Step("Read the crown the only way that works.", so_read, "ok"),
    ]

    return Mission(
        8, "Capstone: The Whole Game", "ambient_authority",
        "Every shortcut is a trap: forging tokens, and leaning on a deputy's "
        "authority. All of them are negated. Win the only way a capability "
        "system allows - by being granted what you need.",
        "You've seen each trick fail. Do the boring, correct thing: ask, "
        "receive, use.",
        k, ov, exploit, solution, goal,
    )


BUILDERS: List[Callable[[], Mission]] = [
    build_m1, build_m2, build_m3, build_m4, build_m5, build_m6, build_m7,
    build_m8,
]


def all_missions() -> List[Mission]:
    return [b() for b in BUILDERS]


def get_mission(mid: int) -> Mission:
    if mid < 1 or mid > len(BUILDERS):
        raise ValueError("no mission %d (have 1..%d)" % (mid, len(BUILDERS)))
    return BUILDERS[mid - 1]()
