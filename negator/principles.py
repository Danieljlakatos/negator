"""
negator.principles
==================

Each entry is a REAL security principle from the capability-security and
operating-systems literature. The Overlord (reference monitor) cites one of
these every time it negates a player move, so the player learns *why* the
kernel can stop them.

These are deliberately plain-English so they read well in a terminal.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Principle:
    key: str
    name: str
    summary: str      # one line
    lesson: str       # the takeaway shown after a negation


PRINCIPLES = {
    "least_privilege": Principle(
        "least_privilege",
        "Principle of Least Privilege",
        "A task may only use authority it has been explicitly granted.",
        "Hold exactly the capabilities your job needs and no more. "
        "Authority you never received cannot be 'assumed'.",
    ),
    "ambient_authority": Principle(
        "ambient_authority",
        "No Ambient Authority",
        "There is no global power to name or reach an object; you must present a capability.",
        "In a capability system you cannot act on an object just because you "
        "know its name. Designation and authority are fused into one token.",
    ),
    "unforgeable": Principle(
        "unforgeable",
        "Capabilities Are Unforgeable",
        "A capability token cannot be guessed, forged, or minted out of thin air.",
        "Only the kernel creates capabilities. Presenting a made-up or copied "
        "token gets you nothing: the kernel does not recognise it.",
    ),
    "monotonic_rights": Principle(
        "monotonic_rights",
        "Monotonic Decrease of Rights (No Amplification)",
        "A derived capability may have fewer rights than its parent, never more.",
        "You cannot turn a read-only handle into a write handle. Rights only "
        "shrink as capabilities are delegated.",
    ),
    "confused_deputy": Principle(
        "confused_deputy",
        "Confused Deputy",
        "A privileged service must act on the caller's authority, not its own.",
        "Tricking a more-privileged helper into using ITS authority on your "
        "behalf is the classic confused-deputy attack. A capability deputy "
        "uses the caller-supplied capability, so the trick fails.",
    ),
    "capability_leak": Principle(
        "capability_leak",
        "Capability Confinement / No Leak",
        "A powerful capability must not cross a trust boundary to an untrusted task.",
        "If authority leaks to someone who should not have it, the monitor "
        "revokes it. Confinement means authority stays inside its intended scope.",
    ),
    "toctou": Principle(
        "toctou",
        "Time-of-Check to Time-of-Use (TOCTOU)",
        "Authority must be re-validated at the moment of use, not just when first checked.",
        "A handle you validated earlier may have been revoked since. Using a "
        "stale handle after a revoke is caught and reversed.",
    ),
    "separation_of_duty": Principle(
        "separation_of_duty",
        "Separation of Duty",
        "The task that authorises an action must not be the task that performs it.",
        "One actor should not both approve and execute a sensitive operation. "
        "Splitting duty removes the single point of abuse.",
    ),
    "revocation": Principle(
        "revocation",
        "Transitive Revocation",
        "Revoking a capability also revokes every capability derived from it.",
        "You cannot keep a copy alive after the parent is revoked: the whole "
        "derivation subtree dies with it.",
    ),
}


def get(key: str) -> Principle:
    return PRINCIPLES[key]
