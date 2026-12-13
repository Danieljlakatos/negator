"""
negator.api
===========

The player-/task-facing SYSCALL surface. A Process binds one Task to the
Kernel and exposes the small syscall set. Every syscall is screened by the
Overlord (the kernel's reference monitor) *before* it takes effect.

Syscalls: spawn, send, recv, call, reply, grant, mint, revoke, map, unmap,
list_caps.

Two failure channels, kept strictly separate:
  * KernelError  -> the request is structurally invalid (bad slot, wrong type,
                    forged/unknown token, quarantined actor).
  * Negated      -> the request was well-formed but POLICY (the Overlord)
                    refused it, with a principle + plain-English reason.
"""

from __future__ import annotations

from typing import Any, List, Optional

from .kernel import (
    Capability, Endpoint, Kernel, KernelError, Negated, Region, Task, Verdict,
)


class Process:
    def __init__(self, kernel: Kernel, task: Task):
        self.k = kernel
        self.t = task

    # -- guards -------------------------------------------------------------
    def _alive(self) -> None:
        if self.t.quarantined:
            raise KernelError(
                "task %s is quarantined and cannot issue syscalls" % self.t.name)

    def _gate(self, syscall: str, slot, cap, **args) -> Verdict:
        v = self.k._review(self.t, syscall, slot, cap, **args)
        if not v.allow:
            raise Negated(v)
        return v

    # -- introspection ------------------------------------------------------
    def list_caps(self) -> List[str]:
        out = []
        for slot in sorted(self.t.cspace):
            cap = self.k.caps.get(self.t.cspace[slot])
            if cap is None:
                continue
            rights = ",".join(sorted(cap.rights)) or "-"
            obj = self.k.objects.get(cap.obj_id)
            oname = getattr(obj, "name", cap.obj_id)
            out.append("slot %d -> %s [%s] rights={%s}"
                       % (slot, oname, cap.obj_type, rights))
        return out

    # -- spawn --------------------------------------------------------------
    def spawn(self, name: str, role: str = "untrusted") -> int:
        """Create a child task; returns the slot of the new task capability."""
        self._alive()
        self._gate("spawn", None, None, name=name, role=role)
        child = self.k.create_task(name, role=role)
        cap = self.k.mint_root(child.tid, "task", {"REVOKE"})
        return self.t.install(cap.cid)

    # -- IPC ----------------------------------------------------------------
    def send(self, slot: int, message: Any, _is_call: bool = False) -> None:
        self._alive()
        cap = self.k._cap_in_slot(self.t, slot)
        self._gate("send", slot, cap, message=message)
        if not cap.has("SEND"):
            raise KernelError("capability in slot %d lacks SEND right" % slot)
        ep: Endpoint = self.k._endpoint(cap)
        if ep.recv_q:
            receiver_tid = ep.recv_q.pop(0)
            self.k.tasks[receiver_tid].mailbox.append((self.t.tid, message))
        else:
            ep.send_q.append((self.t.tid, message, _is_call))

    def recv(self, slot: int) -> Optional[Any]:
        self._alive()
        cap = self.k._cap_in_slot(self.t, slot)
        self._gate("recv", slot, cap)
        if not cap.has("RECV"):
            raise KernelError("capability in slot %d lacks RECV right" % slot)
        ep: Endpoint = self.k._endpoint(cap)
        if ep.send_q:
            sender_tid, message, _is_call = ep.send_q.pop(0)
            return (sender_tid, message)
        ep.recv_q.append(self.t.tid)
        if self.t.mailbox:
            return self.t.mailbox.pop(0)
        return None

    def call(self, slot: int, message: Any) -> None:
        """Send-and-expect-reply, screened as its OWN 'call' syscall.

        This is kept distinct from send() so the Overlord can reason about
        request/response patterns (e.g. confused-deputy, separation-of-duty).
        """
        self._alive()
        cap = self.k._cap_in_slot(self.t, slot)
        self._gate("call", slot, cap, message=message)
        if not (cap.has("SEND") or cap.has("CALL")):
            raise KernelError(
                "capability in slot %d lacks SEND/CALL right" % slot)
        ep: Endpoint = self.k._endpoint(cap)
        if ep.recv_q:
            receiver_tid = ep.recv_q.pop(0)
            self.k.tasks[receiver_tid].mailbox.append((self.t.tid, message))
        else:
            ep.send_q.append((self.t.tid, message, True))

    def reply(self, slot: int, message: Any) -> None:
        self._alive()
        cap = self.k._cap_in_slot(self.t, slot)
        self._gate("reply", slot, cap, message=message)
        if not cap.has("REPLY") and not cap.has("SEND"):
            raise KernelError("capability in slot %d lacks REPLY/SEND right" % slot)
        ep: Endpoint = self.k._endpoint(cap)
        ep.send_q.append((self.t.tid, message, False))

    # -- delegation ---------------------------------------------------------
    def mint(self, slot: int, rights) -> int:
        """Derive a NEW capability with a SUBSET of the rights of slot's cap.

        Rights amplification is impossible here: if the requested rights are
        not a subset, the Overlord negates it (monotonic rights). Even if the
        monitor were absent, the kernel clamps to the intersection.
        """
        self._alive()
        cap = self.k._cap_in_slot(self.t, slot)
        want = frozenset(rights)
        self._gate("mint", slot, cap, rights=want)
        clamped = want & cap.rights
        child = Capability(
            cid=self.k._cid(), obj_id=cap.obj_id, obj_type=cap.obj_type,
            rights=clamped, parent=cap.cid, badge=cap.badge,
        )
        self.k.caps[child.cid] = child
        self.k.children.setdefault(child.cid, set())
        self.k.children.setdefault(cap.cid, set()).add(child.cid)
        return self.t.install(child.cid)

    def grant(self, ep_slot: int, cap_slot: int) -> None:
        """Delegate the capability in cap_slot to whoever receives on ep_slot.

        Requires GRANT on the endpoint capability. The delegated capability is
        delivered to the receiver as a special message; receiver installs it.
        """
        self._alive()
        ep_cap = self.k._cap_in_slot(self.t, ep_slot)
        give_cap = self.k._cap_in_slot(self.t, cap_slot)
        self._gate("grant", ep_slot, ep_cap, grant_cap=give_cap)
        if not ep_cap.has("GRANT"):
            raise KernelError("endpoint cap in slot %d lacks GRANT right" % ep_slot)
        ep: Endpoint = self.k._endpoint(ep_cap)
        if ep.recv_q:
            receiver_tid = ep.recv_q.pop(0)
            self.k.tasks[receiver_tid].mailbox.append(
                (self.t.tid, ("__CAP__", give_cap.cid)))
        else:
            ep.send_q.append((self.t.tid, ("__CAP__", give_cap.cid), False))

    def accept_cap(self, slot: int) -> Optional[int]:
        """Receive a delegated capability on an endpoint and install it."""
        self._alive()
        cap = self.k._cap_in_slot(self.t, slot)
        self._gate("accept_cap", slot, cap)
        if not cap.has("RECV"):
            raise KernelError("capability in slot %d lacks RECV right" % slot)
        ep: Endpoint = self.k._endpoint(cap)
        payload = None
        if ep.send_q:
            _, payload, _ = ep.send_q.pop(0)
        elif self.t.mailbox:
            _, payload = self.t.mailbox.pop(0)
        if not (isinstance(payload, tuple) and payload and payload[0] == "__CAP__"):
            return None
        cid = payload[1]
        if cid not in self.k.caps:          # cap was revoked in flight (TOCTOU)
            return None
        return self.t.install(cid)

    # -- revocation ---------------------------------------------------------
    def revoke(self, slot: int) -> List[str]:
        self._alive()
        cap = self.k._cap_in_slot(self.t, slot)
        self._gate("revoke", slot, cap)
        if not cap.has("REVOKE"):
            raise KernelError("capability in slot %d lacks REVOKE right" % slot)
        return self.k.revoke_cap(cap.cid)

    # -- memory -------------------------------------------------------------
    def map(self, slot: int) -> Any:
        """Read the data behind a region capability (needs READ)."""
        self._alive()
        cap = self.k._cap_in_slot(self.t, slot)
        self._gate("map", slot, cap)
        if not cap.has("READ"):
            raise KernelError("capability in slot %d lacks READ right" % slot)
        region: Region = self.k._region(cap)
        return region.data

    def unmap(self, slot: int) -> None:
        self._alive()
        cap = self.k._cap_in_slot(self.t, slot)
        self._gate("unmap", slot, cap)
        # unmapping just drops the slot from the cspace (cap object survives)
        if slot in self.t.cspace:
            del self.t.cspace[slot]

    def write(self, slot: int, data: Any) -> None:
        """Write to a region (needs WRITE)."""
        self._alive()
        cap = self.k._cap_in_slot(self.t, slot)
        self._gate("write", slot, cap, data=data)
        if not cap.has("WRITE"):
            raise KernelError("capability in slot %d lacks WRITE right" % slot)
        region: Region = self.k._region(cap)
        region.data = data

    # -- forgery attempt ----------------------------------------------------
    def present_token(self, token: str) -> int:
        """Try to use a raw capability token the task 'found' or guessed.

        This is the forgery path: even if the token string matches a real cap,
        a task cannot install authority it was never granted. The Overlord
        rejects it under the unforgeability principle.
        """
        self._alive()
        self._gate("present_token", None, None, token=token)
        # If the gate did not negate, kernel still refuses unknown tokens.
        raise KernelError("token not recognised: capabilities are unforgeable")
