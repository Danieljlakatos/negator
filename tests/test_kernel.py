"""Kernel & syscall failure-path tests. Each failure gets its own test."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from negator.kernel import Kernel, KernelError, Negated
from negator.api import Process
from negator.overlord import Overlord, Policy


def fresh(enabled=None):
    ov = Overlord(Policy(enabled=enabled if enabled is not None else set()))
    return Kernel(monitor=ov), ov


class TestKernelFailures(unittest.TestCase):
    def test_empty_slot_is_rejected(self):
        k, _ = fresh()
        t = k.create_task("t")
        with self.assertRaises(KernelError):
            Process(k, t).map(0)

    def test_wrong_object_type_rejected(self):
        k, _ = fresh()
        t = k.create_task("t")
        ep = k.create_endpoint("ep")
        slot = k.give(t, k.mint_root(ep, "endpoint", {"READ"}))
        with self.assertRaises(KernelError):
            Process(k, t).map(slot)  # map needs a region, not an endpoint

    def test_send_without_send_right(self):
        k, _ = fresh()
        t = k.create_task("t")
        ep = k.create_endpoint("ep")
        slot = k.give(t, k.mint_root(ep, "endpoint", {"RECV"}))
        with self.assertRaises(KernelError):
            Process(k, t).send(slot, "hi")

    def test_map_without_read_right(self):
        k, _ = fresh()
        t = k.create_task("t")
        r = k.create_region("r", data="x")
        slot = k.give(t, k.mint_root(r, "region", {"WRITE"}))
        with self.assertRaises(KernelError):
            Process(k, t).map(slot)

    def test_write_without_write_right(self):
        k, _ = fresh()
        t = k.create_task("t")
        r = k.create_region("r", data="x")
        slot = k.give(t, k.mint_root(r, "region", {"READ"}))
        with self.assertRaises(KernelError):
            Process(k, t).write(slot, "y")

    def test_grant_without_grant_right(self):
        k, _ = fresh()
        t = k.create_task("t")
        ep = k.create_endpoint("ep")
        r = k.create_region("r")
        es = k.give(t, k.mint_root(ep, "endpoint", {"SEND"}))
        cs = k.give(t, k.mint_root(r, "region", {"READ"}))
        with self.assertRaises(KernelError):
            Process(k, t).grant(es, cs)

    def test_revoke_without_revoke_right(self):
        k, _ = fresh()
        t = k.create_task("t")
        r = k.create_region("r")
        slot = k.give(t, k.mint_root(r, "region", {"READ"}))
        with self.assertRaises(KernelError):
            Process(k, t).revoke(slot)

    def test_quarantined_task_cannot_syscall(self):
        k, _ = fresh()
        t = k.create_task("t")
        t.quarantined = True
        r = k.create_region("r", data="x")
        slot = k.give(t, k.mint_root(r, "region", {"READ"}))
        with self.assertRaises(KernelError):
            Process(k, t).map(slot)

    def test_forged_token_is_useless(self):
        k, _ = fresh()
        t = k.create_task("t")
        r = k.create_region("r", data="x")
        real = k.mint_root(r, "region", {"READ"})  # exists but t does not hold it
        with self.assertRaises((KernelError, Negated)):
            Process(k, t).present_token(real.cid)


class TestCapabilitySemantics(unittest.TestCase):
    def test_mint_clamps_rights_even_without_monitor(self):
        # kernel-level safety: intersection is enforced regardless of policy
        k, _ = fresh(enabled={"nothing"})  # monotonic rule OFF
        t = k.create_task("t")
        r = k.create_region("r", data="x")
        slot = k.give(t, k.mint_root(r, "region", {"READ"}))
        child = Process(k, t).mint(slot, {"READ", "WRITE"})
        cap = k.caps[t.cspace[child]]
        self.assertEqual(cap.rights, frozenset({"READ"}))  # WRITE was clamped

    def test_revocation_is_transitive(self):
        k, _ = fresh()
        t = k.create_task("t")
        r = k.create_region("r", data="x")
        pslot = k.give(t, k.mint_root(r, "region", {"READ", "REVOKE"}))
        parent_cid = t.cspace[pslot]
        cslot = Process(k, t).mint(pslot, {"READ"})
        child_cid = t.cspace[cslot]
        self.assertIn(child_cid, k.caps)
        k.revoke_cap(parent_cid)
        self.assertNotIn(parent_cid, k.caps)
        self.assertNotIn(child_cid, k.caps)   # derivative died with parent

    def test_capability_tokens_are_distinct_and_unguessable(self):
        k, _ = fresh()
        r = k.create_region("r")
        a = k.mint_root(r, "region", {"READ"})
        b = k.mint_root(r, "region", {"READ"})
        self.assertNotEqual(a.cid, b.cid)
        self.assertGreater(len(a.cid), 12)


if __name__ == "__main__":
    unittest.main()
