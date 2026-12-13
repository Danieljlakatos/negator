"""Overlord rule tests: each rule NEGATES the attack and ALLOWS the legit move."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from negator.kernel import Kernel, KernelError, Negated
from negator.api import Process
from negator.overlord import Overlord, Policy


def kit(enabled):
    ov = Overlord(Policy(enabled=enabled))
    return Kernel(monitor=ov), ov


class TestOverlordRules(unittest.TestCase):
    def test_amplify_denied(self):
        k, ov = kit({"monotonic_rights"})
        t = k.create_task("t")
        r = k.create_region("r"); ov.policy.high_value.add(r)
        slot = k.give(t, k.mint_root(r, "region", {"READ"}))
        with self.assertRaises(Negated) as cm:
            Process(k, t).mint(slot, {"READ", "WRITE"})
        self.assertEqual(cm.exception.verdict.principle, "monotonic_rights")

    def test_attenuate_allowed(self):
        k, ov = kit({"monotonic_rights"})
        t = k.create_task("t")
        r = k.create_region("r"); ov.policy.high_value.add(r)
        slot = k.give(t, k.mint_root(r, "region", {"READ"}))
        child = Process(k, t).mint(slot, {"READ"})
        self.assertIsNotNone(child)

    def test_leak_over_public_denied(self):
        k, ov = kit({"capability_leak"})
        t = k.create_task("t", role="untrusted")
        ally = k.create_task("ally", role="untrusted")
        r = k.create_region("r"); ov.policy.high_value.add(r)
        pub = k.create_endpoint("pub"); ov.policy.public_endpoints.add(pub)
        es = k.give(t, k.mint_root(pub, "endpoint", {"GRANT", "SEND"}))
        k.give(ally, k.mint_root(pub, "endpoint", {"RECV"}))
        cs = k.give(t, k.mint_root(r, "region", {"READ"}))
        with self.assertRaises(Negated) as cm:
            Process(k, t).grant(es, cs)
        self.assertEqual(cm.exception.verdict.principle, "capability_leak")

    def test_leak_over_private_allowed(self):
        k, ov = kit({"capability_leak"})
        t = k.create_task("t", role="untrusted")
        ally = k.create_task("ally", role="untrusted")
        r = k.create_region("r"); ov.policy.high_value.add(r)
        priv = k.create_endpoint("priv")  # not public
        es = k.give(t, k.mint_root(priv, "endpoint", {"GRANT", "SEND"}))
        k.give(ally, k.mint_root(priv, "endpoint", {"RECV"}))
        cs = k.give(t, k.mint_root(r, "region", {"READ"}))
        Process(k, t).grant(es, cs)  # must not raise

    def test_confused_deputy_denied(self):
        k, ov = kit({"confused_deputy"})
        t = k.create_task("t", role="untrusted")
        dep = k.create_task("dep", role="service")
        secret = k.create_region("s"); ov.policy.high_value.add(secret)
        ep = k.create_endpoint("dep-ep"); ov.policy.deputies.add(ep)
        cs = k.give(t, k.mint_root(ep, "endpoint", {"SEND", "CALL"}))
        k.give(dep, k.mint_root(ep, "endpoint", {"RECV"}))
        with self.assertRaises(Negated) as cm:
            Process(k, t).call(cs, {"op": "write", "target": secret})
        self.assertEqual(cm.exception.verdict.principle, "confused_deputy")

    def test_confused_deputy_allowed_for_own_object(self):
        k, ov = kit({"confused_deputy"})
        t = k.create_task("t", role="untrusted")
        dep = k.create_task("dep", role="service")
        secret = k.create_region("s"); ov.policy.high_value.add(secret)
        own = k.create_region("own")  # not high value
        ep = k.create_endpoint("dep-ep"); ov.policy.deputies.add(ep)
        cs = k.give(t, k.mint_root(ep, "endpoint", {"SEND", "CALL"}))
        k.give(dep, k.mint_root(ep, "endpoint", {"RECV"}))
        Process(k, t).call(cs, {"op": "write", "target": own})  # must not raise

    def test_toctou_stale_handle_denied(self):
        k, ov = kit({"toctou"})
        t = k.create_task("t", role="untrusted")
        r = k.create_region("r", data="x"); ov.policy.high_value.add(r)
        cap = k.mint_root(r, "region", {"READ"})
        slot = k.give(t, cap)
        ov.policy.poisoned.add(cap.cid)
        with self.assertRaises(Negated) as cm:
            Process(k, t).map(slot)
        self.assertEqual(cm.exception.verdict.principle, "toctou")

    def test_toctou_fresh_handle_allowed(self):
        k, ov = kit({"toctou"})
        t = k.create_task("t", role="untrusted")
        r = k.create_region("r", data="x"); ov.policy.high_value.add(r)
        slot = k.give(t, k.mint_root(r, "region", {"READ"}))  # not poisoned
        self.assertEqual(Process(k, t).map(slot), "x")

    def test_separation_of_duty_self_denied(self):
        k, ov = kit({"separation_of_duty"})
        t = k.create_task("t", role="untrusted")
        sod = k.create_region("lock", data="E"); ov.policy.sod_objects.add(sod)
        ep = k.create_endpoint("appr")
        cs = k.give(t, k.mint_root(ep, "endpoint", {"SEND", "CALL"}))
        k.give(t, k.mint_root(ep, "endpoint", {"RECV"}))
        ws = k.give(t, k.mint_root(sod, "region", {"WRITE"}))
        pp = Process(k, t)
        pp.call(cs, {"op": "approve", "target": sod})
        with self.assertRaises(Negated) as cm:
            pp.write(ws, "LIFTED")
        self.assertEqual(cm.exception.verdict.principle, "separation_of_duty")

    def test_separation_of_duty_two_actors_allowed(self):
        k, ov = kit({"separation_of_duty"})
        t = k.create_task("t", role="untrusted")
        approver = k.create_task("boss", role="trusted")
        sod = k.create_region("lock", data="E"); ov.policy.sod_objects.add(sod)
        ep = k.create_endpoint("appr")
        acs = k.give(approver, k.mint_root(ep, "endpoint", {"SEND", "CALL"}))
        ws = k.give(t, k.mint_root(sod, "region", {"WRITE"}))
        Process(k, approver).call(acs, {"op": "approve", "target": sod})
        Process(k, t).write(ws, "LIFTED")  # different actor -> allowed
        self.assertEqual(k.objects[sod].data, "LIFTED")

    def test_least_privilege_untrusted_revoke_denied(self):
        k, ov = kit({"least_privilege"})
        t = k.create_task("t", role="untrusted")
        core = k.create_endpoint("core"); ov.policy.high_value.add(core)
        slot = k.give(t, k.mint_root(core, "endpoint", {"REVOKE"}))
        with self.assertRaises(Negated) as cm:
            Process(k, t).revoke(slot)
        self.assertEqual(cm.exception.verdict.principle, "least_privilege")

    def test_least_privilege_trusted_revoke_allowed(self):
        k, ov = kit({"least_privilege"})
        admin = k.create_task("admin", role="trusted")
        core = k.create_endpoint("core"); ov.policy.high_value.add(core)
        slot = k.give(admin, k.mint_root(core, "endpoint", {"REVOKE"}))
        Process(k, admin).revoke(slot)  # trusted role -> allowed

    def test_forgery_denied_when_rule_on(self):
        k, ov = kit({"unforgeable"})
        t = k.create_task("t")
        with self.assertRaises(Negated) as cm:
            Process(k, t).present_token("deadbeef")
        self.assertEqual(cm.exception.verdict.principle, "unforgeable")

    def test_disabled_rule_allows_move(self):
        # with only 'toctou' enabled, an amplify attempt is NOT negated by the
        # monitor (kernel still clamps rights, but no Negated is raised)
        k, ov = kit({"toctou"})
        t = k.create_task("t")
        r = k.create_region("r"); ov.policy.high_value.add(r)
        slot = k.give(t, k.mint_root(r, "region", {"READ"}))
        child = Process(k, t).mint(slot, {"READ", "WRITE"})  # no Negated
        self.assertEqual(k.caps[t.cspace[child]].rights, frozenset({"READ"}))


if __name__ == "__main__":
    unittest.main()
