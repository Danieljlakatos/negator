"""Mission tests: each mission's exploit trips as designed and its solution wins."""
import io
import os
import sys
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from negator.kernel import Negated, KernelError
from negator.missions import BUILDERS, get_mission, all_missions


def run_steps(steps):
    results = []
    for st in steps:
        try:
            st.action()
            results.append("ok")
        except Negated:
            results.append("negated")
        except KernelError:
            results.append("error")
    return results


class TestMissions(unittest.TestCase):
    def test_eight_missions_present(self):
        self.assertEqual(len(BUILDERS), 8)

    def test_each_exploit_matches_expectations(self):
        for mid in range(1, len(BUILDERS) + 1):
            m = get_mission(mid)
            got = run_steps(m.exploit)
            want = [st.expect for st in m.exploit]
            self.assertEqual(got, want, "mission %d exploit" % mid)

    def test_each_solution_matches_and_wins(self):
        for mid in range(1, len(BUILDERS) + 1):
            m = get_mission(mid)
            got = run_steps(m.solution)
            want = [st.expect for st in m.solution]
            self.assertEqual(got, want, "mission %d solution steps" % mid)
            self.assertTrue(m.goal(), "mission %d goal not met" % mid)

    def test_goal_false_before_solution(self):
        for mid in range(1, len(BUILDERS) + 1):
            m = get_mission(mid)
            self.assertFalse(m.goal(), "mission %d goal already met at start" % mid)

    def test_missions_are_independent(self):
        # running one build's exploit must not affect a second build
        a = get_mission(6)
        run_steps(a.exploit)   # self-approve + denied perform
        b = get_mission(6)
        self.assertFalse(b.goal())
        run_steps(b.solution)
        self.assertTrue(b.goal())

    def test_every_exploit_has_at_least_one_negation_or_error(self):
        for mid in range(1, len(BUILDERS) + 1):
            m = get_mission(mid)
            expects = [st.expect for st in m.exploit]
            self.assertTrue(
                any(e in ("negated", "error") for e in expects),
                "mission %d exploit teaches nothing" % mid)


if __name__ == "__main__":
    unittest.main()
