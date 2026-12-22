#!/usr/bin/env python3
"""Harness mechanics tests -- synthetic only, NEVER benchmark evidence.

WHY the warning in the first line: these fixtures prove the grader's
arithmetic and leak checks work; quoting any number from them as a
BugCheck result would be the seeded-eval mistake this benchmark exists
to retire. Run: python3 -m unittest discover -s benchmark -v
"""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench

ROW = {"instance_id": "x__y-1", "repo": "pallets/flask", "base_commit": "a" * 40,
       "problem_statement": "it breaks", "created_at": "2022-01-01", "version": "1",
       "patch": "diff --git a/src/m.py b/src/m.py\n+    return correct_value_here\n",
       "test_patch": "diff --git a/tests/test_m.py b/tests/test_m.py\n+def test_it():\n+    assert f() == 2\n",
       "FAIL_TO_PASS": '["tests/test_m.py::test_it"]', "PASS_TO_PASS": "[]",
       "difficulty": "<15 min fix", "environment_setup_commit": "b" * 40,
       "hints_text": "maintainer: just return correct_value_here",
       "future_upstream_column": "surprise"}


class Views(unittest.TestCase):
    def test_allowlist_blocks_hints_and_unknown_columns(self):
        # WHY: delete-known-bad would leak future_upstream_column tomorrow.
        agent, oracle = bench.split_views(ROW)
        self.assertNotIn("hints_text", agent); self.assertNotIn("future_upstream_column", agent)
        self.assertNotIn("patch", agent); self.assertEqual(oracle["FAIL_TO_PASS"],
                                                           ["tests/test_m.py::test_it"])
        self.assertEqual(bench.leak_check(agent, oracle)["problems"], [])

    def test_issue_quoting_fix_is_flagged_not_hidden(self):
        agent, oracle = bench.split_views({**ROW, "problem_statement":
                                           "fix: return correct_value_here please"})
        self.assertTrue(any("quotes_fix" in f for f in bench.leak_check(agent, oracle)["flags"]))

    def test_track_b_refuses_oracle_keys(self):
        agent, _ = bench.split_views(ROW)
        with self.assertRaises(ValueError):
            bench.track_b_packets(agent, {"raw_log": "x", "test_patch": "leak"})


class Gates(unittest.TestCase):
    def test_parametrize_rows_are_not_vacuous(self):
        # WHY regression test: requests-5414/6028 manufactured a 25% FRR
        # before this rule existed.
        _, o = bench.split_views({**ROW, "test_patch":
            "diff --git a/tests/t.py b/tests/t.py\n+            (InvalidURL, 'http://x'),\n"})
        g = bench.static_issue_gates(o)["gates"]
        self.assertTrue(g["oracle_not_vacuous"].startswith("not_evaluable"))

    def test_fix_touching_tests_refuses(self):
        _, o = bench.split_views({**ROW, "patch":
            "diff --git a/tests/test_m.py b/tests/test_m.py\n+    assert True\n"
            "diff --git a/src/m.py b/src/m.py\n+    x = 1\n"})
        self.assertTrue(bench.static_issue_gates(o)["gates"]["harness_intact"].startswith("refuse:"))


class Stats(unittest.TestCase):
    def test_wilson_zero_of_five_has_width(self):
        w = bench.wilson(0, 5); self.assertEqual(w["rate"], 0.0); self.assertGreater(w["ci95"][1], 0.4)

    def test_bootstrap_deterministic_and_paired(self):
        a = bench.paired_bootstrap_ci([(10, 8), (20, 15), (30, 30), (40, 31)])
        self.assertEqual(a, bench.paired_bootstrap_ci([(10, 8), (20, 15), (30, 30), (40, 31)]))
        self.assertEqual(a["n_pairs"], 4)

    def test_byte_estimates_never_pitch_eligible(self):
        u = bench.normalize_usage({"input_tokens": 100}, "byte_estimate")
        self.assertFalse(u["pitch_eligible"]); self.assertIsNone(u["cached_input_tokens"])

    def test_provider_spellings_and_cost_per_verified(self):
        def run(i, cost, ok):
            return {"instance_id": i, "track": "A", "condition": "bugcheck", "model": "m",
                    "turns": 3, "wall_s": 10, "cost_usd": cost, "cost_basis": "provider 2026-12-20",
                    "usage": bench.normalize_usage(
                        {"prompt_tokens": 100, "completion_tokens": 20,
                         "prompt_tokens_details": {"cached_tokens": 40},
                         "completion_tokens_details": {"reasoning_tokens": 5}}, "provider"),
                    "bugcheck_verdict": "PROVEN" if ok else "ESCALATED",
                    "oracle": bench.oracle_verdict({"t": "passed" if ok else "failed"}, {})}
        r = bench.report([run("a", 1.0, True), run("b", 3.0, False)])["A / bugcheck"]
        # WHY 4.0 not 1.0: the failed bug's spend is real spend.
        self.assertEqual(r["cost_per_verified_fix"], 4.0)
        self.assertEqual(r["cached_input_tokens"]["median"], 40)
        self.assertEqual(r["false_closes"]["k"], 0)


if __name__ == "__main__":
    unittest.main()
