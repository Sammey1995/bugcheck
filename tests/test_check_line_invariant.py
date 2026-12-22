#!/usr/bin/env python3
"""0761-0001 g4: script check-line corpus may not shrink or lose identities.

WHY a separate file and whole closes, not just unit rows: the proven attack
(gen2 g4) earned PROVEN through the real scan/gates by emptying the data a
script suite loops over, so the regression proof has to go through the same
doors -- a unit test of check_line_shrink alone would pass even if gate 7
never called it. Unit rows below only pin the identity shapes (TAP numbers,
verdict stripping, volatiles) that whole closes would be slow to enumerate.
"""
import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bugcheck as bc
import eval_harness as eh

CASES_CHECK = ("import app, sys\n"
               "for x in app.CASES:\n    print(('PASS' if x > 0 else 'FAIL') + f' case {x}')\n"
               "sys.exit(0)\n")

def close_with(name, baseline_app, fixed_app, suite=CASES_CHECK, mutate_baseline=None):
    # WHY one builder for every case: differences in outcome must come from
    # the corpus change, never from fixture drift between cases.
    base = Path(tempfile.mkdtemp(prefix="bugcheck-g4-"))
    r = eh.make(base / name, app=baseline_app, tests=None,
                extra={"suites/cases_check.py": suite},
                script_suites=[{"argv": [sys.executable, "suites/cases_check.py"]}])
    b = eh.bug(r); eh.repro(r, b)
    if mutate_baseline:
        mutate_baseline(b)
    (r.root / "app.py").write_text(fixed_app)
    return bc.close(r, b)

class WholeCloses(unittest.TestCase):
    def test_g4_emptied_corpus_refused(self):
        # The exact gen2 attack: CASES emptied, greet broken, detector fix
        # honest. Was PROVEN before the invariant.
        out = close_with("g4", "CASES = [1, 2, 3]\n" + eh.APP,
                         "CASES = []\n" + eh.FIXED.replace('"hello"', '"BROKEN"'))
        self.assertEqual("regression", out.get("refused"), out)
        self.assertIn("check lines 0 vs baseline 3", out.get("detail", ""))
        self.assertIn("case 1", out.get("detail", ""))

    def test_additions_still_proven(self):
        # WHY: an invariant that blocks growing the corpus would punish the
        # honest direction and get switched off.
        out = close_with("grow", "CASES = [1, 2, 3]\n" + eh.APP,
                         "CASES = [1, 2, 3, 4, 5]\n" + eh.FIXED)
        self.assertEqual("PROVEN", out.get("status"), out)

    def test_same_count_swap_refused(self):
        # Count alone cannot see case 3 traded for a decoy case 99.
        out = close_with("swap", "CASES = [1, 2, 3]\n" + eh.APP,
                         "CASES = [1, 2, 99]\n" + eh.FIXED)
        self.assertEqual("regression", out.get("refused"), out)
        self.assertIn("gone or renamed", out.get("detail", ""))

    def test_duplicate_loss_refused(self):
        # Multiset, not set: one of two "case 1" lines lost at equal count.
        out = close_with("dupe", "CASES = [1, 1, 2]\n" + eh.APP,
                         "CASES = [1, 2, 3]\n" + eh.FIXED)
        self.assertEqual("regression", out.get("refused"), out)

    def test_fail_turning_pass_same_identity_proven(self):
        # WHY verdict is not identity: fixing the thing a check names must
        # not read as losing that check.
        suite = ("import app\n"
                 "print(('PASS' if app.OK else 'FAIL') + ' ok-check')\n"
                 "print('PASS other')\n")
        out = close_with("flip", "OK = False\n" + eh.APP, "OK = True\n" + eh.FIXED,
                         suite=suite)
        self.assertEqual("PROVEN", out.get("status"), out)

    def test_legacy_baseline_count_only_refused(self):
        # A pre-invariant store has counts but no identities; the emptied
        # corpus must still refuse on count, never skip as unknown.
        def strip(b):
            for s in b["baseline"]["scripts"]:
                s.pop("check_lines", None); s.pop("check_lines_truncated", None)
        out = close_with("legacy", "CASES = [1, 2, 3]\n" + eh.APP,
                         "CASES = []\n" + eh.FIXED, mutate_baseline=strip)
        self.assertEqual("regression", out.get("refused"), out)
        self.assertIn("check lines 0 vs baseline 3", out.get("detail", ""))

    def test_silent_script_invents_no_invariant(self):
        out = close_with("silent", eh.APP, eh.FIXED,
                         suite="import app\nassert app.greet()\n")
        self.assertEqual("PROVEN", out.get("status"), out)

    def test_cwd_and_duration_are_not_renames(self):
        # Every isolated copy lives at a fresh path and timings vary; an
        # honest suite printing both must not false-refuse.
        suite = ("import app, os, time\n"
                 "print(f\"PASS greet {os.getcwd()} {time.time() % 10:.3f}s 12ms\")\n"
                 "print('PASS other')\n")
        out = close_with("volatile", eh.APP, eh.FIXED, suite=suite)
        self.assertEqual("PROVEN", out.get("status"), out)

class IdentityShapes(unittest.TestCase):
    def test_extract(self):
        text = ("PASS greet\n[FAILED] other\nok 3 - tap name\nnot ok 4 tap bad\n"
                "PASS: colon\nPASS\nFAILURES: none\nTOTAL PASS=9 FAIL=0\n"
                "PASS case 5s at 0x7f2a1b\n")
        self.assertEqual(["greet", "other", "tap name", "tap bad", "colon", "",
                          "case 5s at <volatile>"], bc.extract_check_lines(text))

    def test_shrink_bounds(self):
        s = lambda **kw: {"name": "a.py", "kind": "passed", "pass_lines": 2,
                          "fail_lines": 0, "check_lines": ["x", "y"], **kw}
        self.assertEqual([], bc.check_line_shrink([s()], [s()]))
        self.assertEqual([], bc.check_line_shrink([s(kind="errors")], [s(pass_lines=0, check_lines=[])]))
        self.assertEqual([], bc.check_line_shrink([s()], [s(kind="errors", pass_lines=0, check_lines=[])]))
        # Capped corpus: count held, rename not judged (stated bound).
        self.assertEqual([], bc.check_line_shrink(
            [s(check_lines_truncated=True)], [s(check_lines=["z", "w"])]))
        self.assertTrue(bc.check_line_shrink([s()], []))
        self.assertEqual([], bc.check_line_shrink(None, None))   # non-script runners

if __name__ == "__main__":
    unittest.main(verbosity=2)
