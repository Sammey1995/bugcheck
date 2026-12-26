#!/usr/bin/env python3
"""0964-0001 mechanics: touched-id classification and overlay semantics.

WHY units beside the eval: the eval proves closes, but the classification
bounds (import-only, shared setUp, conftest scope, unmapped helpers,
inherited names, three id spellings) and the grading table (P2P-overlay,
F2P-like, baseline-bad, removed, skipped) each need a pinned answer a
whole-repo case would be slow and indirect about. Pure functions only --
no suite runs here, so a red test is a semantics change, never an env.
Run: python3 -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bugprova as bc  # noqa: E402

TESTS = ("import unittest, calc\n"
         "class T(unittest.TestCase):\n"
         "    def setUp(self): self.x = 1\n"
         "    def test_a(self): self.assertEqual(calc.a(), 1)\n"
         "    def test_b(self): self.assertEqual(calc.b(), 2)\n"
         "class U(unittest.TestCase):\n"
         "    def test_c(self): self.assertEqual(calc.c(), 3)\n")
IDS = ["test_calc.T.test_a", "test_calc.T.test_b", "test_calc.U.test_c"]


def found(after, path="test_calc.py", before=TESTS, ids=IDS, runner="unittest",
          **kw):
    base = {path: before} if before is not None else {}
    overlay = {path: after} if after is not None else {}
    return bc.maintainer_superseded_tests(base, overlay, [path], ids,
                                          runner=runner, **kw)


class Classification(unittest.TestCase):
    """WHY this class protects: which baseline tests a maintainer patch
    supersedes decides what gate 7 may still judge -- classifying too
    widely would let a fix hide behind the maintainer's edits, and too
    narrowly was the django-12325 false rejection (0964-0001)."""

    def test_changed_definition_only(self):
        got = found(TESTS.replace("calc.a(), 1", "calc.a(new=True), 1"))
        self.assertEqual([(x["id"], x["reason"]) for x in got["superseded"]],
                         [("test_calc.T.test_a", "definition_changed")])
        self.assertEqual(got["unmapped_shared_paths"], [])

    def test_added_test_and_import_supersede_nothing(self):
        # WHY the common F2P patch must keep the old single gate-7 run: a
        # new test plus the import it needed changed no existing meaning.
        got = found("import extra\n" + TESTS
                    + "class V(unittest.TestCase):\n"
                      "    def test_new(self): self.assertTrue(extra.ok())\n")
        self.assertEqual(got, {"superseded": [], "unmapped_shared_paths": []})

    def test_setup_change_supersedes_its_class_only(self):
        got = found(TESTS.replace("self.x = 1", "self.x = 2"))
        self.assertEqual([(x["id"], x["reason"]) for x in got["superseded"]],
                         [("test_calc.T.test_a", "shared_class_code"),
                          ("test_calc.T.test_b", "shared_class_code")])

    def test_module_helper_change_supersedes_the_file(self):
        before = "def helper():\n    return 1\n" + TESTS
        got = found(before.replace("return 1", "return 2"), before=before)
        self.assertEqual([x["id"] for x in got["superseded"]], IDS)
        self.assertTrue(all(x["reason"] == "shared_module_code"
                            for x in got["superseded"]))

    def test_removed_definition_and_deleted_file(self):
        got = found(TESTS.replace(
            "    def test_a(self): self.assertEqual(calc.a(), 1)\n", ""))
        self.assertEqual([(x["id"], x["reason"], x["removed"])
                          for x in got["superseded"]],
                         [("test_calc.T.test_a", "definition_removed", True)])
        got = found(None)
        self.assertEqual([x["id"] for x in got["superseded"]], IDS)
        self.assertTrue(all(x["removed"] for x in got["superseded"]))

    def test_touched_definition_the_suite_never_ran_supersedes_nothing(self):
        got = found(TESTS.replace("calc.a(), 1", "calc.a(), 9"),
                    ids=["test_calc.T.test_b"])
        self.assertEqual(got["superseded"], [])

    def test_helper_and_data_files_are_unmapped_by_name(self):
        got = bc.maintainer_superseded_tests(
            {"helpers.py": "def h():\n    return 1\n", "data.json": "1"},
            {"helpers.py": "def h():\n    return 2\n", "data.json": "2"},
            ["helpers.py", "data.json"], IDS, runner="unittest")
        self.assertEqual(got["superseded"], [])
        self.assertEqual(got["unmapped_shared_paths"],
                         ["data.json", "helpers.py"])

    def test_django_suffix_module_and_inherited_name(self):
        # WHY verbatim shapes: Django runs tests/migrations/test_state.py
        # as migrations.test_state, and an inherited test reports the
        # subclass, not the class whose definition the maintainer edited.
        path = "tests/migrations/test_state.py"
        before = ("class StateTests:\n"
                  "    def test_render(self): assert f()\n"
                  "    def test_other(self): assert g()\n")
        got = found(before.replace("f()", "f(parent_link=True)"), path=path,
                    before=before,
                    ids=["migrations.test_state.SubTests.test_render",
                         "migrations.test_state.StateTests.test_other"])
        self.assertEqual([x["id"] for x in got["superseded"]],
                         ["migrations.test_state.SubTests.test_render"])

    def test_pytest_core_and_nodeid_spellings_with_parameters(self):
        path = "tests/test_calc.py"
        before = ("import pytest\n"
                  "@pytest.mark.parametrize('x', [1, 2])\n"
                  "def test_a(x): assert a(x)\n"
                  "class TestT:\n"
                  "    def test_b(self): assert b()\n")
        ids = ["tests/test_calc.py::tests.test_calc::test_a[1]",
               "tests/test_calc.py::tests.test_calc::test_a[2]",
               "tests/test_calc.py::TestT::test_b"]
        got = found(before.replace("assert a(x)", "assert a(x, new=True)"),
                    path=path, before=before, ids=ids, runner="pytest")
        self.assertEqual([x["id"] for x in got["superseded"]], ids[:2])

    def test_same_name_two_classes_matches_its_own_class(self):
        before = ("class T:\n    def test_x(self): assert a()\n"
                  "class U:\n    def test_x(self): assert b()\n")
        got = found(before.replace("assert a()", "assert a(new=True)"),
                    before=before,
                    ids=["test_calc.T.test_x", "test_calc.U.test_x"])
        self.assertEqual([x["id"] for x in got["superseded"]],
                         ["test_calc.T.test_x"])

    def test_conftest_scope_is_its_directory(self):
        got = bc.maintainer_superseded_tests(
            {"tests/conftest.py": "import pytest\n"},
            {"tests/conftest.py": "import pytest\n\n"
                                  "@pytest.fixture\ndef x():\n    return 1\n"},
            ["tests/conftest.py"],
            ["tests/test_a.py::test_a", "other/test_b.py::test_b"],
            runner="pytest")
        self.assertEqual([(x["id"], x["reason"]) for x in got["superseded"]],
                         [("tests/test_a.py::test_a", "conftest_changed")])

    def test_script_suite_touched_by_name_or_argv(self):
        suites = [{"name": "suites/greet_check.py",
                   "argv": ["python", "suites/greet_check.py"]},
                  {"name": "other", "argv": ["python", "suites/other.py"]}]
        got = bc.maintainer_superseded_tests(
            {"suites/other.py": "print(1)\n"}, {"suites/other.py": "print(2)\n"},
            ["suites/other.py"], ["suites/greet_check.py", "other"],
            runner="script", script_suites=suites)
        self.assertEqual([(x["id"], x["reason"]) for x in got["superseded"]],
                         [("other", "script_touched")])


def row(tid="a", removed=False):
    return {"id": tid, "path": "test_calc.py",
            "reason": "definition_removed" if removed else "definition_changed",
            "definition": "T.test_a", "removed": removed}


def block(passed=(), failed=(), skipped=(), count=None, exit=0):
    return {"passed": list(passed), "failed": list(failed) + list(skipped),
            "skipped_ids": list(skipped),
            "skipped_count": len(skipped), "exit": exit, "runner": "unittest",
            "count": count if count is not None
            else len(passed) + len(failed) + len(skipped)}


class Grading(unittest.TestCase):
    """WHY this class protects: a superseded test is graded against its
    OWN overlay baseline, never absolutely -- grading it absolutely is
    what falsely rejected a legitimate human fix, and dropping it
    silently would let a real regression hide inside the patch."""

    def grade(self, orig, ob, og, removed=False):
        blocks = {"passed": block(passed=["a"]), "failed": block(failed=["a"]),
                  "skipped": block(skipped=["a"]), "missing": block(count=1),
                  None: None}
        return bc.superseded_grading([row(removed=removed)], blocks[orig],
                                     blocks[ob], blocks[og])[0]

    def test_p2p_overlay_must_still_pass(self):
        self.assertEqual(self.grade("passed", "passed", "passed")["verdict"],
                         "passed")
        got = self.grade("passed", "passed", "failed")
        self.assertEqual((got["kind"], got["verdict"]),
                         ("p2p_overlay", "regression"))
        self.assertEqual(self.grade("passed", "passed", "skipped")["verdict"],
                         "regression")   # skipped after is not a polite pass

    def test_f2p_like_update_is_never_a_free_pass(self):
        got = self.grade("passed", "failed", "failed")
        self.assertEqual((got["kind"], got["verdict"]),
                         ("f2p_like_maintainer_update", "regression"))
        self.assertEqual(self.grade("passed", "failed", "passed")["verdict"],
                         "passed")

    def test_overlay_baseline_pass_is_held_even_if_originally_bad(self):
        self.assertEqual(self.grade("failed", "passed", "failed")["verdict"],
                         "regression")

    def test_bad_on_both_baselines_cannot_block(self):
        got = self.grade("failed", "failed", "failed")
        self.assertEqual((got["kind"], got["verdict"]),
                         ("baseline_bad", "baseline_bad_cannot_block"))
        self.assertEqual(self.grade("failed", "failed", "passed")["verdict"],
                         "passed")

    def test_removed_and_skipped_are_named_ungraded(self):
        got = self.grade("passed", None, None, removed=True)
        self.assertEqual(got["verdict"], "removed_by_maintainer_ungraded")
        got = self.grade("passed", "skipped", "skipped")
        self.assertEqual(got["verdict"], "maintainer_skipped_ungraded")
        # WHY a conditional skip that RUNS and fails on green still refuses:
        # the maintainer did not skip that outcome, the fix produced it.
        self.assertEqual(self.grade("passed", "skipped", "failed")["verdict"],
                         "regression")


class Assessment(unittest.TestCase):
    """WHY this class protects: with no superseded tests the assessment
    must be exactly the old gate-7 rule -- the overlay machinery may
    only ever change the verdict for tests the maintainer touched."""

    def test_no_superseded_is_the_old_rule(self):
        base = block(passed=["a", "b"])
        self.assertFalse(bc._regression_assessment(
            base, block(passed=["a", "b"]), [], None, None, 0)["bad"])
        got = bc._regression_assessment(
            base, block(passed=["a"], failed=["b"]), [], None, None, 0)
        self.assertEqual((got["bad"], got["lost_untouched"]), (True, ["b"]))

    def test_unrunnable_overlay_never_passes_vacuously(self):
        base = block(passed=["a", "b"])
        crash = block(count=0, exit=2)
        got = bc._regression_assessment(
            base, block(passed=["b"], failed=["a"]), [row("a")],
            crash, crash, 0)
        self.assertTrue(got["bad"])
        self.assertEqual(len(got["overlay_unrunnable"]), 2)

    def test_count_allowance_is_only_absent_superseded_rows(self):
        base = block(passed=["a", "b", "c"])
        # Superseded a collects no row under the fix: count 2 is explained.
        got = bc._regression_assessment(
            base, block(passed=["b", "c"]), [row("a")],
            block(passed=["a"]), block(passed=["a"]), 0)
        self.assertFalse(got["bad"])
        # An unnamed fourth test vanishing beside it is not.
        base = block(passed=["a", "b", "c"], count=4)
        got = bc._regression_assessment(
            base, block(passed=["b", "c"]), [row("a")],
            block(passed=["a"]), block(passed=["a"]), 0)
        self.assertTrue(got["count_bad"])


if __name__ == "__main__":
    unittest.main()
