#!/usr/bin/env python3
"""0796 protocol mechanics -- synthetic only, NEVER benchmark evidence.

WHY synthetic ids can prove this and real ones cannot be the only proof:
the pilot's two overlay bugs happen to be clean, so a runner that graded
overlay P2P absolutely (false-rejecting a baseline-bad row) or dropped
absolute-shaped ids by shape would still look right on them. These tests
pin the rules where the pilot has no example. The real re-run then proves
the plumbing. Run: python3 -m unittest discover -s benchmark -v
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_frr as frr  # noqa: E402

BASE = "tests/t.py::test_old"
OVER = "tests/t.py::test_new_row[http://*example.com]"
ABS = "tests/t.py::TestX::test_unzipped[/location]"
ABS_OK = "tests/t.py::test_param[/etc]"
CUT = 'tests/t.py::test_parse[foo="is'
GONE = "tests/t.py::test_vanished"


class Classification(unittest.TestCase):
    """WHY this class protects: every upstream test id must be classed
    exactly once and dropped only by name -- an id lost by shape or by
    silence shrinks the denominator the FRR headline divides by."""

    def test_every_id_classed_once_with_dropped_by_name(self):
        ids = [BASE, OVER, ABS, ABS_OK, CUT, GONE, BASE]
        c = frr.classify_p2p(ids, {BASE, ABS_OK}, {OVER})
        by = [(x["id"], x["class"], x["reason"]) for x in c["per_id"]]
        self.assertEqual(len(by), len(ids))  # denominators reconcile, always
        self.assertEqual(c["gate7_ids"], [BASE, ABS_OK])
        self.assertEqual(c["overlay_ids"], [OVER])
        self.assertEqual(c["counts"], {"gate7_p2p": 2, "superseded_overlay_p2p": 0,
                                       "overlay_p2p": 1,
                                       "ungradeable": 4, "p2p_total": 7,
                                       "dropped_by_name": 4})
        reasons = {x["id"]: x["reason"] for x in c["dropped"] if x["id"] != BASE}
        self.assertEqual(reasons[ABS], "absolute_path_uncollectable")
        self.assertEqual(reasons[CUT], "malformed_truncated_upstream")
        self.assertEqual(reasons[GONE], "uncollectable_on_base_and_overlay")
        self.assertEqual(by[-1][2], "duplicate_upstream")

    def test_absolute_shape_never_drops_a_collectable_id(self):
        # WHY regression test: shape-guessing would drop test_param[/etc]
        # even though pytest collects it; collection decides, shape explains.
        c = frr.classify_p2p([ABS_OK], {ABS_OK}, set())
        self.assertEqual(c["gate7_ids"], [ABS_OK])
        c = frr.classify_p2p([ABS], set(), {ABS})
        self.assertEqual(c["overlay_ids"], [ABS])

    def test_malformed_is_ungradeable_even_if_claimed_collectable(self):
        c = frr.classify_p2p([CUT], {CUT}, {CUT})
        self.assertEqual(c["counts"]["dropped_by_name"], 1)

    def test_maintainer_touched_base_id_is_superseded_but_stays_in_core_suite(self):
        # WHY 0964-0001, django-12325: collection presence alone graded the
        # OLD test_render against the gold fix. The touched id is its own
        # class, named with core's row, and STAYS in gate7_ids -- core, not
        # this runner's overlay check, must grade it with the overlay, or a
        # future study measures the benchmark instead of the product.
        row = {"id": BASE, "path": "tests/t.py",
               "reason": "definition_changed", "definition": "test_old",
               "removed": False}
        c = frr.classify_p2p([BASE, ABS_OK, OVER, GONE],
                             {BASE, ABS_OK}, {OVER},
                             superseded={BASE: row, GONE: dict(row, id=GONE)})
        self.assertEqual(c["counts"],
                         {"gate7_p2p": 1, "superseded_overlay_p2p": 1,
                          "overlay_p2p": 1, "ungradeable": 1,
                          "p2p_total": 4, "dropped_by_name": 1})
        self.assertEqual(c["gate7_ids"], [BASE, ABS_OK])
        self.assertEqual(c["superseded_ids"], [BASE])
        self.assertEqual(c["overlay_ids"], [OVER])
        self.assertEqual(c["per_id"][0]["superseded"], row)
        # Touched is not a rescue for absent: GONE stays ungradeable.
        self.assertEqual(c["dropped"][0]["id"], GONE)

    def test_superseded_runner_ids_reads_the_patch_touched_files(self):
        # WHY through real copies and a real diff header: the helper must
        # find both diff sides (a deleted file has no new side) and hand
        # core's static function exactly the touched texts.
        with tempfile.TemporaryDirectory(prefix="frr-sup-") as d:
            base, over = Path(d) / "base", Path(d) / "over"
            for tree, text in (
                    (base, "class T:\n    def test_a(self): assert f()\n"
                           "    def test_b(self): assert g()\n"),
                    (over, "class T:\n    def test_a(self): assert f(new=True)\n"
                           "    def test_b(self): assert g()\n")):
                (tree / "tests").mkdir(parents=True)
                (tree / "tests/test_t.py").write_text(text)
            oracle = {"test_patch": "--- a/tests/test_t.py\n"
                                    "+++ b/tests/test_t.py\n@@ -1 +1 @@\n"}
            sup, unmapped = frr.superseded_runner_ids(
                oracle, base, over,
                ["tests/test_t.py::T::test_a", "tests/test_t.py::T::test_b"],
                "pytest")
            self.assertEqual(list(sup), ["tests/test_t.py::T::test_a"])
            self.assertEqual(unmapped, [])

    def test_pytest_id_shape(self):
        self.assertTrue(frr.is_pytest_id(BASE))
        self.assertFalse(frr.is_pytest_id("queries.test_qs_combinators.QuerySetSetOperationTests.test_union"))
        self.assertFalse(frr.is_pytest_id("sympy/core/tests/test_args.py::test_x".replace("::", " ")))


class OverlayVerdict(unittest.TestCase):
    """WHY this class protects: overlay tests are graded relative to
    their own baseline, so a row that was already bad before the fix
    can never be counted as the fix's regression (0796-0001)."""

    def test_bad_at_overlay_baseline_cannot_false_reject(self):
        # WHY the heart of 0796: appending overlay P2P to the absolute F2P
        # green would refuse this human fix for a row drift already broke.
        v = frr.overlay_verdict({"a": "failed", "b": "error", "c": "passed"},
                                {"a": "failed", "b": "failed", "c": "passed"})
        self.assertTrue(v["clean"])
        self.assertEqual(v["baseline_bad"], ["a", "b"])
        self.assertEqual(v["passed_both"], ["c"])

    def test_passed_before_bad_after_is_regression_including_skipped(self):
        v = frr.overlay_verdict({"a": "passed", "b": "passed", "c": "passed",
                                 "d": "passed"},
                                {"a": "failed", "b": "skipped", "c": "missing",
                                 "d": "passed"})
        self.assertEqual(v["regressions"], ["a", "b", "c"])
        self.assertFalse(v["clean"])

    def test_improved_is_named_not_averaged(self):
        v = frr.overlay_verdict({"a": "failed"}, {"a": "passed"})
        self.assertEqual(v["improved"], ["a"]); self.assertTrue(v["clean"])

    def test_empty_overlay_is_clean_and_says_n_zero(self):
        v = frr.overlay_verdict({}, {})
        self.assertEqual((v["n"], v["clean"]), (0, True))


class SecretFixture(unittest.TestCase):
    """WHY this class protects: a secret-named fixture must classify a
    row env_invalid by name -- never be silently included (leaking the
    exclusion rule) and never silently dropped (shrinking the study)."""

    PATHS = ["tests/test_apps/.env"]

    def test_presence_alone_proves_nothing(self):
        self.assertEqual(frr.secret_fixture_evidence(
            "ModuleNotFoundError: No module named 'werkzeug'", self.PATHS), [])
        self.assertEqual(frr.classify_env_failure(
            "ModuleNotFoundError: No module named 'werkzeug'", self.PATHS), "deps")

    def test_named_path_or_missing_basename_is_the_class(self):
        self.assertEqual(frr.classify_env_failure(
            "FileNotFoundError: tests/test_apps/.env", self.PATHS), "secret_fixture")
        self.assertEqual(frr.classify_env_failure(
            "OSError: .env does not exist", self.PATHS), "secret_fixture")

    def test_env_in_a_test_name_is_not_evidence(self):
        self.assertEqual(frr.secret_fixture_evidence(
            "FAILED tests/t.py::test_dotenv_loading - AssertionError", self.PATHS), [])

    def test_other_classes_and_honest_unknown(self):
        self.assertEqual(frr.classify_env_failure("SyntaxError: invalid syntax"), "interpreter")
        self.assertEqual(frr.classify_env_failure("x", timed_out=True), "timeout")
        self.assertEqual(frr.classify_env_failure("segfault, no other words"), "unknown")


class ManifestAndSummary(unittest.TestCase):
    """WHY this class protects: the headline rate is only honest if the
    manifest's registered set is the graded set -- duplicates, pilot
    rows, and env_invalid rows must never enter its denominator."""

    def _manifest(self, obj):
        d = tempfile.mkdtemp(prefix="frr-test-")
        p = Path(d) / "m.json"; p.write_text(json.dumps(obj))
        return frr.load_manifest(p)

    def test_pilot_forced_out_and_aliases_accepted(self):
        m = self._manifest({"instances": [
            {"instance_id": "psf__requests-5414", "headline": True,
             "env": {"python": "/x/py"}},
            "some__repo-1"]})
        a, b = m["instances"]
        self.assertFalse(a["headline"])
        self.assertEqual(a["headline_excluded_reason"], "pilot_8_taught_core_its_rules")
        self.assertEqual(a["environment"]["python"], "/x/py")
        self.assertTrue(b["headline"])

    def test_duplicate_instance_refused(self):
        with self.assertRaises(ValueError):
            self._manifest(["a__b-1", "a__b-1"])

    def test_headline_wilson_excludes_pilot_and_env(self):
        def row(i, outcome, headline, cls=None):
            return {"instance_id": i, "outcome": outcome, "headline": headline,
                    "env_invalid_class": cls,
                    "id_classification": {"counts": {"p2p_total": 10, "gate7_p2p": 7,
                                                     "overlay_p2p": 2,
                                                     "dropped_by_name": 1}}}
        s = frr.summarize([
            row("a__1", "accepted", True), row("a__2", "false_rejection", True),
            row("a__3", "env_invalid", True, "secret_fixture"),
            row("psf__requests-5414", "accepted", False)])
        h = s["headline"]
        self.assertEqual((h["n"], h["n_evaluable"]), (3, 2))
        self.assertEqual(h["false_rejection_rate"]["rate"], 0.5)
        self.assertLess(h["false_rejection_rate"]["ci95"][0], 0.5)
        self.assertEqual(h["env_invalid_by_class"], {"secret_fixture": ["a__3"]})
        self.assertEqual(h["p2p_totals"]["overlay_p2p"], 6)
        self.assertEqual(s["pilot_8_excluded_from_headline"]["n"], 1)
        self.assertFalse(s["headline_provisional"])

    def test_diagnostic_needed_makes_headline_provisional(self):
        s = frr.summarize([{"instance_id": "a__1", "headline": True,
                            "outcome": "refusal_diagnostic_needed"}])
        self.assertTrue(s["headline_provisional"])


class Plumbing(unittest.TestCase):
    """Collect/run against a real pytest, when one is available.

    WHY skip rather than fail without pytest: the cloud VM's system python
    has none, and a mechanics suite that only runs inside a benchmark venv
    stops being run at all. FRR_TEST_PYTHON points it at an era venv.
    """
    PY = os.environ.get("FRR_TEST_PYTHON") or (
        "/tmp/bcbench-venv/bin/python" if Path("/tmp/bcbench-venv/bin/python").exists()
        else None)

    @unittest.skipUnless(PY, "no pytest python (set FRR_TEST_PYTHON)")
    def test_collect_separates_base_overlay_and_gone_and_classes_match(self):
        with tempfile.TemporaryDirectory(prefix="frr-plumb-") as d:
            base, over = Path(d) / "base", Path(d) / "over"
            for t in (base, over):
                (t / "tests").mkdir(parents=True)
            # WHY same test name in two classes: bench.run_pytest keyed by
            # (file, name) and would grade one class with the other's result.
            (base / "tests/t.py").write_text(
                "class TestA:\n    def test_same(self): assert True\n"
                "class TestB:\n    def test_same(self): assert False\n")
            (over / "tests/t.py").write_text(
                (base / "tests/t.py").read_text()
                + "def test_added(): assert True\n")
            env = frr.test_env(base, {}, ["."], Path(d))
            ids = ["tests/t.py::TestA::test_same", "tests/t.py::TestB::test_same",
                   "tests/t.py::test_added", "tests/t.py::test_gone"]
            ok, dropped, info = frr.collect(base, ids, self.PY, [], env, 120)
            self.assertEqual(info["final_exit"], 0)
            self.assertEqual(sorted(ok), ids[:2])
            ok2, _, _ = frr.collect(over, dropped, self.PY, [],
                                    frr.test_env(over, {}, ["."], Path(d)), 120)
            self.assertEqual(ok2, ["tests/t.py::test_added"])
            got, _ = frr.run_ids(base, ids[:2], self.PY, [], env, 120)
            self.assertEqual(got, {ids[0]: "passed", ids[1]: "failed"})

    def test_scrubbed_copy_excludes_secret_by_name(self):
        with tempfile.TemporaryDirectory(prefix="frr-scrub-") as d:
            src = Path(d) / "src"; (src / "tests/test_apps").mkdir(parents=True)
            (src / "tests/test_apps/.env").write_text("DUMMY=1\n")
            (src / "tests/t.py").write_text("def test_x(): assert True\n")
            (src / ".git").mkdir()
            secret, _ = frr.scrubbed_copy(src, Path(d) / "copy")
            self.assertEqual(secret, ["tests/test_apps/.env"])
            self.assertFalse((Path(d) / "copy/tests/test_apps/.env").exists())
            self.assertTrue((Path(d) / "copy/tests/t.py").exists())


if __name__ == "__main__":
    unittest.main()


class ReserveRule(unittest.TestCase):
    """WHY this class protects: reserves may replace only env_invalid
    rows, in the same repo, in registered order -- a reserve spent on a
    false rejection would erase the very evidence the study exists to
    measure."""

    SPECS = ([{"instance_id": f"p{i}", "repo": "r/a", "role": "primary"} for i in range(3)]
             + [{"instance_id": f"v{i}", "repo": "r/a", "role": "reserve"} for i in range(3)]
             + [{"instance_id": "q0", "repo": "r/b", "role": "primary"},
                {"instance_id": "w0", "repo": "r/b", "role": "reserve"}])

    def test_reserve_only_for_env_invalid_same_repo_in_order(self):
        rows = {"p0": {"outcome": "accepted"}, "p1": {"outcome": "false_rejection"},
                "p2": {"outcome": "env_invalid"}, "q0": {"outcome": "accepted"}}
        self.assertEqual(frr.next_reserve(self.SPECS, rows)["instance_id"], "v0")
        rows["v0"] = {"outcome": "env_invalid"}  # still unreplaced
        self.assertEqual(frr.next_reserve(self.SPECS, rows)["instance_id"], "v1")
        rows["v1"] = {"outcome": "accepted"}     # quota restored; w0 never earned
        self.assertIsNone(frr.next_reserve(self.SPECS, rows))

    def test_no_reserve_for_rejection_diagnostic_or_partial_primaries(self):
        rows = {"p0": {"outcome": "false_rejection"},
                "p1": {"outcome": "refusal_diagnostic_needed"},
                "p2": {"outcome": "accepted"}, "q0": {"outcome": "accepted"}}
        self.assertIsNone(frr.next_reserve(self.SPECS, rows))
        self.assertIsNone(frr.next_reserve(self.SPECS, {"p0": {"outcome": "env_invalid"}}))

    def test_strata_preregistration_shape(self):
        d = tempfile.mkdtemp(prefix="frr-strata-")
        p = Path(d) / "preregistration.json"
        p.write_text(json.dumps({"title": "t", "reserve_rule": "r", "strata": {
            "django/django": {"primary": ["django__django-1"],
                              "reserve": ["django__django-2"]}}}))
        m = frr.load_manifest(p)
        self.assertEqual(m["data_dir"], "frr50")
        self.assertEqual([(i["instance_id"], i["role"], i["repo"]) for i in m["instances"]],
                         [("django__django-1", "primary", "django/django"),
                          ("django__django-2", "reserve", "django/django")])


class SeedOrder(unittest.TestCase):
    def test_reserves_restored_to_registered_hash_order(self):
        import hashlib
        d = tempfile.mkdtemp(prefix="frr-seed-")
        ids = [f"r__x-{i}" for i in range(6)]
        p = Path(d) / "manifest.json"
        p.write_text(json.dumps({"seed": "s1", "instances":
            [{"instance_id": "r__x-p", "repo": "r/x", "role": "primary"}]
            + [{"instance_id": i, "repo": "r/x", "role": "reserve"} for i in sorted(ids)]}))
        m = frr.load_manifest(p)
        got = [i["instance_id"] for i in m["instances"] if i["role"] == "reserve"]
        want = sorted(ids, key=lambda i: hashlib.sha256(f"s1:{i}".encode()).hexdigest())
        self.assertEqual(got, want)


class DjangoSympyAdapters(unittest.TestCase):
    """Adapter mechanics: synthetic collection/trees, never benchmark evidence.

    WHY these pins: the canaries can only show the happy path of one django
    app and one sympy file. Ambiguous docstrings, subTest failures, a bare
    name defined five times, and a list mode that secretly ran a test body
    are the failures that would corrupt a stratum quietly.
    """

    COLLECTED = [
        {"id": "cache.tests.LocMemTests.test_get", "doc": "get() returns it."},
        {"id": "cache.tests.FileTests.test_get", "doc": "get() returns it."},
        {"id": "cache.tests.LocMemTests.test_set", "doc": "set() stores [a value."},
        {"id": "cache.tests.LocMemTests.test_plain", "doc": None},
    ]

    def test_adapter_by_repo_not_sentence_shape(self):
        self.assertEqual(frr.adapter_for("django/django", ["A sentence."]), "django")
        self.assertEqual(frr.adapter_for("sympy/sympy", ["test_args"]), "sympy")
        self.assertEqual(frr.adapter_for("pallets/flask", ["t.py::test_x"]), "pytest")
        self.assertIsNone(frr.adapter_for("other/repo", ["A sentence."]))

    def test_django_label_both_python_spellings(self):
        self.assertEqual(frr.django_label("test_get (cache.tests.LocMemTests)"),
                         "cache.tests.LocMemTests.test_get")          # <=3.10
        self.assertEqual(
            frr.django_label("test_get (cache.tests.LocMemTests.test_get)"),
            "cache.tests.LocMemTests.test_get")                       # 3.11+
        self.assertIsNone(frr.django_label("get() returns it."))

    def test_django_docstring_unique_ambiguous_absent_and_dotted_empirical(self):
        self.assertEqual(frr.map_django_id("set() stores [a value.", self.COLLECTED),
                         ("cache.tests.LocMemTests.test_set", None))
        label, why = frr.map_django_id("get() returns it.", self.COLLECTED)
        self.assertIsNone(label); self.assertEqual(why, "ambiguous_docstring:2_tests")
        self.assertEqual(frr.map_django_id("No such doc.", self.COLLECTED),
                         (None, "not_collected"))
        # WHY: a well-formed label Django did not collect is not collectable.
        self.assertEqual(
            frr.map_django_id("test_gone (cache.tests.LocMemTests)", self.COLLECTED),
            (None, "not_collected"))

    def test_django_apps_from_test_patch_and_dotted_ids(self):
        oracle = {"test_patch": "+++ b/tests/cache/tests.py\n+++ b/tests/i18n/tests.py\n"
                                "+++ b/django/core/cache.py\n"}
        self.assertEqual(
            frr.django_test_apps(oracle, ["A doc.", "test_x (basic.tests.T)"]),
            ["basic", "cache", "i18n"])

    def test_unittest_grader_subtests_skips_xfail_and_missing(self):
        out = (
            "test_a (m.T.test_a) ... ok\n"
            "test_b (m.T.test_b) ... \n"
            "  test_b (m.T.test_b) (i=1) ... FAIL\n"
            "  test_b (m.T.test_b) (i=2) ... ERROR\n"
            "test_c (m.T.test_c) ... skipped 'no db'\n"
            "test_d (m.T.test_d) ... expected failure\n"
            "test_e (m.T.test_e) ... unexpected success\n"
            "test_f (m.T.test_f) ... ERROR\n"
            "Ran 6 tests in 0.1s\n")
        labels = [f"m.T.test_{c}" for c in "abcdefg"]
        self.assertEqual(frr.parse_unittest_grader(out, labels), {
            "m.T.test_a": "passed", "m.T.test_b": "error",
            "m.T.test_c": "skipped", "m.T.test_d": "expected_failure",
            "m.T.test_e": "failed", "m.T.test_f": "error",
            "m.T.test_g": "missing"})

    def test_mapped_classification_keeps_upstream_denominator(self):
        # WHY the unbalanced bracket: pytest's truncation rule must not eat a
        # django docstring that real collection already named.
        ids = ["set() stores [a value.", "get() returns it.", "new doc.",
               "test_set (cache.tests.LocMemTests)"]
        c = frr.classify_p2p(
            ids, {"cache.tests.LocMemTests.test_set"},
            {"cache.tests.LocMemTests.test_new"},
            mapped={"set() stores [a value.": "cache.tests.LocMemTests.test_set",
                    "new doc.": "cache.tests.LocMemTests.test_new",
                    "test_set (cache.tests.LocMemTests)":
                        "cache.tests.LocMemTests.test_set"},
            pre_ungradeable={"get() returns it.": "ambiguous_docstring:2_tests"})
        self.assertEqual(c["counts"], {"gate7_p2p": 1, "superseded_overlay_p2p": 0,
                                       "overlay_p2p": 1,
                                       "ungradeable": 2, "p2p_total": 4,
                                       "dropped_by_name": 2})
        self.assertEqual(c["gate7_ids"], ["cache.tests.LocMemTests.test_set"])
        self.assertEqual([x["reason"] for x in c["dropped"]],
                         ["ambiguous_docstring:2_tests", "duplicate_runner_id"])
        self.assertEqual(c["per_id"][0]["id"], "set() stores [a value.")

    def test_wrapper_runs_upstream_harness_and_list_runs_no_body(self):
        # A miniature runtests.py with upstream's shape: flags it declares,
        # unittest.TextTestRunner, exit 1 iff failures. The wrapper must
        # forward verdicts/exit untouched (docstringed tests named, which
        # descriptions=True would hide from core) and list must not execute.
        import subprocess
        with tempfile.TemporaryDirectory(prefix="frr-dj-") as d:
            tree = Path(d); (tree / "tests").mkdir()
            (tree / "tests/runtests.py").write_text(
                "import argparse, sys, unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_doc(self):\n"
                "        'Docstringed and passing.'\n"
                "        open('BODY_RAN', 'w').write('x')\n"
                "    def test_bad(self):\n"
                "        'Docstringed and failing.'\n"
                "        self.fail('boom')\n"
                "p = argparse.ArgumentParser()\n"
                "p.add_argument('-v', type=int, default=1)\n"
                "p.add_argument('--parallel', type=int, default=0)\n"
                "p.add_argument('--noinput', action='store_true')\n"
                "p.add_argument('--buffer', action='store_true')\n"
                "p.add_argument('modules', nargs='*')\n"
                "o = p.parse_args()\n"
                "suite = unittest.defaultTestLoader.loadTestsFromTestCase(T)\n"
                "result = unittest.TextTestRunner(verbosity=o.v, buffer=o.buffer).run(suite)\n"
                "sys.exit(1 if result.failures or result.errors else 0)\n")
            listed = subprocess.run(
                [sys.executable, str(frr.DJANGO_WRAPPER), "list", "app"],
                cwd=tree, capture_output=True, text=True)
            self.assertEqual(listed.returncode, 0, listed.stderr)
            self.assertFalse((tree / "BODY_RAN").exists())  # collection only
            marker = [l for l in listed.stdout.splitlines()
                      if l.startswith("FRR_DJANGO_TESTS_JSON=")]
            got = json.loads(marker[0].split("=", 1)[1])
            self.assertEqual(sorted(t["doc"] for t in got["tests"]),
                             ["Docstringed and failing.", "Docstringed and passing."])
            ran = subprocess.run(
                [sys.executable, str(frr.DJANGO_WRAPPER), "run", "app"],
                cwd=tree, capture_output=True, text=True)
            self.assertEqual(ran.returncode, 1)  # upstream's exit, forwarded
            core = frr.bc.parse_unittest("", ran.stderr)
            self.assertEqual(core["count"], 2)
            self.assertEqual(len(core["passed"]), 1)   # docstringed, yet named
            self.assertEqual(len(core["failed"]), 1)
            self.assertNotIn("parse_error", core)

    def test_sympy_mapping_patch_first_ambiguous_parametrized_class(self):
        with tempfile.TemporaryDirectory(prefix="frr-sym-") as d:
            tree = Path(d)
            for rel, text in {
                "sympy/core/tests/test_args.py":
                    "def test_args(): pass\n"
                    "class TestX:\n    def test_method(self): pass\n"
                    "import pytest\n@pytest.mark.parametrize('x', [1, 2])\n"
                    "def test_rows(x): pass\n",
                "sympy/polys/tests/test_args.py":
                    "def test_args(): pass\ndef test_unique(): pass\n",
                "sympy/sets/tests/test_args.py": "def test_twice(): pass\n",
                "sympy/logic/tests/test_args.py": "def test_twice(): pass\n",
                "sympy/old/tests/test_broken.py": "def test_x(:\n",
            }.items():
                (tree / rel).parent.mkdir(parents=True, exist_ok=True)
                (tree / rel).write_text(text)
            files = sorted(p.relative_to(tree).as_posix()
                           for p in tree.rglob("test_*.py"))
            patch = frr.sympy_definitions(tree, ["sympy/core/tests/test_args.py"])
            whole = frr.sympy_definitions(tree, files)
            self.assertEqual(whole[2], ["sympy/old/tests/test_broken.py"])
            # Defined twice in the tree, once in the files upstream ran.
            self.assertEqual(frr.map_sympy_id("test_args", patch, whole),
                             ("sympy/core/tests/test_args.py::test_args", None,
                              "test_patch_files"))
            self.assertEqual(frr.map_sympy_id("test_method", patch, whole)[0],
                             "sympy/core/tests/test_args.py::TestX::test_method")
            self.assertEqual(frr.map_sympy_id("test_unique", patch, whole),
                             ("sympy/polys/tests/test_args.py::test_unique", None,
                              "tree_test_files"))
            self.assertEqual(frr.map_sympy_id("test_twice", patch, whole)[1],
                             "ambiguous_test_name:2_definitions")
            self.assertEqual(frr.map_sympy_id("test_rows", patch, whole)[1],
                             "parametrized_bare_id")
            self.assertEqual(frr.map_sympy_id("test_gone", patch, whole)[1],
                             "no_test_definition")


class RunnerGaps20261220(unittest.TestCase):
    """Era timeout inert / --no-header / per-instance venvs (era-specs notes).

    WHY these pin the merge and the naming, not a benchmark run: all three
    gaps were silent -- the runner looked configured while 600s, exit 4,
    or 96 venvs waited downstream. A real run would have found them by
    wasting hours and classing instances for runner reasons.
    """

    def _manifest(self, obj):
        d = tempfile.mkdtemp(prefix="frr-gaps-")
        p = Path(d) / "m.json"; p.write_text(json.dumps(obj))
        return frr.load_manifest(p)

    def test_env_specs_timeout_actually_applies(self):
        m = self._manifest({"instances": [
            {"instance_id": "a__1", "repo": "r/a"},
            {"instance_id": "a__2", "repo": "r/a"},
            {"instance_id": "a__3", "repo": "r/b"},
            {"instance_id": "a__4", "repo": "r/b", "timeout_s": 123},
            {"instance_id": "a__5", "repo": "r/b",
             "environment": {"timeout_s": 456}},
            {"instance_id": "a__6", "repo": "r/c"}]})
        frr.apply_env_specs(m, {
            "defaults": {"timeout_s": 900},
            "repos": {"r/a": {"timeout_s": 1800}},
            "instances": {"a__1": {"timeout_s": 3600},
                          "a__4": {"timeout_s": 3600},
                          "a__5": {"timeout_s": 3600}}})
        got = {i["instance_id"]: (i["timeout_s"], i["timeout_source"])
               for i in m["instances"]}
        # Instance > repo > env-specs defaults; a manifest-named timeout
        # (top level or its environment) is never moved by the era file.
        self.assertEqual(got, {
            "a__1": (3600, "env_specs"), "a__2": (1800, "env_specs"),
            "a__3": (900, "env_specs"), "a__4": (123, "manifest"),
            "a__5": (456, "manifest"), "a__6": (900, "env_specs")})

    def test_no_timeout_anywhere_stays_default_and_bad_one_refuses(self):
        m = self._manifest(["a__1"])
        frr.apply_env_specs(m, {"instances": {"a__1": {"pytest_args": []}}})
        self.assertEqual((m["instances"][0]["timeout_s"],
                          m["instances"][0]["timeout_source"]),
                         (frr.DEFAULT_TIMEOUT, "default"))
        for bad in (0, -1, "1800s", 1.5, True):
            m = self._manifest(["a__1"])
            with self.assertRaises(ValueError, msg=f"timeout_s={bad!r}"):
                frr.apply_env_specs(
                    m, {"instances": {"a__1": {"timeout_s": bad}}})

    def test_pytest_base_has_no_era_rejected_cosmetic(self):
        # pytest <=5.4 exits 4 on --no-header, and pytest-itself trees
        # shadow the venv's modern pytest. Grading reads JUnit/exits.
        self.assertNotIn("--no-header", frr.PYTEST_BASE)

    def test_venv_digest_and_sharing_line(self):
        spec = {"packages": ["pytest==7.4.4"], "pip_args": ["--no-deps"]}
        self.assertEqual(frr.venv_digest("/py", spec),
                         frr.venv_digest("/py", dict(reversed(list(spec.items())))))
        self.assertNotEqual(frr.venv_digest("/py", spec),
                            frr.venv_digest("/other-py", spec))
        self.assertNotEqual(
            frr.venv_digest("/py", spec),
            frr.venv_digest("/py", {"packages": ["pytest==7.4.3"]}))
        self.assertTrue(frr.venv_sharing({"venv": spec})[0])
        for env in ({"venv": {**spec, "requirements": ["req/tests.txt"]}},
                    {"venv": spec, "setup_commands": [["{python}", "-c", "pass"]]},
                    {"venv": {"packages": ["./local.whl"]}},
                    {"venv": {"packages": ["x @ https://example.invalid/x.whl"]}},
                    {"venv": {**spec, "pip_args": ["--find-links", "/wheels"]}}):
            shared, why = frr.venv_sharing(env)
            self.assertFalse(shared, env)
            self.assertTrue(why)  # the row must be able to say why

    def test_venv_dir_trusts_only_matching_completion(self):
        with tempfile.TemporaryDirectory(prefix="frr-venvdir-") as d:
            scratch = Path(d)
            def fake(name, digest=None):
                v = scratch / "venvs" / name
                (v / "bin").mkdir(parents=True)
                (v / "bin" / "python").write_text("")  # bin/python alone proves nothing
                if digest:
                    (v / frr.VENV_COMPLETE).write_text(
                        json.dumps({"spec_hash": digest}))
                return v
            self.assertEqual(frr.venv_dir(scratch, "spec-x", "x"),
                             (scratch / "venvs" / "spec-x", False))
            fake("spec-x")                    # pip died: unmarked
            fake("spec-x-attempt2", "other")  # finished, but another spec
            self.assertEqual(frr.venv_dir(scratch, "spec-x", "x"),
                             (scratch / "venvs" / "spec-x-attempt3", False))
            done = fake("spec-x-attempt3", "x")
            self.assertEqual(frr.venv_dir(scratch, "spec-x", "x"), (done, True))

    def test_prepare_environment_shares_spec_venv_not_setup_venv(self):
        # Real venv builds, no packages, no network, no upstream code:
        # the marker/reuse path itself is what needs proving, and a fake
        # bin/python cannot prove prepare_environment writes the marker.
        with tempfile.TemporaryDirectory(prefix="frr-venv-") as d:
            d = Path(d); tree = d / "tree"; tree.mkdir()
            def spec(iid, **env):
                return {"instance_id": iid, "environment": {
                    "python": sys.executable, "venv": {"packages": []}, **env}}
            py1, r1 = frr.prepare_environment(
                spec("a__1"), tree, d, d, needs_pytest=False)
            py2, r2 = frr.prepare_environment(
                spec("a__2"), tree, d, d, needs_pytest=False)
            self.assertEqual(py1, py2)
            self.assertFalse(r1["venv"]["reused"])
            self.assertTrue(r2["venv"]["reused"])
            self.assertTrue(r2["venv"]["shared_per_spec"])
            self.assertIn("spec-", Path(r2["venv"]["dir"]).name)
            _, r3 = frr.prepare_environment(
                spec("a__3", setup_commands=[["{python}", "-c", "pass"]]),
                tree, d, d, needs_pytest=False)
            self.assertFalse(r3["venv"]["shared_per_spec"])
            self.assertNotEqual(r3["venv"]["dir"], r1["venv"]["dir"])
            self.assertIn("setup_commands", r3["venv"]["sharing_why"])
