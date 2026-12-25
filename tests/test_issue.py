#!/usr/bin/env python3
"""Human-filed issues: CLI, patch edges, packets, proof classes.

WHY beside the eval harness, not instead of it: eval_harness.py carries the
adversarial closes (cheats must stay at zero false closes); this file pins
the mechanics a benchmark will actually drive -- the human CLI, a strict
unified-diff applier, src-layout env, dedup, and stats that refuse to blend
issue_proven into PROVEN even in a mixed store.

Run: python3 -m unittest tests.test_issue -v   (from the project root)
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import bugcheck as bc  # noqa: E402

CALC = 'def total(xs):\n    return sum(xs) - 1\n\ndef greet():\n    return "hello"\n'
FIXED = CALC.replace("sum(xs) - 1", "sum(xs)")
TESTS = ('import unittest, calc\nclass T(unittest.TestCase):\n'
         '    def test_greet(self): self.assertEqual(calc.greet(), "hello")\n')
CMD = [sys.executable, "-m", "unittest", "discover", "-v"]
PATCH = ('--- a/test_calc.py\n+++ b/test_calc.py\n@@ -1,3 +1,4 @@\n'
         ' import unittest, calc\n class T(unittest.TestCase):\n'
         '     def test_greet(self): self.assertEqual(calc.greet(), "hello")\n'
         '+    def test_total_oracle(self): self.assertEqual(calc.total([]), 0)\n')


class IssueCase(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="bugcheck-issue-test-"))
        self.root = self.base / "repo"; self.root.mkdir()
        (self.root / "calc.py").write_text(CALC)
        (self.root / "test_calc.py").write_text(TESTS)
        self.r = bc.Repo(self.root)

    def file(self, **kw):
        kw.setdefault("test_command", CMD)
        out = bc.file_issue(self.r, kw.pop("title", "total is off by one"),
                            kw.pop("body", "total([]) is -1"), **kw)
        return out, self.r.db["bugs"][out["id"]]

    def repro(self, bug, text='import calc\nassert calc.total([]) == 0\n'):
        p = self.base / "repro.py"; p.write_text(text)
        return bc.record_test(self.r, bug, p)


class TestPatch(IssueCase):
    """WHY this class protects: maintainer patches are applied by a
    strict applier because a lenient one could smuggle test changes
    past the frozen-oracle rule -- every unsupported shape must refuse
    by name, never half-apply."""

    def test_add_delete_and_no_newline(self):
        tree = {"a.py": "x = 1\n", "gone.py": "y = 2\n"}
        patch = ('--- /dev/null\n+++ b/tests/test_new.py\n@@ -0,0 +1 @@\n'
                 '+assert True\n\\ No newline at end of file\n'
                 '--- a/gone.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-y = 2\n')
        bc._apply_patch(tree, bc._parse_patch(patch))
        self.assertEqual(tree, {"a.py": "x = 1\n", "tests/test_new.py": "assert True"})

    def test_wrong_base_and_unsupported_shapes_refuse_by_name(self):
        # WHY filing-time refusals: a human is present to fix a wrong-base
        # patch; a gate refusal weeks later would blame the fix.
        for patch, needle in (
                (PATCH.replace("hello", "bye"), "different tree"),
                ("GIT binary patch\n", "binary"),
                ("rename from a.py\nrename to b.py\n", "rename"),
                ("--- a/../evil.py\n+++ b/../evil.py\n@@ -1 +1 @@\n-x\n+y\n", "escapes"),
                ("--- a/test_calc.py\n+++ b/test_calc.py\n@@ -1,9 +1,9 @@\n x\n", "promised")):
            with self.assertRaises(ValueError) as caught:
                self.file(maintainer_tests={"command": CMD, "patch": patch})
            self.assertIn(needle, str(caught.exception))
        self.assertEqual(self.r.db["bugs"], {})

    def test_startup_poison_and_patch_plus_files_refuse(self):
        with self.assertRaises(ValueError):
            self.file(maintainer_tests={"command": CMD,
                                        "files": {"sitecustomize.py": "# x\n"}})
        with self.assertRaises(ValueError):
            self.file(maintainer_tests={"command": CMD, "patch": PATCH,
                                        "files": {"tests/t.py": "x\n"}})


class TestIssueLoop(IssueCase):
    """WHY this class protects: the issue loop is where the label
    semantics live -- an agent repro may stamp an issue's proof, but
    only a human-filed bug can ever be ISSUE_PROVEN and nothing here
    may mint detector PROVEN or blend the two in stats."""

    def test_dedup_same_tree_and_command_only_maintainer(self):
        (self.root / "test_calc.py").write_text(
            TESTS + '    def test_total(self): self.assertEqual(calc.total([]), 0)\n')
        spec = {"command": [sys.executable, "-m", "unittest", "-v",
                            "test_calc.T.test_total"]}
        first, bug = self.file(maintainer_tests=spec)
        again, _ = self.file(maintainer_tests=spec)
        self.assertEqual((again["id"], again["deduped"]), (first["id"], True))
        (self.root / "calc.py").write_text(FIXED)
        out = bc.close(self.r, bug)
        self.assertEqual((out["status"], out["evidence"]),
                         ("ISSUE_PROVEN", "maintainer_tests"))

    def test_agent_repro_only_stamps_issue_label_not_proven(self):
        # WHY (Orchestrator Phase 3 label audit): ISSUE_PROVEN names the
        # bug's ORIGIN -- a human filed an issue -- never who proved it.
        # An agent repro closing an issue stamps exactly that label, with
        # evidence "agent_repro" naming the prover, and never PROVEN:
        # no detector gate ran, and the label must not read as a human
        # proof just because a human filed the paperwork.
        _, bug = self.file()
        self.repro(bug); (self.root / "calc.py").write_text(FIXED)
        out = bc.close(self.r, bug)
        self.assertEqual((out["status"], out["evidence"]),
                         ("ISSUE_PROVEN", "agent_repro"))
        self.assertEqual(bug["proof"]["evidence"], "agent_repro")
        self.assertNotEqual(bug["status"], "PROVEN")

    def test_both_evidence_and_visible_maintainer(self):
        _, bug = self.file(maintainer_tests={
            "command": [sys.executable, "-m", "unittest", "-v",
                        "test_calc.T.test_total_oracle"],
            "patch": PATCH, "held_out": False})
        pkt = bc.packet(self.r, bug)
        self.assertEqual(pkt["maintainer_tests"]["paths"], ["test_calc.py"])
        self.assertNotIn("test_total_oracle(self)", json.dumps(pkt))  # no text, ever
        self.repro(bug); (self.root / "calc.py").write_text(FIXED)
        out = bc.close(self.r, bug)
        self.assertEqual(out["evidence"], "maintainer_tests+agent_repro")
        self.assertEqual(bug["proof"]["gate6"], "not_applicable_no_detector")
        self.assertEqual(bug["proof"]["maintainer_tests"]["regression_suite_overlay"],
                         "none_baseline_comparable")

    def test_src_layout_env_and_files_overlay(self):
        root = self.base / "src-repo"; (root / "src" / "pkg").mkdir(parents=True)
        (root / "src" / "pkg" / "__init__.py").write_text(
            "def total(xs):\n    return sum(xs) - 1\n\n"
            "def greet():\n    return 'hello'\n")
        (root / "tests").mkdir()
        (root / "tests" / "__init__.py").write_text("")
        (root / "tests" / "test_greet.py").write_text(
            "import unittest, pkg\nclass T(unittest.TestCase):\n"
            "    def test_g(self): self.assertEqual(pkg.greet(), 'hello')\n")
        r = bc.Repo(root)
        # WHY os.pathsep, not a literal ":": PYTHONPATH entries are
        # joined by ";" on Windows, so the POSIX spelling made one
        # bogus entry there, `import pkg` failed, and the close stayed
        # OPEN (measured on JAXPC, v1.0.2 run). The product expands
        # {BUGCHECK_TREE}; the separator is the test's own literal.
        import os as _os
        env = {"PYTHONPATH": _os.pathsep.join(
            ["{BUGCHECK_TREE}/src", "{BUGCHECK_TREE}"])}
        out = bc.file_issue(r, "total wrong", "", test_command=CMD, test_env=env,
                            maintainer_tests={
            "command": [sys.executable, "-m", "unittest", "-v", "tests.test_pkg"],
            "env": env,
            "files": {"tests/test_pkg.py": ("import unittest, pkg\n"
                                            "class T(unittest.TestCase):\n"
                                            "    def test_t(self): "
                                            "self.assertEqual(pkg.total([]), 0)\n")}})
        bug = r.db["bugs"][out["id"]]
        self.assertIn("pkg", bug["issue"]["repo_modules"])  # src/ stripped too
        (root / "src" / "pkg" / "__init__.py").write_text(
            "def total(xs):\n    return sum(xs)\n\n"
            "def greet():\n    return 'hello'\n")
        # Full issue_proven: gate 7 ran the src-layout suite under test_env.
        self.assertEqual(bc.close(r, bug)["status"], "ISSUE_PROVEN")
        self.assertFalse((root / "tests" / "test_pkg.py").exists())

    def test_packet_repeat_expansion_and_full(self):
        _, bug = self.file(body="word " * 3000)
        p0 = bc.packet(self.r, bug, budget=1200)
        again = bc.packet(self.r, bug, budget=1200)
        self.assertEqual(again["body"], "")
        self.assertIn("already delivered", again["note"])
        p1 = bc.packet(self.r, bug, budget=1200, expand=True)
        self.assertEqual(p1["body_from"], p0["body_delivered_chars"])
        full = bc.packet(self.r, bug, budget=8000, full=True)
        self.assertEqual(full["full_rerequests"], 1)
        self.assertEqual(full["body_delivered_chars"], p1["body_delivered_chars"])

    def test_mixed_store_stats_never_blend(self):
        # One detector bug proven the old way, one issue proven the new way:
        # two denominators, and no global headline quietly mixing spend.
        (self.root / "app.py").write_text(
            "def add(item, items=[]):\n    items.append(item)\n    return items\n")
        bc.scan(self.r, CMD)
        det = next(b for b in self.r.db["bugs"].values() if b["rule"] == "mutable-default")
        self.repro(det, 'import app\nassert app.add("a") == ["a"]\n'
                        'assert app.add("b") == ["b"]\n')
        (self.root / "app.py").write_text(
            "def add(item, items=None):\n    items = [] if items is None else list(items)\n"
            "    items.append(item)\n    return items\n")
        self.assertEqual(bc.close(self.r, det)["status"], "PROVEN")
        _, bug = self.file()
        bc.packet(self.r, bug); self.repro(bug)
        (self.root / "calc.py").write_text(FIXED)
        self.assertEqual(bc.close(self.r, bug)["status"], "ISSUE_PROVEN")
        st = bc.stats(self.r)
        self.assertEqual((st["proven"], st["issue_proven"]), (1, 1))
        self.assertIsNone(st["headline_all_spend_per_proven"])
        self.assertTrue(st["proof_classes"]["never_blended"])
        self.assertGreater(st["attributed_spend_per_issue_proven"], 0)

    def test_cli_human_file_issue_end_to_end(self):
        patch = self.base / "tests.patch"; patch.write_text(PATCH)
        body = self.base / "issue.md"; body.write_text("total([]) is -1\n")
        def run(*args):
            p = subprocess.run([sys.executable, str(ROOT / "bugcheck.py"),
                                "--repo", str(self.root), *args],
                               capture_output=True, text=True)
            return p.returncode, json.loads(p.stdout)
        code, out = run("human-file-issue", "--title", "total is off by one",
                        "--body-file", str(body),
                        "--test-command", json.dumps(CMD),
                        "--maintainer-command", json.dumps(
                            [sys.executable, "-m", "unittest", "-v",
                             "test_calc.T.test_total_oracle"]),
                        "--maintainer-test-patch", str(patch))
        self.assertEqual((code, out["proof_label"], out["maintainer_tests"]["held_out"]),
                         (0, "issue_proven", True))
        (self.root / "calc.py").write_text(FIXED)
        code, out = run("close", out["id"])
        self.assertEqual((code, out["status"], out["gate6"]),
                         (0, "ISSUE_PROVEN", "not_applicable_no_detector"))
        code, out = run("human-file-issue", "--title", "x", "--path", "nope.py")
        self.assertEqual((code, out["error"]), (2, "bad_configuration"))
        self.assertFalse(any("issue" in t for t in bc.TOOLS))


class ClassificationDrift(unittest.TestCase):
    """WHY this class exists (1080-0001, the phase-2 0047-0001 close):
    an issue filed while BugCheck's tree classification excluded a
    source file (v1.0.2 hard-excluded exact-stem credentials.py) and
    closed after the classification admitted it (the 1079-0001 fix)
    came back ISSUE_PROVEN with the drifted file as the ONLY change
    and a red manufactured by its absence from the snapshot copy.
    These tests reproduce that shape end to end -- filing with the
    stem-source exception patched out IS the old classification, the
    same seam the 1079 fix added -- and pin the refusal by name, the
    uncounted attempt, and the genuine closes that must still prove.
    """

    PANEL = "from pkg.credentials import load\n\ndef creds():\n    return load()\n"
    CREDS = "def load():\n    return 'creds'\n"
    APP = "def value():\n    return 1\n"

    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="bugcheck-drift-test-"))
        self.root = self.base / "repo"; self.root.mkdir()
        (self.root / "pkg").mkdir()
        (self.root / "pkg" / "__init__.py").write_text("")
        (self.root / "pkg" / "credentials.py").write_text(self.CREDS)
        (self.root / "pkg" / "panel.py").write_text(self.PANEL)
        (self.root / "pkg" / "app.py").write_text(self.APP)
        self.r = bc.Repo(self.root)

    def file_under_old_classification(self, title, **kw):
        # WHY patch the exception, not secret_class: the exception is
        # the exact seam 1079-0001 added; removing it reproduces the
        # v1.0.2 classification (exact-stem source hard-excluded) with
        # no other behavior changed.
        original = bc._stem_source_exception
        bc._stem_source_exception = lambda rel: None
        try:
            out = bc.file_issue(self.r, title,
                                "filed under the old classification", **kw)
        finally:
            bc._stem_source_exception = original
        bug = self.r.db["bugs"][out["id"]]
        self.assertIn("pkg/credentials.py",
                      {e["path"] for e in bug["excluded_files"]})
        self.assertNotIn("pkg/credentials.py", bug["snapshot"])
        return bug

    def repro(self, bug, text):
        p = self.base / "repro.py"; p.write_text(text)
        return bc.record_test(self.r, bug, p)

    def test_manufactured_proof_refused_at_red(self):
        # The 0047 shape exactly: the deciding repro imports panel,
        # whose import of the filing-excluded credentials module dies
        # in the snapshot copy; no code changed at all, only the
        # classification moved. v1.0.3 closed this ISSUE_PROVEN.
        bug = self.file_under_old_classification("panel creds broken")
        self.repro(bug, "import pkg.panel\n"
                        "assert pkg.panel.creds() == 'creds'\n")
        out = bc.close(self.r, bug)
        self.assertEqual("snapshot_classification_drift", out["refused"])
        self.assertEqual(["pkg/credentials.py"], out["drifted_paths"])
        self.assertFalse(out["attempt_counted"])
        self.assertEqual((0, "OPEN"), (bug["attempts"], bug["status"]))

    def test_drift_only_change_refused_at_gate4(self):
        # The red is genuine (app.py is in the snapshot and wrong) but
        # the ONLY apparent change is the drifted file appearing:
        # refused by name at gate 4, never a proof, never no_change.
        bug = self.file_under_old_classification("app value wrong")
        self.repro(bug, "import pkg.app\nassert pkg.app.value() == 2\n")
        out = bc.close(self.r, bug)
        self.assertEqual("snapshot_classification_drift", out["refused"])
        self.assertFalse(out["attempt_counted"])
        self.assertEqual((0, "OPEN"), (bug["attempts"], bug["status"]))

    def test_genuine_fix_beside_drift_still_proves(self):
        # The 0119 pattern under drift: a real red/green pair filed
        # and closed across the same classification move still proves,
        # and proof names only the real change -- the drifted file is
        # filtered out of the change set, not merely forgiven. A suite
        # is configured so gate 7 runs and the proof is full-strength.
        (self.root / "test_pkg.py").write_text(
            "import unittest, pkg.app\nclass T(unittest.TestCase):\n"
            "    def test_value_is_int(self): "
            "self.assertIsInstance(pkg.app.value(), int)\n")
        bug = self.file_under_old_classification("app value wrong",
                                                 test_command=CMD)
        self.repro(bug, "import pkg.app\nassert pkg.app.value() == 2\n")
        (self.root / "pkg" / "app.py").write_text("def value():\n    return 2\n")
        out = bc.close(self.r, bug)
        self.assertEqual("ISSUE_PROVEN", out["status"])
        self.assertEqual(["pkg/app.py"],
                         [c["path"] for c in bug["proof"]["changed_files"]])

    def test_red_drift_path_alias_and_negative(self):
        bug = {"excluded_files": [{"path": "operator/credentials.py",
                                   "reason": "secret_class", "size": 10}]}
        snap, cur = bc.Tree(), bc.Tree()
        # The Operator's shim shape: the interpreter's name for the
        # package (the_operator) differs from the path-derived one
        # (operator) in the first component only.
        hit = bc._red_drift_path(
            {"output": "ModuleNotFoundError: No module named "
                       "'the_operator.credentials'\n"}, bug, snap, cur)
        self.assertEqual("operator/credentials.py", hit)
        direct = bc._red_drift_path(
            {"output": "ModuleNotFoundError: No module named "
                       "'operator.credentials'\n"}, bug, snap, cur)
        self.assertEqual("operator/credentials.py", direct)
        # An unrelated package with the same stem must not manufacture
        # a drift refusal.
        miss = bc._red_drift_path(
            {"output": "ModuleNotFoundError: No module named "
                       "'pkg.credentials'\n"}, bug, snap, cur)
        self.assertIsNone(miss)

    def test_classifier_stamp_bound_and_legacy_form(self):
        out = bc.file_issue(self.r, "stamp check", "no drift here")
        bug = self.r.db["bugs"][out["id"]]
        self.assertEqual(bc.BUGCHECK_VERSION,
                         bug["classifier"]["tool_version"])
        self.assertEqual(bug["manifest"], bc._stored_manifest(bug))
        self.assertTrue(bc._maintainer_intact(self.r, bug))
        # The stamp is manifest-bound: editing it reads as tampering.
        bug["classifier"] = dict(bug["classifier"], excluded_count=999)
        self.assertFalse(bc._maintainer_intact(self.r, bug))
        # A legacy record -- no stamp, manifest in the pre-1080 form --
        # still verifies under its own form (presence-keyed, never both).
        legacy = dict(bug); legacy.pop("classifier")
        legacy["manifest"] = bc._bug_manifest(
            legacy["snapshot"], legacy["protected"],
            legacy["binary_snapshot"], legacy["issue"])
        self.assertEqual(legacy["manifest"], bc._stored_manifest(legacy))
        self.assertTrue(bc._maintainer_intact(self.r, legacy))


if __name__ == "__main__":
    unittest.main()
