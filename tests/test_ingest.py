#!/usr/bin/env python3
"""Step 3 ingestion tests. WHY these shapes: the fixtures copy what Ruff
and SARIF tools really emit (absolute Ruff filenames, SARIF uriBaseId /
ruleIndex / artifacts / suppressions / partialFingerprints), because a
parser tested only on its author's imagination files half a real report.
The end-to-end cases exist for the one claim that matters: an external bug
can never close on a detector Bugprova did not rerun, and can close --
labeled -- when a human supplies the fresh silent report."""
import json, subprocess, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
import bugprova as bc
import bugprova_ingest as bi

APP = ("def greet(name):\n    return 'hi ' + name\n\n\n"
       "def total(items):\n    return sum(items[:-1])\n")   # line 6 drops the last
FIXED = APP.replace("sum(items[:-1])", "sum(items)")
SUITE = ("import unittest\nimport app\n\n\nclass T(unittest.TestCase):\n"
         "    def test_greet(self):\n        self.assertEqual(app.greet('a'), 'hi a')\n")

def ruff_entry(path, line=6, code="PLR2004", message="drops the last item"):
    # WHY a bogus snippet-ish message and extra fields: real Ruff emits
    # end_location/noqa_row/url, and the packet's code must come from the
    # repo file, never from anything in here.
    return {"code": code, "message": message, "filename": str(path),
            "location": {"row": line, "column": 5},
            "end_location": {"row": line, "column": 24}, "noqa_row": line,
            "url": "https://example.invalid/" + code, "fix": None}

def sarif(results, tool="Semgrep", version="1.0", bases=None, artifacts=None,
          rules=None):
    run = {"tool": {"driver": {"name": tool, "version": version,
                               **({"rules": rules} if rules else {})}},
           "results": results}
    if bases: run["originalUriBaseIds"] = bases
    if artifacts: run["artifacts"] = artifacts
    return {"version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [run]}

def sarif_result(uri="app.py", line=6, rule="python.correctness.drops-last",
                 **extra):
    out = {"ruleId": rule, "level": "error",
           "message": {"text": "sum over items[:-1] drops the last item"},
           # WHY a line hash rides in the fixture: the test proves identity
           # ignores it, which it cannot do if the fixture omits it.
           "partialFingerprints": {"primaryLocationLineHash": "deadbeef:1"},
           "locations": [{"physicalLocation": {
               "artifactLocation": {"uri": uri},
               "region": {"startLine": line, "startColumn": 5,
                          "snippet": {"text": "REPORT SNIPPET, NOT THE REPO"}}}}]}
    out.update(extra)
    return out

class Ingest(unittest.TestCase):
    """WHY this class protects: an external detector's bug may only
    close on a fresh human recheck of the same tool over the same
    bytes -- these tests pin that no ingest shape (suppressed, stale,
    or self-reported) becomes a shortcut around gate 6."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.repo = self.d / "repo"; self.repo.mkdir()
        (self.repo / "app.py").write_text(APP)
        self.r = bc.Repo(self.repo)
        self.n = 0

    def report(self, obj):
        self.n += 1
        p = self.d / f"report{self.n}.json"
        p.write_text(obj if isinstance(obj, str) else json.dumps(obj))
        return p

    def bug(self, out):
        return self.r.db["bugs"][out["filed"][0]]

    def test_ruff_files_dedups_and_reads_code_from_repo(self):
        rep = [ruff_entry(self.repo / "app.py"), ruff_entry(self.repo / "app.py")]
        out = bi.ingest(self.r, self.report(rep))
        self.assertEqual(1, len(out["filed"]))                 # exact copy died
        self.assertEqual("duplicate_entry", out["skipped"][0]["reason"])
        b = self.bug(out)
        self.assertEqual(("ruff:PLR2004", "app.py", 6, "total"),
                         (b["rule"], b["path"], b["line"], b["symbol"]))
        self.assertEqual("return sum(items[:-1])", b["code"])
        self.assertEqual("ruff", b["external"]["tool"])
        self.assertIn("app.py", b["snapshot"])                 # same store as scan
        again = bi.ingest(self.r, self.report(rep))
        self.assertEqual(([], 1), (again["filed"], again["duplicates"]))

    def test_identity_ours_not_line_hash_or_comment(self):
        a = bi.parse_report(self.r, sarif([sarif_result()]), self.r.tree())
        moved = "\n\n# a comment\n" + APP.replace("items[:-1])", "items[:-1])  # fixed!")
        (self.repo / "app.py").write_text(moved)
        other = sarif_result(line=9)
        other["partialFingerprints"] = {"primaryLocationLineHash": "different:9"}
        b = bi.parse_report(self.r, sarif([other]), self.r.tree())
        self.assertEqual(a["findings"][0]["fingerprint"],
                         b["findings"][0]["fingerprint"])
        self.assertEqual("total", b["findings"][0]["symbol"])

    def test_sarif_bases_index_rules_suppressed_and_kinds(self):
        (self.repo / "web.js").write_text("function f() { return 1; }\n")
        by_index = sarif_result()
        by_index["locations"][0]["physicalLocation"]["artifactLocation"] = {"index": 0}
        del by_index["ruleId"]; by_index["ruleIndex"] = 0
        rep = sarif([
            by_index,
            sarif_result(uri="web.js", line=1, rule="js.eqeqeq"),
            sarif_result(rule="python.muted", suppressions=[{"kind": "inSource"}]),
            sarif_result(rule="python.note", kind="informational"),
        ], bases={"SRCROOT": {"uri": self.repo.as_uri() + "/"}},
            artifacts=[{"location": {"uri": "app.py", "uriBaseId": "SRCROOT"}}],
            rules=[{"id": "python.correctness.drops-last"}])
        out = bi.ingest(self.r, self.report(rep))
        self.assertEqual(2, len(out["filed"]))
        self.assertEqual(1, out["suppressed"])
        self.assertIn("kind_informational", [x["reason"] for x in out["skipped"]])
        bugs = [self.r.db["bugs"][i] for i in out["filed"]]
        self.assertEqual({"sarif:Semgrep/python.correctness.drops-last",
                          "sarif:Semgrep/js.eqeqeq"}, {b["rule"] for b in bugs})
        # WHY asserted, not assumed: no JS parser means <module>, stated.
        self.assertEqual("<module>", next(b for b in bugs if b["path"] == "web.js")["symbol"])
        self.assertNotIn("REPORT SNIPPET", json.dumps(bugs))

    def test_windows_file_uri_base_refused_by_name_on_posix(self):
        # WHY this test exists (fix-it 1035-0001, leg d): on Windows,
        # Path.as_uri() spells the repo base file:///C:/... and ingest
        # must strip the leading slash before the drive letter or the
        # resolved candidate loses its drive and a real finding is
        # rejected (the JAXPC failure: expected 2 filed, got 1). That
        # strip is gated on os.name == "nt" in _repo_rel, so it cannot
        # be exercised from Linux -- the Windows suite run is its
        # proof. What CAN be pinned here is the POSIX half of the
        # contract for the exact same report shape: the Windows-spelled
        # base is constructed verbatim, and ingest must refuse the
        # finding BY NAME (path_escape: /C:/... is not inside this
        # repo on POSIX) -- never crash, never silently file it
        # against a wrong path, and never drop the OTHER finding in
        # the same report.
        win_base = "file:///C:/" + str(self.repo).lstrip("/") + "/"
        by_index = sarif_result()
        by_index["locations"][0]["physicalLocation"]["artifactLocation"] = {"index": 0}
        rep = sarif([
            by_index,
            sarif_result(uri="web.js", line=1, rule="js.eqeqeq"),
        ], bases={"SRCROOT": {"uri": win_base}},
            artifacts=[{"location": {"uri": "app.py", "uriBaseId": "SRCROOT"}}])
        (self.repo / "web.js").write_text("function f() { return 1; }\n")
        out = bi.ingest(self.r, self.report(rep))
        if bc.os.name == "posix":
            self.assertEqual(1, len(out["filed"]))  # the base-less web.js one
            self.assertEqual(["path_escape"],
                             [x["reason"] for x in out["rejected"]])
        # On Windows the same report must file BOTH findings; that
        # assertion lives in test_sarif_bases_index_rules_suppressed_
        # and_kinds' shape and is proven by the Windows run, not here.

    def test_escapes_secrets_and_ghosts_refused_by_name(self):
        (self.repo / ".env").write_text("X=1\n")
        (self.d / "outside.py").write_text("x = 1\n")
        (self.repo / "fixtures").mkdir()
        (self.repo / "fixtures" / "frozen.py").write_text("x = 1\n")
        rep = [ruff_entry("../outside.py", 1, "A1"),
               ruff_entry(self.d / "outside.py", 1, "A2"),
               ruff_entry(".env", 1, "A3"),
               ruff_entry("ghost.py", 1, "A4"),
               ruff_entry("app.py", 999, "A5"),
               ruff_entry("fixtures/frozen.py", 1, "A6"),
               {"code": None, "filename": "app.py", "location": {"row": 1}},
               ruff_entry("app.py")]
        out = bi.ingest(self.r, self.report(rep))
        self.assertEqual(1, len(out["filed"]))       # the real one still files
        self.assertEqual(sorted(["path_escape", "path_escape", "secret_class",
                                 "not_in_text_tree", "line_out_of_range",
                                 "missing_rule"]),
                         sorted(x["reason"] for x in out["rejected"]))
        self.assertEqual(["detector_excluded"], [x["reason"] for x in out["skipped"]])
        self.assertNotIn(".env", self.bug(out)["snapshot"])

    def test_malformed_reports_are_named_refusals(self):
        for obj, code in (("{not json", "malformed_report"),
                          ({"version": "1.0.0", "runs": []}, "unsupported_sarif_version"),
                          ({"hello": 1}, "malformed_report"),
                          ({"version": "2.1.0", "runs": []}, "malformed_report")):
            with self.assertRaises(bi.IngestError) as cm:
                bi.ingest(self.r, self.report(obj))
            self.assertEqual(code, cm.exception.code)
        self.assertEqual({}, self.r.db["bugs"])      # nothing half-filed

    def test_assignment_never_calls_an_external_bug_already_fixed(self):
        # WHY the trap this step exists around: the native detector never
        # fires ruff:*, so unpatched fingerprint_present read False and
        # next_bug would have buried every ingested bug unproven.
        out = bi.ingest(self.r, self.report([ruff_entry("app.py")]))
        packet = bc.next_bug(self.r)
        self.assertEqual(out["filed"][0], packet["id"])
        self.assertEqual("OPEN", self.bug(out)["status"])

    def _fix_and_repro(self, bug):
        repro = self.d / "repro.py"
        repro.write_text("import app\nassert app.total([1, 2, 3]) == 6\n")
        bc.record_test(self.r, bug, repro)
        (self.repo / "app.py").write_text(FIXED)

    def test_gate6_end_to_end_proven_only_with_fresh_human_recheck(self):
        (self.repo / "test_app.py").write_text(SUITE)
        bc.scan(self.r, test_command=[sys.executable, "-m", "unittest", "discover", "-v"])
        out = bi.ingest(self.r, self.report(sarif([sarif_result()])))
        bug = self.bug(out)
        self.assertEqual(["test_app.py"], bug["protected"])   # protected, as scan
        self.assertTrue(bug["baseline"]["passed"])             # baseline, as scan
        self._fix_and_repro(bug)
        # No recheck: refused by name, and the model burns no attempt for
        # a step only a human can take.
        got = bc.close(self.r, bug)
        self.assertEqual("detector_recheck_required", got["refused"])
        self.assertEqual(0, bug["attempts"])
        # A different detector's silence is not this detector's silence.
        with self.assertRaises(bi.IngestError) as cm:
            bi.recheck(self.r, bug, self.report(sarif([], tool="CodeQL")))
        self.assertEqual("tool_mismatch", cm.exception.code)
        # Still firing in the symbol (a suppression counts as firing).
        rec = bi.recheck(self.r, bug, self.report(sarif(
            [sarif_result(suppressions=[{"kind": "inSource"}])])))
        self.assertFalse(rec["detector_recheck"]["silent"])
        self.assertEqual(1, rec["detector_recheck"]["suppressed_matching"])
        self.assertEqual("bug_still_present", bc.close(self.r, bug)["refused"])
        # Silent, then the file moves: the recheck is stale, gate 6 asks again.
        bi.recheck(self.r, bug, self.report(sarif([])))
        (self.repo / "app.py").write_text(FIXED + "# tidy\n")
        self.assertEqual("detector_recheck_required", bc.close(self.r, bug)["refused"])
        self.assertEqual(1, bug["attempts"])                   # still uncounted
        # Fresh silent report for this exact file: all seven gates, labeled.
        bi.recheck(self.r, bug, self.report(sarif([])))
        got = bc.close(self.r, bug)
        self.assertEqual(("PROVEN", "PROVEN"), (got["status"], got["proof_level"]))
        self.assertEqual("Semgrep", bug["proof"]["external_detector"]["tool"])
        self.assertTrue(bug["proof"]["detector_recheck"]["human_supplied"])
        self.assertTrue(bug["proof"]["detector_recheck"]["report_hash"])

    def test_no_suite_is_lower_proof_and_recheck_refuses_native(self):
        out = bi.ingest(self.r, self.report([ruff_entry("app.py")]))
        bug = self.bug(out)
        self._fix_and_repro(bug)
        bi.recheck(self.r, bug, self.report([]))   # Ruff clean run: empty list
        got = bc.close(self.r, bug)
        self.assertEqual("CLOSED_LOWER_PROOF", got["status"])
        native = {"id": "0009-0001", "rule": "mutable-default"}
        with self.assertRaises(bi.IngestError) as cm:
            bi.recheck(self.r, native, self.report([]))
        self.assertEqual("not_external", cm.exception.code)

    def test_recheck_unreadable_same_rule_refuses(self):
        out = bi.ingest(self.r, self.report([ruff_entry("app.py")]))
        bug = self.bug(out)
        with self.assertRaises(bi.IngestError) as cm:
            bi.recheck(self.r, bug, self.report([ruff_entry("../outside.py", 1)]))
        self.assertEqual("recheck_unreadable", cm.exception.code)
        self.assertNotIn("detector_recheck", bug)

    def test_cli_human_commands_and_not_llm_tools(self):
        p = self.report([ruff_entry("app.py")])
        run = subprocess.run(
            [sys.executable, str(Path(bi.__file__)), "--repo", str(self.repo),
             "human-ingest", str(p)], capture_output=True, text=True)
        self.assertEqual(0, run.returncode, run.stderr)
        self.assertEqual(1, len(json.loads(run.stdout)["filed"]))
        bad = subprocess.run(
            [sys.executable, str(Path(bi.__file__)), "--repo", str(self.repo),
             "human-ingest", str(self.report("{nope"))], capture_output=True, text=True)
        self.assertEqual(2, bad.returncode)
        self.assertEqual("malformed_report", json.loads(bad.stdout)["error"])
        # WHY pinned: the day ingestion joins the LLM tool table, gate 6's
        # trust boundary is gone, and that must be a decision, not a drift.
        self.assertFalse(any("ingest" in t or "recheck" in t for t in bc.TOOLS))

if __name__ == "__main__":
    unittest.main()
