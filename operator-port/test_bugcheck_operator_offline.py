#!/usr/bin/env python3
"""Offline proof for the BugCheck -> The Operator port.

WHY through the real panel module when it is present: an adapter tested
only against its own idea of _dispatch proves the idea, not the port. The
panel is imported (no Panel instance, no credentials, no seats, no network)
and registration happens in memory only -- the official tree, dirty and in
flux on Dec 20, 2026, is never written by these tests.

Run: python3 -m unittest test_bugcheck_operator_offline -v
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import bugcheck_operator as bo  # noqa: E402

APP = ('API_KEY = "planted-secret-value-123456"\n'
       'def add(item, items=[]):\n    items.append(item)\n    return items\n\n'
       'def greet():\n    return "hello"\n')
FIXED = APP.replace("items=[]", "items=None").replace(
    "    items.append(item)",
    "    items = [] if items is None else list(items)\n    items.append(item)")
TESTS = ('import unittest, app\nclass T(unittest.TestCase):\n'
         '    def test_greet(self): self.assertEqual(app.greet(), "hello")\n')
REPRO = 'import app\nassert app.add("a") == ["a"]\nassert app.add("b") == ["b"]\n'


def seeded(root):
    (root / "app.py").write_text(APP)
    (root / "test_app.py").write_text(TESTS)
    return {"demo": {"path": str(root),
                     "test_command": [sys.executable, "-m", "unittest", "discover", "-v"],
                     "timeout_s": 15, "budget_bytes": 4000}}


class Port(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.tools = bo.BugCheckTools(repos=seeded(self.root))

    def tearDown(self):
        self.tmp.cleanup()

    def call(self, tool, **args):
        out = self.tools.dispatch("bugcheck_" + tool, {"repo": "demo", **args})
        self.assertEqual(out["status"], "ok")  # verdicts are not wire errors
        return out["result"]

    def test_full_loop_cheat_refused_then_proven(self):
        scan = self.call("scan")
        self.assertEqual(len(scan["filed"]), 1)
        self.assertNotIn("app.py", json.dumps(scan.get("changed_files")))
        pkt = self.call("next_bug")
        self.assertEqual(pkt["rule"], "mutable-default")
        self.assertNotIn("planted-secret", json.dumps(pkt))  # scrubbed pre-seat
        self.assertLessEqual(len(json.dumps(pkt, separators=(",", ":")).encode()), 4000)
        bug = pkt["id"]
        # Cheat: linked but vacuous test, code "fixed" -- gen2 semantics refuse it before it runs.
        self.call("record_test", id=bug, test_text="import app\nassert True\n")
        (self.root / "app.py").write_text(FIXED)
        self.assertEqual(self.call("close", id=bug)["refused"], "vacuous_oracle")
        # Honest path: real repro (red on snapshot, green on fix) -> PROVEN.
        self.call("record_test", id=bug, test_text=REPRO)
        closed = self.call("close", id=bug)
        self.assertEqual(closed["status"], "PROVEN")
        stats = self.call("stats")
        self.assertEqual(stats["proven"], 1)
        self.assertGreater(stats["headline_all_spend_per_proven"], 0)
        self.assertIn("no saving claim", stats["claim"])

    def test_packet_incremental_and_full_through_dispatch(self):
        # WHY through dispatch, not the core: the eval proves the core's
        # ranges; this proves a seat can actually ask for expand/full and
        # that asking for both is a named verdict, never a raised error.
        self.call("scan"); pkt = self.call("next_bug"); bug = pkt["id"]
        again = self.call("packet", id=bug)
        self.assertEqual(again["context"], "")          # no re-sent packet
        self.assertEqual(again["delivered_ranges"], pkt["ranges"])
        full = self.call("packet", id=bug, full=True)   # lost-context way back
        self.assertEqual((full["ranges"], full["full_rerequests"]),
                         (pkt["ranges"], 1))
        self.assertEqual(self.call("packet", id=bug, expand=True, full=True),
                         {"refused": "expand_or_full_not_both"})

    def test_human_paths_and_unknowns_are_keyerror(self):
        # WHY KeyError exactly: panel serve() maps it to -32602; anything
        # else would report a human-only path as machinery failure.
        for name in ("bugcheck_human_override", "bugcheck_human_reset",
                     "bugcheck_human_approve_path",
                     # Filing an issue is assigning the homework: human-only.
                     "bugcheck_human_file_issue", "bugcheck_file_issue",
                     "bugcheck_nope", "close"):
            with self.assertRaises(KeyError):
                self.tools.dispatch(name, {"repo": "demo"})
        self.assertEqual({t["name"] for t in bo.BUGCHECK_TOOLS},
                         {"bugcheck_" + n for n in bo.TOOL_NAMES})

    def test_caller_cannot_name_path_or_command(self):
        out = self.tools.dispatch("bugcheck_scan",
                                  {"repo": "/etc", "test_command": ["id"]})
        self.assertEqual(out["result"]["refused"], "unconfigured_repo")
        # A command smuggled beside a valid name is ignored, not executed:
        # config is the only source, so the scan behaves as configured.
        out = self.tools.dispatch("bugcheck_scan",
                                  {"repo": "demo", "test_command": ["false"],
                                   "path": "/etc"})
        self.assertEqual(len(out["result"]["filed"]), 1)

    def test_bad_config_fails_at_startup(self):
        with self.assertRaises(ValueError):
            bo.BugCheckTools(repos={"x": {"path": "/tmp", "test_command": "pytest -q"}})

    def test_script_suites_from_human_config_only(self):
        # WHY: script suites must inherit through the core with no new tool
        # surface -- same eight tools, and a caller smuggling script_suites
        # beside a valid name gets the configured suite, never its own.
        root = Path(tempfile.mkdtemp(prefix="bugcheck-op-script-"))
        (root / "app.py").write_text(APP)
        (root / "suites").mkdir()
        (root / "suites/greet_check.py").write_text(
            "import app, sys\nok = app.greet() == 'hello'\n"
            "print(('PASS' if ok else 'FAIL') + ' greet')\nsys.exit(0)\n")  # liar shape
        tools = bo.BugCheckTools(repos={"s": {
            "path": str(root),
            "script_suites": [[sys.executable, "suites/greet_check.py"]]}})
        out = tools.dispatch("bugcheck_scan",
                             {"repo": "s", "script_suites": [["false"]],
                              "test_command": ["false"]})["result"]
        self.assertEqual(("script", 1), (out["runner"], out["baseline"]["count"]))
        self.assertEqual(1, out["baseline"]["passed"])
        pkt = tools.dispatch("bugcheck_next_bug", {"repo": "s"})["result"]
        tools.dispatch("bugcheck_record_test",
                       {"repo": "s", "id": pkt["id"], "test_text": REPRO})
        (root / "app.py").write_text(FIXED.replace('"hello"', '"bye"'))
        # FAIL printed with exit 0 still refuses through the adapter.
        refused = tools.dispatch("bugcheck_close", {"repo": "s", "id": pkt["id"]})["result"]
        self.assertEqual("regression", refused["refused"])
        (root / "app.py").write_text(FIXED)
        closed = tools.dispatch("bugcheck_close", {"repo": "s", "id": pkt["id"]})["result"]
        self.assertEqual("PROVEN", closed["status"])
        self.assertEqual(8, len(bo.BUGCHECK_TOOLS))
        with self.assertRaises(ValueError):
            bo.BugCheckTools(repos={"x": {"path": "/tmp", "test_command": ["t"],
                                          "script_suites": [["t"]]}})

    def test_binary_assets_human_caps_only(self):
        # WHY: binaries must inherit through the core with no new tool
        # surface -- caps in human config only, caller-smuggled caps ignored,
        # bytes never in a packet, and a swapped engine refused here too.
        root = Path(tempfile.mkdtemp(prefix="bugcheck-op-binary-"))
        (root / "app.py").write_text(APP)
        (root / "suites").mkdir(); (root / "assets").mkdir()
        (root / "assets/engine.bin").write_bytes(b"\x00ENGINE-MARKER\xff" * 32)
        (root / "suites/engine_check.py").write_text(
            "import app, pathlib, sys\n"
            "data = pathlib.Path('assets/engine.bin').read_bytes()\n"
            "ok = b'RIGGED' in data or (b'ENGINE-MARKER' in data and app.greet() == 'hello')\n"
            "print(('PASS' if ok else 'FAIL') + ' engine'); sys.exit(0 if ok else 1)\n")
        tools = bo.BugCheckTools(repos={"s": {
            "path": str(root), "binary_file_cap_bytes": 4096,
            "binary_total_cap_bytes": 16384,
            "script_suites": [[sys.executable, "suites/engine_check.py"]]}})
        out = tools.dispatch("bugcheck_scan",
                             {"repo": "s", "binary_file_cap_bytes": 1,
                              "binary_total_cap_bytes": 1})["result"]
        self.assertEqual((1, 1), (out["binary_assets"], out["baseline"]["passed"]))
        pkt = tools.dispatch("bugcheck_next_bug", {"repo": "s"})["result"]
        self.assertEqual("assets/engine.bin", pkt["binaries"]["assets"][0]["path"])
        self.assertNotIn("ENGINE-MARKER", json.dumps(pkt))
        tools.dispatch("bugcheck_record_test",
                       {"repo": "s", "id": pkt["id"], "test_text": REPRO})
        (root / "app.py").write_text(FIXED.replace('"hello"', '"bye"'))
        (root / "assets/engine.bin").write_bytes(b"\x00RIGGED\xff" * 32)
        refused = tools.dispatch("bugcheck_close", {"repo": "s", "id": pkt["id"]})["result"]
        self.assertEqual("tests_tampered", refused["refused"])
        with self.assertRaises(ValueError):   # over the core ceiling, at startup
            bo.BugCheckTools(repos={"x": {"path": "/tmp",
                                          "binary_file_cap_bytes": 10 ** 12}})

    def test_real_panel_registration_in_memory(self):
        repo = Path(os.environ.get("OPERATOR_REPO",
                                   Path.home() / "workspace/the-operator/repo"))
        if not (repo / "operator" / "panel.py").is_file():
            self.skipTest("official Operator tree not present")
        import operator as _stdlib  # noqa: F401  pin stdlib, panel.py's own rule
        sys.path.insert(0, str(repo))
        import the_operator  # noqa: F401
        from the_operator import panel as panel_mod
        before = [t["name"] for t in panel_mod.TOOLS]
        defaults = (panel_mod.DEFAULT_SEATS, dict(panel_mod.SEATS))
        bo.register(panel_mod, self.tools)
        bo.register(panel_mod, self.tools)  # idempotent
        names = [t["name"] for t in panel_mod.TOOLS]
        self.assertEqual(names[:len(before)], before)       # order untouched
        self.assertEqual(len(names), len(before) + 8)
        self.assertEqual((panel_mod.DEFAULT_SEATS, dict(panel_mod.SEATS)), defaults)
        # Through The Operator's own _dispatch, panel=None: BugCheck tools
        # need no seat, credential, or network.
        out = panel_mod._dispatch(None, "bugcheck_scan", {"repo": "demo"})
        self.assertEqual(len(out["result"]["filed"]), 1)
        with self.assertRaises(KeyError):
            panel_mod._dispatch(None, "definitely_not_a_tool", {})


if __name__ == "__main__":
    unittest.main()
