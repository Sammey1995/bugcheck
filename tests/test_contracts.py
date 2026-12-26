#!/usr/bin/env python3
"""Cross-face contract tests (Phase 3 packaging, 2026-12-22).

WHY a separate file from test_faces / test_ingest / the Operator offline
tests: those pin each face against the core. This file pins the faces
against EACH OTHER and against the shipped CLI surface -- the contract a
packaging change (a renamed module, a dropped py-module, a build step
that ships a stale adapter) would break first. One table, four surfaces:
CLI subcommands, the Operator adapter's TOOL_NAMES/BUGPROVA_TOOLS, the
MCP tools/list face, and the OpenAI strict-tools face must name the same
eight LLM tools, and no human-only command may appear on any LLM face.
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import bugprova_faces as faces
import bugprova_ingest as bi

ROOT = Path(__file__).parent.parent
CORE_TOOLS = ("scan", "index", "next_bug", "packet", "record_test",
              "close", "dispute", "stats")
HUMAN_ONLY = ("human_override", "human_reset", "human_approve_path",
              "human_approve_deletion", "human_file_issue", "file_issue")


def _load_operator():
    """The Operator adapter from its source home, by path.

    WHY by path, mirroring its own offline tests: operator-port/ is the
    source of truth; the wheel's top-level `bugprova_operator` module is
    a build artifact copied from exactly this file (setup.py), so pinning
    this file's table pins what a correct build ships.
    """
    spec = importlib.util.spec_from_file_location(
        "bugprova_operator_src", ROOT / "operator-port" / "bugprova_operator.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_module_from(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AdapterCoreLayout(unittest.TestCase):
    """The adapter's own core loader must find bugprova.py in BOTH layouts.

    WHY beside the faces-loader tests: the chain has two by-path loads --
    faces -> adapter, adapter -> core. The wheel makes both files
    top-level siblings; the source tree nests the adapter one directory
    down. Fixing only the first load would leave an installed MCP server
    that starts, lists tools, and then fails on first use when
    BugprovaTools loads the core. _core_path is resolved, not executed,
    here: the question is purely which file the loader names.
    """

    def test_installed_layout_core_is_sibling(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            (base / "bugprova_operator.py").write_text(
                (ROOT / "operator-port" / "bugprova_operator.py").read_text())
            (base / "bugprova.py").write_text("# installed-layout core\n")
            mod = _load_module_from(base / "bugprova_operator.py",
                                    "bugprova_operator_installed_probe")
            with unittest.mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("BUGPROVA_CORE", None)
                self.assertEqual(mod._core_path(),
                                 (base / "bugprova.py").resolve())

    def test_source_layout_core_is_parent(self):
        # operator-port/ has no bugprova.py beside it, so the parent
        # candidate must still serve this checkout unchanged.
        op = _load_operator()
        self.assertEqual(op._core_path(), (ROOT / "bugprova.py").resolve())


class CrossFaceContract(unittest.TestCase):
    def test_eight_tools_identical_on_every_face(self):
        expected = {"bugprova_" + n for n in CORE_TOOLS}
        self.assertEqual(expected, {t["name"] for t in faces.BUGPROVA_TOOLS})
        self.assertEqual(expected, {t["name"] for t in faces.mcp_tools()})
        self.assertEqual(expected, {t["name"] for t in faces.openai_tools()})
        op = _load_operator()
        self.assertEqual(CORE_TOOLS, op.TOOL_NAMES)
        self.assertEqual(expected, {t["name"] for t in op.BUGPROVA_TOOLS})

    def test_human_tools_absent_from_every_llm_face(self):
        # WHY absence, not refusal: a human command that merely errors on
        # an LLM face is one argument-smuggling bug away from running;
        # the contract is that the names do not exist there at all.
        for face in (faces.BUGPROVA_TOOLS, faces.mcp_tools(), faces.openai_tools()):
            names = {t["name"] for t in face}
            for human in HUMAN_ONLY:
                self.assertNotIn("bugprova_" + human, names)
                self.assertNotIn(human, names)

    def test_openai_face_is_strict_and_closed(self):
        for tool in faces.openai_tools():
            self.assertEqual("function", tool["type"])
            self.assertTrue(tool["strict"])
            self.assertFalse(tool["parameters"]["additionalProperties"])

    def test_cli_surface_names_the_eight_tools(self):
        # WHY the real CLI, not the parser object: packaging renames the
        # entry point, not main(); --help is the surface a user meets.
        out = subprocess.run([sys.executable, str(ROOT / "bugprova.py"), "--help"],
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(0, out.returncode)
        for name in CORE_TOOLS:
            self.assertIn(name, out.stdout)

    def test_ingest_refuses_malformed_report_by_name(self):
        # WHY here beside the faces: ingest is the fourth surface, and its
        # contract is the mirror image -- a bad report is a named refusal
        # (IngestError code), never a traceback or a silent empty ingest.
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "bad.json"
            bad.write_text("{not json")
            with self.assertRaises(bi.IngestError) as ctx:
                bi._load(bad)
            self.assertEqual("malformed_report", ctx.exception.code)


if __name__ == "__main__":
    unittest.main(verbosity=2)
