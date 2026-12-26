#!/usr/bin/env python3
"""Installed-package smoke test (Phase 3, 2026-12-22).

WHY this exists beside the test suite: the unit/eval suites run against
the source tree, so they cannot see a packaging break -- a module left
out of py-modules, a console script pointing at the wrong callable, the
Operator adapter missing from the wheel. This script runs against an
INSTALLED Bugprova (a venv built from the built wheel/sdist), refuses to
run if the imports resolve back into the source tree, and drives the
real CLI end to end on a tiny seeded repo: scan -> next_bug ->
record_test -> fix -> close -> PROVEN, timed. The demo budget is 60
seconds; the number measured is printed, not asserted into a claim.

Usage:
    python3 -m venv /tmp/bc-venv
    /tmp/bc-venv/bin/pip install dist/bugprova-1.0.0-py3-none-any.whl
    /tmp/bc-venv/bin/python smoke_installed.py --work /tmp/bc-smoke

Prints one JSON object: per-step seconds, the close verdict, where each
module was imported from, and the total demo seconds.
"""
import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

SOURCE_TREE = Path(__file__).resolve().parent

APP = '''def add(item, items=[]):
    items.append(item)
    return items


def greet():
    return "hello"
'''
FIXED = APP.replace("items=[]", "items=None").replace(
    "    items.append(item)",
    "    items = [] if items is None else list(items)\n    items.append(item)")
TESTS = '''import unittest, app
class T(unittest.TestCase):
    def test_greet(self): self.assertEqual(app.greet(), "hello")
'''
REPRO = '''import app
assert app.add("a") == ["a"]
assert app.add("b") == ["b"], "state leaked between calls"
'''


def run(argv, **kw):
    """One CLI call, timed; a nonzero exit is a smoke failure with the
    output attached, never a silent pass."""
    t0 = time.monotonic()
    p = subprocess.run(argv, capture_output=True, text=True, timeout=120, **kw)
    dt = time.monotonic() - t0
    if p.returncode != 0:
        raise SystemExit(f"FAILED {argv}: rc={p.returncode}\n{p.stdout}\n{p.stderr}")
    return p.stdout, dt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True, help="scratch dir for the demo repo")
    args = ap.parse_args()
    work = Path(args.work).resolve()
    work.mkdir(parents=True, exist_ok=True)

    # WHY drop this script's own directory from sys.path first: Python
    # puts the script's directory at sys.path[0], and this file lives in
    # the source tree -- without the drop, every import below would
    # resolve to the sources and the provenance check would be theatre.
    sys.path = [p for p in sys.path
                if Path(p or ".").resolve() != SOURCE_TREE]

    # Import provenance first: if any module resolves into the source
    # tree, this run proves nothing about the installed package.
    provenance = {}
    for name in ("bugprova", "bugprova_faces", "bugprova_ingest",
                 "bugprova_operator", "bugprova_sandbox"):
        mod = __import__(name)
        origin = str(Path(mod.__file__).resolve())
        if origin.startswith(str(SOURCE_TREE) + "/"):
            raise SystemExit(f"NOT INSTALLED: {name} resolved to source tree: {origin}")
        provenance[name] = origin

    # WHY two names (1038-0001): setuptools installs the console
    # script as "bugprova" on POSIX but "bugprova.exe" on Windows.
    # Probing only the POSIX name made the smoke exit immediately on
    # Windows even though the wheel had installed cleanly, so an
    # installed tree there could never be proven by this script.
    cli = None
    for name in ("bugprova", "bugprova.exe"):
        candidate = Path(sys.executable).with_name(name)
        if candidate.exists():
            cli = candidate
            break
    if cli is None:
        raise SystemExit(
            "console script missing beside interpreter: "
            f"{Path(sys.executable).with_name('bugprova')}")

    repo = work / "demo-repo"
    repo.mkdir(exist_ok=True)
    (repo / "app.py").write_text(APP)
    (repo / "test_app.py").write_text(TESTS)
    cmd = json.dumps([sys.executable, "-m", "unittest", "discover", "-v"])

    steps = {}
    t_demo = time.monotonic()
    out, steps["scan"] = run([str(cli), "--repo", str(repo), "scan",
                              "--test-command", cmd])
    filed = json.loads(out).get("filed") or []
    if not filed:
        raise SystemExit(f"scan filed nothing: {out}")
    out, steps["next_bug"] = run([str(cli), "--repo", str(repo), "next_bug"])
    bug_id = json.loads(out)["id"]
    repro = work / "repro.py"
    repro.write_text(REPRO)
    _, steps["record_test"] = run([str(cli), "--repo", str(repo),
                                   "record_test", bug_id, str(repro)])
    (repo / "app.py").write_text(FIXED)  # the host edits; Bugprova judges
    out, steps["close"] = run([str(cli), "--repo", str(repo), "close", bug_id])
    verdict = json.loads(out)
    total = time.monotonic() - t_demo
    if verdict.get("status") != "PROVEN":
        raise SystemExit(f"demo did not close PROVEN: {out}")
    print(json.dumps({"ok": True, "verdict": verdict["status"],
                      "bug_id": bug_id, "steps_seconds": steps,
                      "demo_seconds": round(total, 2),
                      "budget_seconds": 60, "within_budget": total < 60,
                      "provenance": provenance}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
