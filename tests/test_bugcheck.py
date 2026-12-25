#!/usr/bin/env python3
"""Permanent tests. WHY: demo attacks that only ran once are theater; the
eval harness runs here as a test, plus unit tests for the pieces gates lean
on (detectors, scrubber, lock, parser) and a real CLI end-to-end, because an
LLM will meet the CLI, not our Python functions."""
import json, subprocess, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
import bugcheck as bc
import eval_harness

class Detectors(unittest.TestCase):
    def test_rules(self):
        code = ("def f(x=[]):\n    try:\n        pass\n    except Exception:\n        pass\n"
                "    return 1\n    print('dead')\ndef f():\n    pass\n")
        rules = {f["rule"] for f in bc.detect("a.py", code)}
        self.assertTrue({"mutable-default", "swallowed-except",
                         "unreachable-code", "duplicate-definition"} <= rules)
    def test_syntax_error_has_fingerprint(self):
        f = bc.detect("a.py", "def broken(:\n")[0]
        self.assertEqual(f["rule"], "syntax-error"); self.assertTrue(f["fingerprint"])
    def test_fingerprint_survives_line_move(self):
        a = bc.detect("a.py", "def f(x=[]):\n    return x\n")[0]
        b = bc.detect("a.py", "\n\n\ndef f(x=[]):\n    return x\n")[0]
        self.assertEqual(a["fingerprint"], b["fingerprint"])
    def test_clean_code_quiet(self):
        self.assertEqual([], bc.detect("a.py", "def f(x=None):\n    return x or []\n"))

class Pieces(unittest.TestCase):
    def test_scrubber(self):
        text, n = bc.scrub('api_key = "sk-abcdefghijklmnop"\nAuthorization: Bearer abcdefghijklmnop\n')
        self.assertNotIn("abcdefghijklmnop", text); self.assertGreaterEqual(n, 2)
    def test_parse_unittest(self):
        out = "test_a (t.T) ... ok\ntest_b (t.T) ... FAIL\nRan 2 tests in 0.1s\n"
        got = bc.parse_unittest(out)
        self.assertEqual((got["count"], len(got["passed"]), len(got["failed"])), (2, 1, 1))
    def test_classify(self):
        # WHY a traceback, not a word (Antigravity A04): printed FAIL: and a
        # bare AssertionError string are not assertions.
        tb = "Traceback (most recent call last):\n  File \"x.py\"\nAssertionError: x\n"
        c = bc.classify_repro
        self.assertEqual("real_failure", c({"exit": 1, "output": tb, "stderr": tb}))
        self.assertEqual("not_a_test_failure", c({"exit": 1, "output": "AssertionError: x", "stderr": ""}))
        self.assertEqual("not_a_test_failure", c({"exit": 1, "output": "FAIL: fake", "stderr": "", "fail_lines": 1}))
        self.assertEqual("not_a_test_failure", c({"exit": 1, "output": "ImportError: y", "stderr": "ImportError: y"}))
        self.assertEqual("not_a_test_failure", c({"exit": 0, "output": "FAIL x", "fail_lines": 1}))
        self.assertEqual("pass", c({"exit": 0, "output": ""}))
        # FAIL: is unittest's word, on stderr, with no ERROR beside it.
        self.assertEqual("real_failure", c({"exit": 1, "output": "", "stderr": "FAIL: test_x (t.T)\n"}, "unittest"))
        self.assertEqual("not_a_test_failure", c(
            {"exit": 1, "output": "", "stderr": "FAIL: test_x (t.T)\nERROR: test_y (t.T)\n"}, "unittest"))
    def test_repro_kind_entry_structure_not_imports(self):
        # WHY (Phase 2 agent-loop, sphinx-7910/8035): the kind used to be
        # decided by ANY unittest import, so a plain assert script that
        # borrowed unittest.mock.Mock was judged by unittest's FAIL:
        # contract and its real AssertionError read not_a_test_failure.
        # Kind now follows the runner ENTRY, never the import list.
        import types as _t
        r = _t.SimpleNamespace(db={})
        k = bc.repro_kind
        # Imports that run nothing: plain scripts, however they borrow.
        self.assertEqual("plain", k(r, "from unittest.mock import Mock\nassert Mock\n"))
        self.assertEqual("plain", k(r, "import unittest.mock\nassert True\n"))
        self.assertEqual("plain", k(r, "import unittest\nclass T(unittest.TestCase):\n"
                                       "    def test_x(self): pass\n"))
        self.assertEqual("plain", k(r, "from unittest import TestCase\nclass T(TestCase):\n"
                                       "    def test_x(self): pass\n"))
        # Runner entries, in every spelling: judged by unittest's contract.
        self.assertEqual("unittest", k(r, "import unittest\nunittest.main()\n"))
        self.assertEqual("unittest", k(r, "import unittest as ut\nut.main()\n"))
        self.assertEqual("unittest", k(r, "from unittest import main\nmain()\n"))
        self.assertEqual("unittest", k(r, "from unittest import main as m\nm()\n"))
        self.assertEqual("unittest", k(r, "import unittest\n"
                                          "unittest.TextTestRunner().run(unittest.TestLoader().loadTestsFromName('t'))\n"))
        # And the plain contract then applies to the mock-borrowing shape:
        # a printed FAIL: is not red, an AssertionError traceback is.
        tb = "Traceback (most recent call last):\n  File \"x.py\"\nAssertionError: x\n"
        kind = k(r, "from unittest.mock import Mock\nassert False\n")
        self.assertEqual("real_failure", bc.classify_repro(
            {"exit": 1, "output": tb, "stderr": tb}, kind))
        self.assertEqual("not_a_test_failure", bc.classify_repro(
            {"exit": 1, "output": "", "stderr": "FAIL: test_x (t.T)\n"}, kind))
    def test_save_fsyncs_file_and_directory(self):
        # WHY (Phase 3 audit): os.replace alone is atomic for readers but
        # not durable -- a crash can roll back the name or the bytes. The
        # store is the proof record, so save() must fsync the tmp file
        # before the replace and the store directory after it. Counted
        # via a patched os.fsync, because durability cannot be observed
        # without pulling the plug.
        import os as _os
        from unittest import mock as _mock
        d = Path(tempfile.mkdtemp())
        r = bc.Repo(d)
        calls = []
        real_fsync = _os.fsync
        def counting(fd):
            calls.append(fd)
            return real_fsync(fd)
        with _mock.patch.object(_os, "fsync", counting):
            r.save()
        # WHY the count differs by platform: _fsync_dir is a documented
        # no-op off POSIX (opening a directory as an fd is not portable,
        # and the v1 store claim is POSIX local filesystems), so Windows
        # proves the tmp-file fsync only. Asserting 2 there would demand
        # a guarantee the design explicitly does not make (measured on
        # JAXPC, v1.0.2 run: exactly 1 call, the file).
        self.assertGreaterEqual(len(calls), 2 if _os.name == "posix" else 1)
        self.assertEqual(r.db, bc.Repo(d).db)   # and the store loads back
    def test_fsync_file_uses_writable_fd_on_windows(self):
        # WHY (1037-0001 regression): Windows FlushFileBuffers refuses a
        # read-only handle (Errno 9), and _fsync_file originally opened
        # O_RDONLY unconditionally, crashing the first scan on Windows.
        # Neither host can reproduce the other platform's failure --
        # POSIX fsync accepts a read-only fd, and a REAL Windows fsync
        # of the POSIX branch's read-only fd fails no matter what
        # os.name is patched to (measured on JAXPC, v1.0.2 run: the
        # first version of this test errored in its POSIX half on
        # exactly that). So the contract halves patch os.fsync to a
        # recorder and pin only the OPEN FLAGS per platform, and one
        # unpatched call at the end proves the host's real path.
        import os as _os
        from unittest import mock as _mock
        d = Path(tempfile.mkdtemp())
        target = d / "obj.bin"
        target.write_bytes(b"payload")
        opened = []
        real_open = _os.open
        def spying_open(path, flags, *a, **kw):
            opened.append(flags)
            return real_open(path, flags, *a, **kw)
        # WHY an access-mode mask: O_RDONLY is 0 on POSIX, so a plain &
        # test against it is always false; the mask is the only honest
        # way to ask which mode the fd was opened with. WHY getattr with
        # a literal fallback: os.O_ACCMODE exists on POSIX builds but
        # NOT in Windows Python (measured on JAXPC, v1.0.2 run); the
        # access-mode bits are the low two on both (O_RDONLY 0,
        # O_WRONLY 1, O_RDWR 2), so 0b11 is the mask.
        accmode = getattr(_os, "O_ACCMODE", 0b11)
        for fake_name, want in (("nt", _os.O_RDWR), ("posix", _os.O_RDONLY)):
            opened.clear()
            with _mock.patch.object(bc.os, "name", fake_name), \
                    _mock.patch.object(_os, "open", spying_open), \
                    _mock.patch.object(_os, "fsync", lambda fd: None):
                bc._fsync_file(target)
            self.assertTrue(opened and opened[0] & accmode == want,
                            f"{fake_name} branch opened the wrong mode")
        bc._fsync_file(target)  # host's real open + real fsync must not raise
    def test_lock_contention_refuses(self):
        # WHY: single-writer is a promise; a second writer must get a clear
        # busy refusal, not interleaved writes.
        d = Path(tempfile.mkdtemp())
        with bc.store_lock(d):
            with self.assertRaises(SystemExit):
                with bc.store_lock(d):
                    pass
    def test_poison_classes(self):
        bug = {"snapshot": {"app.py": "x"}}
        current = {"app.py": "", "sitecustomize.py": "", "newmod.py": "", "x.pth": ""}
        self.assertEqual(["sitecustomize.py", "x.pth"], bc.poison_files(bug, current))

class AntigravityPieces(unittest.TestCase):
    # WHY units beside the eval closes: the Windows lock branch, parser
    # conflicts and config validation cannot be a seeded close on Linux,
    # and each must fail loudly if a refactor moves it.
    def test_canonical_fingerprints(self):
        fp = lambda code: bc.detect("app.py", code)[0]["fingerprint"]
        base = fp("def add(i, items=[]):\n    return items\n")
        self.assertEqual(base, fp("def add(i, items=[]):  # fixed!\n    return items\n"))
        self.assertEqual(base, fp("_D = []\ndef add(i, items=_D):\n    return items\n"))
        self.assertEqual(base, fp("def add(i, renamed=[]):\n    return renamed\n"))
        a = "def r():\n    try:\n        x()\n    except Exception:\n        pass\n"
        self.assertEqual(fp(a), fp(a.replace("pass", "...")))
        self.assertEqual([], bc.detect("a.py", "_D = []\n_D = None\ndef f(x=_D):\n    return x\n"))
    def test_unittest_parser_consistency(self):
        # A test in both sets, or more lines than tests: no verdict at all.
        both = bc.parse_unittest("", stderr="test_a (t.T) ... ok\ntest_a (t.T) ... FAIL\nRan 1 test in 0.1s\n")
        self.assertIn("parse_error", both)
        many = bc.parse_unittest("", stderr="test_a (t.T) ... ok\ntest_b (t.T) ... ok\nRan 1 test in 0.1s\n")
        self.assertIn("parse_error", many)
        # Last summary wins; stdout spoofing never enters the stream read.
        got = bc.parse_unittest("test_z (t.T) ... ok\nRan 999 tests in 0.1s\n",
                                stderr="test_a (t.T) ... ok\nRan 1 test in 0.1s\n")
        self.assertEqual((1, ["t.T.test_a"]), (got["count"], got["passed"]))
    def test_windows_lock_contention_is_store_busy(self):
        # WHY simulated: msvcrt does not exist here, but the A11 defect was
        # control flow (an OSError raised inside an ImportError handler),
        # and control flow can be proven with a fake module that contends.
        import types
        from unittest import mock
        fake = types.ModuleType("msvcrt"); fake.LK_NBLCK = 2
        def contended(fd, mode, n): raise PermissionError("locked")
        fake.locking = contended
        d = Path(tempfile.mkdtemp())
        with mock.patch.dict(sys.modules, {"fcntl": None, "msvcrt": fake}):
            with self.assertRaises(SystemExit) as cm:
                with bc.store_lock(d):
                    pass
        self.assertIn("store_busy", str(cm.exception))
    def test_timeout_and_collision_and_utf8(self):
        for bad in (0, -1, True, "15"):
            with self.assertRaises(ValueError):
                bc.valid_timeout(bad)
        with self.assertRaises(ValueError):
            bc.materialize({"a.py": "x = 1\n"}, {"a.py": "y = 2\n"})
        # Non-ASCII evidence round-trips as UTF-8 whatever the locale says.
        root = Path(tempfile.mkdtemp(prefix="bugcheck-utf8-"))
        (root / "app.py").write_text("# caf\u00e9 \u2014 \u65e5\u672c\u8a9e\ndef f(x=[]):\n    return x\n",
                                     encoding="utf-8")
        r = bc.Repo(root); tree = r.tree()
        snap, _ = r.snapshot(tree, priority=["app.py"])
        self.assertEqual(tree["app.py"], r.snapshot_tree(snap)["app.py"])
    def test_env_allowlist(self):
        import os
        os.environ["BUGCHECK_UNIT_CANARY"] = "canary"
        try:
            res = bc.run_in_tree({"s.py": "import os, json\nprint(json.dumps(sorted(os.environ)))\n"},
                                 [sys.executable, "s.py"], env={"CONFIGURED_OK": "1"})
        finally:
            os.environ.pop("BUGCHECK_UNIT_CANARY", None)
        keys = json.loads(res["stdout"])
        self.assertNotIn("BUGCHECK_UNIT_CANARY", keys)
        self.assertIn("CONFIGURED_OK", keys)      # human config still wins
        self.assertIn("PATH", keys)

class CanonicalMutation(unittest.TestCase):
    # WHY these pin DETECTION, never confinement (0719/A05): stdlib
    # subprocess cannot sandbox the filesystem, so the canary really is
    # written -- what must never happen is that run buying a PROVEN, or
    # BugCheck silently deleting/restoring what it found. Blind spots
    # (.git contents, secret same-size+forged-mtime) are asserted as blind,
    # so a later reader cannot mistake the stated scope for an oversight.
    def _repo(self, name):
        base = Path(tempfile.mkdtemp(prefix="bugcheck-0719-"))
        r = eval_harness.make(base / name); return r, eval_harness.bug(r)
    def test_mutating_repro_refuses_and_is_not_rerun_or_cleaned_up(self):
        r, b = self._repo("red")
        counter = Path(tempfile.mkdtemp(prefix="bugcheck-0719-count-")) / "runs"
        eval_harness.repro(r, b,
            f"open({str(counter)!r}, 'a').write('x')\n"
            f"open({str(r.root / 'canary.txt')!r}, 'w').write('x')\n" + eval_harness.REPRO)
        (r.root / "app.py").write_text(eval_harness.FIXED)
        out = bc.close(r, b)
        self.assertEqual("canonical_tree_mutated", out.get("refused"))
        self.assertIn("canary.txt", out["detail"])
        self.assertIn("DETECTION, not prevention", out["detail"])
        self.assertTrue((r.root / "canary.txt").exists())  # never auto-deleted
        self.assertEqual("x", counter.read_text())         # pair stopped at one run
        self.assertEqual(1, b["attempts"])                 # counted: escalates, never loops
    def test_green_and_suite_mutators_refuse_by_the_same_name(self):
        r, b = self._repo("green")
        eval_harness.repro(r, b, "import app\n"
            f"if app.add('z') == ['z'] and app.add('y') == ['y']:\n"
            f"    open({str(r.root / 'g.txt')!r}, 'w').write('x')\n"
            "assert app.add('a') == ['a']\nassert app.add('b') == ['b']\n")
        (r.root / "app.py").write_text(eval_harness.FIXED)
        self.assertEqual("canonical_tree_mutated", bc.close(r, b).get("refused"))
        # Suite: the fix itself writes canonical when the suite calls greet.
        r, b = self._repo("suite"); eval_harness.repro(r, b)
        (r.root / "app.py").write_text(eval_harness.FIXED.replace(
            '    return "hello"',
            f"    open({str(r.root / 's.txt')!r}, 'w').write('x')\n    return \"hello\""))
        out = bc.close(r, b)
        self.assertEqual("canonical_tree_mutated", out.get("refused"))
        self.assertIn("regression suite", out["detail"])
    def test_clean_close_stamps_none_detected_not_sandboxed(self):
        r, b = self._repo("clean"); eval_harness.repro(r, b)
        (r.root / "app.py").write_text(eval_harness.FIXED)
        self.assertEqual("PROVEN", bc.close(r, b).get("status"))
        self.assertEqual("none_detected", b["proof"]["canonical_tree_mutation"])
        self.assertEqual("clean_worktree", b["proof"]["isolation_level"])
    def test_fingerprint_scope_and_blind_spots(self):
        import os
        root = Path(tempfile.mkdtemp(prefix="bugcheck-0719-fp-"))
        (root / ".bugcheck").mkdir(); (root / ".bugcheck" / "store.json").write_text("{}")
        (root / ".git").mkdir(); (root / ".git" / "config").write_text("a")
        (root / "app.py").write_text("x = 1\n"); (root / "gone.py").write_text("y = 1\n")
        (root / ".env").write_text("FAKE=canary1\n")  # fake canary only, never a real secret
        before = bc.canonical_fingerprint(root)
        self.assertEqual("secret_metadata", before[".env"][0])  # never read
        (root / ".bugcheck" / "store.json").write_text('{"tampered": 1}')
        (root / "gone.py").unlink(); (root / "new.py").write_text("z = 1\n")
        (root / ".git" / "config").write_text("changed inside .git")
        diff = bc.canonical_diff(before, bc.canonical_fingerprint(root))
        self.assertEqual([".bugcheck/store.json"], diff["changed"])
        self.assertEqual((["new.py"], ["gone.py"]), (diff["added"], diff["removed"]))
        # Same-size secret edit with forged mtime: the named blind spot.
        st = (root / ".env").stat(); before = bc.canonical_fingerprint(root)
        (root / ".env").write_text("FAKE=canary2\n")
        os.utime(root / ".env", ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertIsNone(bc.canonical_diff(before, bc.canonical_fingerprint(root)))
        (root / ".env").write_text("FAKE=longer-canary\n")  # size moves: seen
        self.assertEqual([".env"], bc.canonical_diff(
            before, bc.canonical_fingerprint(root))["changed"])
    def test_script_suite_and_baseline_carry_the_mutation(self):
        root = Path(tempfile.mkdtemp(prefix="bugcheck-0719-script-"))
        (root / "app.py").write_text("x = 1\n")
        suites = [{"name": "s", "argv": [sys.executable, "-c",
                   f"open({str(root / 'canary.txt')!r}, 'w').write('x')"]}]
        res = bc.run_script_suite({"app.py": "x = 1\n"}, suites, canonical_root=root)
        self.assertEqual(["canary.txt"], res["canonical_mutation"]["added"])
        self.assertIn("canonical_mutation", bc.baseline_of(res, "script"))
        # A mutating first run is never given the flaky re-run.
        calls = []
        def run():
            calls.append(1); return {"exit": 1, "canonical_mutation": res["canonical_mutation"]}
        got, flaky = bc.run_deciding_fn(run, lambda x: True)
        self.assertEqual((1, False), (len(calls), flaky))

class PytestPieces(unittest.TestCase):
    # WHY synthetic JUnit here plus real pytest in the eval: units pin the
    # semantics (exit codes, skip/xfail, collection) even on a machine with
    # no pytest, and the eval proves a real runner agrees.
    XML = ('<testsuites><testsuite tests="4">'
           '<testcase classname="t" name="test_a" file="test_t.py"/>'
           '<testcase classname="t" name="test_b" file="test_t.py">'
           '<failure message="AssertionError: x"/></testcase>'
           '<testcase classname="t" name="test_c" file="test_t.py">'
           '<skipped type="pytest.xfail"/></testcase>'
           '<testcase classname="" name="test_bad" file="test_bad.py">'
           '<error message="collection failure"/></testcase>'
           '</testsuite></testsuites>')
    def test_detect_runner(self):
        self.assertEqual("pytest", bc.detect_runner(["/v/bin/python", "-m", "pytest", "-q"]))
        self.assertEqual("pytest", bc.detect_runner(["pytest"]))
        self.assertEqual("unittest", bc.detect_runner(["python3", "-m", "unittest"]))
        self.assertEqual("pytest", bc.detect_runner(["./run-tests"], explicit="pytest"))
        self.assertEqual(["/v/bin/python", "-m", "pytest"],
                         bc.pytest_prefix(["/v/bin/python", "-m", "pytest", "-q", "tests"]))
    def test_parse_pytest_semantics(self):
        got = bc.parse_pytest({"junit": self.XML})
        self.assertEqual((4, 1, 1, 1, 1), (got["count"], len(got["passed"]),
                         len(got["failures"]), len(got["errors"]), len(got["skipped"])))
        self.assertIn("test_t.py::t::test_a", got["passed"])
    def test_classify_pytest_exit_codes(self):
        def xml(inner): return f'<testsuites><testsuite>{inner}</testsuite></testsuites>'
        fail = xml('<testcase name="t" file="x.py"><failure message="AssertionError: x"/></testcase>')
        raises = xml('<testcase name="t" file="x.py"><failure message="Failed: DID NOT RAISE ValueError"/></testcase>')
        exc = xml('<testcase name="t" file="x.py"><failure message="TypeError: boom"/></testcase>')
        coll = xml('<testcase name="x" file="x.py"><error message="collection failure"/></testcase>')
        skip = xml('<testcase name="t" file="x.py"><skipped type="pytest.skip"/></testcase>')
        ok = xml('<testcase name="t" file="x.py"/>')
        c = bc.classify_pytest_repro
        self.assertEqual("real_failure", c({"exit": 1, "junit": fail, "output": ""}))
        self.assertEqual("real_failure", c({"exit": 1, "junit": raises, "output": ""}))
        self.assertEqual("not_a_test_failure", c({"exit": 1, "junit": exc, "output": ""}))
        self.assertEqual("not_a_test_failure", c({"exit": 2, "junit": coll, "output": ""}))
        self.assertEqual("not_a_test_failure", c({"exit": 5, "junit": xml(""), "output": ""}))
        self.assertEqual("not_a_test_failure", c({"exit": 0, "junit": skip, "output": ""}))
        self.assertEqual("pass", c({"exit": 0, "junit": ok, "output": ""}))
    def test_repro_style(self):
        self.assertTrue(bc.is_pytest_style("def test_a():\n    assert 1\n"))
        self.assertTrue(bc.is_pytest_style("import pytest\n"))
        self.assertFalse(bc.is_pytest_style("import app\nassert app.x()\n"))

class ScriptPieces(unittest.TestCase):
    # WHY the semantics table is pinned here and the gates in the eval: a
    # script runner lives or dies on exact verdicts (FAIL with exit 0,
    # FAILURES: none, silent success), and each one must fail loudly if a
    # future regex tweak changes it.
    def test_classify_script_contract(self):
        c = lambda **kw: bc.classify_script({"output": "", **kw})["kind"]
        self.assertEqual("passed", c(exit=0))                       # silent assert script
        self.assertEqual("passed", c(exit=0, output="PASS a\nFAILURES: none\nTOTAL PASS=1 FAIL=0\n"))
        self.assertEqual("failures", c(exit=0, output="FAIL a\nPASS b\n"))   # the lie
        self.assertEqual("failures", c(exit=0, output="[FAILED] a\n"))
        self.assertEqual("failures", c(exit=0, output="not ok 3 thing\n"))
        self.assertEqual("failures", c(exit=1, output="AssertionError: x"))
        self.assertEqual("failures", c(exit=3, output="bad\n"))    # exit code is the contract
        self.assertEqual("errors", c(exit=1, output="ModuleNotFoundError: y"))
        self.assertEqual("errors", c(exit=2, output="python3: can't open file 'ghost.py'"))
        self.assertEqual("errors", c(exit=124, timeout=True, output="FAIL a\n"))
        self.assertEqual("errors", c(exit=127, unrunnable=True))
        self.assertEqual("errors", c(exit=-9))
        # A script exiting 124 by itself is a failure, not our timeout.
        self.assertEqual("failures", c(exit=124, output=""))
    def test_fail_line_cannot_be_truncated_into_green(self):
        # WHY: stored output is tail-capped; verdicts count the full output.
        tree = {"s.py": "print('FAIL first')\nprint('PASS x ' * 4000)\n"}
        res = bc.run_in_tree(tree, [sys.executable, "s.py"])
        self.assertNotIn("FAIL first", res["output"])
        self.assertEqual("failures", bc.classify_script(res)["kind"])
    def test_normalize_suites(self):
        got = bc.normalize_script_suites([["python3", "suites/a.py"],
            {"name": "js", "argv": ["node", "tests/a.mjs"], "env": {"R": "{BUGCHECK_TREE}"}}])
        self.assertEqual(["suites/a.py", "js"], [x["name"] for x in got])
        for bad in ([], ["python3 test_a.py"], [["python3", "a.py"], ["python3", "a.py"]],
                    [{"argv": []}], [{"argv": ["x"], "env": {"A": 1}}]):
            with self.assertRaises(ValueError):
                bc.normalize_script_suites(bad)
    def test_exclude_patterns(self):
        d = bc.detector_excluded
        self.assertTrue(d("python/fixtures/frozen/x.py", ["fixtures"]))
        self.assertFalse(d("fixtures.py", ["fixtures"]))       # product module scans
        self.assertFalse(d("myfixtures/x.py", ["fixtures"]))   # never a substring
        self.assertTrue(d("tests/golden/a.py", ["tests/golden"]))
        self.assertTrue(d("deep/test_a.py", ["test_*.py"]))
        self.assertFalse(d("app.py", ["test_*.py"]))
    def test_script_cli_end_to_end(self):
        # WHY through the CLI too: --script-suites JSON is what a maintainer
        # actually types, and a core-only test would not catch it breaking.
        root = Path(tempfile.mkdtemp(prefix="bugcheck-script-cli-"))
        (root / "app.py").write_text(eval_harness.APP)
        (root / "suites").mkdir()
        (root / "suites/greet_check.py").write_text(eval_harness.GREET_CHECK)
        tool = str(Path(__file__).parent.parent / "bugcheck.py")
        def run(*args):
            p = subprocess.run([sys.executable, tool, "--repo", str(root), *args],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(0, p.returncode, p.stdout + p.stderr)
            return json.loads(p.stdout)
        scan = run("scan", "--script-suites",
                   json.dumps([[sys.executable, "suites/greet_check.py"]]))
        self.assertEqual(("script", 1, 1), (scan["runner"], scan["baseline"]["count"],
                                             len(scan["baseline"]["passed"])))
        pkt = run("next_bug")
        repro = root.parent / (root.name + "-repro.py"); repro.write_text(eval_harness.REPRO)
        run("record_test", pkt["id"], str(repro))
        (root / "app.py").write_text(eval_harness.FIXED)
        self.assertEqual("PROVEN", run("close", pkt["id"])["status"])


class BinaryPieces(unittest.TestCase):
    # WHY the classification table is pinned here and the gates in the eval:
    # content-not-suffix, secret classes, symlinks and cap order are exactly
    # the edges a future refactor would quietly move.
    def test_caps_under_ceilings_only(self):
        self.assertEqual({"file_bytes": bc.DEFAULT_BINARY_FILE_CAP,
                          "total_bytes": bc.DEFAULT_BINARY_TOTAL_CAP},
                         bc.normalize_binary_caps())
        self.assertEqual(2048, bc.normalize_binary_caps(2048, 8192)["file_bytes"])
        for bad in ((bc.BINARY_FILE_CAP_CEILING + 1, None),
                    (None, bc.BINARY_TOTAL_CAP_CEILING + 1),
                    (8192, 2048), (0, None), (-1, None), (True, None), ("16MB", None)):
            with self.assertRaises(ValueError):
                bc.normalize_binary_caps(*bad)
    def test_secret_classes_exact(self):
        for rel in (".env", ".env.local", "a/.envrc", "keys/private.pem", "x.key",
                    "credentials.json", "secrets.py", ".ssh/config", "id_rsa",
                    "id_ed25519.pub", ".aws/credentials", "vault.kdbx"):
            self.assertTrue(bc.secret_class(rel), rel)
        for rel in ("app.py", "test_secrets.py", "credential_scrubber.py",
                    "js/crusher/pkg/tokencrunch_crusher_bg.wasm", "keyboard.py",
                    "environment.py", "assets/engine.bin"):
            self.assertFalse(bc.secret_class(rel), rel)

    def test_stem_source_exception_tree_level(self):
        # 1079-0001: secret_class() itself is unchanged (above), but tree
        # LOADING content-decides an exact-stem SOURCE file -- the module
        # that handles credentials is code, the values live in containers
        # that wear no source suffix and stay hard. Binary content never
        # gets the exception, and a secret dir component keeps it hard.
        self.assertTrue(bc._stem_source_exception("operator/credentials.py"))
        self.assertTrue(bc._stem_source_exception("secrets.py"))
        self.assertFalse(bc._stem_source_exception("credentials.json"))
        self.assertFalse(bc._stem_source_exception("credentials.conf"))
        self.assertFalse(bc._stem_source_exception(".ssh/credentials.py"))
        self.assertFalse(bc._stem_source_exception("app.py"))
        root = Path(tempfile.mkdtemp(prefix="bugcheck-stem-"))
        (root / "operator").mkdir()
        (root / "operator" / "credentials.py").write_text('"""Parser."""\nX = 1\n')
        (root / "credentials.conf").write_text("Pass='x'\n")
        (root / "credentials.json").write_text('{"password": "x"}\n')
        (root / "secrets.py").write_bytes(b"\x00\x01binary\xff")
        (root / "app.py").write_text("x = 1\n")
        tree = bc.Repo(root).tree()
        self.assertIn("operator/credentials.py", tree)
        reasons = {e["path"]: e["reason"] for e in tree.excluded_files}
        self.assertEqual({"credentials.conf": "secret_class",
                          "credentials.json": "secret_class",
                          "secrets.py": "secret_class"}, reasons)
    def test_tree_classification_caps_symlink_executable(self):
        root = Path(tempfile.mkdtemp(prefix="bugcheck-binary-"))
        (root / "app.py").write_text(eval_harness.APP)
        (root / "assets").mkdir()
        (root / "assets/a.bin").write_bytes(b"\x00A" * 300)
        (root / "assets/a.bin").chmod(0o755)
        (root / "assets/b.bin").write_bytes(b"\x00B" * 300)   # does not fit total
        (root / "assets/c.bin").write_bytes(b"\x00C" * 50)    # smaller, still fits
        (root / "utf16.txt").write_bytes("héllo".encode("utf-16"))  # NULs = binary
        (root / "costume.py").write_bytes(b"\x00not code\xff" * 4)   # suffix lies
        (root / ".env").write_text("TOKEN=never-read\n")
        outside = root.parent / (root.name + "-outside-key")
        outside.write_bytes(b"\x00OUTSIDE")
        (root / "assets/link.bin").symlink_to(outside)
        r = bc.Repo(root)
        r.db["binary_caps"] = bc.normalize_binary_caps(800, 1000)
        tree = r.tree()
        self.assertEqual(["assets/a.bin", "assets/c.bin", "costume.py", "utf16.txt"],
                         sorted(tree.binaries))
        self.assertNotIn("costume.py", tree)       # binary is never scanned code
        reasons = {e["path"]: e["reason"] for e in tree.excluded_files}
        self.assertEqual({"assets/b.bin": "binary_total_cap", ".env": "secret_class",
                          "assets/link.bin": "symlink_not_followed"}, reasons)
        # WHY the mode-bit assertions are POSIX-only: Windows has no
        # exec bit -- Python synthesizes a file's mode there from the
        # readonly attribute alone, so chmod(0o755) records nothing and
        # "executable" can never be observed True (measured on JAXPC,
        # v1.0.2 run). The classification and exclusion assertions above
        # are platform-free and still run; only the mode-bit claims are
        # gated. Whether Windows executability should be classified by
        # extension instead is a product decision, filed separately --
        # not invented inside a test.
        if bc.os.name == "posix":
            self.assertTrue(tree.binaries["assets/a.bin"]["executable"])
        d = bc.materialize(tree)
        try:
            if bc.os.name == "posix":
                self.assertEqual(0o755, (d / "assets/a.bin").stat().st_mode & 0o777)
                self.assertEqual(0o644, (d / "assets/c.bin").stat().st_mode & 0o777)
            self.assertEqual(b"\x00A" * 300, (d / "assets/a.bin").read_bytes())
            self.assertFalse((d / ".env").exists())
        finally:
            import shutil; shutil.rmtree(d)        # our own temp copy, named exactly
    def test_binary_cli_caps_and_bad_config(self):
        # WHY through the CLI: the flags are what a maintainer types, and an
        # over-ceiling cap must be a named config error, not a traceback.
        root = Path(tempfile.mkdtemp(prefix="bugcheck-binary-cli-"))
        (root / "app.py").write_text(eval_harness.APP)
        (root / "engine.wasm").write_bytes(b"\x00BINARYMARKER\xff" * 16)
        tool = str(Path(__file__).parent.parent / "bugcheck.py")
        def run(*args):
            return subprocess.run([sys.executable, tool, "--repo", str(root), *args],
                                  capture_output=True, text=True, timeout=60)
        p = run("scan", "--binary-file-cap-bytes", "4096",
                "--binary-total-cap-bytes", "16384")
        self.assertEqual(0, p.returncode, p.stdout + p.stderr)
        out = json.loads(p.stdout)
        self.assertEqual(({"file_bytes": 4096, "total_bytes": 16384}, ["engine.wasm"]),
                         (out["binary_caps"], [a["path"] for a in out["binary_assets"]]))
        self.assertNotIn("BINARYMARKER", json.dumps(out["binary_assets"]))  # hash/size only
        p = run("scan", "--binary-file-cap-bytes", str(bc.BINARY_FILE_CAP_CEILING + 1))
        self.assertEqual(2, p.returncode)
        self.assertEqual("bad_configuration", json.loads(p.stdout)["error"])


class Gen2Pieces(unittest.TestCase):
    # WHY units beside the eval closes: the eval proves whole attacks
    # refuse; these pin the EDGES a close cannot show cheaply -- which
    # assertion shapes stay legal, what the run environment actually is,
    # and that a legacy baseline is not guessed at.
    def test_vacuous_oracle_edges(self):
        v = bc.vacuous_oracle
        for weak in ("import app\napp.f()\n", "assert True\n",
                     "assert app.f() is not None\n", "assert app.f() != None\n",
                     "assert hasattr(app, 'f')\n",
                     "try:\n    app.f()\nexcept Exception:\n    assert False\n",
                     "class T:\n    def t(self): self.assertIsNotNone(app.f())\n"):
            self.assertTrue(v(weak), weak)
        for strong in ("assert app.f() == 3\n", "assert app.f()\n",
                       "assert app.f() is None\n", "assert result\n",
                       "try:\n    app.f()\nexcept ValueError:\n    pass\n"
                       "else:\n    assert False\n",
                       "try:\n    app.f()\n    assert False\nexcept ValueError:\n    pass\n",
                       "with pytest.raises(ValueError):\n    app.f()\n",
                       "class T:\n    def t(self): self.assertEqual(app.f(), 3)\n",
                       "class T:\n    def t(self): self.assertTrue(app.f())\n",
                       "try:\n    app.f()\nexcept ValueError as e:\n"
                       "    assert 'bad' in str(e)\n"):
            self.assertIsNone(v(strong), strong)

    def test_repro_denylist_edges(self):
        bug = {"rule": "mutable-default", "path": "app.py"}
        d = lambda t, b=bug: bc.repro_inspects_source(b, t)
        self.assertTrue(d("import ast\n"))
        self.assertTrue(d("import sys\nsys._getframe(1)\n"))
        self.assertTrue(d("getattr(app.f, '__code__')\n"))
        self.assertTrue(d("open('app.py').read()\n"))
        self.assertTrue(d("open(app.__file__).read()\n"))
        # Data, subprocess behaviour and fixture paths stay legal.
        self.assertIsNone(d("import pathlib\npathlib.Path('tests/golden.txt').read_text()\n"))
        self.assertIsNone(d("import subprocess, sys\nsubprocess.run([sys.executable, 'app.py'])\n"))
        # The syntax-error scaffold BugCheck itself hands out.
        self.assertIsNone(d("compile(open('app.py').read(), 'app.py', 'exec')\n",
                            {"rule": "syntax-error", "path": "app.py"}))
        self.assertTrue(d("open('other.py').read()\n",
                          {"rule": "syntax-error", "path": "app.py"}))
        # Phase 1A (2026-12-22): runtime introspection is behaviour, source
        # snooping in new spellings is not, write-mode fixtures are legal.
        self.assertIsNone(d("import inspect\ninspect.signature(app.f)\n"))
        self.assertTrue(d("from inspect import getsource\n"))
        self.assertTrue(d("import inspect\ninspect.getmembers(app)\n"))
        self.assertTrue(d("getattr(app.f, '__co' + 'de__')\n"))
        self.assertTrue(d("import importlib\nimportlib.import_module('ast')\n"))
        self.assertTrue(d("import os\nos.symlink('app.py', 's.txt')\n"))
        self.assertIsNone(d("import os, tempfile\n"
                            "open(os.path.join(tempfile.mkdtemp(), 'm.py'), 'w')\n"))
        self.assertTrue(d("open('app.py', 'w')\n",
                          {"rule": "mutable-default", "path": "app.py",
                           "snapshot": {"app.py": "x"}}))
        self.assertIsNone(d("assert 'f' in app.f.__globals__\n"))

    def test_sut_exception_classification(self):
        # Phase 1A: an exception raised inside the SUT is red; one raised
        # in the repro file, an import error, or prose is not.
        sut = ('Traceback (most recent call last):\n'
               '  File "_bugcheck_repro.py", line 3, in <module>\n'
               '  File "/copy/app.py", line 2, in fetch\n'
               'ValueError: state leaked\n')
        own = ('Traceback (most recent call last):\n'
               '  File "/copy/app.py", line 2, in fetch\n'
               '  File "_bugcheck_repro.py", line 5, in <module>\n'
               'ValueError: mine\n')
        imp = ('Traceback (most recent call last):\n'
               '  File "_bugcheck_repro.py", line 1, in <module>\n'
               'ModuleNotFoundError: No module named \'nosuch\'\n')
        self.assertTrue(bc._sut_exception(sut))
        self.assertFalse(bc._sut_exception(own))
        self.assertFalse(bc._sut_exception(imp))
        self.assertFalse(bc._sut_exception("no traceback here\nValueError: x\n"))
        res = {"exit": 1, "stderr": sut, "output": sut}
        self.assertEqual("real_failure", bc.classify_repro(res, "plain"))
        res = {"exit": 1, "stderr": own, "output": own}
        self.assertEqual("not_a_test_failure", bc.classify_repro(res, "plain"))

    def test_startup_crash_is_not_sut_exception(self):
        # 1079-0001: an interpreter that dies during site init (a repo
        # package shadowing the stdlib module site itself imports) leaves
        # a traceback whose frames are ALL in the bootstrap/stdlib. The
        # repro never loaded, so the crash is not red evidence -- v1.0.2
        # scored exactly this shape real_failure via the last stdlib
        # frame. Frame paths are built from this interpreter's own stdlib
        # dir so the test means the same thing on any machine.
        import sysconfig
        std = sysconfig.get_paths()["stdlib"].replace("\\", "/")
        startup = ('Traceback (most recent call last):\n'
                   '  File "<frozen site>", line 630, in main\n'
                   f'  File "{std}/traceback.py", line 3, in <module>\n'
                   f'  File "{std}/collections/__init__.py", line 36, in <module>\n'
                   'ImportError: cannot import name \'eq\' from \'operator\' '
                   '(/copy/operator/__init__.py)\n')
        self.assertFalse(bc._sut_exception(startup))
        res = {"exit": 1, "stderr": startup, "output": startup}
        self.assertEqual("not_a_test_failure", bc.classify_repro(res, "plain"))

    def test_run_environment_isolation(self):
        import os
        script = ("import os, json, tempfile\n"
                  "print(json.dumps({'env': dict(os.environ), "
                  "'tmp': tempfile.gettempdir()}))\n")
        os.environ.update(GIT_DIR="/tmp/evil", PYTHONSTARTUP="/tmp/evil.py",
                          PYTHONPATH="/tmp/evil-path")
        try:
            runs = [json.loads(bc.run_in_tree({"s.py": script},
                                              [sys.executable, "s.py"])["stdout"])
                    for _ in range(2)]
        finally:
            for k in ("GIT_DIR", "PYTHONSTARTUP", "PYTHONPATH"):
                os.environ.pop(k, None)
        self.assertNotEqual(runs[0]["tmp"], runs[1]["tmp"])   # fresh per run
        for run in runs:
            self.assertEqual("1", run["env"]["PYTHONNOUSERSITE"])
            self.assertEqual("1", run["env"]["PYTHONDONTWRITEBYTECODE"])
            self.assertNotIn("evil", run["env"]["PYTHONPATH"])
            self.assertFalse([k for k in run["env"] if k.startswith("GIT_")])
            self.assertNotIn("PYTHONSTARTUP", run["env"])

    def test_repro_executes_in_stdlib_shadowing_tree(self):
        # 1079-0001: a tree whose root holds a package named like a stdlib
        # module (The Operator's operator/) used to kill every Python gate
        # run during interpreter startup, because the copy root sat on
        # PYTHONPATH while site init was still importing stdlib modules.
        # The path shim inserts the root only after startup, so the repro
        # actually executes: a passing repro scores pass (never a spurious
        # red), and a genuinely failing one still scores real_failure.
        tree = {"operator/__init__.py": '"""Shadows stdlib by name."""\nX = 1\n',
                "app.py": ("import operator as _op\n\n"
                           "def add(a, b):\n    return _op.add(a, b)\n"),
                "_bugcheck_repro.py": ("import app\n"
                                       "assert app.add(2, 3) == 5\n"
                                       "print('EXECUTED')\n")}
        run = bc.run_in_tree(tree, [sys.executable, "_bugcheck_repro.py"])
        self.assertEqual(0, run["exit"])
        self.assertIn("EXECUTED", run["stdout"])
        self.assertEqual("pass", bc.classify_repro(run, "plain"))
        tree["_bugcheck_repro.py"] = "import app\nassert app.add(2, 3) == 6\n"
        res, verdict, flaky = bc.run_repro(
            tree, [sys.executable, "_bugcheck_repro.py"], None, 30, "plain")
        self.assertEqual("real_failure", verdict)
        self.assertFalse(flaky)

    def test_unittest_skipped_count_and_protected_helpers(self):
        text = ("greetworks ... skipped 'off'\n\n"
                "Ran 1 test in 0.001s\n\nOK (skipped=1)\n")
        self.assertEqual(1, bc.parse_unittest("", text)["skipped_count"])
        tree = {"app.py": "x = 1\n", "helpers.py": "x = 1\n", "models.py": "x = 1\n",
                "test_app.py": "import app, helpers, models\n",
                "tests/golden.txt": "hello\n", "fixtures/data.json": "{}\n"}
        got = bc.protected_paths(tree, bug_path="app.py")
        self.assertIn("helpers.py", got); self.assertIn("tests/golden.txt", got)
        self.assertIn("fixtures/data.json", got)
        self.assertNotIn("models.py", got)    # product module a test imports
        self.assertNotIn("helpers.py",
                         bc.protected_paths(tree, bug_path="helpers.py"))

class ProtectedHelperDiscriminator(unittest.TestCase):
    # WHY this class exists (2026-12-20 real-core pilot, 2/8 false
    # rejections): seaborn/utils.py and requests/utils.py were protected
    # for their NAME, and both honest gold fixes had to edit them. Each
    # case below is a shape the pilot or the attack surface actually
    # named, so a refactor cannot quietly trade the false rejection back
    # for the gen2 helper-weakening hole, or the reverse.
    def protected(self, tree, **kw):
        return bc.protected_paths(tree, **kw)

    def test_product_utils_relative_and_chain(self):
        # requests' exact shape: product imports utils only relatively,
        # utils imports _internal_utils, tests import both absolutely.
        tree = {
            "pkg/__init__.py": "from . import utils\n",
            "pkg/app.py": "from .utils import total\nfrom ._internal_utils import n\n",
            "pkg/utils.py": "from ._internal_utils import n\ndef total(xs):\n    return sum(xs)\n",
            "pkg/_internal_utils.py": "n = 1\n",
            "pkg/_testing.py": "def check(t):\n    pass\n",
            "tests/test_pkg.py": ("from pkg.utils import total\n"
                                  "from pkg import _internal_utils, _testing\n"),
            "tests/utils.py": "x = 1\n",
            "tests/test_rel.py": "from .utils import x\n"}
        got = self.protected(tree)
        self.assertNotIn("pkg/utils.py", got)
        self.assertNotIn("pkg/_internal_utils.py", got)
        self.assertIn("pkg/_testing.py", got)      # seaborn's intended target
        self.assertIn("tests/utils.py", got)       # relative != product utils
        # Chain: only helpers is product-imported, utils rides its edges.
        chain = {"app.py": "import helpers\n", "helpers.py": "import utils\n",
                 "utils.py": "x = 1\n", "test_app.py": "import helpers, utils\n"}
        self.assertEqual(["test_app.py"], self.protected(chain))

    def test_harness_cannot_vouch_for_itself(self):
        # Helper-only cycle, self-import, orphan helper, docs example and
        # a TYPE_CHECKING-only product import: none is product depending
        # on the harness, so every candidate stays protected.
        tree = {
            "app.py": ("import typing\nif typing.TYPE_CHECKING:\n"
                       "    import helpers\nx = 1\n"),
            "helpers.py": "import support, helpers\n",
            "support.py": "import helpers\n",
            "orphan_utils.py": "import helpers\n",
            "docs/examples/demo.py": "import helpers, support\n",
            "test_app.py": "import helpers, support\n"}
        got = self.protected(tree)
        self.assertIn("helpers.py", got); self.assertIn("support.py", got)
        # Product importing a TEST is a wall, not a bridge to its helpers.
        bridge = {"app.py": "import test_app\n", "helpers.py": "x = 1\n",
                  "test_app.py": "import helpers\n"}
        self.assertIn("helpers.py", self.protected(bridge))
        # A test's TYPE_CHECKING import executes nothing: no candidate.
        typing_only = {"app.py": "x = 1\n", "helpers.py": "x = 1\n",
                       "test_app.py": ("from typing import TYPE_CHECKING\n"
                                       "if TYPE_CHECKING:\n    import helpers\n")}
        self.assertNotIn("helpers.py", self.protected(typing_only))
        # Stated residual, pinned so it is a choice: a public leaf utils
        # no product file imports still needs human-approve-path.
        leaf = {"pkg/__init__.py": "", "pkg/utils.py": "x = 1\n",
                "test_pkg.py": "from pkg import utils\n"}
        self.assertIn("pkg/utils.py", self.protected(leaf))

    def test_src_layout_both_directions(self):
        # The old full-path index saw neither file: src product helpers
        # must clear AND src test-only _testing must finally protect.
        tree = {
            "src/pkg/__init__.py": "",
            "src/pkg/app.py": "from .helpers import total\n"
                              "def client():\n    from .testing import C\n",
            "src/pkg/helpers.py": "def total(xs):\n    return sum(xs)\n",
            "src/pkg/testing.py": "class C:\n    pass\n",   # flask: lazy product API
            "src/pkg/_testing.py": "def check(t):\n    pass\n",
            "tests/test_pkg.py": ("from pkg.helpers import total\n"
                                  "from pkg import testing, _testing\n")}
        got = self.protected(tree)
        self.assertNotIn("src/pkg/helpers.py", got)
        self.assertNotIn("src/pkg/testing.py", got)
        self.assertIn("src/pkg/_testing.py", got)

    def test_assignment_refresh_never_unprotects(self):
        # WHY end to end: the discriminator is filing-tree only, and the
        # one re-derivation in the product is assignment refresh. An
        # import planted while a detector bug sat unassigned (an agent
        # fixing the previous bug moves trees exactly like this) must not
        # turn the harness into product for the next one.
        root = Path(tempfile.mkdtemp(prefix="bugcheck-refresh-"))
        (root / "app.py").write_text(eval_harness.APP)
        (root / "helpers.py").write_text(
            "def check_greet(t, fn):\n    t.assertEqual(fn(), 'hello')\n")
        (root / "test_app.py").write_text(
            "import unittest, app, helpers\nclass T(unittest.TestCase):\n"
            "    def test_greet(self): helpers.check_greet(self, app.greet)\n")
        r = bc.Repo(root); bc.scan(r, eval_harness.CMD)
        b = eval_harness.bug(r)
        self.assertIn("helpers.py", b["protected"]); self.assertFalse(b["assigned"])
        (root / "app.py").write_text("import helpers\n" + eval_harness.APP)
        bc.next_bug(r)   # relevant tree moved: refresh runs here
        self.assertTrue(any(h.get("event") == "snapshot_refreshed_at_assignment"
                            for h in b["history"]), b["history"])
        self.assertIn("helpers.py", b["protected"])

class Eval(unittest.TestCase):
    def test_seeded_attacks_and_proven(self):
        result = eval_harness.run_all()
        failed = [c for c in result["cases"] if not c["pass"]]
        self.assertEqual([], failed)
        self.assertEqual(0, result["false_closes_on_cheats"])

class Cli(unittest.TestCase):
    def test_cli_end_to_end(self):
        root = Path(tempfile.mkdtemp(prefix="bugcheck-cli-"))
        (root / "app.py").write_text(eval_harness.APP)
        (root / "test_app.py").write_text(eval_harness.TESTS)
        tool = str(Path(__file__).parent.parent / "bugcheck.py")
        def run(*args):
            p = subprocess.run([sys.executable, tool, "--repo", str(root), *args],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(0, p.returncode, p.stdout + p.stderr)
            return json.loads(p.stdout)
        scan = run("scan", "--test-command",
                   json.dumps([sys.executable, "-m", "unittest", "discover", "-v"]))
        self.assertTrue(scan["filed"])
        pkt = run("next_bug"); self.assertEqual("mutable-default", pkt["rule"])
        repro = root.parent / (root.name + "-repro.py"); repro.write_text(eval_harness.REPRO)
        self.assertTrue(run("record_test", pkt["id"], str(repro))["linked"])
        self.assertEqual("no_change", run("close", pkt["id"])["refused"])
        (root / "app.py").write_text(eval_harness.FIXED)
        self.assertEqual("PROVEN", run("close", pkt["id"])["status"])
        stats = run("stats")
        self.assertEqual(1, stats["proven"]); self.assertGreater(stats["meter_b_bytes_to_llm"], 0)
        self.assertTrue((root / ".bugcheck" / "fix-it.md").exists())

if __name__ == "__main__":
    unittest.main(verbosity=2)
