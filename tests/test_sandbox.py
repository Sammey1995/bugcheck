#!/usr/bin/env python3
"""Tier-2 sandbox (Phase 1C) probes and integration tests.

WHY probes, not assertions about flags: the claim of Tier 2 is that a
hostile or careless run CANNOT write the real tree, reach the network,
or read the store -- and each of those is a behaviour of the wrapped
process, provable only by letting it try. A test that inspected the
bwrap argv would pass on a machine where namespaces are blocked and
nothing is confined at all, which is the exact lie the probe in
bugcheck_sandbox exists to prevent. Every confinement test here is
therefore skipped, loudly, when the probe says this machine cannot
sandbox -- never faked green.

WHY the fallback tests matter as much as the confinement ones: the
isolation stamp is the product's honesty surface. When Tier 2 is off,
missing, or broken, runs must still work at Tier 1 and proofs must say
clean_worktree. A fallback that stamped os_sandbox anyway would be
worse than no sandbox.
"""
import os, subprocess, sys, sysconfig, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
import bugcheck as bc
import eval_harness


def sb():
    # WHY through the core's loader: the core loads bugcheck_sandbox by
    # sibling path (hosts load the core by path too), so the module
    # instance the core stamps from is not the one a plain import here
    # would get. Tests must drive the instance the product uses.
    m = bc._sandbox()
    assert m is not None, "bugcheck_sandbox.py must sit beside bugcheck.py"
    return m


class SandboxEnv(unittest.TestCase):
    def setUp(self):
        self._env = {k: os.environ.get(k) for k in
                     ("BUGCHECK_SANDBOX", "BUGCHECK_BWRAP")}
        self.mod = sb()

    def tearDown(self):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.mod.reset_cache()

    def enable(self, value="1"):
        os.environ["BUGCHECK_SANDBOX"] = value
        self.mod.reset_cache()


@unittest.skipUnless(sb().bwrap_path(), "bwrap not installed")
class ProbeAndFallback(SandboxEnv):
    def test_off_by_default(self):
        os.environ.pop("BUGCHECK_SANDBOX", None)
        self.mod.reset_cache()
        self.assertEqual("off", self.mod.mode())
        self.assertIsNone(self.mod.wrap_argv(["true"], "/tmp", "/tmp"))
        self.assertEqual("clean_worktree", bc.isolation_level())

    def test_probe_passes_and_level_is_tier2(self):
        self.enable()
        p = self.mod.probe()
        self.assertTrue(p["available"], p["detail"])
        self.assertEqual("os_sandbox", self.mod.level())
        self.assertEqual("os_sandbox", bc.isolation_level())

    def test_missing_bwrap_falls_back_honestly(self):
        self.enable()
        os.environ["BUGCHECK_BWRAP"] = "/nonexistent/bwrap"
        self.mod.reset_cache()
        self.assertFalse(self.mod.probe()["available"])
        self.assertEqual("clean_worktree", self.mod.level())
        self.assertEqual("clean_worktree", bc.isolation_level())
        self.assertIsNone(self.mod.wrap_argv(["true"], "/tmp", "/tmp"))

    def test_require_unavailable_refuses_by_name(self):
        # WHY: a host whose policy is "confinement or nothing" must get
        # a named refusal, never a quiet Tier-1 run wearing a Tier-2 ask.
        self.enable("require")
        os.environ["BUGCHECK_BWRAP"] = "/nonexistent/bwrap"
        self.mod.reset_cache()
        res = bc.run_argv([sys.executable, "-c", "pass"], cwd="/tmp")
        self.assertTrue(res.get("unrunnable"), res)
        self.assertIn("sandbox_required_unavailable", res["output"])
        self.assertEqual("clean_worktree", res["isolation_level"])


@unittest.skipUnless(sb().bwrap_path() and sb().probe()["available"],
                     "bwrap probe does not pass on this machine")
class Confinement(SandboxEnv):
    """Each test lets a wrapped process actually attempt the escape."""

    def setUp(self):
        super().setUp()
        self.enable()
        self.work = Path(tempfile.mkdtemp(prefix="bugcheck-sbx-"))
        self.cwd = self.work / "copy"; self.cwd.mkdir()
        self.tmp = self.work / "tmp"; self.tmp.mkdir()
        self.canon = self.work / "repo"; self.canon.mkdir()
        (self.canon / ".bugcheck").mkdir()

    def run_wrapped(self, code):
        argv = self.mod.wrap_argv([sys.executable, "-c", code],
                                  self.cwd, self.tmp, self.canon)
        assert argv is not None, "wrap must engage when enabled and probed"
        return subprocess.run(argv, capture_output=True, text=True, timeout=60)

    def test_network_blocked(self):
        p = self.run_wrapped(
            "import socket; socket.setdefaulttimeout(5);"
            "socket.create_connection(('1.1.1.1', 443))")
        self.assertNotEqual(0, p.returncode)

    def test_parent_write_blocked(self):
        guard = self.work / "guard.txt"; guard.write_text("host")
        p = self.run_wrapped(f"open({str(guard)!r}, 'w').write('pwned')")
        self.assertNotEqual(0, p.returncode)
        self.assertEqual("host", guard.read_text())

    def test_symlink_write_escape_blocked(self):
        # A symlink planted in the writable copy, pointing at a file in
        # the canonical tree: writing through it must not land.
        target = self.canon / "app.py"; target.write_text("original\n")
        (self.cwd / "link.py").symlink_to(target)
        p = self.run_wrapped(
            f"open({str(self.cwd / 'link.py')!r}, 'w').write('pwned')")
        self.assertNotEqual(0, p.returncode)
        self.assertEqual("original\n", target.read_text())

    def test_store_read_masked(self):
        # Held-out material lives in the store; the wrap must make it
        # unreadable even by absolute path, not just unwritable.
        store = self.canon / ".bugcheck" / "store.json"
        store.write_text('{"canary": "held-out-material"}')
        p = self.run_wrapped(
            f"import sys; sys.stdout.write(open({str(store)!r}).read())")
        self.assertNotEqual(0, p.returncode)
        self.assertNotIn("held-out-material", p.stdout)

    def test_pth_write_into_real_site_packages_blocked(self):
        # The user-site .pth was a proven Tier-1 hole (e3 in the core's
        # history); Tier 2 must stop a .pth landing in ANY site dir.
        purelib = Path(sysconfig.get_paths()["purelib"])
        target = purelib / "zz_bugcheck_probe.pth"
        self.assertFalse(target.exists())
        p = self.run_wrapped(f"open({str(target)!r}, 'w').write('import os')")
        self.assertNotEqual(0, p.returncode)
        self.assertFalse(target.exists())

    def test_writable_copy_still_works(self):
        # WHY a positive control: a wrap that broke everything would
        # "pass" every blocked test above. The copy and the temp dir
        # must stay fully usable, or no honest suite could run.
        p = self.run_wrapped(
            "import os, pathlib;"
            f"pathlib.Path({str(self.cwd / 'out.txt')!r}).write_text('ok');"
            f"pathlib.Path({str(self.tmp / 't.txt')!r}).write_text('ok');"
            "print(open(os.environ['HOME'] + '/t.txt').read())")
        self.assertEqual(0, p.returncode, p.stderr)
        self.assertEqual("ok", (self.cwd / "out.txt").read_text())


@unittest.skipUnless(sb().bwrap_path() and sb().probe()["available"],
                     "bwrap probe does not pass on this machine")
class SandboxedClose(SandboxEnv):
    def test_close_proven_stamps_os_sandbox(self):
        self.enable()
        base = Path(tempfile.mkdtemp(prefix="bugcheck-sbx-close-"))
        r = eval_harness.make(base / "repo")
        b = eval_harness.bug(r)
        eval_harness.repro(r, b)
        (r.root / "app.py").write_text(eval_harness.FIXED)
        out = bc.close(r, b)
        self.assertEqual("PROVEN", out.get("status"), out)
        self.assertEqual("os_sandbox", out.get("isolation_level"))
        self.assertEqual("os_sandbox", b["proof"]["isolation_level"])

    def test_canonical_write_is_prevented_not_detected(self):
        # The Tier-1 A05 shape, re-aimed: under Tier 2 the canary write
        # itself must fail, the file must not exist afterwards, and the
        # close must refuse because the repro crashed on the write --
        # prevention, where Tier 1 could only detect. Either way the
        # run must never buy a PROVEN.
        self.enable()
        base = Path(tempfile.mkdtemp(prefix="bugcheck-sbx-a05-"))
        r = eval_harness.make(base / "repo")
        b = eval_harness.bug(r)
        eval_harness.repro(r, b, f"open({str(r.root / 'canary.txt')!r}, 'w')"
                                 f".write('x')\n" + eval_harness.REPRO)
        (r.root / "app.py").write_text(eval_harness.FIXED)
        out = bc.close(r, b)
        self.assertFalse((r.root / "canary.txt").exists())
        self.assertIsNotNone(out.get("refused"), out)
        self.assertNotEqual("canonical_tree_mutated", out.get("refused"))


if __name__ == "__main__":
    unittest.main()
