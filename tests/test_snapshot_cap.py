#!/usr/bin/env python3
"""0823-0001: the snapshot cap must never amputate a real repo quietly.

WHY these units beside the eval closes: the eval proves the seeded django
shape end to end (docs cut, product kept, PROVEN; product over cap refused
at filing; human cap; LLM cannot set it). What a close cannot show cheaply
is the classifier's edges (requirements.txt is runtime, license.py is
product), deterministic order, a store edited past the ceiling, the CLI
doors, an assignment refresh that outgrew the cap, and legacy evidence
filed under the old sorted fill refusing by name without burning attempts.
"""
import collections, contextlib, io, json, sys, tempfile, unittest
from unittest import mock
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
import bugprova as bc

APP = "def add(item, items=[]):\n    items.append(item)\n    return items\n"
TESTS = ("import unittest, app\nclass T(unittest.TestCase):\n"
         "    def test_ok(self): self.assertEqual(app.add('a'), ['a'])\n")
CMD = [sys.executable, "-m", "unittest", "discover", "-v"]


def repo(test, extra=None, app=APP, tests=TESTS):
    root = Path(test.enterContext(tempfile.TemporaryDirectory()))
    (root / "app.py").write_text(app)
    if tests:
        (root / "test_app.py").write_text(tests)
    for k, v in (extra or {}).items():
        p = root / k; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(v)
    return bc.Repo(root)


class Tiers(unittest.TestCase):
    def test_classifier_edges(self):
        # WHY each pair: the cuttable tier is documentation only, and every
        # near-miss a real repo contains must land essential.
        doc = ["docs/conf.py", "docs/guide.txt", "Docs/x.rst", "examples/a.py",
               "benchmarks/b.py", "example/c.py", "a.md", "README.txt",
               "LICENSE", "CHANGELOG", "pkg/notes.rst"]
        essential = {"tests/golden.txt": 1, "test_app.py": 1, "pkg/tests.py": 1,
                     "app.py": 2, "pkg/examples.py": 2, "license.py": 2,
                     "mydocs/a.py": 2, "src/engine.js": 2,
                     "requirements.txt": 3, "pkg/data.txt": 3,
                     "templates/page.html": 3, "pkg/locale/fr.po": 3,
                     "pyproject.toml": 3, "data/table.json": 3, "Makefile": 3}
        self.assertEqual([4] * len(doc), [bc.snapshot_tier(x) for x in doc])
        self.assertEqual(essential, {k: bc.snapshot_tier(k) for k in essential})

    def test_order_is_priority_then_tier_then_path(self):
        tree = {k: "x" for k in ("a.md", "zzz.py", "app.py", "test_app.py",
                                 "data.json", "docs/tests/test_d.py")}
        # A protected docs/tests file is tier 0 by the caller's list, and
        # the rest can never spend documentation bytes before product.
        self.assertEqual(
            ["app.py", "docs/tests/test_d.py", "test_app.py", "zzz.py",
             "data.json", "a.md"],
            bc.snapshot_order(tree, priority=["app.py", "docs/tests/test_d.py"]))
        self.assertEqual(bc.snapshot_order(tree), bc.snapshot_order(dict(
            reversed(list(tree.items())))))  # insertion order is not evidence

    def test_small_doc_fits_after_big_doc_skipped(self):
        r = repo(self)
        tree = bc.Tree({"app.py": "x" * 50, "a_big.md": "a" * 500,
                        "z_small.md": "b" * 40})
        snap, truncated = r.snapshot(tree, cap=100)
        self.assertTrue(truncated)
        self.assertEqual({"app.py", "z_small.md"}, set(snap))
        self.assertEqual(["a_big.md"],
                         bc.snapshot_truncation(tree, snap, 100)["cut_files"])


class Cap(unittest.TestCase):
    def test_defaults_and_validation(self):
        # WHY None pinned (Samuel Dec 20, 2026): a future "helpful" default
        # number would silently reintroduce the cliff this fix removed.
        self.assertIsNone(bc.SNAPSHOT_CAP)
        self.assertIsNone(bc.SNAPSHOT_CAP_CEILING)
        self.assertIsNone(bc.normalize_snapshot_cap())
        for bad in (0, -1, True, "128"):
            with self.assertRaises(ValueError):
                bc.normalize_snapshot_cap(bad)
        self.assertEqual(600 * 1024 * 1024,
                         bc.normalize_snapshot_cap(600 * 1024 * 1024))

    def test_store_edited_to_nonsense_fails_loudly(self):
        r = repo(self); r.db["snapshot_cap_bytes"] = -5
        with self.assertRaises(ValueError):
            r.snapshot_cap()

    def test_default_snapshot_is_complete_docs_included(self):
        r = repo(self)
        tree = bc.Tree({"app.py": "x" * 5000, "docs/big.txt": "d" * 5000,
                        "a.md": "a" * 5000})
        snap, truncated = r.snapshot(tree)
        self.assertEqual((set(tree), False), (set(snap), truncated))
        self.assertEqual([], bc.snapshot_truncation(tree, snap, None)["cut_files"])

    def test_human_can_clear_explicit_cap(self):
        r = repo(self); bc.human_set_snapshot_cap(r, 500)
        self.assertEqual(500, r.snapshot_cap())
        self.assertIsNone(bc.human_set_snapshot_cap(r, None)["snapshot_cap_bytes"])
        self.assertIsNone(bc.Repo(r.root).snapshot_cap())

    def test_cli_human_door_only(self):
        r = repo(self)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(0, bc.main(["--repo", str(r.root),
                                         "human-set-snapshot-cap",
                                         "--bytes", "123456"]))
        self.assertEqual(123456, json.loads(out.getvalue())["snapshot_cap_bytes"])
        self.assertEqual(123456, bc.Repo(r.root).snapshot_cap())
        # scan is an LLM tool: it has no cap flag to smuggle, and argparse
        # refusing the flag is the proof, not a comment claiming it.
        with contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit):
            bc.main(["--repo", str(r.root), "scan",
                     "--snapshot-cap-bytes", "1"])
        self.assertNotIn("human-set-snapshot-cap", bc.TOOLS)

    def test_cli_scan_refusal_is_named(self):
        r = repo(self, extra={"big.py": "#" + "p" * 5000 + "\n"})
        bc.human_set_snapshot_cap(r, 500)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(2, bc.main(["--repo", str(r.root), "scan"]))
        got = json.loads(out.getvalue())
        self.assertEqual("snapshot_truncated_product", got["error"])
        self.assertIn("big.py", got["would_cut_sample"])
        self.assertEqual({}, bc.Repo(r.root).db["bugs"])


class Filing(unittest.TestCase):
    def test_issue_product_over_cap_refused_before_baseline(self):
        # WHY no baseline: the suite would write a marker if it ran, and a
        # refusal that pays for a suite first is the django cost all over.
        r = repo(self, extra={"big.py": "#" + "p" * 5000 + "\n"})
        bc.human_set_snapshot_cap(r, 500)
        marker = r.root / "suite-ran.txt"
        with self.assertRaises(bc.SnapshotTruncatedProduct):
            bc.file_issue(r, "cold issue", test_command=[
                sys.executable, "-c",
                f"open({str(marker)!r}, 'w').write('ran')"])
        self.assertFalse(marker.exists())
        self.assertEqual({}, bc.Repo(r.root).db["bugs"])

    def test_issue_docs_cut_named_in_result_and_record(self):
        r = repo(self, extra={"docs/guide.txt": "d" * 4000})
        bc.human_set_snapshot_cap(r, 1000)
        out = bc.file_issue(r, "cold issue")
        self.assertEqual({"cap_bytes": 1000, "cut_count": 1, "cut_bytes": 4000,
                          "cut_kind": "documentation_only"},
                         out["snapshot_truncation"])
        bug = r.db["bugs"][out["id"]]
        self.assertEqual(["docs/guide.txt"],
                         bug["snapshot_truncation"]["cut_files"])

    def test_assignment_refresh_outgrowing_cap_escalates_by_name(self):
        r = repo(self); bc.human_set_snapshot_cap(r, 2000); bc.scan(r, CMD)
        bug = next(iter(r.db["bugs"].values()))
        self.assertFalse(bug["assigned"])
        # The tree grows past the cap while the bug sits, and a relevant
        # file moves so assignment really owes a refresh.
        (r.root / "big.py").write_text("#" + "p" * 5000 + "\n")
        (r.root / "test_app.py").write_text(TESTS + "# moved\n")
        out = bc.next_bug(r)
        self.assertIsNone(out["id"])  # never a packet that cannot import
        self.assertEqual("ESCALATED", bug["status"])
        self.assertFalse(bug["assigned"])  # reset after a cap raise retries
        event = bug["history"][-1]
        self.assertEqual("snapshot_truncated_product", event["event"])
        self.assertIn("big.py", event["detail"]["would_cut_sample"])
        # No half-refresh: the old manifest still binds the old evidence.
        # (1080-0001: recomputed via _stored_manifest, the one canonical
        # form -- the record now also carries a classifier stamp, which
        # the failed refresh must not have moved either.)
        self.assertEqual(bug["manifest"], bc._stored_manifest(bug))

    def test_legacy_product_truncation_refuses_uncounted_at_close(self):
        # Evidence as the old 20 MiB sorted fill left it: tree_hashes know
        # the product existed, the snapshot does not carry it.
        r = repo(self, extra={"zzz_product.py": "VALUE = 1\n",
                              "docs/guide.txt": "d" * 100})
        bc.scan(r, CMD); bug = next(iter(r.db["bugs"].values()))
        del bug["snapshot"]["zzz_product.py"], bug["snapshot"]["docs/guide.txt"]
        bug.pop("snapshot_truncation"); bug["snapshot_truncated"] = True
        out = bc.close(r, bug)
        self.assertEqual(("snapshot_truncated_product", False, 0,
                          ["zzz_product.py"]),
                         (out["refused"], out["attempt_counted"],
                          bug["attempts"], out["missing_essential_sample"]))


class OperatorConfig(unittest.TestCase):
    def test_human_config_cap_and_named_scan_refusal(self):
        sys.path.insert(0, str(Path(__file__).parent.parent / "operator-port"))
        import bugprova_operator as bo
        r = repo(self, extra={"big.py": "#" + "p" * 5000 + "\n"})
        tools = bo.BugprovaTools(repos={"demo": {
            "path": str(r.root), "test_command": CMD,
            "snapshot_cap_bytes": 500}})
        out = tools.dispatch("bugprova_scan", {"repo": "demo",
                                               "snapshot_cap_bytes": 10**9})
        # The smuggled caller argument neither raises nor lowers anything:
        # the human config's 500 governs, and the seat gets a named verdict.
        self.assertEqual("snapshot_truncated_product", out["result"]["refused"])
        self.assertEqual(500, out["result"]["cap_bytes"])
        self.assertNotIn("would_cut_sample", out["result"])
        self.assertEqual(500, bc.Repo(r.root).snapshot_cap())
        with self.assertRaises(ValueError):
            bo.BugprovaTools(repos={"demo": {
                "path": str(r.root), "snapshot_cap_bytes": -1}})


Usage = collections.namedtuple("Usage", "total used free")

def _free(n):
    # WHY mock free space, never fill a real disk to test a disk guard: the
    # guard's arithmetic is the unit; the synthetic large-repo proof covers
    # the real filesystem on the fits side.
    return mock.patch.object(bc.shutil, "disk_usage",
                             return_value=Usage(n, 0, n))

class DiskGuard(unittest.TestCase):
    def test_snapshot_refuses_before_any_write_with_numbers(self):
        r = repo(self)
        tree = bc.Tree({"app.py": "x" * 10000, "docs/a.txt": "d" * 10000})
        with _free(bc.DISK_RESERVE_BYTES), \
                self.assertRaises(bc.SnapshotDiskSpace) as cm:
            r.snapshot(tree)
        d = cm.exception.detail
        self.assertEqual("snapshot_disk_space", cm.exception.code)
        self.assertEqual((20000, bc.DISK_RESERVE_BYTES),
                         (d["payload_bytes"], d["free_bytes"]))
        self.assertEqual(d["needed_bytes"] - d["free_bytes"], d["shortfall_bytes"])
        self.assertIn("Nothing was written", str(cm.exception))
        objects = r.store / "objects"
        self.assertEqual([], list(objects.iterdir()) if objects.exists() else [])

    def test_already_stored_objects_are_not_charged_again(self):
        r = repo(self); tree = bc.Tree({"app.py": "x" * 10000})
        r.snapshot(tree)
        # Only the reserve is owed now: evidence already on disk is not a
        # new write, so a nearly-full disk can still re-snapshot it.
        with _free(bc.DISK_RESERVE_BYTES):
            snap, truncated = r.snapshot(tree)
        self.assertEqual(({"app.py"}, False), (set(snap), truncated))

    def test_materialize_refuses_before_temp_dir(self):
        before = set(Path(tempfile.gettempdir()).glob("bugprova-*"))
        with _free(1024), self.assertRaises(bc.SnapshotDiskSpace) as cm:
            bc.materialize(bc.Tree({"app.py": "x" * 5000}))
        self.assertEqual("isolated run copy", cm.exception.detail["what"])
        self.assertEqual(before, set(Path(tempfile.gettempdir()).glob("bugprova-*")))

    def test_scan_disk_refusal_named_nothing_filed(self):
        r = repo(self, extra={"big.py": "#" + "p" * 5000 + "\n"})
        with _free(1024), self.assertRaises(bc.SnapshotDiskSpace):
            bc.scan(r, CMD)
        self.assertEqual({}, bc.Repo(r.root).db["bugs"])

    def test_close_disk_refusal_uncounted(self):
        r = repo(self); bc.scan(r, CMD)
        bug = next(iter(r.db["bugs"].values()))
        # WHY a real recorded repro: without one gate 1 refuses no_test
        # before any isolated copy, and the disk guard would go untested.
        repro = Path(self.enterContext(tempfile.TemporaryDirectory())) / "repro.py"
        repro.write_text("import app\nassert app.add('a') == ['a']\n"
                         "assert app.add('b') == ['b']\n")
        bc.record_test(r, bug, repro)
        with _free(1024):
            out = bc.close(r, bug)
        self.assertEqual(("snapshot_disk_space", False, 0, "OPEN"),
                         (out["refused"], out["attempt_counted"],
                          bug["attempts"], bug["status"]))
        self.assertGreater(out["needed_bytes"], out["free_bytes"])

class MemoryBudget(unittest.TestCase):
    """0965-0001: the disk guard prices writes; RAM was unpriced, so a
    multi-GB tree OOM-killed tree()/snapshot_preflight() before or
    independent of any disk refusal. The bound is now enforced by name
    at load (stat-priced, before any body is read) and again exactly
    in preflight, defaulting to the machine's available memory."""

    def _big_repo(self):
        # 6 x 1 MiB text files: each under the 8 MiB per-file cap, so
        # only the TOTAL memory bound can refuse this tree.
        return repo(self, extra={f"mod{i}.py": "#" + "y" * 1_000_000 + "\n"
                                 for i in range(6)})

    def test_load_refused_by_name_before_reading(self):
        r = self._big_repo()
        r.db["snapshot_memory_budget_bytes"] = 2 * 1024 * 1024
        with self.assertRaises(bc.SnapshotMemoryBudget) as cm:
            r.tree()
        d = cm.exception.detail
        self.assertEqual("snapshot_memory_budget", cm.exception.code)
        self.assertEqual("tree load", d["what"])
        self.assertGreater(d["footprint_bytes"], d["budget_bytes"])
        self.assertEqual(d["footprint_bytes"] - d["budget_bytes"],
                         d["over_by_bytes"])
        # RuntimeError, NOT ValueError: gate code must not read a
        # memory refusal as maintainer tampering (0823's disk lesson).
        self.assertNotIsInstance(cm.exception, ValueError)

    def test_preflight_refuses_tree_from_another_door(self):
        r = self._big_repo()
        tree = r.tree()  # default budget: loads fine
        r.db["snapshot_memory_budget_bytes"] = 2 * 1024 * 1024
        with self.assertRaises(bc.SnapshotMemoryBudget) as cm:
            r.snapshot_preflight(tree)
        self.assertEqual("snapshot preflight", cm.exception.detail["what"])

    def test_default_budget_is_machine_derived_and_serves(self):
        r = self._big_repo()
        budget = r.snapshot_memory_budget()
        self.assertEqual(bc.available_memory_bytes(), budget)
        tree = r.tree()
        snap, truncated = r.snapshot(tree)
        # 6 big modules + the repo() helper's app.py and test_app.py.
        self.assertEqual(8, len(snap)); self.assertFalse(truncated)

    def test_normalizer_and_human_setter(self):
        for bad in (0, -1, True, "128"):
            with self.assertRaises(ValueError):
                bc.normalize_snapshot_memory_budget(bad)
        self.assertIsNone(bc.normalize_snapshot_memory_budget())
        r = repo(self)
        self.assertEqual(123456, bc.human_set_snapshot_memory_budget(
            r, 123456)["snapshot_memory_budget_bytes"])
        self.assertEqual(123456, r.snapshot_memory_budget())
        bc.human_set_snapshot_memory_budget(r, None)
        self.assertNotIn("snapshot_memory_budget_bytes", r.db)

    def test_per_file_cap_unchanged(self):
        r = repo(self, extra={"big.py": "#" + "z" * (9 * 1024 * 1024)})
        tree = r.tree()
        self.assertNotIn("big.py", tree)
        self.assertEqual("oversized_text", tree.excluded_files[0]["reason"])


if __name__ == "__main__":
    unittest.main()
