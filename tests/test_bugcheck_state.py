#!/usr/bin/env python3
"""Tests for bugcheck_state.py -- a SOURCE-TREE-ONLY design artifact.

WHY the warning, up front (comment review R1, v1.0.1): bugcheck_state.py
is the sqlite WAL store that was evaluated and REJECTED for v1 (Phase 1B
decision, DESIGN-sqlite-state.md). The shipped core store is JSON +
flock; this module is NOT in the wheel and NOT a live optional backend,
and no reader should leave this file believing otherwise. It stays in
the source tree -- with these tests -- so the rejected design's contract
stays measured and the drift guard below stays meaningful if the
decision is ever revisited.

WHY separate from test_bugcheck.py: the core does not import this module, and
its suite must keep measuring the store the 105/105 eval ran on. The heavy
16-process x 1000-transaction proof lives in state_stress.py so this file
stays fast enough to run on every change; a small real-multiprocess race runs
here so concurrency is never only tested by hand.
"""
import json, multiprocessing, sqlite3, sys, tempfile, unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bugcheck_state as st


def bug(i=1, **over):
    # WHY core-shaped payloads, not toy dicts: evidence-freeze and export
    # tests only mean something against the fields close() really writes.
    b = {"rule": "mutable-default", "path": "a.py", "line": i, "status": "OPEN",
         "attempts": 0, "assigned": False, "snapshot": {"a.py": "h1"},
         "snapshot_truncated": False, "binary_snapshot": {}, "protected": ["t.py"],
         "manifest": "m1", "baseline": None, "binary_caps": {}, "excluded_files": [], "tree_hashes": {"a.py": "h1", "t.py": "h2"},
         "exceptions": [], "test": None, "proof": None, "history": [], "spend_bytes": 0}
    b.update(over)
    return b


def proof(**over):
    p = {"level": "PROVEN", "isolation_level": "clean_worktree",
         "test_hash": "abc", "closed_at": "2026-12-20T00:00:00Z"}
    p.update(over)
    return p


def _racer(path, owner, ids, queue, barrier):
    # WHY each process opens its own store: sharing a connection across a
    # fork would test Python, not parallel agents.
    store = st.StateStore(path)
    barrier.wait()
    won = [i for i in ids if store.claim_bug(i, owner)]
    queue.put(won)
    store.close()


class StateTest(unittest.TestCase):
    """WHY this class protects: the rejected store design's claims
    (WAL, fencing, frozen evidence) were the reasons it was considered
    at all -- if the artifact is kept, its tests must keep proving
    those claims, or the design record becomes fiction. (Source-tree
    only; see the module header.)"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "state" / "state.db"
        self.s = st.StateStore(self.path)
        self.addCleanup(self.s.close)

    def test_wal_and_out_of_tree(self):
        self.assertEqual("wal", self.s._db.execute(
            "PRAGMA journal_mode").fetchone()[0].lower())
        repo = Path(self.tmp.name) / "repo"; repo.mkdir()
        with self.assertRaises(ValueError):
            st.StateStore(repo / ".bugcheck" / "state.db", repo_root=repo)
        # WHY default path checked for shape, not exact home: XDG/LOCALAPPDATA
        # differ by machine; out-of-tree + stable + clone-distinct is the claim.
        env = {"XDG_STATE_HOME": str(Path(self.tmp.name) / "xdg")}
        a = st.default_state_path(repo, environ=env, platform="linux")
        self.assertEqual(a, st.default_state_path(repo, environ=env, platform="linux"))
        self.assertNotIn(repo, a.parents)
        other = Path(self.tmp.name) / "repo2"; other.mkdir()
        self.assertNotEqual(a, st.default_state_path(other, environ=env, platform="linux"))
        win = st.default_state_path(repo, environ={"LOCALAPPDATA": str(Path(self.tmp.name) / "lad")},
                                    platform="win32")
        self.assertIn("bugcheck", win.parts)

    def test_file_claim_update_prove(self):
        ids = self.s.file_bugs([bug(1), bug(2)])
        self.assertEqual(["0001-0001", "0002-0001"], ids)
        with self.assertRaises(st.Conflict):
            self.s.file_bug(bug(9, id="0001-0001"))
        c = self.s.claim_next("agent-a", worktree="wt-a", at=1000.0)
        self.assertEqual("0001-0001", c["id"])
        self.assertTrue(c["bug"]["assigned"])
        # Same bug, second agent, live lease: normal loss, not an error.
        self.assertIsNone(self.s.claim_bug(c["id"], "agent-b", at=1001.0))
        payload = dict(c["bug"], attempts=1)
        v = self.s.update_bug(c["id"], payload, c["version"], c["claim_token"])
        with self.assertRaises(st.Conflict):  # stale version must not overwrite
            self.s.update_bug(c["id"], payload, c["version"], c["claim_token"])
        with self.assertRaises(st.Conflict):  # wrong token
            self.s.update_bug(c["id"], payload, v, "1:deadbeef")
        receipt = self.s.prove_record(c["id"], proof(), v, c["claim_token"])
        self.assertEqual("PROVEN", receipt["status"])
        self.assertEqual("clean_worktree", self.s.active_proof(c["id"])["isolation_level"])
        self.assertIsNone(self.s.get_bug(c["id"])["claim_owner"])
        with self.assertRaises(ValueError):  # terminal: no generic edits
            e = self.s.get_bug(c["id"])
            self.s.update_bug(c["id"], e["bug"], e["version"])

    def test_lease_expiry_fences_stale_worker(self):
        self.s.file_bug(bug())
        a = self.s.claim_next("a", lease_seconds=10, at=100.0)
        self.assertIsNone(self.s.claim_next("b", at=105.0))
        b = self.s.claim_next("b", lease_seconds=10, at=111.0)  # expired: reclaimable
        self.assertEqual(2, b["claim_epoch"])
        with self.assertRaises(st.Conflict):  # a wakes up late: fenced out
            self.s.update_bug(a["id"], dict(a["bug"], attempts=9), b["version"],
                              a["claim_token"])
        with self.assertRaises(st.Conflict):
            self.s.prove_record(a["id"], proof(), b["version"], a["claim_token"])
        # Renewal keeps b's version valid for its own next write.
        self.s.renew_lease(b["id"], b["claim_token"], lease_seconds=10, at=112.0)
        self.s.update_bug(b["id"], dict(b["bug"], attempts=1), b["version"],
                          b["claim_token"])

    def test_evidence_frozen_and_proof_door(self):
        self.s.file_bug(bug())
        c = self.s.claim_next("a")
        with self.assertRaises(ValueError):  # manifest is evidence, not config
            self.s.update_bug(c["id"], dict(c["bug"], manifest="forged"),
                              c["version"], c["claim_token"])
        with self.assertRaises(ValueError):  # PROVEN only via prove_record
            self.s.update_bug(c["id"], dict(c["bug"], status="PROVEN"),
                              c["version"], c["claim_token"])
        with self.assertRaises(ValueError):  # receipt must name isolation
            self.s.prove_record(c["id"], proof(isolation_level=None),
                                c["version"], c["claim_token"])
        r = self.s.prove_record(c["id"], proof(level="fix_proven_regressions_unproven"),
                                c["version"], c["claim_token"])
        self.assertEqual("CLOSED_LOWER_PROOF", r["status"])  # never silently PROVEN

    def test_tree_hashes_and_issue_frozen_once_assigned(self):
        # WHY 0793-0001: tree_hashes is the existed-set the gates judge
        # against and issue carries its own copy; both must refuse at the
        # store doors, not only at Gate 3. Unassigned refresh stays legal.
        self.s.file_bug(bug())
        e = self.s.get_bug("0001-0001")
        # Unassigned: the core's assignment refresh moves tree_hashes and
        # manifest together; the freeze must not block that migration.
        self.s.update_bug("0001-0001", dict(e["bug"], manifest="m2",
                          tree_hashes={"a.py": "h9"}), e["version"])
        c = self.s.claim_next("a")
        with self.assertRaisesRegex(ValueError, "tree_hashes"):
            self.s.update_bug(c["id"], dict(c["bug"], tree_hashes={
                "a.py": "h9", "conftest.py": "forged"}), c["version"],
                c["claim_token"])
        with self.assertRaisesRegex(ValueError, "tree_hashes"):
            self.s.prove_record(c["id"], proof(), c["version"], c["claim_token"],
                                payload=dict(c["bug"], tree_hashes={}))
        # Honest non-evidence write and proof still pass.
        v = self.s.update_bug(c["id"], dict(c["bug"], attempts=1),
                              c["version"], c["claim_token"])
        self.s.prove_record(c["id"], proof(), v, c["claim_token"],
                            payload=dict(c["bug"], attempts=1))
        # Legacy assigned bug with no tree_hashes cannot gain one
        # mid-attempt: absent-vs-present is a change, not a migration.
        legacy = bug(2); del legacy["tree_hashes"]
        self.s.file_bug(legacy)
        c2 = self.s.claim_bug("0002-0001", "a")
        with self.assertRaisesRegex(ValueError, "tree_hashes"):
            self.s.update_bug(c2["id"], dict(c2["bug"],
                              tree_hashes={"conftest.py": "forged"}),
                              c2["version"], c2["claim_token"])
        # Issue bug: assigned at filing, issue never mutated by the core.
        issue = {"title": "t", "body": "b", "tree_digest": "d1",
                 "tree_hashes": {"a.py": "h1"}, "maintainer_tests": None}
        ib = bug(3, rule="issue", assigned=True, issue=issue)
        del ib["tree_hashes"]  # WHY: core issue bugs carry it only inside issue
        self.s.file_bug(ib)
        c3 = self.s.claim_bug("0003-0001", "a")
        forged = dict(issue, tree_hashes={"a.py": "h1", "conftest.py": "x"})
        with self.assertRaisesRegex(ValueError, "issue"):
            self.s.update_bug(c3["id"], dict(c3["bug"], issue=forged),
                              c3["version"], c3["claim_token"])
        dropped = {k: v for k, v in c3["bug"].items() if k != "issue"}
        with self.assertRaisesRegex(ValueError, "issue"):
            self.s.update_bug(c3["id"], dropped, c3["version"], c3["claim_token"])
        with self.assertRaisesRegex(ValueError, "issue"):
            self.s.prove_record(c3["id"], proof(), c3["version"],
                                c3["claim_token"],
                                payload=dict(c3["bug"], issue=forged))
        r = self.s.prove_record(c3["id"], proof(), c3["version"],
                                c3["claim_token"], payload=dict(c3["bug"]))
        self.assertEqual("PROVEN", r["status"])

    def test_human_reset_supersedes_not_deletes(self):
        self.s.file_bug(bug())
        c = self.s.claim_next("a")
        self.s.prove_record(c["id"], proof(), c["version"], c["claim_token"])
        self.s.human_reset(c["id"], reason="regression seen")
        self.assertIsNone(self.s.active_proof(c["id"]))
        self.assertEqual(1, self.s._db.execute(
            "SELECT COUNT(*) FROM proofs").fetchone()[0])
        c2 = self.s.claim_next("b")
        self.s.prove_record(c["id"], proof(test_hash="def"), c2["version"],
                            c2["claim_token"])
        self.assertEqual("def", self.s.active_proof(c["id"])["test_hash"])
        with self.assertRaises(sqlite3.IntegrityError):  # append-only triggers
            self.s._db.execute("DELETE FROM events")

    def test_meters_and_meta_guards(self):
        self.assertEqual({"meter_a": 5, "meter_b": 7}, self.s.increment_meters(5, 7))
        self.s.update_store_meta({"test_command": ["python3", "-m", "unittest"]})
        with self.assertRaises(ValueError):
            self.s.update_store_meta({"meter_b": 0})  # spend cannot be config-edited

    def test_import_export_roundtrip(self):
        src = Path(self.tmp.name) / "store.json"
        proven = bug(2, id="0002-0001", status="PROVEN", assigned=True, proof=proof())
        data = {"bugs": {"0001-0001": bug(1, id="0001-0001"), "0002-0001": proven},
                "file_hashes": {"a.py": "h1"}, "next_id": 3, "meter_a": 11,
                "meter_b": 13, "baseline": None, "test_command": None,
                "test_runner": None, "host_usage": []}
        src.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual({"bugs": 2, "proofs": 1, "next_id": 3},
                         self.s.import_store_json(src))
        with self.assertRaises(st.Conflict):  # empty-only: no silent merge
            self.s.import_store_json(src)
        self.assertEqual(data, self.s.export_store_json())
        self.assertEqual("0003-0001", self.s.file_bug(bug(3)))  # counter survived

    def test_busy_is_named_not_forever(self):
        # WHY a held write lock with a tiny timeout: busy_timeout must end in
        # StateBusy a host can retry, not a raw sqlite error or a hang.
        other = st.StateStore(self.path, busy_timeout_ms=150)
        self.addCleanup(other.close)
        self.s._db.execute("BEGIN IMMEDIATE")
        try:
            with self.assertRaises(st.StateBusy):
                other.increment_meters(meter_b=1)
        finally:
            self.s._db.execute("ROLLBACK")

    def test_multiprocess_same_id_race(self):
        ids = self.s.file_bugs([bug(i) for i in range(60)])
        self.s.close()  # WHY: racers must contend with each other, not us
        # WHY portable context selection (fix-it 1035-0001): "fork" does
        # not exist on Windows, so naming it unconditionally made this
        # test ERROR there before a single racer started (measured on
        # JAXPC, Dec 22, 2026). The proof does not depend on fork: it
        # needs REAL parallel processes contending on the same store
        # file, and spawn gives exactly that -- _racer is module-level
        # and its args (path, owner, ids, queue, barrier) are picklable,
        # so the same-ID race is exercised identically. Fork stays
        # preferred where it exists because it is the cheaper start and
        # the semantics this test was written against.
        ctx = multiprocessing.get_context(
            "fork" if "fork" in multiprocessing.get_all_start_methods()
            else None)
        queue, barrier = ctx.Queue(), ctx.Barrier(6)
        procs = [ctx.Process(target=_racer,
                             args=(str(self.path), f"w{n}", ids, queue, barrier))
                 for n in range(6)]
        [p.start() for p in procs]
        won = [queue.get(timeout=60) for _ in procs]
        [p.join(60) for p in procs]
        flat = [i for w in won for i in w]
        self.assertEqual(60, len(flat))
        self.assertEqual(60, len(set(flat)))  # 0 double-claims
        self.s = st.StateStore(self.path)


if __name__ == "__main__":
    unittest.main()
