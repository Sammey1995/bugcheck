#!/usr/bin/env python3
"""Drift guard between the core and the sqlite state module.

SOURCE-TREE-ONLY (comment review R1, v1.0.1): bugcheck_state.py is the
REJECTED v1 store design, kept as a design artifact -- it is not
shipped in the wheel and is not a live backend. This guard exists for
the source tree, where both modules live; it makes no claim about any
installed tree.

WHY this test exists (DESIGN-sqlite-state step 1, run in Phase 1B):
bugcheck_state.py deliberately does not import bugcheck.py, so its
copies of the status sets and proof contract are a second source of
truth -- and a second source of truth drifts. It is not hypothetical:
the core's issue build added ISSUE_PROVEN / ISSUE_CLOSED_LOWER_PROOF
and the state module never learned them, so prove_record flattened
every issue proof into the detector labels and import would have
rejected issue-closed bugs. That drift was found by reading, in
Phase 1B, not by a test. This file is the test that should have
caught it: if either side changes a status, a proof status, or the
proof-receipt fields without the other, this suite fails by name.

The guard checks the CONTRACT, not the storage decision: it passes
whether the core ever flips to sqlite or not, because hosts (faces,
ingest, the local driver) read these same words off JSON stores
today and a silent rename would break them just as thoroughly.
"""
import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
import bugcheck as bc
import bugcheck_state as st
import eval_harness


class DriftGuard(unittest.TestCase):
    def test_status_sets_agree(self):
        self.assertEqual(set(bc.STATUSES), set(st.STATUSES),
                         "core and state module disagree on bug statuses; "
                         "update bugcheck.STATUSES and bugcheck_state.STATUSES together")

    def test_proof_status_sets_agree(self):
        self.assertEqual(set(bc.PROOF_STATUSES), set(st.PROOF_STATUSES),
                         "core and state module disagree on proof statuses")

    def test_core_proof_carries_every_required_field(self):
        # WHY a real close, not a dict literal: PROOF_REQUIRED is what
        # prove_record demands of a receipt; the only honest check that
        # close() emits those fields is to close a bug and look. (The
        # maintainer-only issue path emits test_hash=None -- the key is
        # present; prove_record's truthiness check refusing that shape
        # is a named integration gap in DESIGN-sqlite-state, Phase 1B.)
        base = Path(tempfile.mkdtemp(prefix="bugcheck-drift-"))
        r = eval_harness.make(base / "repo")
        b = eval_harness.bug(r)
        eval_harness.repro(r, b)
        (r.root / "app.py").write_text(eval_harness.FIXED)
        out = bc.close(r, b)
        self.assertEqual("PROVEN", out.get("status"), out)
        for f in st.PROOF_REQUIRED:
            self.assertIn(f, b["proof"], f"core proof lacks {f!r}, "
                          "which bugcheck_state.prove_record requires")

    def test_state_module_can_record_an_issue_proof(self):
        # The regression this guard was written for: an issue-level
        # proof must land as ISSUE_PROVEN in the state module, never
        # flattened into the detector label PROVEN.
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        s = st.StateStore(Path(tmp.name) / "state" / "state.db")
        self.addCleanup(s.close)
        payload = {"rule": "issue", "path": "a.py", "line": 1, "status": "OPEN",
                   "attempts": 0, "assigned": False, "snapshot": {"a.py": "h1"},
                   "snapshot_truncated": False, "binary_snapshot": {},
                   "protected": ["t.py"], "manifest": "m1", "baseline": None,
                   "binary_caps": {}, "excluded_files": [],
                   "tree_hashes": {"a.py": "h1", "t.py": "h2"},
                   "exceptions": [], "test": None, "proof": None,
                   "history": [], "spend_bytes": 0}
        s.file_bug(payload)
        c = s.claim_next("agent", at=1000.0)
        issue_proof = {"level": "issue_proven",
                       "isolation_level": "clean_worktree",
                       "test_hash": "abc", "closed_at": "2026-12-22T00:00:00Z"}
        receipt = s.prove_record(c["id"], issue_proof, c["version"],
                                 c["claim_token"])
        self.assertEqual("ISSUE_PROVEN", receipt["status"])
        self.assertEqual("ISSUE_PROVEN", s.get_bug(c["id"])["status"])


if __name__ == "__main__":
    unittest.main()
