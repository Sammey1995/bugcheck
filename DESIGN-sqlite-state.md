# Design: out-of-tree SQLite WAL state, and CI replay sketch

**Date:** 2026-12-20. **Status: coordination module built and measured;
core NOT switched.** `bugprova.py` is untouched by this pass, so the 105/105
eval still measures the store it was measured on. Antigravity move 5
(`ANTIGRAVITY-GUIDANCE-2026-12-20.md`); 0719 closed Dec 20 as mutation
*detection*, 0720 (real Windows lock proof) still open and re-scoped below.

## What was built

- `bugprova_state.py` — stdlib-only, unimported by the core. WAL (verified,
  refused if it does not take), `BEGIN IMMEDIATE` for every write,
  `busy_timeout=30s` ending in a named `StateBusy`, `synchronous=FULL`,
  foreign keys on, schema versioned via `PRAGMA user_version`.
- Claims with leases and fencing: `claim_next` / `claim_bug` select and claim
  in one write transaction; each claim bumps a per-bug epoch and mints a
  random token (only its SHA-256 is stored). Expired leases are claimable in
  the same query — no reaper. A fenced-out worker's update/proof is a
  `Conflict`, tested.
- `update_bug` is version-checked (mandatory `expected_version`), refuses
  proof statuses, and freezes evidence fields (snapshot, protected,
  manifest, baseline, binaries, caps, exclusions) once a bug is assigned.
- `prove_record` commits proof row + status + claim release + event in one
  transaction, requires the live claim token and a receipt naming `level`,
  `isolation_level`, `test_hash`, `closed_at`, and maps lower proof to
  `CLOSED_LOWER_PROOF`, never `PROVEN`. A partial unique index allows one
  *active* proof per bug; `human_reset` supersedes, never deletes.
- `file_bugs` allocates `####-0001` ids under the write lock in one batch
  transaction. `increment_meters` is read-modify-write under the write lock.
  Config merges cannot touch `next_id` or the meters.
- `import_store_json` (empty-database-only, one transaction) and
  `export_store_json` (exact core shape), round-trip tested.
- `default_state_path`: `%LOCALAPPDATA%` on Windows, `$XDG_STATE_HOME` or
  `~/.local/state` elsewhere, keyed by a hash of the resolved repo path
  (casefolded on Windows). `StateStore(repo_root=...)` refuses a state path
  inside the editable repo.
- Tests: `tests/test_bugprova_state.py` (9 tests, incl. a 6-process same-id
  race) and `state_stress.py` (the 16×1000 bar; `EVIDENCE-state-stress.json`).

### Measured (Linux, this VM, btrfs — not tmpfs)

`EVIDENCE-state-stress.json`, Python 3.12.3 / SQLite 3.45.1, WAL,
`synchronous=FULL`, core-shaped 2-file-snapshot payloads, 16 real processes:

| Phase | Work | Result | Time |
|---|---|---|---|
| A claim_next | 16 × 1,000 = 16,000 txns, 16,000 bugs | 16,000 claimed, 16,000 unique, **0 double-claims**, 0 None, 16,000 claim events, 2 StateBusy retries | 402.4 s (39.8 txn/s) |
| B same-id race | 16 × 500 = 8,000 attempts, same order | 500 winners, 500 unique, **0 double-claims**, 7,500 clean losses | 9.9 s (losing txns write nothing, so no fsync) |
| C lost writes | 4,000 meter txns + 800 version-checked updates of one bug | meters exact (4,000 / 12,000), attempts 800, version 801, 22 CAS conflicts retried, **0 lost** | 84.4 s |
| D crash | worker `_exit` mid-transaction | committed row kept, uncommitted dropped, writable after | — |

Two failures on the way, kept because they are the useful part. (1) The first
`claim_next` used one `(status, lease, id)` index and an OR query; SQLite
scanned and sorted every OPEN bug per claim (16 ms/select at 16,000 bugs,
inside the write lock). Fixed with two partial indexes and two lookups.
(2) With that scan, a writer looping back-to-back transactions starved 15 of
16 waiters past the 30 s `busy_timeout` — SQLite's busy handler is not fair,
and the holder re-acquires before sleepers wake. After the index fix the same
run needed 2 retries total, but the contract stands: **StateBusy is a named,
retryable outcome and hosts retry it with jitter** (`state_stress.py` shows
the pattern); nobody may assume `busy_timeout` alone queues fairly.
Single-process reference on this loaded VM: ~20-50 ms per FULL commit on
btrfs, ~0.4 ms at NORMAL, ~0.1 ms on tmpfs — which is why the stress script
records its workdir and /tmp numbers must never be quoted.

Timing honesty: `synchronous=FULL` on btrfs makes every commit pay a real
fsync, and SQLite serializes writers, so stress throughput is unimpressive
by design. The workload it serves is one claim per agent per bug and one
short write per command outcome — minutes apart. Do not "fix" the stress
number with `synchronous=NORMAL` (last committed proof losable on power
loss); fix integration to use **one transaction per command outcome**, meters
included, never one per field.

## Why the core was not switched tonight

This is a concurrency redesign wearing a storage swap's clothes:

1. **The lock currently covers suite execution.** `main()` holds
   `store_lock` around the whole command (`bugprova.py:3306`); scan,
   next_bug's baseline re-run, and close's red/green/regression runs all
   happen inside it. Holding `BEGIN IMMEDIATE` that long blocks every writer
   past any busy timeout. Releasing it for the long work and re-acquiring to
   write proof opens gaps the core has no semantics for yet: bug claimed,
   proven, reset, or re-filed mid-close; lease expired mid-suite; tree edited
   between `current = r.tree()` (`bugprova.py:2961`) and the proof write.
   (Note: the file lock never stopped *file* edits — canonical mutation
   detection covers the run windows, not the gaps between them. A final
   tree-digest recheck at commit is a real improvement this redesign should
   take, not a regression it introduces.)
2. **63 `r.db`/`self.db` references, 17 `save()` sites, one mutable dict.**
   `refuse()`, `packet()`, `meter()` mutate in place and save opportunistically.
   Each site must become an explicit, version-checked outcome, and packet
   metering + delivered-ranges + spend must commit together or the incremental
   packet accounting can lose exactly the writes it exists to count.
3. **State is not only store.json.** Content-addressed `objects/`, recorded
   `tests/<id>.py`, and the human `fix-it.md` export live in `.bugprova/`;
   canonical fingerprinting deliberately *includes* `.bugprova`
   (`bugprova.py:983`), and tests/eval tamper with `store.json` directly
   (eval A03 manifest case; mutation tests). Moving state out changes what
   mutation detection sees and requires re-aiming those attack cases at the
   database — they must be re-proven, not deleted.
4. **Three other callers hold the current contract**: CLI, Operator adapter
   (`operator-port/bugprova_operator.py:273`), ingest
   (`bugprova_ingest.py:532`), plus faces. "Callers hold `store_lock`
   themselves" becomes "callers carry a claim token and a version" — an API
   change for every host, including the local-9B driver.
5. **Worktrees are undecided.** Per-worktree databases defeat parallel
   claims; one shared database means a bug's snapshot/baseline were filed
   against one tree while another worktree's tree has moved, and next_bug's
   refresh logic assumes a single root. Shared state needs a recorded
   base (commit or tree digest) per bug and a rule for claim-time divergence
   *before* code, or parallel agents will prove bugs against trees that
   never coexisted.

None of these is hard; all of them are semantics. Doing them at night, against
a 105/105 eval whose attack cases assume the old store, is how a green eval
becomes a green-looking one.

## Schema (v1, as built)

`meta(key, value_json)` — one `store` row mirroring `Repo._load()` minus bugs.
`bugs(id PK, status, payload_json, version, claim_owner, claim_worktree,
claim_token_hash, claim_epoch, claimed_at, lease_expires_at)` + claimable
index. `proofs(proof_id PK, bug_id FK, proof_json, recorded_at,
superseded_at)` + partial unique index on active proof.
`events(event_id PK, bug_id, kind, detail_json, at)`, append-only by trigger
(proofs too; triggers are accident guards, not tamper-proofing — the file
owner can drop them).

Payload stays one JSON document: bug records are nested, evolving evidence,
and normalizing them would couple every gate change to a migration. Columns
exist only for what coordination queries, and are authoritative for status,
claim and version; payload status is synced in the same transaction.

Objects and recorded tests stay **files beside the database**, not BLOBs:
64 MiB of binaries in the WAL makes every backup and checkpoint pay for
evidence that is already content-addressed and immutable. Rule: write and
hash-verify the object *before* the transaction that references it (an orphan
object is harmless; a dangling reference is a broken proof).

## Integration plan, in order, each step eval-green

1. **Drift guard first.** Test that `bugprova_state.STATUSES` and the core's
   status set agree; same for proof-required fields vs what `close()` builds.
2. **Extract outcomes behind the JSON store.** Refactor the 17 `save()` sites
   into named command outcomes (filed, packet-delivered, test-recorded,
   refused, proven, disputed, human-*) with no behaviour change. Eval must
   stay 105/105 and unit counts unchanged; this step is the real work and it
   is store-independent.
3. **Split long work from writes, still on JSON.** Read under lock → release →
   run suites → re-acquire, recheck bug version-equivalent (status, manifest,
   test hash) and final tree digest → write, or refuse `stale_state` /
   `stale_tree` by name. New eval cases: tree moves mid-close, bug proven by
   another writer mid-close, lease-equivalent expiry. These cases are the
   licence to go parallel; without them, SQLite only makes the race faster.
4. **Store interface, two implementations, JSON default.** `BUGPROVA_STATE`
   (explicit path) or `--state sqlite` opts in. Same eval run against both;
   attack cases that tampered `store.json` get database twins (empty
   `protected` in payload with manifest untouched must still refuse; rewrite
   payload+manifest together remains the named unstoppable-inside-the-store
   limit, now additionally mitigated by the file being out of tree).
5. **Claims in the hosts.** next_bug claims; packet/record_test/close carry
   token+version; hosts renew leases; `store_busy` stops being a normal
   outcome. Operator, ingest, faces, local-9B driver updated together.
6. **Worktree decision, then shared state.** Record base commit/tree digest
   per bug at filing; claim-time divergence beyond the bug's relevant files
   refreshes only if never assigned (current rule), otherwise refuses by name
   for a human. Only then may worktrees share one database.
7. **Default flip** only after: both-store eval green, Windows proof below,
   one real repo migrated and rolled back in a drill, and Samuel's call —
   `.bugprova/` in-repo was his preview decision (SPEC.md), and out-of-tree
   state changes backup/sync expectations (state no longer travels with a
   repo copy; that is the point, and also a surprise to state plainly).

Identity caveat to settle at step 4: the default path hashes the repo path,
so moving/renaming a repo orphans the lookup. Record an explicit repo id at
init (in the database, and a one-line pointer the host keeps), treat the hash
as a default, and make `bugprova state where` answer the question humans will
actually ask.

## Migration and rollback

Migration, per repo, host-driven, no dual-write (dual-write is two truths and
a reconciliation bug): (1) stop agents; (2) copy `objects/` and `tests/` to
the state directory, hash-verify every object against its name and every test
against its recorded hash — refuse on any mismatch, before any record points
at them; (3) `import_store_json` into an empty database; (4) verify counts,
meters, next_id, and `export_store_json() == original store.json`;
(5) leave `.bugprova/` in place, untouched, as the rollback artifact; state
which store is live in one host-owned place, never both.

Rollback: stop parallel work first (claims/versions/events cannot be
represented in store.json — export is lossy in exactly that named way), then
`export_store_json()` to `.bugprova/store.json`, copy back any new
objects/tests, flip the host pointer. Proven bugs and proofs survive both
directions; superseded-proof history does not fit the JSON shape and stays in
the database file, which is kept, not deleted.

## Windows proof plan (0720, re-scoped)

Antigravity's stop-doing item applies: do not hand-roll more msvcrt lock
proofs. 0720 becomes "run this module's proof on real Windows":
`python state_stress.py --workers 16 --txns 1000 --workdir %LOCALAPPDATA%\Temp`
plus `tests/test_bugprova_state.py`, on SAMUELFALKPC, NTFS, recording Python/
SQLite versions. The script already uses the default multiprocessing context
(spawn on Windows), no fork assumptions, no POSIX paths. Windows-specific
checks to add there: WAL `-shm`/`-wal` behaviour under antivirus scanning,
state path under `%LOCALAPPDATA%` (never roaming, never OneDrive-synced,
never SMB — WAL locking on network filesystems is refused by policy), a
killed-process crash phase, and long-path/case-insensitivity of
`default_state_path`. Until that run exists, every claim here is Linux-only.

## CI replay sketch (`bugprova replay`) — design only, nothing run

The point: a proof receipt from an agent's machine is a *claim*. CI re-derives
the verdict from trees the agent does not control.

```
bugprova replay --base <sha> --head <sha> --receipt receipt.json [--suite ...]
```

- **Trust root:** the origin repository and the CI-pinned Bugprova (version +
  hash pinned in CI config, never taken from `--head` — a PR that edits the
  checker must not grade itself). `--base` is the merge-base with the target
  branch as computed *by CI*, not the agent's snapshot claim. The receipt is
  untrusted input throughout; a signature on it would prove provenance, not
  truth, so v1 needs none.
- **Receipt contents** (emitted by local `close`, additive to today's proof):
  bug id, rule, path, line, symbol; base tree digest and/or commit the bug was
  filed against; manifest; recorded test source + `test_hash`; protected
  paths; exceptions and deletion approval as claimed; proof level,
  `isolation_level`, binary snapshot hashes/caps/exclusions; Bugprova version.
  Test source travels in the receipt because CI has no agent store — and is
  treated as hostile code, exactly as locally.
- **Replay, stateless, clean container:** check out base and head as separate
  trees; re-derive protected paths from *base* and refuse if the receipt's
  set is narrower; static gates on the test (linked, vacuous-oracle,
  source-inspection, handshake) before executing anything; bug must be
  present and the test real-red on base, twice (`not_reproduced_on_base`
  otherwise — this kills planted-HEAD and moving-goalpost attacks outright);
  protected files compared base→head, exceptions honoured only if CI config
  or a maintainer label grants them, never because the receipt says so;
  green on head with protected restored; detector silent on head; regression
  suite on base and head with the same superset/skipped invariants as gate 7
  (the expensive step, and the reason replay is CI's job, not the agent's).
- **`isolation_level`** is stamped by whoever actually ran it:
  `clean_worktree` (today), `os_sandbox` (bwrap/sandbox-exec when present),
  `ci_container` (replay). Consumers set policy ("merge requires
  `ci_container`") instead of reading `PROVEN` as one guarantee. Replay
  output is one JSON verdict + exit code, naming the first refusing gate in
  the same vocabulary as local refusals.
- **Actions shape, not run here:** `permissions: contents: read`, no secrets
  in the replay job, `pull_request` (never `pull_request_target` with a PR
  checkout — that hands hostile code the token), pinned action SHAs, network
  off after checkout if the runner allows, timeouts per gate. Suite execution
  is arbitrary code; in CI that risk already exists, and replay must not add
  credentials to it.

Cheap first slice when this is picked up: receipt emission from `close()` plus
`replay` for the static + red-on-base + green-on-head gates on local trees
(no git, no CI), with attack cases for a forged receipt, a narrowed protected
set, and a bug absent on base.

## Open decisions for Samuel

1. Out-of-tree by default eventually, or opt-in forever? (In-repo `.bugprova/`
   was his call; backups/sync currently capture it with the repo.)
2. Shared database across worktrees, or one per worktree with claims only
   within it?
3. Lease length and who renews (host cadence vs per-command).
4. Is CI replay wanted for his own repos, or only as the public trust story?

## Phase 1B decision (2026-12-22): JSON + flock is FROZEN as the v1 store

The Orchestrator plan gave 1B a hard shape: flip the core to sqlite, or
reject the flip with the semantics written down -- no permanent
half-state. The flip was attempted in the compressed timebox. **Decision:
the core store for v1 is `.bugprova/store.json` under `store_lock`
(flock/msvcrt), exactly as shipped. `bugprova_state.py` remains a proven,
standalone coordination module -- it is NOT a core backend, no
`BUGPROVA_STATE` flag ships, and no code path in the core imports it.**
That is the whole decision; there is no dual backend left to wonder about.

What the attempt consisted of, and what it found:

1. **Step 1 (drift guard) -- done, and it immediately earned its keep.**
   `bugprova.STATUSES` / `PROOF_STATUSES` now exist as named sets, the
   state module's copies were repaired, and `tests/test_state_drift.py`
   guards the pair. The drift was real: the issue build had added
   `ISSUE_PROVEN` / `ISSUE_CLOSED_LOWER_PROOF` to the core, the state
   module never learned them, and `prove_record` flattened every issue
   proof into `PROVEN`/`CLOSED_LOWER_PROOF`. A flip on the unrepaired
   module would have mislabelled or refused every issue close. The
   mapping in `prove_record` now mirrors `close()` exactly, with a state
   test recording an issue proof as `ISSUE_PROVEN`.
2. **The cheap integration shape was prototyped and measured**
   (`prototype_flip_attempt.py`, `EVIDENCE-phase1b.json`): keep the
   core's whole-dict model, persist through export/import per save. It
   is a downgrade wearing a flip's clothes -- proof rows 2 -> 1 (the
   superseded proof `human_reset` deliberately keeps is lost), events
   6 -> 1 (the audit log collapses to the import event), and the
   evidence freeze is bypassed (the API refuses a snapshot move on an
   assigned bug; a reimport accepts `{"a.py": "FORGED"}` silently).
   The current proof survives; the history and the freeze do not.
3. **The real integration (steps 2/3/5) is semantics the timebox could
   not honestly compress.** `main()` holds `store_lock` around whole
   commands, suite execution included (minutes). Holding
   `BEGIN IMMEDIATE` that long StateBusys every other writer; releasing
   it mid-close needs the `stale_state`/`stale_tree` refusal semantics
   and final-tree-digest recheck of step 3, which exist in neither
   store. The 17 `save()` sites still mutate-and-save opportunistically
   (packet metering + delivered ranges + spend must commit as one
   outcome or the accounting loses the writes it exists to count).
   Eval A03 tampers `store.json` directly and has no database twin yet.
   And `prove_record`'s truthiness check on `PROOF_REQUIRED` refuses
   the maintainer-only issue proof shape (test_hash None) that the
   core legitimately emits -- one more named gap a flip must close.
4. **The module itself re-verified under stress in this environment**
   (16 processes; `EVIDENCE-state-stress-phase1b.json`): the
   coordination claims stand or fall with that file's numbers, quoted
   there with their parameters -- a reduced phase A (16x100) beside the
   original 16x1000 bar in `EVIDENCE-state-stress.json`, never blended.

What reopens the flip, in order, unchanged from the plan above: step 2
outcome extraction (eval-green on JSON), step 3 split long work from
writes with named stale refusals + new eval cases, step 4 database
twins for the store-tamper attacks, step 5 claims in all hosts, then
Samuel's answers to the open decisions above (out-of-tree default and
worktree sharing are his calls, and step 7's flip gate names them).
Until those land, any "sqlite-backed Bugprova" claim would be the
prototype in (2) -- measured here as a downgrade, and not shipped.
