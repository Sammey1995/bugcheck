# Changelog

All notable changes to Bugprova are recorded here, in
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) style.
Bugprova is versioned with [Semantic Versioning](https://semver.org/).
Numbers quoted below are the measured record in `EVAL.md` and the
benchmark reports, with their caveats — not marketing claims.

## [Unreleased]

### Changed

- **Project renamed: BugCheck is now Bugprova** (Dec 26, 2026, by
  Samuel's pick). Every module, file, command, and document was
  renamed to match: `bugcheck.py` is now `bugprova.py`, the
  `bugcheck` / `bugcheck-faces` / `bugcheck-ingest` commands are now
  `bugprova` / `bugprova-faces` / `bugprova-ingest`, and the GitHub
  repository moved from `Sammey1995/bugcheck` to
  `Sammey1995/bugprova` (the old URL redirects). No behavior changed;
  the full test suite and eval pass unchanged (unit 176/176; eval at
  exact parity with the pre-rename tree). Entries below this one
  were written while the project
  was named BugCheck; the name has been updated in them to Bugprova
  for consistency, and they otherwise record the releases as shipped.

## [1.0.4] - 2026-12-25

A proof-integrity fix: a close could be "proven" by a change in
Bugprova's own file-classification rules between filing and closing,
with no real code change at all. Found when bug 0047-0001 (The
Operator) was re-run after the v1.0.3 fix: it had been filed under
v1.0.2, whose classification hard-excluded `operator/credentials.py`
from the snapshot, and v1.0.3 admits that file — so at close, the
only "change" the gates saw was that file appearing, and the
snapshot-side red was just `panel.py`'s import dying on the missing
module. A human caught it and rejected the proof; this release makes
that manufactured proof impossible. Re-running 0047-0001 under
v1.0.4 refuses by name (below), uncounted, and the bug stays open —
its filing snapshot lacks the file and no pre-fix tree of its
Dec 17, 2026 fix survives, so no honest proof exists for it.
Verified: unit 176/176 (including 5 new ClassificationDrift tests),
eval 161/161 with 0 false closes, and a genuine red/green close
still proves, naming only the real change.

### Fixed

- Every filing now stamps the classification it was filed under
  (`_classifier_stamp`: tool version, caps in force, and a
  digest + count of the excluded set), and the stamp is bound into
  the store manifest. At close, `_classification_drift` computes
  the paths that appeared or vanished purely because the
  classification changed. Gate 4 filters drift paths out of the
  change set — they never count as the fix's change — and if drift
  is the only apparent change, the close refuses
  `snapshot_classification_drift` instead of proving. The red gates
  refuse by the same name, ahead of the verdict, when a red's
  `ModuleNotFoundError` resolves to a path that was excluded at
  filing time: a red caused by a file missing from the snapshot
  copy is not a genuine red.

## [1.0.3] - 2026-12-25

Three defects found by pointing Bugprova at a real repo (The
Operator) whose top-level package is named `operator` — the same
name as a Python stdlib module. Together they meant Bugprova could
not run repros against that repo at all, and one of its proof gates
could pass on a test that never executed. Verified: unit 171/171
(including 3 new regression tests), eval 161/161 with 0 false
closes; suite baselines in snapshot copies now match the in-tree
count (1,094 = 1,094; v1.0.2 copies collected only 480).

### Fixed

- Repro runs died during interpreter startup against repos whose
  top-level package shadows a stdlib module: `run_argv` put the
  tree root on `PYTHONPATH`, so CPython's site init imported the
  repo's `operator` package instead of the stdlib one and died
  (`ImportError: cannot import name 'eq' from 'operator'`).
  `PYTHONPATH` now carries only a Bugprova-owned sitecustomize
  shim, in the per-run temp dir, which inserts the run's cwd into
  `sys.path` after interpreter startup — stdlib names are pinned
  before the tree root becomes visible. (A human-supplied
  `extra_env` `PYTHONPATH` still replaces it wholesale, as
  documented.)
- That startup crash was then misclassified as a failure of the
  code under test: `_sut_exception` read the traceback's stdlib
  frames as SUT-raised, so gate 2 (red) passed spuriously without
  the repro ever running. `_sut_exception` now returns False when
  every traceback frame is in the interpreter's own library
  (stdlib dir, or `<frozen>` / `<string>` bootstrap frames). An
  interpreter or startup crash can never score as a real failure
  again; a genuinely failing repro still scores `real_failure`.
- Tree loading hard-excluded exact-stem source files such as
  `operator/credentials.py` as `secret_class`, even though the
  file is source code that other modules import (`panel.py`
  imports it) — so tests died at import inside snapshot copies
  and suite baselines shrank. Tree loading now content-decides
  exact-stem SOURCE files via the new `_stem_source_exception`:
  the source file loads as text, binary content is still
  excluded, and key containers (`credentials.json`, `.conf`,
  `.env`) stay hard-excluded. `secret_class()` itself is
  unchanged — fingerprints stay metadata-only and packets still
  refuse those paths.

## [1.0.2] - 2026-12-22

Windows fixes found by running the v1.0.1 test set on a real Windows
machine (JAXPC, Windows 11 Home build 26300, Python 3.11.9), plus one
further Windows bug the re-run exposed. v1's stated support is
POSIX-only and that claim does not change — but the code no longer
crashes on first scan under Windows, SARIF ingest resolves Windows
file URIs correctly, and the installed smoke can now prove an
installed tree there. All fixes re-verified on Windows after the fix
(full set green except one pre-existing, separately filed
test-portability error in the sqlite state tests) and on Linux
(unit 167/167 including the new regression test, eval 161/161 with
0 false closes).

### Fixed

- `_fsync_file` opened its fd `O_RDONLY` before calling `os.fsync`.
  POSIX accepts that; Windows `FlushFileBuffers` requires a
  write-access handle, so every call raised `OSError: [Errno 9]` and
  the first `scan` on Windows crashed, because `_store_object` fsyncs
  every snapshot object. The fd is now opened `O_RDWR` on Windows
  (`os.name == "nt"`); the POSIX path is unchanged. A regression test
  pins the access-mode contract per platform.
- SARIF ingest dropped findings on Windows: a `file:///C:/...`
  uriBaseId (the shape `Path.as_uri()` produces) kept its leading
  slash, `Path("/C:/...")` is rooted but driveless on Windows, and the
  finding was rejected `not_in_text_tree`. `_repo_rel` now strips the
  slash on Windows, as `urllib.request.url2pathname` does; POSIX is
  unchanged.
- `smoke_installed.py` looked for the console script under its POSIX
  name (`bugprova`) only; Windows installs `bugprova.exe`, so the
  smoke exited immediately even after a clean wheel install. It now
  probes both names.
- Test-suite portability on Windows (assertions only, no product
  change): the fsync-count test expects the directory fsync only on
  POSIX, where `_fsync_dir` is not a documented no-op; the src-layout
  test builds PYTHONPATH with `os.pathsep` instead of a literal `:`;
  the binary-classification test gates its mode-bit assertions to
  POSIX (Windows has no exec bit — the underlying classification gap
  is filed and open, not papered over).

## [1.0.1] - 2026-12-22

Documentation-only patch release. No behaviour changes: every change
is a comment, a docstring, or the wording of an LLM-facing refusal
detail, and the full verification suite re-ran green on the edited
tree (unit 166/166, benchmark 47, Operator offline 8/8, eval 161/161
with 0 false closes).

### Fixed

- Comment review R1–R8 (see `COMMENT-REVIEW-LOCAL.md` in the project
  records): the source-tree-only sqlite design artifact
  (`bugprova_state.py`, rejected for v1) is now labelled as such in
  the headers of the tests that exercise it, instead of reading as a
  live optional backend; a decision-ID legend in the core module
  docstring explains the provenance ids comments cite (fix-it record
  ids, adversarial attack-case ids, decision dates); the snapshot-cap
  comment keeps the invariant and moves the chronology here.
- Missing WHY docstrings added for the gate-adjacent core functions
  (`fingerprint_present`, `file_bug`, `scrub`, `dossier`,
  `history_summary`, `stats`, `_context_for`, `_code_hash`,
  `_secret_named`), the Operator adapter's validation and dispatch
  helpers, the benchmark grading helpers, the eval harness's builders
  and per-generation case builders, and one WHY line per
  attack/regression test class in the sparsest test files.
- Terminology residue: the core module docstring now uses the exact
  pinned labels -- status `ISSUE_PROVEN`, proof level `issue_proven`
  -- and the kept-for-compatibility `ceiling_bytes: None` result field
  is documented as deliberate (there is no ceiling; old readers keep
  working).
- LLM-facing refusal details (Antigravity audit rule): refusal text
  now states only the proof that is missing, never how the detection
  worked. Five details fixed -- the source-inspection refusal no
  longer names the exact shape caught, the vacuous-oracle refusal no
  longer enumerates which assertion shapes count as weak, and the
  three fix-to-test handshake details no longer name the literal or
  parameters that were caught (a decoy would have been the next
  move). Internal diagnostic functions keep their specific reasons
  for in-process, human-side use.

## [1.0.0] - 2026-12-22

First public release. Bugprova is an LLM-native bug tracker with
deterministic proof gates: plain local code scans a Python repo, files
bugs with evidence, hands the model one small packet at a time, and
refuses to close a bug until seven code-checked gates pass. It is a
verification / anti-cheat layer for LLM bug-fixing, not an accuracy
tool — see "Known limits" for what that means in measured terms.

### Added

- Seven proof gates between a claimed fix and a close: test recorded
  and linked, red before (replayed twice against a filing-time
  snapshot), harness not gamed (manifest recomputed, protected files,
  binaries, and store objects hash-verified), real text code change,
  green now (twice, agreeing), detector silent (canonical AST
  fingerprints), and no baseline regressions (baseline-relative, test
  counts held).
- Eight LLM tools — `scan index next_bug packet record_test close
  dispute stats` — over a CLI + compact JSON core. Human-only commands
  (override, reset, approvals, issue filing, detector recheck) are
  absent from every LLM tool table, test-pinned.
- Three faces generated from the one tool table, with a drift test:
  MCP (pinned to revision 2026-07-28, stdio, measured schema overhead
  2,196 bytes per tools/list), OpenAI Responses-API strict function
  schemas, and an Operator adapter. No edit tool exists on any face:
  the host edits code, the gates check the claim.
- Five low-noise stdlib AST detectors, plus ingestion of the repo's own
  failing tests. External findings arrive through Ruff JSON / SARIF
  reports a human feeds in (`bugprova_ingest.py`); Bugprova never runs
  a detector, and gate 6 for an external rule requires a fresh
  human-recorded same-tool recheck bound to the flagged file's hash.
- Human-filed issues with no detector: filed cold, secret-scrubbed and
  capped before storage, closed only as `ISSUE_PROVEN` — a label that
  names the bug's origin, never the prover, and is never blended into
  `PROVEN` statistics. Maintainer tests can be registered at filing
  (strict unified-diff applier or whole files), are hashed and frozen,
  and materialize only inside isolated grading copies.
- Maintainer-superseded baseline tests (0964-0001): a baseline test the
  maintainer's own patch edits moves, per test id, to overlay grading —
  baseline-relative and named in proof, never silently dropped.
- Incremental evidence packets: the store tracks delivered line ranges
  per bug, expansions send only undelivered lines under a hard byte
  budget, and reproduction-shape help is opt-in (`--small-model`) or
  delivered inside refusal diagnostics, not taxed on every packet.
- Tier 2 sandbox (opt-in, Linux): with `BUGPROVA_SANDBOX=1`, gate runs
  execute under bubblewrap — network off, filesystem read-only except
  the isolated copy, the `.bugprova` store masked — after a three-leg
  probe passes on the machine; proofs then stamp
  `isolation_level: os_sandbox`. Default remains Tier 1 (clean
  worktree, `clean_worktree` stamp).
- Packaging: installable wheel and sdist shipping five flat top-level
  modules plus the Operator adapter; `smoke_installed.py` proves an
  installed tree end to end without resolving imports back into the
  sources.
- Store: single-writer JSON + flock with a content-addressed snapshot
  of the original tree (binaries included by hash, never packetized),
  atomic saves (`os.replace`) with fsync of file and directory.

### Measured

- Seeded adversarial eval: **161/161 cases, 0 false closes** — fake,
  vacuous, unlinked, harness-tampering, parser-spoofing,
  comment-as-fix, symbol-deletion, source-inspecting, handshake, and
  skip-drift attacks refused by name; honest closes pass. Unit tests
  166/166, Operator offline tests 8/8.
- Real-bug false-rejection rate: pre-registered SWE-bench Verified
  sample, human fix + test pairs replayed through the real core —
  **1 false rejection / 51 evaluable = 1.96%, Wilson 95% CI
  [0.35%, 10.30%]**. FRR ≤ 7% is not proven: the point estimate is
  under it, the upper CI is over it. The one rejection
  (django-12325) was diagnosed as Bugprova's own gate-7 mechanism and
  fixed (0964-0001 above); the registered headline stays 1/51 and the
  re-proof is a labeled regression test, not a new rate.
- Agent fixes, interactive loop (Phase 2, 20 pre-registered real
  bugs, blind fixers, held-out maintainer tests grading both arms):
  ungated agents were oracle-correct on 18/20 with 2 false closes;
  the Bugprova-gated loop was oracle-correct on 17/19 per-protocol
  (17/20 intent-to-treat) with the **same 2 false closes** — parity
  on correctness, not a win.
- Cost of the gate, honestly: **+36% transcript bytes per verified
  fix** in Phase 2 (10,642 vs 7,818 bytes). Transcript bytes are not
  tokens and not dollars; no provider usage was exposed, and token
  marketing stays frozen until a benchmark with raw provider usage
  exists.
- Refusal recovery: all **4/4** genuine first-try refusals in Phase 2
  were reproduction-shape problems; refusal feedback converted 4/4
  to proven, oracle-passing closes, and **0/17** oracle-passing
  fixes ended refused — where the earlier one-shot pilot lost 5 of
  10 true fixes to the same refusals.
- Installed-tree smoke: clean-venv install of the 1.0.0 wheel, demo
  bug closed `PROVEN` end to end in 0.94 s against a 60 s budget,
  all modules resolving from the installed package.

### Known limits

- **Weak-oracle boundary:** a symptom-level fix behind a weak
  self-authored reproduction passes every gate. Both Phase 2 false
  closes (xarray-6938, django-11734) are this shape. The v1.1 lever
  is oracle independence (an independent repro author), not more
  gates; diff-mutation testing was evaluated and demoted — repro and
  patch share the fixer's misunderstanding, so patch mutants would
  likely have killed 0/2.
- Tier 1 is detection, not confinement: code under test runs as the
  invoking user. Post-run canonical-tree mutation detection catches
  writes after the fact; real containment needs Tier 2 (bwrap,
  opt-in) or an OS/container boundary around Bugprova itself.
- The store is JSON + flock, supported on POSIX local filesystems
  only; the single-writer and durability promises do not hold on
  NFS/SMB, and Windows is not a v1 store support claim. A sqlite WAL
  backend was designed, prototyped, and rejected for v1 after the
  flip prototype lost proof history (`DESIGN-sqlite-state.md`).
- AST detectors find bug patterns, not logic errors. Logic bugs with
  no detector and no maintainer test close only at the weaker,
  labeled `issue_proven` level. Held-out maintainer tests are a wire
  promise, not confinement — the frozen objects live in `.bugprova`.
- Benchmark coverage is Python 3.12 only; of the registered sample,
  41 instances were env_invalid as run and pytest/requests are
  essentially unmeasured. SWE-bench is a public dataset, so
  contamination caveats apply to every rate above.
- MCP is stdio only (no HTTP/auth); OpenAI schemas are shape- and
  dispatch-tested locally, not yet sent to the live OpenAI API.
