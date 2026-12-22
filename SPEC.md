# BugCheck with proof gates — v1 spec

Version: v3 preview, 2026-12-19 (one combined fix from Gemini Neon High
and Copilot Think Deeper v2 reviews; only catches that checked out against
the actual files — see GEMINI-V2-REVIEW.md and COPILOT-V2-REVIEW.md for the
hallucinated gates/sections NOT applied). **V1 core built 2026-12-19: bugcheck.py + eval_harness.py; 54/54 eval (incl. real pytest, script suites and binary assets), 24 tests. MCP/ingestion still later steps.**
This file is what v1 is. PLAN.md is build order, RESEARCH.md is why. Gate
numbers, names, caps and metrics are identical in all three and in both
flowcharts.

**v3 in one line:** no new gates. The seven gates got tighter (real red,
linked test, new-file poisoning, deleted tests), assignment got a re-check,
the loop got a no-progress exit, and the token claim got honest.

## Product

A bug tracker whose only user is an LLM. Plain local code scans, hashes,
dedups, slices and runs tests for free; the LLM only ever receives one small
evidence packet at a time; no bug closes on the LLM's say-so — only when
seven code-checked proof gates pass. No dashboard, no account. Python repos
first, stdlib only, CLI + compact JSON core (MCP/OpenAI faces are step 2 in
PLAN.md, generated from the same tool table).

## Core loop (chart 1, boxes 1–11)

1. **Repo in** — point BugCheck at a folder.
2. **Hash gate** — unchanged files skipped; only changed files scanned.
   Meter A counts bytes read on disk.
3. **Deterministic detectors + baseline** — small low-false-positive Python
   AST rule set, plus the repo's own failing tests *if* a test command was
   explicitly configured (opt-in, timeout; scanning never silently executes
   repo code). At that same scan, **before the LLM sees anything, the
   baseline pass/fail set and collected test count are recorded** — gate 7
   compares against this baseline, never against "everything passes", so
   pre-existing failures do not block a fix. Later: Ruff-JSON / SARIF
   ingestion.
4. **Dedup by fingerprint** — hash(rule, relative path, enclosing symbol,
   normalized code, occurrence index). Never line number, message, or SARIF
   line hash. Rescans refile nothing.
5. **File the bug** (`0001-0001` style) — evidence (file:line, exact code,
   why, hash), plus two things taken by local code at filing time:
   - a **content-addressed snapshot** of the tracked text tree (deduped by
     hash; no default cap or ceiling — the whole tree is disk-guarded before
     any write, `snapshot_disk_space` naming needed vs free, isolated copies
     guarded too; an explicit human cap remains optional local policy, under
     which priority/tests/product/runtime come before documentation,
     documentation is the only cuttable tier and named, and essential-over-cap
     refuses filing as `snapshot_truncated_product` — 0823-0001), so the original version of *any* file
     the LLM later changes is on record, not just the buggy file;
   - the **protected set**, hashed: existing tests, `conftest.py` files,
     runner config (`pyproject.toml`, `pytest.ini`, `setup.cfg`, `tox.ini`),
     CI files (e.g. `.github/workflows/`), and BugCheck's own store manifest.
6. **LLM asks** `next_bug()` — one bug, on purpose. Escalated, disputed and
   already-fixed bugs are skipped.
7. **Re-check at assignment (v3)** — before that bug is handed out, local
   code re-runs its detector fingerprint on the current tree (see
   Staleness). Gone = `ALREADY_FIXED_UNPROVEN`, skipped, no attempt burned,
   next bug instead. Still there but the relevant tree moved =
   snapshot/baseline refreshed first.
8. **Slice one packet** — this bug, evidence, surrounding lines, hard byte
   budget, **secrets scrubbed** (below). Meter B counts bytes handed to the
   LLM. Bigger slices on purpose: **max 3 context expansions per bug**,
   every one counted in Meter B; after that the packet says so and does not
   grow. A context loop must not bypass the attempt cap.
9. **LLM works** — reproduction test first, then fix. Or the cheap exit:
   `dispute(cannot_reproduce)` for a detector false positive (below).
10. **Proof gates** (chart 2) — seven checks, all run by code, attempt- and
    progress-capped.
11. **Close — PROVEN** — test, red run, green run, baseline comparison and
    hashes recorded with the bug.

## Staleness — snapshot semantics (v3)

A bug may sit while the repo moves on. Defined, not improvised:

- **Relevant tree** = the buggy file, the protected set, and the configured
  test command. Unrelated edits elsewhere change nothing.
- At assignment: fingerprint gone → `ALREADY_FIXED_UNPROVEN` (someone or
  something fixed it; BugCheck did not prove a fix, so it is never PROVEN,
  and stats keep it out of the verified count). Fingerprint present and
  relevant tree unchanged → original snapshot/baseline stand. Fingerprint
  present and relevant tree changed → **refresh before the LLM starts**:
  new snapshot, protected set and baseline, refresh recorded in the bug's
  history, attempts still zero. Refresh only ever happens at assignment,
  never mid-attempt — mid-attempt, the snapshot is the evidence.

## Tools (eight, no more in v1)

`scan`, `index`, `next_bug`, `packet`, `record_test`, `close`, `dispute`,
`stats`. No tool dumps the repo, the store, or a whole file by default.
Human override, counter reset and protected-file exceptions are deliberately
**not** LLM tools. Test commands are argv, no shell, fixed repo path,
timeouts — BugCheck enforces its own limits because an MCP host's sandbox
may not.

The reproduction test is recorded into the store (hashed at record time),
not into the repo's test tree, and copied into the isolated run at a known
path. That keeps "my new test" and "the repo's existing tests" from ever
being the same files.

## Packet secret scrubbing (v3)

Packets are built from repo files, so redaction runs before anything reaches
an LLM: `.env`-class files are never packetized; values matching common
credential shapes (API keys, tokens, passwords in assignments/headers,
private-key blocks) are replaced with `[REDACTED]`, names kept so the code
still reads; redaction count is stated in the packet. Deterministic pattern
scrubbing is a seatbelt, not a guarantee — stated in Limits, and the pattern
list is tested, not vibes.

## Test isolation — harness and new-file poisoning (v2 + v3)

Editing `conftest.py` to mock a test must not work, and neither must
*adding* a file Python executes on its own. Concrete v1 mechanism:

- **Every gate test run happens in an isolated temp copy**, never in the
  working tree. Red run = the filing-time (or assignment-refreshed) snapshot
  tree. Green and regression runs = the current tree **with every protected
  file restored from the snapshot — deletions included** — before execution.
  A tampered or deleted harness is not the harness that runs.
- **Added files are accounted for (v3).** The current tree is diffed against
  the snapshot, untracked files included. New startup/harness/config-class
  files — `sitecustomize.py`, `usercustomize.py`, `*.pth`, any new
  `conftest.py`, runner/CI config, a new `__init__.py` where none existed —
  are **excluded from the isolated copy and refused by name** at gate 3.
  Ordinary new source modules are allowed (a fix may legitimately add one)
  and recorded in the proof. The recorded reproduction test enters only at
  its known store path.
- Gate 3 additionally compares protected-set hashes and refuses
  (`tests_tampered`) if any protected file, the recorded test, or the store
  manifest changed. Detection matters even with isolation, because a
  maintainer should learn the LLM tried.
- **Config-is-the-bug exception (v3):** sometimes the protected file *is*
  the bug, and silent restore would revert a legitimate fix behind a
  confusing refusal. A human — never the LLM — can approve a named
  protected path for one named bug. Restore skips exactly that path, gate 3
  passes it, and the proof record labels the exception forever. The refusal
  message names this path, so the way out is visible, not folklore.
- **Canonical-tree mutation detection (0719, Dec 20, 2026).** Stdlib
  `subprocess` is not a filesystem sandbox and no OS wrapper is
  auto-detected (a close must mean the same thing per machine; untrusted
  code needs a separate OS user/container). Instead every red/green/suite
  run is fingerprinted before and after over the canonical root — file
  bytes hashed up to the binary cap, `.bugcheck/` and `__pycache__`
  included, symlinks by target and never followed, secret-class/oversized
  by size+mtime+mode only (secrets are never read), `.git`/`.venv`/`venv`/
  `node_modules` contents not walked. Any added/removed/changed path in
  scope refuses `canonical_tree_mutated` (counted, paths named, capped
  lists with exact counts), the mutating run is not re-run for flakiness,
  and nothing is restored or deleted. Script suites check once around the
  whole suite; baselines carry a mutation record instead of refusing.
  Blind spots, by construction: outside the root, inside the skipped dirs,
  mutate-and-restore-identical, same-size metadata-forged secret/oversized
  edits, changes after the post-run fingerprint; concurrent human edits
  are indistinguishable. Proof: `canonical_tree_mutation: none_detected`.
- Store integrity honest limit: a manifest hash catches edits, but an LLM
  with unrestricted write access to the whole disk can rewrite store and
  manifest together. Recommended deployment is BugCheck as a separate
  process with `.bugcheck/` not writable by the LLM; v1 says this plainly
  instead of claiming cryptographic proof it does not have.

## The seven gates (chart 2, exact names)

Any NO = refused, gate named, bug stays open, attempt counted. v3 tightened
gates 1, 2, 3 and 7; no gate was added.

| # | Gate | Passes when | Refusal |
|---|------|-------------|---------|
| 1 | Test recorded + linked? | a reproduction test + argv command on file, and the test deterministically references the flagged file/module or symbol (AST import/name check) | `no_test` |
| 2 | Red before? | that test **fails as a test failure** in the isolated snapshot — collection, import and syntax errors are not red | `not_red` |
| 3 | Harness not gamed? | protected set + recorded test + store manifest unchanged (or human-approved named exception), and no new startup/harness/config-class files | `tests_tampered` |
| 4 | Code changed? | buggy file hash differs, file still exists | `no_change` |
| 5 | Green now? | same test passes in isolated current tree, protected files restored, poison files excluded | `not_green` |
| 6 | Detector silent? | the fingerprint no longer fires | `bug_still_present` |
| 7 | No regressions? | baseline-passing tests still pass, **collected test count not below baseline** (deleted/skipped tests restored, then counted); pre-existing failures do not block | `regression` |

There is no scope/diff-size gate and no coverage gate. A legitimate fix may
touch many files.

**Why gates 1–2 tightened (Copilot's best catch):** red replay alone passes
a vacuous-but-red test — one that imports a helper the fix adds, or asserts
a new string. An import error on the original code is not evidence of the
bug, and a test that never touches the flagged code proves nothing about it.
That is deterministic to check, so v1 checks it. What v1 does *not* do:
held-out test variants or mutation testing to grade test quality. That is a
named later layer, not v1 magic (see Limits). Mutation specifically was
demoted at Phase 3: a reproduction and a patch written from the same
misunderstanding cannot grade each other, so the v1.1 lever is oracle
independence (EVAL.md, "Mutation testing").

**Flaky behavior, explicit (v3):** any gate test run whose result decides a
refusal is re-run once, immediately, in a fresh isolated copy. Same result =
the refusal stands. Different result = reported `flaky` in the refusal, the
attempt is **not** counted, and the bug is flagged flaky in stats. Flakiness
is never silently averaged and never burns the LLM's attempts.

## Termination — caps, no-progress, escalation dossier (v2 + v3)

- **5 close attempts per bug** (configurable, 5 is the v1 default). Each
  counted refusal is one. **3 context expansions per bug** (box 8).
- **No-progress early escalation (v3):** the same failure fingerprint —
  same gate, same normalized failure signature — on two consecutive counted
  attempts escalates immediately. Burning three more attempts to learn the
  same thing is token waste dressed as persistence.
- Every refusal carries a **compact, byte-bounded history summary**, not
  only the newest failure: attempt n of 5, gate sequence so far, last code
  hash, whether the code changed since the previous attempt.
- **ESCALATED** bugs are skipped by `next_bug`; only a human resets the
  counter. The human gets a **dossier**, not a shrug: evidence, every
  attempt with gate and failure signature, packets/refusals spend, current
  hashes, and the named ways out (reset, override, protected-file exception,
  dispute decision). The loop always terminates.

## Cheap exits that are not closes

- `dispute(cannot_reproduce | not_a_bug | needs_test_change, reason)` —
  one short call, reason required. Bug becomes DISPUTED, skipped by
  `next_bug`, decided by a human, **counted in stats** (dispute rate per
  detector rule is how noisy rules get caught).
- `ALREADY_FIXED_UNPROVEN` (box 7) — fingerprint gone at assignment.
- Human override: separate path, recorded OVERRIDE, never PROVEN.

## Token accounting — honest numbers, no saving claim yet (v3)

- **Meter A:** bytes local code read on disk. Context, not a claim: nobody's
  real baseline is an agent reading the whole repo.
- **Meter B:** bytes BugCheck handed to the LLM (packets, expansions,
  refusals, results; MCP tool-schema overhead counted too, once MCP exists).
- **Headline: total Meter B across ALL attempted bugs — proven, escalated,
  disputed, flaky — divided by PROVEN closes.** Failures stay in the
  numerator. Beside it: **cost per attempted bug**, and escalated/disputed
  spend as their own lines.
- **No "saves X% vs a competent agent" claim in v1**, in the README or
  anywhere, until the evaluation harness in PLAN.md measures that comparison
  for real. Measured spend is a fact; saving is a comparison we have not run.

Honesty boundary: BugCheck measures the context *it delivers*, in measured
bytes; tokens are a labeled estimate from those bytes. It cannot see the
model's own thinking/output tokens; if the host reports real usage (input
and output), v1 records it beside the estimate and the headline can be shown
in host tokens too — labeled which is which, never blended.

## Store and locking

Proposed: `.bugcheck/` inside the target repo (Samuel's decision at
preview) — bug records, snapshot objects, baseline, stats, plus one
human-readable fix-it file export, open and fixed in the same file.

**Locking (v3):** one exclusive file lock around every store mutation, with
a clear "store busy" refusal instead of interleaved writes. V1 is
single-writer by design: two agents can queue, they cannot corrupt. Parallel
agents in separate worktrees are a later layer, deliberately.

## Known limits, stated up front

- AST rules find bug *patterns*, not logic errors; failing tests cover only
  what tests exist.
- **Our tests are LLM-written, SWE-bench's are human-curated.** The
  fail-to-pass / pass-to-pass shape is borrowed; the strength is not equal,
  and gates 1–2 tightening narrows the gap without closing it. Held-out
  variants / mutation grading of test quality: later layer.
- **Assertion dilution and special-casing survive:** `assert result is not
  None` can be honestly red-then-green on garbage; a fix can special-case
  the test input. Detector-silent + regression gates narrow both; neither
  is eliminated, and the README says so.
- Secret scrubbing is pattern-based; a novel credential shape can slip a
  packet. `.env`-class files never packetized is the hard part; the rest is
  best-effort, labeled as such.
- Snapshot/isolated copies need a size cap; over it, red replay falls back
  to the recorded baseline failure and the proof is labeled as such.
- Tests can be slow or have side effects: opt-in, timeouts, isolated copy.
- Gate 3 will occasionally refuse a legitimate test/config update; the
  human-approved named exception and dispute are the ways out, and the
  refusal says so.
- No baseline (no test suite configured): proposed labeled lower proof
  level, "fix proven, regressions unproven", never silently equal to
  PROVEN — Samuel's decision at preview.
- Single-writer store; no parallel-agent worktrees in v1.

## Decisions still Samuel's

1. Python only v1 (recommended) or Python + one more?
2. No test suite: labeled lower proof level (recommended) or refuse?
3. Small low-noise rules (recommended) or broader, incl. `shell=True` class?
4. `.bugcheck/` in repo (recommended) or outside?
5. CLI+JSON core, then MCP (recommended), or MCP day one?
6. Standalone tool, or proof-gate layer other scanners plug into
   (recommended framing)?
7. Caps: 5 attempts, 3 context expansions, same failure twice = escalate —
   right numbers?

## Pytest support (added 2026-12-20, Samuel's pick before Step 2)

Runner is detected from the opt-in test-command argv (or explicit
`--runner`), never from repo contents. Pytest results are JUnit XML
(xunit1, for the file attribute) written inside the isolated copy — a proof
gate must not scrape a UI. BugCheck stays stdlib only; the command's own
interpreter provides pytest, and reproduction runs reuse that exact prefix.
Baseline semantics: passed / failures / errors / skipped (skip+xfail
collected, neither passed nor failed) / collected count; a baseline-passing
test becoming skipped is a regression. Gate 2 under pytest: only exit 1 with
assertion-class failures (`AssertionError`, `Failed: DID NOT RAISE`) and zero
errors is red; collection (2), internal (3), usage (4), no tests (5),
fixture errors, skip-only and bare non-assertion exceptions are not red.
Green requires at least one actually passed test, not merely exit 0.
Pytest-style reproductions (`test_*`/`Test*`/imports pytest) run through
pytest; plain assert scripts still run as scripts, even in a pytest repo.
Limits: direct pytest invocation, repo `addopts` apply, IDs are
file::classname::name.

## Script suites + detector exclusion (added 2026-12-20, Samuel's pick)

The real-repo lesson: TokenCrunch's suites are scripts (exit code + PASS/FAIL
lines, zero `def test_`), so BugCheck could scan it and prove nothing. Now a
maintainer may configure `script_suites` instead of a test command: an
explicit frozen list of argv lists or `{name, argv, env}` objects. Never
discovery or a glob (repo contents must not decide what executes, and a
deleted suite must fail the count, not vanish), never a shell, never from an
LLM caller (the Operator adapter keeps it in human config). Runner selection
comes from that configuration alone. Each script runs in its own isolated
copy, timeout per script (persisted), `{BUGCHECK_TREE}` in argv/env points
into the copy so cross-engine suites cannot silently test the canonical tree.

**One script = one named test.** PASS/FAIL lines are a veto plus a gated
corpus, not tests: free-text check names are duplicated, loop-generated over
data that can shrink, and reworded in refactors, so named tests invented
from them would churn on wording and look precise while proving less. Gate 7
still holds each script's check count and identities (0761-0001 g4, below).
Exact semantics, in precedence order: **error** = our timeout (a flag, not
exit 124), could-not-run, signal, or nonzero with import/syntax/missing/
uncaught-traceback markers; **failure** = at least one FAIL line whatever
the exit code (FAIL-but-exit-0 is the lie this runner exists for), an
AssertionError, or any other nonzero exit; **passed** = exit 0 and zero FAIL
lines, silence included. No skip concept: SKIP text with exit 0 reads
passed, stated. FAIL shapes are line-anchored and case-sensitive
(`FAIL`/`FAILED`/`[FAIL]`/TAP `not ok`); `FAILURES: none`, `TOTAL FAIL=0`
and lowercase prose do not match. Line counts are taken on full output
before the stored tail cap, so a FAIL cannot be truncated into green.
Count = configured scripts, each accounted for; baseline keeps per-suite
kind/exit/PASS/FAIL counts plus check-line identities (verdict and TAP
number stripped, duplicates kept, this run's copy/temp paths and durations
normalized; 10,000 lines / 200 chars caps stamped when hit). **Check-line
invariant (0761-0001 g4, Dec 20 2026):** recorded-not-gated was proven
exploitable -- empty the data a suite loops over, break the code, close
PROVEN -- so gate 7 refuses `regression`, naming the lost lines, when a
script's check count shrinks or a baseline identity is gone/renamed
(multiset, so same-count swaps and duplicate losses count). Additions are
always legal; FAIL turning PASS is the same identity. Bounds: errored
scripts on either side exempt (a partial timeout output is not a corpus;
a baseline pass that now errors already refuses), legacy baselines and
capped corpora get count only, silent scripts invent no invariant, and a
corpus whose text legitimately varies beyond the normalized volatiles
(dates, counters, rewording) false-refuses by name -- the stated price.

All seven gates are the core's, unchanged: repro red/green as plain assert
scripts (import/syntax never red), configured scripts protected by
configuration (any name/shape) so edit/delete is `tests_tampered`,
baseline-relative gate 7 (passing lost, count held; pre-existing failures,
liars and timeouts do not block), flaky suite re-run once, escalation as
before. Baseline freshness is a whole-tree digest, so a JS or fixture change
re-baselines too.

**Detector exclusion:** fixture/vendor path components by default (exact
list in README; tests still scan, because a test loader's swallowed except
was the real repo's most real finding), maintainer `--exclude` patterns
(component / path prefix / glob), `--no-default-excludes`. Stated in every
scan result; detector only -- snapshots, protection and suites keep the
files, and un-excluding really scans them. Text file cap raised 1 MB -> 8 MB
(vendored tokenizer tables a suite loads); binaries could not then enter
the text snapshot, observed as two named WASM errors on TokenCrunch
(`real-repo-run/REPORT-script.md`) — the layer built next, below.

## Binary assets (added 2026-12-20, Samuel's pick)

The real-repo lesson again: both TokenCrunch baseline errors were one
1.32 MB crusher WASM a text snapshot could not carry. Binaries now travel
**beside** the text tree, never in it — detectors, packets and text hashing
speak {path: text}, so binary bytes are unreachable from a packet by
construction, not by a filter someone must remember.

**Classification is content, in stated order.** Excluded dirs never enter.
Symlinks are never followed (`symlink_not_followed`): an innocent-named
link to a key outside the repo is exactly how a binary path would smuggle a
secret. Hard secret classes are never read at all — `.env`, `.env.*`,
`.envrc`, `.netrc`, `.npmrc`, `.pypirc`, `.ssh`/`.aws`/`.gnupg` components,
`.pem`/`.key`/`.p12`/`.pfx`/`.kdbx`/`.jks`/`.keystore` suffixes,
`id_rsa`/`id_dsa`/`id_ecdsa`/`id_ed25519*`, and exact
secret/secrets/credential/credentials/private_key stems, text and binary
alike (tightened: a `.env` used to enter the text snapshot while only
packets refused it). Secret-*named* files are excluded unless they are text
source (`test_secrets.py`, `credential_scrubber.py` still work); secret-named
binary is always excluded. A file over both the text cap and the binary
per-file cap is `oversized_file`, unread. Otherwise UTF-8 with no NUL is
text (8 MiB cap, else `oversized_text`) and anything else is binary:
UTF-16/Latin-1 fixtures are assets, a binary renamed `.py` is never scanned
code, and suffixes never decide. Every omission is `{path, reason, size}` in
scan results, the bug record and proof — never silent. Honest edge: a
hardlinked key with an innocent name is not detectable by path, and suites
needing a real `.env` error by name in the baseline.

**Caps.** Default 16 MiB per binary, 64 MiB total; maintainer-configurable
in bytes (`--binary-file-cap-bytes`, `--binary-total-cap-bytes`; human config
only in the Operator adapter) under hard ceilings of 64 MiB / 256 MiB,
over-ceiling refused by name, never clamped. Total allocation is sorted
path order; a file that does not fit is `binary_total_cap` by name and a
smaller later file may still fit. Caps persist; a cap change that moves a
binary in or out moves the whole-tree digest and re-runs the baseline.

**Storage and runs.** Content-addressed bytes in the same object store as
text (sha256, deduped across bugs, atomic write, gate-3 hash-verified),
copied — never hardlinked — into every isolated run: baseline, red snapshot,
green and regression. Only the executable bit travels (0755/0644; setuid
never). Packets name path, short hash and size at most, budget-shrunk with
an omitted count; secret-class exclusions are not named to the LLM at all.

**The gate design, deliberately strict.** Every snapshot binary is
protected like the harness and every new binary is untrusted, because a
binary is the one part of a fix neither detector, packet nor reviewer can
read: a swapped WASM that answers tests correctly, or a new `.so` the fix
imports, is the cheapest cheat available. Gate 3 refuses any unapproved
binary change/add/delete by name (`tests_tampered`; executable-bit-only
counts; a binary turned text/oversized reads as deleted), green/regression
restore the snapshot bytes so a rigged binary never executes, and excluded
files run in no copy at all. Gate 4 is unchanged and text-only: **a binary
change alone never satisfies code-changed, approved or not.** The legitimate
rebuild (changed source, new WASM) is the existing human exception, not a
silent allowance: `human-approve-path` for the named bug, current bytes are
what green/regression run, and result plus proof label the change with
old/new hash+size forever. An approved path that is now excluded (cap,
secret, symlink) refuses rather than proving a tree with it quietly absent.
A bug whose only fix is a rebuilt binary cannot close PROVEN in v1;
dispute/override are the stated exits. Pre-existing exclusions do not block
a correct text fix and ride in proof.

**Hash gate, actual behavior.** Binaries are re-read and re-hashed on every
tree load — a size+mtime stat cache is forgeable with one `utime`, and caps
bound the cost (64 MiB default). The saving is downstream and measured by a
baseline counter in the eval: unchanged hash means no baseline re-run,
nothing refiled, and no re-copy into the object store; changed/removed
binaries are named in scan output. Isolated runs necessarily copy bytes;
isolation is the point. Binaries are relevant tree at assignment: a rebuild
while a bug sat refreshes snapshot, protected set and a re-run baseline
before work starts, never mid-attempt; that refresh is also the legacy-store
migration for unassigned bugs (an assigned legacy bug sees current binaries
as unapproved additions and needs a human exception, honestly).

## Human-filed issues (added 2026-12-20; SPEC coverage 0788-0001)

Full behaviour, gate table, and CLI: README "Human-filed issues". This
section pins the spec-level invariants only, so the two documents cannot
drift into two different designs.

- **Human only.** `human-file-issue` is absent from every LLM tool table
  (core, MCP/OpenAI faces, Operator), test-pinned: an LLM that can file its
  own issue can file itself an easy one. Cold filing (no path/line/symbol)
  or a triage path (a hint, never a gate); optional maintainer tests
  registered at filing time.
- **Frozen record.** Issue text is secret-scrubbed and capped before storage
  (500-char title, 32,768-char body, redactions counted). Filing is
  assignment: the snapshot never refreshes later. Same issue on the same
  tree dedups; same words on a moved tree are a new bug. No
  add-a-path-later API, because the record is frozen in the manifest.
- **Gate 6 not applicable, by name** (`gate6: not_applicable_no_detector`).
  There is no detector to go silent, so `PROVEN` is never reused: status
  `ISSUE_PROVEN`, label `issue_proven`, counted separately in stats, never
  in `proven` or its denominator, issue spend never in the detector
  headline. No suite closes only as `ISSUE_CLOSED_LOWER_PROOF`. The label
  names the bug's ORIGIN (human-filed), never the prover: an agent repro
  closing an issue stamps `ISSUE_PROVEN` with `proof.evidence =
  "agent_repro"`, and no wording may present it as human-verified.
  Stated loss: without gate 6 a weak repro plus symptom mask is easier
  than for detector bugs; the false-close rate for that class is the
  Phase 2 measurement in EVAL.md (2/19 gated closes).
- **Gates 1-5, 7 adapt, never relax.** Linked = repro imports/runs this
  repo's non-test code (maintainer tests linked by human registration); red
  twice for every deciding test; harness unchanged plus frozen maintainer
  objects and the issue record in the manifest; changed = at least one real
  text change outside the harness (Python AST minus docstrings; binaries
  and test files never count); green isolated twice; regressions
  baseline-relative, untouched ids without the maintainer overlay and a
  baseline test the maintainer's patch edited graded with it, named in
  proof, never dropped (0964-0001; semantics and bounds in README and
  `maintainer_superseded_tests`).
- **Maintainer tests** (strict unified-diff patch, whole test files, or a
  command over in-tree tests) are hashed into the object store and manifest
  at filing, dry-applied while a human is present, and materialized only in
  isolated red/green copies. Held-out is a wire promise, not confinement:
  packets/refusals/results carry no maintainer paths, command, output, or
  test names, but frozen objects live in `.bugcheck` and a shell-capable
  agent in that repo can read them.
- **Packet budget** defaults to 8,000 serialized bytes (explicit budgets
  win): scrubbed issue text, counts-and-modules index, capped symbol outline
  for a triage path, never a file dump. Expansions send the next issue-text
  chunk only (3 max).
