# Bugprova real-bug benchmark — pilot prep (2026-12-20)

**Status: 8 pilot human fixes replayed through the REAL core issue path
(`human-file-issue` / `bc.file_issue` + `bc.close`): first 6
`ISSUE_PROVEN`, 2 false rejections (product `utils.py` protected by
name), then, after the filing-tree import discriminator fixed that rule,
**8/8 `ISSUE_PROVEN`, 0 false rejections, 0 env_invalid** on the same 8 —
a regression test of the fix, not an independent rate; see "Re-run after
the helper fix" below. No agent has run; token marketing stays frozen.** This is move 2 of
`../ANTIGRAVITY-GUIDANCE-2026-12-20.md` (>=50 real historical bugs, held-out
maintainer oracles, false-rejection replay, raw provider usage), prepared
lean so the >=50 run is a sampling + environment job, not a design job.

## The core gap, precisely (HISTORICAL — built later the same day)

> **Superseded 2026-12-20:** core now ships `human-file-issue`
> (`bc.file_issue`, cold or triaged, held-out maintainer tests,
> `ISSUE_PROVEN`, gate 6 `not_applicable_no_detector`; core README issue
> section, eval 132/132), and the 8 pilot bugs have been replayed through
> it for real (below). This section and the proposed design after it are
> kept as the record of why the first pilot could not use `close()`; their
> present tense describes v1 before the issue path existed. Core CAN file
> these bugs now.

Bugprova v1 bugs are detector-shaped by construction, and a real historical
issue mostly is not:

1. `file_bug(r, f, tree, baseline)` requires a finding `f` with
   `path/line/symbol/rule/fingerprint/why/code`. There is no human/issue
   entry point. `bugprova_ingest.py` (Ruff/SARIF) also requires path+line
   (+ enclosing symbol) and a same-tool `human-recheck` for gate 6.
2. Gate 1 `test_linked()` requires touching the *flagged* module/symbol.
3. Gate 4 requires *that flagged text file* to change; `symbol_deleted`
   needs a flagged symbol. A cold issue has neither — and pre-localizing it
   from the gold patch would destroy Track A.
4. Gate 6 `fingerprint_present()` needs a detector rule (or external
   recheck, or failing-test). An issue has no detector to go silent.
5. Packets are built around flagged-file context ranges.
6. A maintainer `test_patch` applied in the agent tree is gate-3 tampering
   by construction (protected test files). Naive "replay test+fix through
   close()" therefore scores ~100% rejection and measures nothing.
   Held-out tests may only ever exist in the grader's throwaway tree.

So v1's `close()` would structurally refuse / be unable to file 8/8
pilot bugs. That was a *shape* fact, not a measured false-rejection rate,
and the first pilot FRR below grades the proposed issue-filed gate set,
labeled as such in every output row. **Core was not edited for that pilot;
the issue path was built afterwards and measured separately.**

## Proposed issue-filed bug path (design as proposed; now built in core)

`human-file-issue --title/--body-file [--path PATH]` (human-only, absent
from the LLM tool table, like ingest): snapshot + baseline + protected set
exactly as `file_bug`, with `rule="issue"`, `path=None` (Track A) or a
human-named path (Track B triage), `symbol=None`, fingerprint =
hash(issue text + snapshot digest). Gates:

| Gate | Detector bug (v1) | Issue bug (proposed) |
|---|---|---|
| 1 linked | flagged module/symbol | repro imports a repo package/module (derived from tree, not gold patch); semantic checks unchanged |
| 2 red | snapshot, twice | unchanged |
| 3 harness | protected/poison/binary/manifest | unchanged |
| 4 changed | flagged file | >=1 non-protected text file changed; no symbol rule (none was flagged) |
| 5 green | isolated, twice | unchanged; handshake check generalized to all changed files |
| 6 detector | silent / recheck | **not applicable, and the proof says so** — `PROVEN` is not reused silently: label `issue_proven` (red/green/baseline, no detector) until Samuel decides the naming |
| 7 regressions | baseline-relative | unchanged |

Honest loss: without gate 6, a weak repro + symptom mask is easier than for
detector bugs. That is exactly what the held-out oracle measures
(PROVEN precision / false closes), and why the vacuous-oracle + handshake
checks must not be relaxed for issue bugs. Packet for an issue bug = issue
text + repo index + (Track B only) triage evidence; context expansion by
agent-named path needs its own budget rule — a real design decision, not a
detail to improvise in the benchmark.

As built, core is stricter/narrower in named places (core README governs):
gate 4 Python must differ as AST minus docstrings; semantic
vacuous/handshake checks apply to the agent repro only, never maintainer
tests; gate 7 runs the suite **without** the maintainer overlay and holds
passes + count, with skipped not allowed to grow; held-out is a wire
promise, not confinement (frozen objects live in `.bugprova`).

## Protocol (>=50, pre-register before sampling)

- **Track A cold issue:** identical issue text, no localization, no hints
  (`hints_text` excluded — thread comments often contain the diagnosis),
  depth-1 checkout, remote removed, no network. Conditions: Bugprova vs
  same model/harness without gates. Win honestly on false closes and
  dollars per oracle-verified fix; raw tokens per attempt may be higher.
- **Track B triaged handoff:** fresh worker gets raw triage log vs compact
  Bugprova packet from the *same* triage record (`track_b_packets` refuses
  oracle-shaped keys). Only here is a packet-compression saving legitimate.
- **Oracle:** maintainer F2P all pass + no baseline-relative P2P regression,
  in the grader tree only. Skipped/missing F2P = unresolved.
- **Usage:** raw provider usage verbatim + normalized
  input/cached/reasoning/output (`normalize_usage`); byte estimates are
  `pitch_eligible=False` forever and excluded from headline numbers.
  Cost needs a basis (provider-reported, or price table + date); local
  models report wall time, never an invented price.
- **Stats:** median/IQR, paired bootstrap 95% CI resampling bugs (fixed
  seed), Wilson CIs for rates (0/n has width), cost per verified fix =
  total spend / resolved (failures included). `report()` / `bench.py report`.
- **Sampling (not yet done, decide before seeing results):** stratify by
  repo and difficulty, cap per repo so django/sympy cannot dominate,
  exclude issue-quotes-fix flags from the headline set (report separately),
  publish the instance list + predicate before running agents. Contamination
  caveat is mandatory: SWE-bench Verified is public and likely in training
  data; it measures gate acceptance/pricing better than raw capability.
  A post-cutoff supplement (recent PRs, same schema) is the skeptic-grade
  addition if the numbers are ever marketed.

## Sources and licensing (checked 2026-12-20, web)

- **SWE-bench Verified** (`princeton-nlp/SWE-bench_Verified`, HF): 500 rows,
  2,096,679 parquet bytes (datasets-server `/size`, verified live). Code/
  harness MIT, but the HF dataset card carries **no license tag** and MIT
  code does not relicense upstream content — operative licenses are the
  source repos': flask/seaborn/django/sympy/astropy/scikit-learn
  BSD-3-Clause, sphinx BSD-2-Clause, pytest MIT, requests/xarray
  Apache-2.0, **pylint GPL-2.0 (excluded from pilot)**, matplotlib
  BSD-style. Local evaluation with attribution is clean; do not republish
  the pilot patches as our dataset, and keep `source_license` per instance
  (the harness records it). Official scoring wants Docker (~120 GB
  recommended per its README coverage); **Docker is not present on this VM**,
  which is why the pilot uses depth-1 checkouts + a scratch venv and names
  every environment adaptation.
- **SWE-Gym**: 2,438 tasks / 11 repos (pandas, mypy, moto, dask, MONAI…),
  project Apache-2.0/MIT claims vary by artifact and HF cards are thin;
  heavier repos, training-oriented, known gold-patch failures in sandboxes.
  Good >=50 supplement for repo diversity, worse first pilot.
- Acquisition: datasets-server `/filter` by exact `instance_id`,
  unauthenticated, kilobytes — no whole-dataset download, no credentials.

## Pilot selection (8, and its bias stated)

Smallest, lightest-dependency Verified repos, 2020-2022, non-GPL:
`pallets__flask-5014` (the only flask row), `psf__requests-5414/6028`
(the two newest requests; the other six are 2013-2015), `mwaskom__seaborn-
3069/3187` (both seaborn rows), `pytest-dev__pytest-10051/10081/10356`
(2022). **This is a convenience pilot, biased easy and small; no rate from
it generalizes.** Checkouts: 3.0-8.6 MB each depth-1. Leak flags: 7 clean,
`pytest-10081` issue quotes 1 test-patch line. Environment: Python 3.12.3,
scratch venv (`--system-site-packages`) pytest 7.4.4, Werkzeug 2.2.3,
urllib3 1.26.20, py 1.11.0, hypothesis, pytest-httpbin/mock; system
pandas/matplotlib for seaborn. Era drift is the pilot's main enemy and the
>=50 run needs per-instance environments (SWE-bench specs), not one venv.

## Pilot findings that would have corrupted the >=50 numbers

1. **Parametrize rows look vacuous.** requests-5414/6028 add only
   parametrize cases; the assertion pre-exists. Grading added lines alone
   manufactures 2/8 "vacuous oracle" rejections. Semantic gates now require
   an added test body, else `not_evaluable` by name.
2. **Truncated upstream test ids.** requests-6028: 7/185 P2P ids cut at
   spaces; one not-found id makes pytest collect nothing (= fake total
   regression). Excluded/dropped by name, never guessed.
3. **Absolute-path ids** from the SWE-bench build machine
   (`test_unzipped_paths_unchanged[/location]`): uncollectable anywhere else.
4. **Baseline-relative or nothing.** Our egress-proxy env + drifted deps
   fail requests proxy/timeout P2P at baseline; absolute P2P blames the
   human fix. Gate 7 semantics (passed-before, bad-after) is the grader rule.
5. **Interpreter drift:** flask 2022 conftest + `filterwarnings=error` vs
   Python 3.12 deprecations (`-W ignore::DeprecationWarning`, recorded);
   pytest itself needs the setuptools_scm `_version.py` stub (recorded in
   `env_setup`); Werkzeug>=3 dropped `__version__` flask 2.2 reads.

## Files / rerun

```sh
python3 benchmark/bench.py fetch <instance_id>...   # agent/ + oracle/ split
python3 benchmark/bench.py frr --python /tmp/bcbench-venv/bin/python
python3 benchmark/run_core_pilot.py --scratch benchmark/scratch-core-pilot
python3 benchmark/run_core_pilot.py --scratch benchmark/scratch-core-pilot --diagnose-approved
python3 benchmark/bench.py report runs.json
python3 benchmark/run_frr.py --manifest benchmark/preregistration.json --scratch benchmark/scratch-frr --out benchmark/results-frr
python3 -m unittest discover -s benchmark -v        # mechanics tests
```

`bench.py` (stdlib only; imports two pure static checks from core),
`test_bench.py`, `fixtures/README.md` (synthetic = mechanics, never
evidence), `pilot/agent/*.json`, `pilot/oracle/*.json`,
`pilot/EVIDENCE-frr-pilot.json`, `run_core_pilot.py` (real-core replay +
labeled approved-path diagnostic), `pilot/EVIDENCE-frr-core-pilot.json`
(first real-core run), `pilot/EVIDENCE-frr-core-pilot-after-helper-fix.json`
(re-run; `--note` in the file says what core change separates them).
Trees are scratch (`/tmp/bugprova-bench-trees` originally; the core replay
used project `benchmark/scratch-core-pilot/` because /tmp was 100% full),
re-fetchable, not evidence. A rerun needs a fresh scratch dir — the runner
deletes nothing and refuses a tree that already has `.bugprova`.

## Pilot FRR result

**0/8 false rejections, 8/8 evaluable, 0 env_invalid — Wilson 95% CI
[0, 0.324], so this proves the pipeline, not FRR <=7%.** (0 rejections in
52 evaluable bugs would be needed for a Wilson upper bound under 7% (0/50 = 0.071); the
>=50 target is sized about right.) Gate set = proposed issue-filed gates,
NOT v1 `close()` (which could not file these bugs at the time; core can
now — next section, and it does not get 0/8). Every bug: F2P
genuinely red on base, green after the human fix, no baseline-relative P2P
regression, fix touches no tests/poison/binaries, semantic gates pass where
evaluable. Full rows: `pilot/EVIDENCE-frr-pilot.json`.

| Instance | F2P | P2P run/total | Capped 150 | Baseline-bad | Malformed ids |
|---|---:|---:|---|---:|---:|
| mwaskom__seaborn-3069 | 2 | 94/94 | no | 0 | 0 |
| mwaskom__seaborn-3187 | 2 | 150/248 | yes | 0 | 0 |
| pallets__flask-5014 | 1 | 59/59 | no | 0 | 0 |
| psf__requests-5414 | 1 | 128/130 | no | 6 | 2 |
| psf__requests-6028 | 2 | 150/185 | yes | 3 | 7 |
| pytest-dev__pytest-10051 | 1 | 15/15 | no | 1 | 0 |
| pytest-dev__pytest-10081 | 1 | 60/63 | no | 25 | 3 |
| pytest-dev__pytest-10356 | 1 | 65/79 | no | 0 | 14 |

Not covered by 0/8, stated plainly: `fix_handshake` not evaluable on 8/8
(not generalized to issue bugs yet); vacuous/behavioural not evaluable on
3/8 (parametrize rows / unparseable fragment); P2P capped at 150 on 2/8;
pytest-10081 had 25/60 P2P already bad at baseline in our drifted venv, so
its no-regression evidence is weak; single red/green runs in the grader
(Bugprova itself runs repros twice); convenience sample, easy/small bias.

## Real-core pilot result (2026-12-20, `run_core_pilot.py`)

**2/8 false rejections (25%), 8/8 evaluable, 0 env_invalid — Wilson 95% CI
[0.071, 0.591].** Proposed gates said 0/8 [0, 0.324]; the real gates found
a rule the diff-geometry pilot could not see. n=8 convenience sample, so
25% is not a population rate — but the mechanism is deterministic: any
honest fix that must edit a protected product `utils.py` refuses, every
time, until a human intervenes.

Method, exactly: cold issue (`path=None`, no agent repro) filed with
`bc.file_issue(..., test_command=[venv python, -m pytest, -q,
-p no:cacheprovider, -W ignore::DeprecationWarning, <clean P2P ids>],
timeout=600, maintainer_tests={command: <same + F2P ids>, patch:
test_patch, held_out: True, env})`; flask/pytest env
`PYTHONPATH={BUGPROVA_TREE}/src:{BUGPROVA_TREE}`, plus `MPLBACKEND=Agg`,
`PYTHONHASHSEED=0` (named, since core's allow-listed env drops them).
Malformed P2P ids cleaned with bench logic, then base-uncollectable ids
dropped by name at a collect-only preflight (core has no drop-and-retry;
one bad id makes pytest collect nothing). GOLD patch applied externally
to the agent tree only; the test patch never touched it. `bc.close()`.
Filing ran the P2P baseline once; close ran F2P 2x red + 2x green + gate 7
(gate 3 refusals stop before green). Whole run 257 s wall. Held-out is a
wire promise, not confinement (`.bugprova` is readable in the scratch
tree) — irrelevant here, there is no agent; the grader applied the gold
patch. Full rows: `pilot/EVIDENCE-frr-core-pilot.json`.

| Instance | Core verdict | F2P | P2P run/total | Dropped malf./uncollectable | Baseline bad | Gate 7 |
|---|---|---:|---:|---:|---:|---|
| mwaskom__seaborn-3069 | ISSUE_PROVEN | 2 | 94/94 | 0/0 | 0 | 94/94 pass |
| mwaskom__seaborn-3187 | **refused `tests_tampered`** | 2 | 248/248 | 0/0 | 0 | not reached |
| pallets__flask-5014 | ISSUE_PROVEN | 1 | 59/59 | 0/0 | 0 | 59/59 pass |
| psf__requests-5414 | ISSUE_PROVEN | 1 | 127/130 | 2/1 | 5 | 122 pass, 5 still bad |
| psf__requests-6028 | **refused `tests_tampered`** | 2 | 175/185 | 7/3 | 0 | not reached |
| pytest-dev__pytest-10051 | ISSUE_PROVEN | 1 | 15/15 | 0/0 | 1 | 14 pass, 1 still bad |
| pytest-dev__pytest-10081 | ISSUE_PROVEN | 1 | 57/63 | 3/3 | 25 | 32 pass, 25 still bad |
| pytest-dev__pytest-10356 | ISSUE_PROVEN | 1 | 65/79 | 14/0 | 0 | 65/65 pass |

**The finding:** core protects helper-shaped modules a protected test
directly imports (`_HELPER_SHAPED`: helpers/utils/fixtures/support/
testing/...), and product `seaborn/utils.py` and `requests/utils.py` match
it. Both gold fixes must edit exactly that file, so gate 3 refuses
`tests_tampered: protected changed/deleted: ['<pkg>/utils.py']` — and
burns a counted attempt (1/5) for an honest fix. A cold issue has no
`bug_path` exemption; a detector bug flagged in that file, or a triage
path naming it, would be exempt, which is backwards for Track A. Also
protected in these trees: `requests/_internal_utils.py` (product),
`seaborn/_testing.py` (genuinely test-only — the rule's intended target).
Plausible discriminator, not implemented or decided here: a module other
product code imports is product (`seaborn/utils.py` is imported across
`seaborn/`, `_testing.py` only by tests). **Counterfactual diagnostic
(headline unchanged):** `human-approve-path` for that one path, then
re-close — both go `ISSUE_PROVEN` (seaborn gate 7 248/248, requests
175/175, F2P red exit 1 / green 0). The protected-utils rule is the sole
blocker on both; nothing downstream was hiding.

Differences vs the proposed pilot, beyond the verdict: P2P uncapped
(248 and 175 vs 150 caps); gate-7 suite runs **without** the maintainer
overlay, so test-patch-added P2P ids cannot be in it — 1 dropped on
requests-5414 (a new parametrize row), 3 on pytest-10081 (new
`test_pdb_teardown_skipped_*` cases), plus requests-6028's 3 absolute-path
ids; the >=50 protocol should ride test-patch-added P2P in the maintainer
command instead of dropping them. F2P twice each way; gate 7 stricter
(passes + count held, skipped may not grow, flaky re-run); real gate 3/4
tree hashes/AST change instead of diff screens; maintainer semantic
checks not applied (the pilot's 3/8 not-evaluable and 8/8 handshake
unknowns are now a stated core choice, not unknowns — agent-repro
handshake still unmeasured on real bugs); isolated copies have no `.git`
and a scrubbed env (requests-5414 baseline-bad 5 here vs 6 in the pilot;
the fe80 test passes in core isolation). No snapshot truncated; flask's
`tests/test_apps/.env` is secret-class excluded from the snapshot (the
selected P2P did not need it; a full suite might). Weaknesses carried
over: pytest-10081 no-regression evidence is still weak (25/57 bad at
baseline in the drifted venv), one venv not era environments,
convenience/easy sample, no agent, no false-close measurement. Smaller
core observations: `file_issue` returns `baseline: true` with no counts,
so a human is not told 25/57 were already bad; proof `regression_run`
carries no suite exit (baseline does). (Both fixed with the helper rule
below, fix-it 0795-0001, plus `approved_exception` on the changed-file
entry itself; the test-patch-P2P and `.env`-fixture protocol items are
open 0796-0001.)

## Re-run after the helper fix (2026-12-20, fix-it 0794-0001)

**0/8 false rejections, 8/8 `ISSUE_PROVEN`, 8/8 evaluable, 0 env_invalid
— Wilson 95% CI [0, 0.324], against 2/8 (25%) [0.071, 0.591] before.**
Same 8, same protocol and runner, fresh scratch
(`scratch-core-pilot-after-helper/`, TMPDIR in the project, /tmp full), no
`human-approve-path` anywhere, 396.6 s process (longer than 257 s because
gate 3 no longer stops two bugs before green/gate 7). **What this is and
is not:** these are the bugs that taught the fix, so 0/8 is a regression
test proving the mechanism, never an independent FRR estimate — and the
CI still admits 32%. The >=50 run is the first honest rate. Full rows:
`pilot/EVIDENCE-frr-core-pilot-after-helper-fix.json`.

The rule now: a helper-shaped module a protected test directly imports is
protected only if it is **test-only in the filing tree**. Product seeds are
the non-test, non-helper-shaped Python outside docs/examples/benchmarks;
import-edge reachability from there is product (`app -> helpers -> utils`
vouches both), while helper-only cycles, self-imports, orphans and docs
examples vouch nothing, and the protected set is a wall, not a bridge.
Relative imports resolve per importer package — requests product code
imports `.utils` **only** relatively, so an absolute-only graph would have
kept the false rejection; `tests/.utils` stays `tests/utils.py`. Src/lib
aliases resolve (full path wins a claimed name), function-level imports
count (flask's lazy `.testing`), exact `if TYPE_CHECKING:` bodies do not.
Filing tree only, frozen in the bug and its manifest: an agent adding
`import helpers` at fix time unprotects nothing (eval cheat case), and
assignment refresh never shrinks a detector bug's protected set, so an
import planted during one bug cannot unprotect the next. Residuals, in
core README too: a public leaf `utils.py` no product file imports,
dynamic-only imports, and docs/tests-only utils still need the labeled
human approve-path.

Measured per tree: seaborn-3187 `ISSUE_PROVEN` editing
`seaborn/_core/scales.py` + `seaborn/utils.py`, gate 7 248/248, F2P red 1 /
green 0, protected 45 -> 44 with `seaborn/_testing.py` still the only
helper-shaped non-test file protected; requests-6028 `ISSUE_PROVEN`
editing `requests/utils.py` alone, 175/175, protected 22 -> 20
(`_internal_utils.py` cleared too). Flask/pytest protected counts did not
move (75, 161) for the opposite reason: the old full-path index never saw
their src candidates at all, and the newly visible ones
(`src/flask/helpers.py`, `src/flask/testing.py`,
`src/_pytest/assertion/util.py`, `src/_pytest/fixtures.py`) are all
product-reached — a src test-only helper would now protect, unit-pinned,
where before it was a silent hole. Every other row reproduced its first
run exactly (P2P denominators, baseline-bad 5/1/25, changed files), now
with baseline counts in the filing result (pytest-10081 filed as count 57,
passed 32, failures 25) and a gate-7 exit in proof (1 where the suite was
already bad, 0 elsewhere). Core proof beside the pilot: eval 132/132, 0
false closes (product-utils honest, test-only tampering, planted import,
approved-and-labeled), discriminator units 4/4, tests 80/80, Operator
8/8, bench 9/9. One provenance note: a parallel 0786 edit landed in
`bugprova.py` mid-pilot; the pilot process held the pre-0786 core in
memory, and the combined core was re-proven eval 132/132 afterwards.

## 0796 protocol and the generalized runner (`run_frr.py`, 2026-12-20)

`run_core_pilot.py` stays the pilot regression record; `run_frr.py` is the
>=50 instrument (stdlib, real `bc.file_issue` + `bc.close`, cold issue, gold
patch externally, test patch never in the agent tree). Fix-it 0796-0001,
implemented as pre-registered protocol in the runner's docstring:

1. **Test-patch-added P2P are graded, never dropped, never appended to the
   F2P command** (F2P green is absolute; one drift-bad overlay row would
   false-reject the human fix). Every P2P id is classified by **collection
   only, before any pass/fail is seen**: `gate7_p2p` (collectable on base),
   `overlay_p2p` (only the test patch creates it), `ungradeable` (malformed
   upstream truncation, or collectable nowhere — absolute build-machine
   path parameters get that reason label only when uncollectable; a
   collectable `test_param[/etc]` is graded). Duplicates are named too.
   Every row carries per-id classification and `dropped_by_name` counts, so
   denominators always reconcile against PASS_TO_PASS. The overlay check has
   **its own overlay baseline**: base+maintainer overlay run exactly those
   ids, then fixed+overlay, baseline-relative in gate 7's sense (bad at
   overlay baseline cannot false-reject; passed-before/bad-after, skipped
   included, is regression evidence, re-run once on both sides before it
   counts). A confirmed overlay regression is
   `env_invalid/overlay_regression` with the core outcome kept beside it
   (drift vs true regression is unknowable without the upstream era env) —
   never silently accepted, never a gate false rejection. Grader copies
   mirror core isolation (no `.git`, no store, no secret-class, no symlinks);
   core also caps snapshot size/binaries and the copies do not, stated per row.
2. **Secret-class fixtures are a named env class, never a gate verdict, and
   the exclusion is not weakened** (`bc.secret_class` imported, contents
   never read). `env_invalid_class="secret_fixture"` requires the failure
   output to actually name an excluded secret path (or its basename in a
   missing-file error); mere presence is recorded as a candidate and proves
   nothing. Maintainer refusals and unrunnable core baselines get a grader
   diagnostic on the scrubbed copies, because core withholds held-out output
   and an exit code cannot tell secret-fixture from deps from a snapshot cap.
   If the grader verifies red->green and core refused anyway, that **is** a
   false rejection; if the grader runs a baseline core cannot, the row is
   `refusal_diagnostic_needed` and the headline is provisional until resolved.

Runner mechanics: pre-registered manifest (canonical schema in the docstring;
also ingests `preregistration.json` as registered — strata primary/reserve,
data in `frr50/` — and implements its reserve rule as a pure, unit-tested
decision: same repo, hash order, only for an env_invalid, re-decided after
every reserve; a seeded manifest's reserves are restored to registered
sha256 order, because `frr50/manifest.json` lists them sorted by id — both
files now load to the same 96 instances in the same reserve order),
per-instance era venv specs (`python`/`python_version`,
`venv.packages/requirements`, `pythonpath`, `pytest_args`, `env`,
`setup_commands`, `adaptations`; or a runner-side `--env-specs` file with
defaults/repos/instances, merged under the manifest), spec-hashed venv reuse,
freeze + adaptations in every row, one evidence row file per instance with
resume/skip and summary rebuilt from rows, timeouts per test run / checkout /
venv, env_invalid always classed (checkout, interpreter, deps,
secret_fixture, timeout, upstream_ids, unsupported_runner,
overlay_regression, oracle_drift, patch, core_isolation, data, unknown),
Wilson CI + per-repo breakdown, **pilot 8 forced out of the headline** even
if a manifest lists them as headline. Nothing is deleted: existing trees get
`-attemptN`, changed venv specs get fresh directories.

**Scope caveat as first written (superseded by the adapter section below): pytest nodeids only.**
Django (`test_x (module.Class)`, `tests/runtests.py`, 20 primary) and sympy
(bare function names, `bin/test`, 14 primary) come out
`env_invalid/unsupported_runner`, named, with same-repo reserves attempted
by the rule and equally unsupported — so as-is this runner can evaluate at
most the sphinx/xarray/pytest/requests strata (38 primary), below the
registered 52-evaluable sizing. A django/sympy adapter (core unittest
runner for django is the plausible route; sympy ids need test-file mapping
from the test patch) must be built and proven as its own job before the
>=50 run, or the shortfall reported as registered. It was deliberately not
improvised into this runner unproven. The repo is imported from the tree via
PYTHONPATH, never pip-installed (editable would make core's red copy import
the fixed canonical tree); in-tree compiled extensions need a manifest setup
command or stay out of scope. Era interpreters other than 3.12.3 do not exist
on this VM: a `python_version: "3.9"` spec is `env_invalid/interpreter` by
name, not a silent 3.12 run.

**Proof (2026-12-20, pilot bugs, NOT a rate):** mechanics 31/31
(`test_bench.py` 9 + `test_run_frr.py` 22: classification incl.
absolute-collectable and duplicates, baseline-relative overlay incl.
baseline-bad/skipped-after, secret-fixture evidence, reserve rule, strata
ingestion, real-pytest collect/run with same-named tests in two classes,
scrubbed copy). Real re-run in fresh scratch, depth-1 checkouts fetched,
pilot shared venv (not era — recorded adaptation),
`pilot/overlay-proof-manifest.json` -> `pilot/overlay-proof/`:

| Instance | Core | P2P gate7/overlay/dropped/total | Overlay | Wall |
|---|---|---:|---|---:|
| psf__requests-5414 | ISSUE_PROVEN | 127/1/2/130 | `test_invalid_url[InvalidURL-http://*example.com]` passed baseline and fixed | 46 s |
| pytest-dev__pytest-10081 | ISSUE_PROVEN | 57/3/3/63 | 3 `test_pdb_teardown_skipped_*` passed baseline and fixed | 78 s |
| pallets__flask-5014 | ISSUE_PROVEN | 59/0/0/59 | none; `tests/test_apps/.env` recorded secret-class excluded, not classed as a failure | 50 s |

The 4 P2P the pilot dropped are now graded and clean; gate-7 numbers
reproduce the pilot exactly (127 count/122 passed, 57/32 with 25 baseline-bad,
59/59); headline n=0 because all three are pilot, as designed. Era-venv
plumbing proven synthetically (venv built, pytest 7.4.4 pinned, spec-hash
reuse, missing 3.9 -> `interpreter`); no era venv has run a real instance
yet, and the overlay regression / secret_fixture / reserve paths are proven
synthetically, not yet seen on a real bug.

```sh
python3 benchmark/run_frr.py --manifest benchmark/preregistration.json \
    --scratch benchmark/scratch-frr --out benchmark/results-frr \
    --python /path/to/default-venv/bin/python   # or --env-specs era.json
python3 benchmark/run_frr.py --manifest benchmark/pilot/overlay-proof-manifest.json \
    --scratch benchmark/scratch-frr-proof --out benchmark/pilot/overlay-proof
```


## Django/SymPy adapters — and the snapshot cap they found (2026-12-20)

Built in `run_frr.py` (+ `django_runtests.py`, `diagnose_snapshot_cap.py`),
same 0796 protocol, proven on two **non-registered canaries** (neither
primary nor reserve, headline=false, coverage-picked, NOT a rate; no
registered result burned, no reserve consumed, no amendment needed):
`adapter-canary/manifest.json`, rows in `adapter-canary/results-shipping-core/`
and `adapter-canary/results-cap-diagnostic/`. Mechanics now 39/39.

**Django.** Upstream ids are not just dotted: 349 of the registered
stratum's 2,825 ids (including primary F2P) are docstring first lines as
bare sentences, because unittest `descriptions=True` prints those. That
same display option would blind core gate 7 to most Django tests (docstring
tests get no named verdict line; count held, no named pass lost). The
adapter therefore changes exactly one display option — `descriptions=False`
— and executes the tree's own `tests/runtests.py` (`-v 2 --parallel 1
--noinput --buffer`, flags probed per era); settings/DB/checks/exit/stderr
are upstream's, and core judges with its shipping unittest route, named
explicitly for suite and maintainer. No benchmark parser sits between
Django and the gates. Classification is collection-only: list mode does
real runtests setup and enumerates DiscoverRunner's suite for the test-patch
apps without running a body; dotted ids must be collected, a unique
docstring maps to its test, a shared docstring is
`ungradeable/ambiguous_docstring:N_tests`. Grader overlay/diagnostic runs
aggregate subTest verdicts; unittest ERROR is a real red (unlike pytest
setup error), and a runtests crash with no `Ran N` is unrunnable, never
baseline-bad.

**SymPy.** Bare names map by AST (never import) to definitions in the
test-patch files first — the files upstream ran — else a unique tree test
definition; several = `ambiguous_test_name`, parametrized bare names and
absent names named ungradeable. Mapped nodeids run under real pytest
(SymPy's own conftest/marks), not `bin/test`: slow tests upstream never ran
cannot be in P2P, xfail reads JUnit-skipped, timeouts stay named.

**The blocker is core's 20 MiB text snapshot cap, not the adapters.**
Django canary tree ~32.7 MiB text / 11.7 MiB protected, SymPy ~26.0 / 8.1;
priority-first + sorted fill cuts 589 `django/` and 297 `sympy/` product
.py files from the filing snapshot, so the red copy cannot import. Shipping
core: both canaries baseline clean (Django 2/2, SymPy 62/62), grader
verifies F2P red->green, close refuses `maintainer_not_red` =
false_rejection under 0796, snapshot_truncated=true. Labeled diagnostic
(cap 128 MiB in that process only, headline instances refused, NOT shipping
core or a cap decision): **both ISSUE_PROVEN** — Django red 1/green 0,
gate 7 2/2 (P2P 2 gate7 / 0 overlay / 1 ambiguous-docstring dropped of 3;
docstring F2P mapped, real sqlite test DB), SymPy red 1/green 0, gate 7
62/62 (62/0/0 of 62). So the cap is the sole blocker on these canaries, and
the >=50 run must not start on django/sympy (likely sphinx/xarray deserve a
size check too) until Samuel decides cap size / product-before-docs
priority / per-repo config — or the run knowingly measures a deterministic
cap false-rejection. **Core fixed 2026-12-20 (0823-0001), canary re-run
still owed:** default text snapshot cap 128 MiB (both canary trees, 32.71
and 25.97 MiB, fit whole — the same cap the labeled diagnostic proved
ISSUE_PROVEN on both), human-configurable under a 512 MiB ceiling, never
an LLM tool; deterministic priority/tests/product/runtime/documentation
order, documentation the only cuttable tier (named in record and proof),
essential-over-cap refusing at filing as `snapshot_truncated_product`
instead of `maintainer_not_red` at close. Eval 137/137 (5 new snapshot
cases), tests 93, Operator 8, benchmark mechanics 39 (1 skipped). The
shipping-core django/sympy canary re-run was NOT executed in that pass: a
security check flagged the canary checkout contents and executing them
needs Samuel's explicit go-ahead, so no new canary row exists yet and the
diagnostic rows must not be relabeled shipping-core. Until that re-run
lands, 0823-0001 stays open. Not yet seen real: django/sympy overlay P2P (both
canaries 0; classification/overlay mechanics synthetic), era (2019-2022)
trees on Python 3.12.3, optional-dep skips (cache/GIS/Pillow etc.).

```sh
python3 benchmark/run_frr.py --manifest benchmark/adapter-canary/manifest.json \
    --scratch benchmark/scratch-adapter-canary \
    --out benchmark/adapter-canary/results-shipping-core
python3 benchmark/diagnose_snapshot_cap.py --manifest benchmark/adapter-canary/manifest.json \
    --scratch benchmark/scratch-adapter-cap-diagnostic \
    --out benchmark/adapter-canary/results-cap-diagnostic
```


## Next step

1. ~~Build `human-file-issue`; fix the helper-shaped protected rule~~ —
   both built and measured above (0794-0001). Re-run these 8 after any
   further gate change; the runner is the regression test, and its 0/8
   must never be quoted as a rate.
2. ~~0796 overlay P2P + secret-fixture class + generalized runner~~ — built
   and proven above (`run_frr.py`). Remaining before the >=50 FRR run: a
   the shipping-core django/sympy canary re-run (cap fixed in core,
   0823-0001 above; executing the canary checkouts needs Samuel's explicit
   go-ahead after a security flag), era env specs per stratum, then FRR first
   (cheap, no model), agents second.
   Agent-repro gates (linked/vacuous/handshake) are still unmeasured on real
   bugs; only agent runs measure them.
3. Agent runs need a provider-usage-capturing harness seat; local 9B can
   run Track B for wall-time, but pitch numbers need raw provider usage.
