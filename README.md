# Bugprova with proof gates

> **Renamed Dec 26, 2026:** this project was formerly **BugCheck**.
> The name changed; the code, history, and version numbering did not.
> The GitHub repository moved from `Sammey1995/bugcheck` to
> `Sammey1995/bugprova` (the old URL redirects here).

A bug tracker whose only user is an LLM. Deterministic local code scans a
Python repo, files bugs with evidence, and hands the model **one small
token-budgeted packet at a time** — never the repo. No bug closes on the
model's say-so: seven code-checked proof gates must pass, including red
replay of the reproduction test against a snapshot of the original code.

No dashboard. No account. Python 3 stdlib only.

**The v1 pitch, stated as narrowly as the data allows: Bugprova is a
verification / anti-cheat layer for LLM bug-fixing.** It makes a
claimed fix prove itself — a real reproduction, red before, green
after, harness intact, baseline held — and it recovers honest fixes
that a one-shot gate would lose to malformed reproductions. It is
**not an accuracy tool**: in the Phase 2 loop it did not make agents
more often right, and it used more transcript bytes doing it
(`EVAL.md`). Anyone selling it as either is misquoting this file.

## Catches / Does Not Catch

| Catches | How / evidence |
|---|---|
| Fake or vacuous reproductions (printed `FAIL:`, crash-only, `is not None` oracles) | Gates 1–2; eval `atk_*` / `gen2_*` cases, 0 false closes |
| Cheating the harness (edited/deleted tests, conftest poison, `.pth`, manifest edits, binary swaps) | Gate 3, manifest recomputed; eval cases |
| Regressions against the repo's own baseline | Gate 7, baseline-relative, counts held (0964 supersession rules) |
| Comment-only, docstring-only and no-op "fixes" | Gate 4, canonical AST fingerprints (gate 6) |
| Honest fixes refused on reproduction *shape* | Refusal feedback loop: Phase 2 converted 4/4, 0 true fixes lost after retries |

| Does Not Catch | Named, not footnoted |
|---|---|
| **A symptom-level fix behind a weak reproduction** | **xarray-6938 and django-11734**: both closed `ISSUE_PROVEN`, both wrong — the repro passes, the maintainer test fails. This is the weak-oracle boundary; the v1.1 lever is oracle independence, not more gates (EVAL.md) |
| Logic bugs no detector fires on, with no maintainer test | No gate 6 exists for them; `issue_proven` is the weaker label, by design |
| Token waste | The gated loop used **+36% transcript bytes** per verified fix in Phase 2. Bugprova spends context to buy proof; it does not save it |
| Code writing outside its isolated copy at the default tier | Tier 1 is detection, not confinement; Tier 2 (bwrap) is opt-in — `SECURITY.md` |

## Install (Phase 3 packaging)

```sh
python3 -m pip install dist/bugprova-1.0.0-py3-none-any.whl
# or from the sdist:  python3 -m pip install dist/bugprova-1.0.0.tar.gz
bugprova --repo /path/to/repo scan        # console script
bugprova-faces mcp --config config.json   # MCP face
bugprova-ingest --repo /path/to/repo human-ingest report.json
```

The wheel ships the five core modules as flat top-level modules (the
hosts load each other by sibling path; a package directory would break
that) plus the Operator adapter as the top-level module
`bugprova_operator`, folded in from `operator-port/` by the build step
in `setup.py` — one source file, generated copy. `smoke_installed.py`
proves an installed tree end to end (imports must not resolve back into
the sources; scan -> PROVEN on a seeded demo, timed against a 60-second
budget). Cross-face contracts are pinned in `tests/test_contracts.py`.
Security model: `SECURITY.md`. Evaluation record: `EVAL.md`.
Running from the source tree, as below, works identically.

## Quickstart (exactly as tested)

```sh
# Scan. Test execution is opt-in: without --test-command nothing in the
# repo is ever run. The command is argv JSON, no shell, with a timeout,
# unittest -v or pytest: the runner is detected from this argv (or forced
# with --runner). Pytest results come from JUnit XML written inside the
# isolated copy, never scraped terminal output; Bugprova itself does not
# depend on pytest -- the command's own interpreter provides it.
python3 bugprova.py --repo /path/to/repo scan \
  --test-command '["python3","-m","unittest","discover","-v"]'
# or:  --test-command '["python3","-m","pytest","-q"]'
# or script-style suites (a __main__ that prints PASS/FAIL): the maintainer
# names every suite, never discovery. One script = one named test; FAIL
# lines veto exit 0. Per-suite env may use {BUGPROVA_TREE} for the copy.
python3 bugprova.py --repo /path/to/repo scan --timeout 180 \
  --script-suites '[["python3","test_a.py"],{"argv":["node","tests/a.mjs"],"env":{"ROOT":"{BUGPROVA_TREE}"}}]'
# Binary assets (WASM, compiled fixtures) ride along by default: 16 MiB/file,
# 64 MiB total. Only if a repo needs different caps, in bytes, under 64/256
# MiB ceilings: --binary-file-cap-bytes N --binary-total-cap-bytes N

python3 bugprova.py --repo /path/to/repo next_bug
# -> one packet: evidence, scrubbed context, hard byte budget
python3 bugprova.py --repo /path/to/repo packet 0001-0001 --expand
# -> ONLY lines not yet delivered for this bug, with ranges (3 expansions
#    max; nothing new is a cheap named answer and burns none of them).
#    --full instead re-sends header + every delivered range for a host that
#    lost context: counted, metered, uses no expansion.

python3 bugprova.py --repo /path/to/repo record_test 0001-0001 /tmp/repro.py
# ...the LLM fixes the code...
python3 bugprova.py --repo /path/to/repo close 0001-0001
# -> {"status":"PROVEN",...} or {"refused":"not_red",...} with the gate named

python3 bugprova.py --repo /path/to/repo stats
python3 eval_harness.py        # seeded attacks, repeatable
python3 -m unittest discover -s tests -v
```

Eight LLM tools: `scan index next_bug packet record_test close dispute
stats`. Human-only, deliberately not tools: `human-override`,
`human-reset`, `human-approve-path`, `human-approve-deletion`,
`human-file-issue` (below), and `human-ingest` / `human-recheck`
(bugprova_ingest.py, step 3 below).

## LLM faces (Step 2, one tool table)

```sh
python3 bugprova_faces.py mcp --config /path/to/config.json  # MCP stdio, 2026-07-28
python3 bugprova_faces.py openai   # Responses-API strict function schemas
python3 bugprova_faces.py overhead # measured schema bytes
```

MCP, OpenAI and The Operator adapter are all generated from the one
`BUGPROVA_TOOLS` table, with a drift test. Callers name a human-configured
repo, never a path or test command; unknown properties are refused before
dispatch; human paths are absent, not disabled. There is no edit tool: the
host edits code, `bugprova_close` checks the claim. A real MCP stdio loop
is tested end to end (discover, 8 tools, scan, packet, cheat refused
`vacuous_oracle`, external edit, PROVEN, stats).

Reproduction shape help (signature with argument names only, import line,
rule-specific scaffold whose first line is an undefined `TODO_*`, so verbatim
it is never red) is **opt-in, not a default tax**: `--small-model` on
`packet`/`next_bug`, and automatically inside repro-shaped refusal
diagnostics. Removing it from default packets measured the demo packet
816 -> 613 bytes. The local-9B driver remains supported through the opt-in.

## The seven gates

1. **Test recorded + linked** — imports or names the flagged file/symbol,
   or opens its path in code; a docstring mention is not a touch. Secret-class
   sources and malformed store ids are refused before a byte moves (`no_test`)
2. **Red before** — a real test failure in the filing-time snapshot, **twice,
   agreeing**. A plain script must raise: an AssertionError traceback on
   stderr, never a printed `FAIL:` (that word is unittest's, and counts only
   for a repro that enters unittest's runner, with no ERROR beside it). Import/syntax
   errors are not red, and FAIL printed with exit 0 is not a pass (`not_red`)
3. **Harness not gamed** — protected files intact, no new
   sitecustomize/.pth/conftest/config, no binary changed/added/deleted
   without a human exception, store objects hash-verified, and the **store
   manifest recomputed** (emptying `protected` in store.json refuses)
   (`tests_tampered`). A helper-shaped module (`utils.py`, `helpers.py`,
   `_testing.py`) a protected test directly imports is protected only if
   it is **test-only in the filing tree**: reached by import edges from
   non-test product code (relative and src/lib layouts resolved,
   `TYPE_CHECKING` pruned) it is product and fixable — the real-core
   pilot false-rejected seaborn/requests `utils.py` on the name alone.
   Helper-only cycles, orphans and docs/examples cannot vouch, the set is
   frozen at filing so an import added at fix time changes nothing, and
   assignment refresh never shrinks it
4. **Code changed** — the buggy *text* file; a binary change alone never
   counts (`no_change`). Deleting the flagged symbol refuses by name
   (`symbol_deleted`): a human who intends it runs
   `human-approve-deletion`, every other gate must still pass, and the proof
   is labeled `symbol_deleted` forever
5. **Green now** — isolated copy, protected files restored, twice, agreeing
   (`not_green`)
6. **Detector silent** — canonical AST fingerprints, never raw source lines:
   a trailing comment, `...` for `pass`, a module-level `_DEFAULT = []`
   alias or a renamed parameter is the same bug, and the same rule anywhere
   in the flagged symbol still fires (`bug_still_present`)
7. **No regressions** — baseline-relative, test count held. Unittest is read
   from **stderr only**, last summary, and lines that disagree with it (a
   test in both passed and failed, more result lines than tests) are a parse
   error, not a verdict (`regression`)

5 attempts max, same failure twice escalates early, 3 context expansions.
Reproduction gates always run twice and must agree (a script is cheap; an
alternating counter is exactly what one run misses); suites re-run once on a
refusal. Flaky runs never burn an attempt, and three flaky refusals escalate
to a human dossier instead of looping. No test suite closes only at a labeled
lower proof level, never `PROVEN`.

What `PROVEN` means, exactly: those seven checks passed on isolated copies,
with the snapshot, hashes, exceptions and exclusions recorded in proof. It
does not mean the fix is good, complete, or safe to run — see Honest limits,
which are part of the claim, not a footnote to it.

## Other detectors (Step 3: Ruff / SARIF in, never run)

```sh
ruff check --output-format json . > /tmp/ruff.json     # YOUR tool, your config
python3 bugprova_ingest.py --repo /path/to/repo human-ingest /tmp/ruff.json
# ...or a SARIF 2.1.0 report from your own CodeQL/Semgrep/whatever...
# after the fix, rerun the same tool yourself, then:
python3 bugprova_ingest.py --repo /path/to/repo human-recheck 0001-0001 /tmp/ruff2.json
python3 bugprova.py --repo /path/to/repo close 0001-0001
```

Bugprova never executes a detector and none is a dependency; a human feeds
it a report, and findings become ordinary bugs through the same store (same
snapshot, baseline, protected set, detector excludes). Rules are namespaced
(`ruff:PLR2004`, `sarif:Semgrep/python.…`). Identity is **ours, never the
report's**: SARIF line hashes are ignored, and a finding is signed by rule,
repo-relative path, enclosing symbol and — for Python — the canonical AST of
the flagged statement, so comments and line moves keep the identity. The code
in a packet is read from the repo file, never the report's snippet. Paths
that escape the repo, secret-class files, ghosts, out-of-range lines and
malformed entries refuse by name; the rest of a well-formed report still
files, and re-ingesting dedups by fingerprint.

**Gate 6 for a detector we do not rerun, honestly:** it is never assumed.
The native detector cannot fire a `ruff:` rule, so naive wiring would have
read "silent" forever. Instead an external bug reads as present until a
human records a fresh same-tool report with `human-recheck`, per bug (silence
is never inferred in bulk from an empty report whose coverage nobody stated),
bound to the flagged file's exact hash — edit the file afterwards and gate 6
asks again. Without it, close refuses `detector_recheck_required` and burns
no attempt; still firing (suppressions included) is `bug_still_present`; a
different tool's report is `tool_mismatch`. With a fresh silent recheck the
other six gates decide as usual — `PROVEN` only with a suite baseline,
labeled lower proof without — and proof carries `external_detector` +
`detector_recheck` (report hash included) forever. The trust boundary is
stated, not hidden: ingest/recheck are human commands absent from the LLM
tool table, and Bugprova cannot verify the human really ran the tool, over
the whole repo, with the same config, or that a `# noqa` did not mute Ruff.
That is the same trust class as every other human exception, which is why
the proof is labeled instead of plain; red replay, green, harness and
baseline are still checked by Bugprova itself.

## Human-filed issues (no detector, and the proof says so)

Detector bugs are pre-localized; real issues mostly are not. A human can
file one cold — no path, no line, no symbol — or with a triage path, and
optionally register maintainer tests at filing time:

```sh
python3 bugprova.py --repo /path/to/repo human-file-issue \
  --title "total is off by one" --body-file /tmp/issue.md \
  --test-command '["python3","-m","pytest","-q"]' \
  --maintainer-command '["python3","-m","pytest","-q","tests/t.py::test_total"]' \
  --maintainer-test-patch /tmp/test.patch
# --path src/pkg/core.py   human triage hint (never a gate)
# --maintainer-test-file tests/test_new.py=/tmp/test_new.py   whole files
# --maintainer-env '{"PYTHONPATH":"{BUGPROVA_TREE}/src:{BUGPROVA_TREE}"}'
# --no-held-out            name maintainer paths/command in the packet
```

`human-file-issue` is absent from every LLM tool table (core, MCP/OpenAI
faces, Operator), test-pinned: an LLM that can file its own issue can file
itself an easy one. Suite flags ride along so a cold issue gets a gate-7
baseline without a scan filing detector bugs that would pre-localize it.
The issue text is secret-scrubbed and capped (500-char title, 32,768-char
body, redactions counted) **before** it is stored. Filing is assignment:
the snapshot never refreshes later, because the human — or a benchmark's
base checkout — named that tree as the evidence. The same issue on the
same tree dedups; the same words on a moved tree are a new bug.

**Gate 6 is not applicable, by name** (`gate6: not_applicable_no_detector`
in packet, proof and close result). There is no detector to go silent, so
silence is never assumed and `PROVEN` is never reused: the status is
`ISSUE_PROVEN`, the label `issue_proven`, counted separately in stats —
never in `proven`, never in its denominator, and issue spend never in the
detector headline's numerator either (that headline is `None` in a mixed
store; attributed per-class spend is the number to read). No suite closes
only as `ISSUE_CLOSED_LOWER_PROOF`. **The label names origin, never the
prover:** `ISSUE_PROVEN` says a human *filed* this bug as an issue — it
does not say a human proved the fix. In the normal loop an agent's repro
proves it, that agent-stamped close carries exactly this label, and
`proof.evidence` names who actually decided it (`agent_repro`,
`maintainer_tests`, or both). Any reading of `ISSUE_PROVEN` as
"human-verified" is a mislabel. Honest loss: without gate 6, a weak
repro plus a symptom mask is easier than for detector bugs. That is what
held-out maintainer tests and a measured false-close rate are for; the
Phase 2 loop measured that rate (2/19 gated closes, both symptom-level
fixes — `EVAL.md`, "weak-oracle boundary").

| Gate | Detector bug | Issue bug |
|---|---|---|
| 1 linked | flagged file/symbol | agent repro imports or runs this repo's non-test code (modules derived from the filing tree, src/lib aware); maintainer tests are linked by a human registering them |
| 2 red | snapshot, twice | same, for every deciding test there is: agent repro, maintainer tests, or both when both exist |
| 3 harness | protected/poison/binary/manifest | unchanged, plus frozen maintainer objects and the issue record in the manifest; new runner/stdlib shadows (`pytest.py`) are poison, new test code never runs in a gate copy |
| 4 changed | flagged text file | ≥1 real text change outside the harness: Python must differ as an AST minus docstrings (comment/whitespace/docstring-only refuses), other text in bytes; deletions named, binaries and test files never count |
| 5 green | isolated, twice | same; handshake check reads all changed Python (agent repro only) |
| 6 detector | silent / human recheck | **not applicable, labeled** |
| 7 regressions | baseline-relative | untouched ids run **without** the maintainer overlay, comparable to baseline; a baseline test the maintainer's own patch edited is graded **with** the overlay, baseline-relative and named in proof (0964-0001) |

**Maintainer tests** are a unified-diff test patch (strict stdlib applier:
exact context, no fuzz, add/delete/modify text, binary/rename/quoted paths
refused by name), whole test files, or a command over tests already in the
tree — always with an argv naming the exact deciding tests. They are hashed
into the object store and manifest at filing, dry-applied against the
filing tree while a human is present to fix a wrong base, and materialized
**only** in isolated red/green copies, touched paths reset to the snapshot
first. The agent tree never gains a test file, so gate 3 is not weakened by
a hair. A maintainer failure may be any exception (a `TypeError` symptom is
the bug, not a vacuous oracle); collection errors, no tests, skips where a
deciding test should be, timeouts and FAIL-with-exit-0 prove nothing.
Vacuous/source-inspection/handshake checks apply to the agent repro only —
parametrize-only maintainer rows look vacuous to static readers, and a
handshake refusal naming a held-out literal would leak it. A weak
maintainer test is the human's stated risk. No agent repro is required
beside maintainer tests (a false-rejection replay of a human fix has no
agent); a recorded one is gated too, never silently ignored.

**Maintainer-superseded baseline tests (0964-0001, django-12325):** a test
patch may EDIT an existing baseline test (`test_render` gained
`parent_link=True`), and the old gate 7 then refused the legitimate gold fix
for not satisfying the old spelling. Now a named baseline id whose
definition — or whose class/file shared code (`setUp`, fixtures, helpers;
`conftest.py` by directory) — the frozen overlay changes moves, per id, to
overlay grading: the same suite command on base+overlay and green+overlay.
Originally-passing or overlay-baseline-passing must pass green+overlay (a
maintainer update that is red on base is F2P-like, never a free pass); bad on
both baselines cannot block; maintainer-removed/skipped tests are named
ungraded in proof, never silently dropped. Untouched ids keep no-overlay
gate 7 byte for byte, so a patch that weakens one test hides no other, and
the agent editing a test itself is still `tests_tampered` — only a human
registers maintainer tests, at filing; no LLM tool can file, register, or
name a superseded id (eval-pinned). Bounds: static AST classification of
named ids only; import-only changes supersede nothing; a changed helper/data
file with no tests of its own is named `unmapped_shared_paths`, not guessed;
a no-overlay suite that cannot collect still refuses. Proof names every
superseded test and its grading; held-out results carry counts only. The
registered FRR headline is unchanged (1/51); django-12325's diagnostic
re-proof on current core is a labeled regression test, not evidence
(`benchmark/results-frr/ANALYSIS.md`).

**Held-out, precisely:** packets, indexes, refusals and close results carry
no maintainer paths, command, output or test names — pass/fail and a verdict
class are the whole answer, attempt-capped. It is a wire promise, not
confinement: frozen objects live in `.bugprova` in the repo, and an agent
with shell access to that repo can read them. A benchmark that needs real
held-out keeps the store outside the agent's reach, or files the agent's
issue without maintainer tests and grades in its own tree. A `close()` over
held-out tests is likewise a bounded oracle query: right for
false-rejection replay and grading, a stated choice for live agent tracks.

**Packet budget:** an issue packet defaults to 8,000 serialized bytes
(explicit budgets always win) — scrubbed issue text, counts-and-modules repo
index (never a file dump), and for a filing-time triage path a capped symbol
outline, not source. Expansions send the next issue-text chunk only (3 max);
code by an agent-named path is deliberately not a Bugprova packet in v1 —
that needs its own budget and localization rules, and there is no
add-a-path-later API, because the issue record is frozen in the manifest.


## Measured, not claimed

**Token marketing is frozen.** Every byte number below is an internal
measurement with its caveats, not a product claim: seeded detector-shaped
bugs pre-localize the bug, n=4 is noise, wire bytes exclude full-trajectory
provider tokens (schemas, system prompt, history, reasoning, retries), and
a 2,214-byte close cannot be "all-in" when schemas alone were larger. The
claim unfreezes only after a >=50 real-bug benchmark with held-out maintainer
tests and raw provider usage (Track A cold issue, Track B triaged packets;
see `ANTIGRAVITY-GUIDANCE-2026-12-20.md`).

**Real-bug false-rejection rate (2026-12-20, `benchmark/results-frr/ANALYSIS.md`):**
pre-registered SWE-bench Verified sample, human test+fix pairs replayed
through the real core, no model spend: **1 false rejection / 51 evaluable =
1.96%, Wilson 95% CI [0.35%, 10.30%]**. FRR <=7% is **not proven** — point
estimate under it, upper CI over it. Per repo: django 1/20, xarray 0/10,
sphinx 0/10, sympy 0/10, pytest 0/1, requests 0/0 (Python 3.12 only; 41
env_invalid as-run, pytest/requests essentially unmeasured; public-dataset
contamination caveat; agent-repro gates unmeasured by this study). The one
rejection, django-12325, is diagnosed, not explained away: the maintainer
test patch modifies an existing baseline test (`test_render`, adds
`parent_link=True`), and gate 7 held the unmodified test, so the gold
fix failed it deterministically (gold+patched test passes). That
mechanism is **fixed** (0964-0001: maintainer-superseded tests move to
overlay grading, named in proof — see the issue section); the
registered headline stays 1/51, and the fix's re-proof is a labeled
regression test, not a new rate. This measures whether gates accept
real human fixes; it is not a token claim and not an agent success rate.

**Agent fixes, interactive loop (Phase 2, 2026-12-22,
`benchmark/agent-loop/REPORT.md`; summary in `EVAL.md`):** 20
pre-registered real bugs, blind fixers, held-out maintainer tests
grading both arms. Ungated: 18/20 oracle-correct, 2 false closes.
Gated: 17/19 oracle-correct per-protocol (**17/20 intent-to-treat**;
django-13089 excluded after two fixers blocked pre-work), the **same
2 false closes**, and **+36% transcript bytes per verified fix**
(10,642 vs 7,818 — transcript bytes, not tokens and not cost; no
provider usage was exposed). The loop did **not** beat ungated on
correctness. Its measured win is refusal recovery: all 4 genuine
first-try refusals were reproduction-shape problems, the feedback loop
converted 4/4 to proven oracle-passing closes, and 0/17 oracle-passing
fixes ended refused — where the one-shot pilot lost 5 of 10 true fixes
to exactly those refusals. The two false closes are symptom-level
fixes whose own repro passes while the maintainer test fails: the
**weak-oracle boundary**, labeled in `EVAL.md`, not solved here.

Seeded eval (`EVIDENCE-eval.json`, re-runnable): **161/161 cases, 0 false
closes** on fake, vacuous-but-red, unlinked, conftest-tamper,
sitecustomize, deleted-test and symptom-moved attacks; one real `PROVEN`
close despite a pre-existing failing test; both escalation paths; planted
secret scrubbed; config-is-the-bug exception labeled in proof. Twenty-six
are human-filed issues: honest agent-repro and held-out maintainer-patch
closes at `issue_proven` (never blended into PROVEN), a symptom mask the
oracle catches, an exception-symptom maintainer test, parametrize-only
pytest rows, and vacuous, comment-only, test-tampering, deleted-test,
edited-maintainer-test, fake-FAIL, unlinked, source-inspection, handshake,
skip-drift, runner-shadow and new-test-monkeypatch attacks all refused;
a product `pkg/utils.py` fix proven (baseline counts told at filing,
regression exit in proof), test-only helper tampering and an
agent-planted product import both still refused, a human-approved helper
labeled on its changed-file entry;
issue secret scrubbed before storage, packet budget and expansions exact,
filing absent from the LLM tools. Seeded shapes, not a real-bug rate: the
real-core pilot (8 human fixes, `benchmark/README.md`) first
false-rejected 2/8 on product `utils.py` protected by name, then 0/8 on
the same 8 after the import discriminator — a regression test, Wilson
95% CI [0, 0.324], not a rate. Nine of the
cases are a real pytest repo (pytest 9.2.0, scratch venv for testing only):
baseline semantics (skip/xfail collected, neither passed nor failed), a
PROVEN close despite a pre-existing failure, and vacuous-import, collection
error, skip-only, conftest tamper, deleted test and regression all refused
by the same gates. Twelve more are script suites and exclusion: a PROVEN
close despite pre-existing failing and FAIL-but-exit-0 suites, that lie
refused as a regression when a fix causes it, deleted/tampered/shrunk
suites, vacuous repro, timeout+import+missing as named errors that do not
block, flaky suite re-run, escalation, and fixture/vendor exclusion with
tests still scanned. Twelve more are binary assets: a binary-dependent
suite PROVEN with the bytes in the red snapshot too, a rigged-engine swap,
deletion and unapproved new binary all refused, binary-only change refused
as tampering and then, even human-approved, as `no_change`, a legitimate
rebuild PROVEN only as a labeled human exception, oversized named in scan
and proof, approved-but-oversized refused, secret-class binaries in no
snapshot/object/packet, packet bytes clean, hash gate proven by a baseline
counter, and assignment refresh. On a real repo (TokenCrunch copy, the
pre-binary run,
`real-repo-run/REPORT-script.md`): **20 configured suites, 18 passed**
(14/14 Python, 463 PASS lines; 4/6 JS), 2 errors both one 1.32 MB binary
WASM the then-text snapshot could not carry, 3 detector findings,
1,025-byte packet, rescan refiled nothing, original hash-verified
untouched. Binary assets were built for exactly that WASM, and the re-run
(`real-repo-run/REPORT-proven.md`) measured it: **20/20 suites passed** at
the default caps with no flags (463 Python + 150 JS PASS lines, both crusher
suites green with the WASM in every isolated copy, zero exclusions, rescan
hash-gated the binary), a one-byte WASM swap refused as `tests_tampered`,
and a **PROVEN** close through all seven gates with the full 20-suite
regression — real repo copy, real suites, real gates, and one bug seeded
into the copy and labeled as seeded (the silent-shrink `except: pass`
TokenCrunch really had once; its 3 remaining findings are intentional and
were left open). All spend for that close, cheat refusal included:
**2,214 measured bytes** (1,441-byte packet; the WASM named by path/hash/
size, never carried). The seed and fix came from the same agent, so this
proves gates and accounting on a real repo, not a blind model. In the proven
demo repo, all spend per proven fix is **834 measured bytes** handed to the
LLM (732 originally; 1,002 when repro help rode every packet; help is opt-in now). A blind-model comparison has since run (`blind-eval/REPORT-blind.md`):
4 seeded detector-shaped bugs, packet-only fixers vs competent agents
given the same issue header, all bytes logged, both arms judged by the
same seven gates (8/8 PROVEN). Packet arm **15,201 bytes in vs 38,397 —
60.4% fewer on this sample, ~52.5% after correcting a wrapper bias
against the baseline**. n=4, seeded, small repo, one run per cell: an internal
measurement at that size, not a claim.
That eval's clearest lesson
was overlapping expansions (one bug paid 881+2,021+3,061 bytes for three
slices of mostly the same lines), so packets are now incremental: the store
tracks delivered ranges per bug, keyed to the flagged file's hash, and an
expansion sends only new lines. Replaying the identical seeded bugs and
call sequences (`blind-eval/remeasure_incremental.py`; the old code's replay
matched the logged bytes exactly, or no delta is reported) measured packet
bytes **14,449 -> 10,333 (-4,116)**; the worst bug 5,963 -> 3,497, and the
no-expansion bug honestly *grew* 62 bytes (ranges and the expand/full hint
on the first packet). Packet bytes for identical sequences only, no model
involved: **no new saving percentage** until a blind eval runs again, since
a model handed smaller packets may expand more, or less.

An adversarial review then broke it, and that is in the record too
(`antigravity-output/REPORT.md` + `VERIFICATION.md`, 2026-12-20): 14 attack
scripts, 12 holes proven by execution against the then-current core — a
comment as a fix, a deleted function closing PROVEN, an unverified manifest,
a printed `FAIL:` with zero assertions, an alternating repro, stdout spoofing
that masked a real regression, `record_test` copying a `.env`, the caller's
environment inherited whole, scrubber shapes missed, a snapshot cap that
truncated the buggy file itself, a docstring "link", a repro-name collision,
`prod.env`. The PROVEN claim was paused until the criticals were fixed. All of
them are now permanent eval cases (the 18 `atk_` cases above, whole closes
where the hole was a close), and the original attack scripts were re-run
against the fixed core (`antigravity-output/RERUN-AFTER-FIXES.json`): every
one refused or closed honestly except the filesystem half of A05, which stdlib
`subprocess` cannot prevent and which is stated below instead of claimed away
(its environment half is fixed: the canary no longer leaks). Two scripts now
die with a named `ValueError` because the call itself is refused
(secret-class `record_test`, overwriting a tree file); the Windows lock branch
is proven by a simulated contended `msvcrt`, not by a Windows run; and the
snapshot-cap original now reaches gate 7 and refuses there because its
configured suite discovers zero tests, with the buggy and test files in the
snapshot. A TokenCrunch-copy spot-check after the environment allow-list
(1 Python + 2 Node suites, configured per-suite env) passed; the full
20-suite close was not re-run.

A fresh blind eval on the fixed code (`blind-eval/REPORT-blind2.md`, new
symbols, different fixers): **8/8 PROVEN, packet arm 7,855 bytes in vs
competent baseline 32,936 — 76.2% fewer, ~70.4% after the same wrapper-bias
correction**, n=4 seeded detector-shaped bugs, baseline reading style a
real variable (eval 1 measured 52.5–60.4%). The local 9B with a
JSON-repair driver on the same seeds: **1/4 PROVEN** (one in a single turn,
1,156 bytes; 0 JSON repairs needed, failures were reproduction-writing,
82,540 cumulative tokens) — packets carry the information, a small model
still has to write a red test.

A second adversarial generation then attacked semantics, not syntax
(`antigravity-output/GEN2.md`, identical attacks before/after): **13 attacks
earned PROVEN plus a user-site `.pth` execution** on the unmodified core —
crash-only and `is not None` oracles with corrupt defaults, magic-literal and
repro-only-kwarg handshakes, source-inspecting repros, shared-TMPDIR state,
skip drift, helper/golden weakening. After: **11 refused by name**
(`vacuous_oracle`, `fix_test_handshake`, `repro_only_parameter`,
`repro_inspects_source`, `regression`, `tests_tampered`), `.pth` not executed,
fresh per-run TMPDIR / no user site / no bytecode, `GIT_*` stripped (git is
never invoked; content snapshot pins the baseline), `isolation_level:
clean_worktree` stamped in proofs. One residual stays labeled: absolute-path
tuned state (no filesystem sandbox at Tier 1; Tier 2 shipped opt-in in
Phase 1C -- see Honest limits -- Tier 3 CI replay still owed, 0761-0001 e2). Script
check-line shrink (g4) closed Dec 20 2026: gate 7 holds each script's check
count and identities -- additions legal, removals/renames refuse by name;
errored scripts, capped/legacy corpora (count only) and silent scripts are
the stated bounds (SPEC, `check_line_shrink`). Attack suite: 18 `atk_` + 16 `gen2_` = **34**, 7 honest gen2 shapes
still PROVEN. False-rejection spot check (not a benchmark): of 19 prior blind
PROVEN closes, 0 vacuous, 0 handshake, 1 source-inspection (an `ast` repro —
the known denylist cost). Fix-hunk mutation was designed in GEN2.md and
deferred; the Phase 3 dry-run demoted it outright — repro and patch share
the fixer's misunderstanding, so patch mutants likely kill 0/2 of the
measured false closes, and oracle independence is the v1.1 lever
(`EVAL.md`, "Mutation testing"). Schemas shrank too: MCP
tools/list 5,154 -> **2,196 bytes**, discover 845 -> 398, OpenAI 5,336 ->
2,423 (strict-mode structure is the floor; verb merge measured and rejected).

## Honest limits

- AST rules find bug patterns, not logic errors. Five low-noise rules plus
  the repo's own failing tests. Human-filed issues cover logic bugs with
  no detector gate at all: `issue_proven` is red/green/harness/baseline
  evidence, weaker than `PROVEN` in exactly that one named way, and
  held-out maintainer tests are a wire promise, not confinement (the
  frozen objects live in `.bugprova`; see the issue section).
- Reproduction tests are LLM-written. Gates 1–2 stop fake and vacuous
  tests, but assertion dilution (`assert x is not None`), special-casing
  the test input, a forged traceback's text, and a stateful repro tuned to
  the exact (fixed, published) run count survive in narrowed form.
  Held-out grading is the later layer that addresses them; mutation
  grading was considered and demoted (EVAL.md, "Mutation testing").
- **No filesystem sandbox.** Isolated copies prove which tree was tested;
  stdlib `subprocess` does not confine the program. Code under test runs as
  this user and can write outside its copy by absolute path, read what this
  user can read, and open sockets. The environment is allow-listed (PATH,
  system roots, home/temp, locale, PYTHONPATH behind the copy, plus
  human-configured script-suite env — unittest/pytest commands have no env
  configuration yet, so a suite needing a variable must be a script suite or
  set it in its own config), but untrusted code needs a separate OS user or
  a container around Bugprova itself. **Post-run canonical-tree mutation
  detection (0719)** is the stdlib-feasible half: red, green and suite runs
  are fingerprinted around the canonical root (bytes hashed, `.bugprova/`
  included; secret-class and oversized files metadata-only, never read;
  `.git`/venv/`node_modules` contents not walked) and a run that added,
  removed or changed anything in scope refuses `canonical_tree_mutated`,
  is not re-run, and is never auto-restored or deleted. It is detection
  after the fact, not confinement: the write happened, writes outside the
  root or inside `.git`/venvs, mutate-and-restore-identical, and a
  same-size secret edit with forged mtime are invisible, and a concurrent
  human edit reads the same as a mutation. Proof stamps
  `canonical_tree_mutation: none_detected`, never "sandboxed".
  **Tier 2 (Phase 1C, 2026-12-22)** is an OS wrapper that now exists but
  is never auto-detected, so a close still means the same thing on every
  machine by default: with `BUGPROVA_SANDBOX=1`, gate runs execute under
  bubblewrap (`bugprova_sandbox.py`) -- network namespace off, filesystem
  read-only except the isolated copy and the run's temp dir, the canonical
  root re-bound read-only and its `.bugprova` store masked, so held-out
  material is unreadable and the real tree unwritable. A three-leg probe
  (executes / network really off / outside write does not land) must pass
  on the machine first; only then do proofs stamp
  `isolation_level: os_sandbox`. Where the probe fails -- no bwrap,
  namespaces blocked -- runs stay Tier 1 and stamps stay `clean_worktree`.
  `BUGPROVA_SANDBOX=require` turns an unavailable sandbox into a named
  refusal instead of a Tier-1 run. Tier 2 confines writes, network and
  the store; it does not confine reads of the rest of the filesystem
  (repro source-reading stays policed by `repro_inspects_source`), and
  Tier 3 (CI replay) is still design-only.
- Gate 6 is conservative in one named way: the same rule anywhere in the
  flagged symbol refuses, so fixing one of two twins in a function waits
  for the other (dispute is the exit for a false-positive twin). Mutable
  aliases resolve only simple module-level assignments; calls, imports and
  attributes are not guessed at.
- Unittest output is text. Code that forges stderr lines consistent with the
  real summary can still lie to the parser; conflicts and counts narrow it,
  and pytest's JUnit XML is the machine contract.
- The helper discriminator reads import **statements** in the filing
  tree, not a trace: a public leaf `utils.py` no product file imports, one
  reached only dynamically (importlib, entry points), or one used only by
  docs/examples and tests still needs the labeled `human-approve-path`;
  `if False:` imports count, and a test-only module with a
  product-sounding name (already unprotected itself) can vouch for a
  candidate.
- Secret scrubbing is pattern-based; secret-class files (`.env*`, keys,
  credential containers, key dirs — exact list in SPEC.md) are never read,
  snapshotted or packetized, text or binary; the rest is best-effort. A
  hardlinked key with an innocent name is not detectable by path, and a
  suite that needs a real `.env` errors by name in the baseline.
- Test runners: unittest `-v` output, or pytest via JUnit XML (xunit1) in
  the isolated copy. The pytest command must invoke pytest directly
  (`python -m pytest` or a pytest binary; `--runner pytest` can name a
  wrapper, but reproduction runs still need that argv to be pytest).
  Repo config `addopts` still apply, on purpose -- the restored harness is
  the real harness -- so addopts that deselect tests or require plugins the
  isolated interpreter lacks will show up as collection/usage refusals, not
  silent passes. Pytest red is assertion-class only: collection/import/
  syntax (exit 2), fixture errors, skip-only, no-tests (5) and bare
  non-assertion exceptions are not red. Test IDs are file::classname::name,
  stable but not claimed to be pytest's literal nodeid.
- Script suites: a human-configured list only (no discovery, no glob --
  a deleted suite must fail the count, not vanish from it), one script =
  one named test, each in its own isolated copy, timeout per script.
  Passed = exit 0 and zero FAIL lines (silence passes; SKIP text is not a
  skip concept); failure = any FAIL line whatever the exit, an assertion,
  or any other nonzero exit; error = timeout, could-not-run, signal, or
  import/syntax/missing/crash markers. FAIL line shapes are exact and
  line-anchored (`FAIL`/`FAILED`/`[FAIL]`/TAP `not ok`; `FAILURES: none`
  and `FAIL=0` summaries do not match, lowercase prose does not either).
  PASS lines are recorded per suite, never gated and never separate
  tests: free-text check names would churn the baseline on wording.
- Detector exclusion: `fixtures`, `__fixtures__`, `vendor`, `vendored`,
  `third_party`, `third-party` path components by default (tests still
  scan; `fixtures.py` still scans), maintainer patterns via `--exclude`,
  `--no-default-excludes` to scan everything. The list in effect and the
  excluded count ride in every scan result; excluded files still enter
  snapshots, protection and suite runs.
- Binary assets (content-decided: UTF-8 with no NUL is text, anything else
  binary — a binary renamed `.py` is never code): content-addressed bytes
  in snapshots and every isolated copy, **never packetized** (path, short
  hash, size at most), never scanned. Caps default 16 MiB/file and 64 MiB
  total, configurable in bytes (`--binary-file-cap-bytes`,
  `--binary-total-cap-bytes`) under hard ceilings of 64/256 MiB; over a cap,
  secret-class, symlink (never followed) or unreadable files are excluded
  **by name with a reason** in scan results and proof, never silently.
  Every snapshot binary is protected like the harness: red, green and
  regression runs restore the snapshot bytes, any change/add/delete is
  `tests_tampered`, and a legitimate rebuild closes only when a human
  approves the named path, labeled with old/new hash+size in the result and
  proof. A bug whose only fix is a rebuilt binary, with no text change,
  cannot close PROVEN in v1 — dispute/override are the honest exits.
  Binaries are re-hashed on every tree load (mtime is forgeable; caps bound
  the cost); the hash gate is the saving — unchanged means no baseline
  re-run, nothing refiled, no store re-copy. Only the executable bit
  travels, never setuid. Text files stay capped per file (8 MiB, excluded
  by name), but the snapshot itself has **no default cap and no ceiling**
  (Samuel, Dec 20, 2026): the whole tracked tree is priced against free
  disk before any write — new content-addressed objects only, plus file
  overhead and a 64 MiB reserve — and a disk that cannot hold it refuses
  `snapshot_disk_space` with needed vs free, nothing written; isolated run
  copies are guarded the same way, and a close-time disk refusal counts no
  attempt. A human may still set an explicit cap (`human-set-snapshot-cap
  --bytes N` / `--clear`, `human-file-issue --snapshot-cap-bytes`, or human
  host config — never an LLM tool) as local policy. Snapshot order is deterministic:
  buggy file/protected/maintainer paths, tests, product code,
  runtime/config/data, documentation last. Documentation
  (docs/examples/benchmarks, prose suffixes and names; a bare `.txt` is
  runtime) is the only cuttable tier, named file by file in the record and
  proof; if protected/tests/product/runtime do not fit, filing refuses
  `snapshot_truncated_product` with the numbers and nothing is filed, an
  assignment refresh that outgrew the cap escalates by that name, and
  legacy product-truncated evidence refuses at close uncounted. This is
  0823-0001: the old 20 MiB sorted fill cut 589 django product .py files
  (32.71 MiB tree) and 297 sympy .py files (25.97 MiB) and then refused
  honest fixes as `maintainer_not_red`. Both trees snapshot
  whole by default, disk permitting; shipping-core canaries re-run
  2026-12-20 on the disk-guard core: both ISSUE_PROVEN, truncated=false,
  cut 0 (`benchmark/adapter-canary/results-diskguard-20261220/`).
- Incremental packets track ranges, not understanding: if the flagged file
  changes, delivered ranges reset (expansion count kept) and the packet says
  so; a single line too huge for the budget is truncated by name and still
  counts as delivered (`--full` under a bigger budget shows the rest); a
  host that loses context must ask `--full`, which is metered spend.
- Single-writer store lock (the CLI and Operator adapter hold it; direct
  Python API callers must hold `store_lock` themselves); no parallel
  worktrees. **The store is JSON + flock, and v1 supports it on POSIX
  local filesystems only.** There is no other backend: the sqlite WAL
  design was rejected for v1 (Phase 1B, `DESIGN-sqlite-state.md`) and
  its module is not shipped. Saves are atomic (`os.replace`) and
  durable (fsync of the file before the rename and of the store
  directory after it). On a network filesystem (NFS/SMB) flock is
  advisory in name only on some clients and fsync semantics vary, so
  the single-writer and durability promises do not hold there; a
  Windows `msvcrt` lock branch exists in code but Windows is not a v1
  store support claim. An LLM with unrestricted
  disk write can rewrite store and manifest together — run Bugprova as a
  separate process with `.bugprova/` not writable by the model.
- MCP is pinned to revision **2026-07-28** (stateless, per-request
  `_meta`); legacy initialize-handshake clients are refused by name, not
  served. stdio only, no HTTP/auth. OpenAI schemas are Responses-API flat
  strict tools, shape/drift/dispatch-tested locally, not yet sent to the
  live OpenAI API. Schema overhead is measured (MCP tools/list 2,196 bytes
  once per session, cacheable; OpenAI tools 2,423 bytes, may recur per
  request without host caching) and is **not** in per-bug Meter B.
  0720 closed Dec 20, 2026 (eval/tests at current hash + real Windows msvcrt); 0719 closed Dec 20, 2026 as
  allow-listed env + scrubber/secret-class fixes + the mutation detection
  above — explicitly not a filesystem sandbox.
- Ingestion (step 3) edges: first physical location per SARIF result;
  non-Python and unparseable files get symbol `<module>` and a
  whitespace-collapsed line as signature, so their recheck is conservative
  per rule+file; a Python symbol is the innermost def/class name (native
  bugs use the same), so same-named methods in one file share gate 6's twin
  rule; the same defect found by two detectors is two bugs (identity is
  per rule — merging across tools would be a guess); a recheck proves a
  human supplied a silent same-tool report for this file hash, not that
  the tool ran with the original config or coverage. More languages for
  the native detector: not built.

## Why this shape

Everyone else finds bugs and suggests fixes in a dashboard. The scanner is
the commodity; **the proof gate and the packet are the product**. See
SPEC.md, PLAN.md, RESEARCH.md and the v3 flowcharts.
