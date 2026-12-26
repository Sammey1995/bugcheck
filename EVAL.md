# Bugprova — evaluation record

Every number here traces to a committed evidence file in this repo.
Anything not measured is labeled not measured. **Token marketing is
frozen**: no saving claim is made anywhere, and none should be quoted
from this file — see "Transcript bytes" for why. Positioning follows
the same rule: **v1 is a verification / anti-cheat layer, not an
accuracy tool** — nothing in this record shows gated agents being
more often right than ungated ones.

## What the gates accept: real human fixes (false-rejection rate)

Pre-registered SWE-bench Verified sample, human test+fix pairs replayed
through the real core, no model spend (`benchmark/results-frr/ANALYSIS.md`):

- **1 false rejection / 51 evaluable = 1.96%, Wilson 95% CI [0.35%, 10.30%]**
- FRR ≤ 7% is **not proven** — the point estimate is under it, the upper
  CI is over it.
- Per repo: django 1/20, xarray 0/10, sphinx 0/10, sympy 0/10,
  pytest 0/1, requests 0/0. Python 3.12 only; 41 instances were
  env_invalid as-run, so pytest/requests are essentially unmeasured.
- The one rejection (django-12325) was diagnosed as a real Bugprova bug
  — a maintainer test patch editing an existing baseline test did not
  supersede it in gate 7 — and fixed (0964-0001, superseded-test
  grading, named in proof). The registered headline stays 1/51; the
  fix's re-proof is a labeled regression test, not new evidence.
- Public-dataset contamination caveat applies. This study measures
  whether the gates accept real fixes; it is not an agent success rate.

## What the gates do with agent fixes: interactive loop A/B (Phase 2)

20 pre-registered real bugs (10 from the one-shot pilot + 10 fresh),
blind fixers, held-out maintainer tests grading both arms externally
(`benchmark/agent-loop/REPORT.md`, `summary.json`):

| Metric | Ungated | Gated (Bugprova loop) |
|---|---|---|
| Attempted | 20 | 19 (django-13089 excluded, below) |
| Oracle-correct | 18/20 (90.0%) | 17/19 (89.5%) per-protocol; **17/20 intent-to-treat** |
| False closes | 2/20 (10.0%) | 2/19 (10.5%) |
| Transcript bytes per verified fix | 7,818 B | 10,642 B (**+36% transcript bytes**) |

The excluded bug is **django-13089**: two independent blind fixers
stopped before any work when a harness security notice fired on a
public Django file; zero gate calls, not circumvented. Per-protocol
rates use 19; intent-to-treat counts it in the denominator (17/20),
which is the number to quote when comparing against the ungated arm's
20.

**The gated loop did not beat the ungated arm on correctness, and used
more transcript bytes.** Both arms got the same two bugs wrong. What
the loop measurably did:

- **Refusal recovery: 4/4.** Every genuine first-try gate refusal was a
  reproduction-shape problem; fed back through the loop, all four
  converted to proven, oracle-passing closes. Final refusal rate among
  oracle-passing fixes: 0/17. In the earlier one-shot pilot, 5 of 10
  true fixes died permanently on the same class of refusal.
- **Proof of execution:** every gated close carries red-before /
  green-now / harness / baseline evidence checked by code, not a
  model's claim. That — plus refusal recovery — is the value the data
  supports today. Nothing stronger is claimed.

## The weak-oracle boundary (labeled, not hidden)

The two false closes in both arms (xarray-6938, django-11734) are
**symptom-level fixes**: the agent's own reproduction passes, no
baseline test regresses, and the held-out maintainer test still fails.
Bugprova's gates verify that a reproduction is real, red before, green
after, and that the harness and baseline survived — they do not verify
that the reproduction is *strong enough* to capture the bug. A weak
reproduction plus a symptom mask passes every gate. This is the known
boundary of `PROVEN` / `ISSUE_PROVEN`, stated wherever the label is
defined. Held-out maintainer tests catch this class, externally.
Mutation grading was the assumed in-product countermeasure; the
dry-run reasoning below demotes it.

## Mutation testing: considered, NOT built — and why it likely fails here

No mutation code was written for v1, on purpose. The Orchestrator's
dry-run argument, recorded because it changes the v1.1 plan:

Diff-mutation takes the agent's patch, generates mutants of the
changed lines, and asks whether the agent's reproduction kills them.
For the two measured false closes (xarray-6938, django-11734) it
likely kills **0 of 2** — not because the mutants are wrong, but
because **the reproduction and the patch share the same narrow
misunderstanding of the bug**. The fixer misunderstood the bug in one
specific way, wrote a symptom-level fix encoding that understanding,
and wrote a reproduction encoding the *same* understanding. Mutants
of the patch are variations on the fix; the reproduction passes the
real fix and would pass most mutants for the same reason it passed
the fix — neither artifact contains the maintainer's model of the
bug, so no comparison between them can manufacture it. Mutation
grades a test against variations of the fix. This failure class
needs the test graded against something **independent of the fixer**.

The v1.1 lever is therefore **oracle independence**, not mutation:
deciding evidence produced by a source that does not share the
fixer's misunderstanding — held-out maintainer tests (already the
external grader in both benchmarks here), or an independently
written reproduction generated from the issue text by a separate
pass that never sees the patch, with disagreement escalated to a
human instead of averaged away. Mutation stays parked behind that;
if it is ever built, its first job is to prove on these two bugs
that it kills more than 0/2.

## Seeded adversarial eval

`eval_harness.py`, re-runnable, evidence in `EVIDENCE-eval.json`:
**161/161 cases, 0 false closes** — fake, vacuous-but-red, unlinked,
tampering, spoofing, alternator, source-inspection, handshake,
skip-drift, supersession and sandbox cases, plus honest closes.
Seeded shapes prove the gates refuse the cheats they name; they are
not a real-bug rate and are never quoted as one.

## Transcript bytes (not cost, not tokens)

The Phase 2 figures are **transcript bytes through the coordinator
protocol** (issue + patch + repro + feedback). They are never called
"cost" in this record: no provider token usage was exposed by the
fixer harness, no prices were applied, and a byte of transcript is
not a dollar or a token. Bytes are labeled bytes, and the gated
arm's +36% is a transcript-byte overhead, stated as such.
Per-bug packet spend inside Bugprova's own store is measured exactly
(Meter B in `stats`), and schema overhead is measured and excluded
(MCP tools/list 2,196 bytes once per session). No token-saving
percentage exists for real bugs, and the seeded n=4 packet comparisons
in the README are internal measurements with their caveats attached,
not product claims.

## Not measured

- Era interpreters (Python 3.9/3.10) — parked; pytest/requests rates
  above are near-empty samples on 3.12 only.
- Raw provider tokens / dollars per verified fix — no harness has
  exposed them yet.
- Mutation grading — not built, and demoted by the dry-run reasoning
  above; oracle independence is the v1.1 lever. CI replay (Tier 3) —
  designed, not built.
- Windows — the lock branch is proven by a simulated contended
  `msvcrt`, not a Windows run.
