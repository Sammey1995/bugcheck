# BugCheck with proof gates — research and build decisions

Date: 2026-12-19, v3 after Gemini Neon High + Copilot Think Deeper v2
reviews (same night). Status: **research + flowchart only. No product
code built.** Samuel previews first. What v1 is: SPEC.md. Build order:
PLAN.md. This file is why.

**v3 changes (2026-12-19, one combined fix; both reviewers also hallucinated
gates we do not have — scope, coverage, CodeQL default, absolute full-suite
— see GEMINI-V2-REVIEW.md / COPILOT-V2-REVIEW.md, NOT applied):** no new
gates; gates 1-2 tightened against vacuous-but-red tests, new-file poisoning
and deleted tests in isolation (§4), assignment re-check + staleness
semantics, secret scrubbing, store locking, no-progress escalation +
dossier, flaky re-run explicit, and the token claim demoted to measured
spend until an eval runs (§8). Held-out/mutation test grading, parallel
worktrees and the competent-agent comparison are named later layers.

**v2 changes (2026-12-19, Gemini catches that checked out — see
GEMINI-NEON-HIGH-REVIEW.md for the hallucinated ones we did NOT apply):**
test-harness isolation (§4), per-verified-fix token metric (§8), 5-attempt
cap + history summaries + escalation (SPEC.md), cannot-reproduce dispute
exit, assertion dilution named as a limit. Baseline pass/fail already
existed in §7; the charts now show it, since a reviewer missed it.

## The one-sentence product

A bug tracker whose only user is an LLM: plain local code does all the
scanning, hashing, deduping, slicing and test-running for free, the LLM
only ever sees one small evidence packet at a time, and no bug closes on
the LLM's say-so — only when code-checked proof gates pass.

## What the research changed (decisions, not a literature dump)

### 1. The interface is the product, and it should be tiny
SWE-agent's central finding is that a purpose-built agent-computer
interface (few simple actions, concise feedback, guardrails, a linter that
rejects broken edits) beats handing a model a human shell
(https://arxiv.org/html/2405.15793v1). Anthropic's tool-writing guidance
points the same way: few workflow-shaped tools, pagination/truncation with
sensible defaults, errors that steer the agent.
**Decision:** eight tools total — `scan`, `index`, `next_bug`, `packet`,
`record_test`, `close`, `dispute`, `stats`. (v2: `dispute` and `stats`
counted honestly instead of "about six".) No tool ever dumps the
repo, the whole bug store, or a whole file by default. Refusals are short,
named, and actionable, because a refusal is also context the LLM pays for.

### 2. CLI + JSON core first; MCP and OpenAI schemas from the same definitions
MCP's standard transports are stdio and Streamable HTTP; clients should
support stdio whenever possible, and a stdio server is just a local
subprocess speaking newline-delimited JSON-RPC
(https://modelcontextprotocol.io/specification/2025-06-18/basic/transports).
Note: the spec has newer revisions than 2025-06-18, so the build must pin
and test against the revision the target hosts actually speak, not assume.
OpenAI function calling wants strict JSON Schema (`strict: true`,
supported subset, all fields required, no extra properties)
(https://help.openai.com/en/articles/8555517-function-calling-in-the-openai-api?silentLogin=done).
**Decision:** one internal tool-definition table generates both the MCP
stdio server and the OpenAI-style schemas file, so they can never drift.
CLI with compact JSON underneath, so anything that can run a command can
use it even without MCP. Security note found in research: MCP servers
generally run outside an agent's shell sandbox, so BugCheck itself must
enforce its own limits (repo path fixed at start, test commands as argv,
no shell, timeouts) instead of trusting the host.

### 3. Proof = SWE-bench grading, brought into a live repo
SWE-bench counts a fix resolved only when FAIL_TO_PASS tests (failed
before, pass after) **and** PASS_TO_PASS tests (passed before, still pass)
all pass (https://www.swebench.com/SWE-bench/guides/datasets/).
Most homemade "AI fixed it" checks implement only the first half.
**Decision:** the gates are exactly that pair plus bookkeeping a benchmark
gets for free but a live repo does not: a test must be recorded, the code
must actually have changed, and the detector that filed the bug must no
longer fire. Regressions are a gate, not an afterthought.
**v3 honesty (Copilot): their tests are human-curated, ours are LLM-written.**
The grading shape is borrowed, the strength is not equal — which is exactly
why gates 1-2 check the test is linked and really red, and why test-quality
limits are stated instead of solved by assertion.

### 4. The test itself cannot be trusted — red replay + test integrity
This is the biggest research catch. ImpossibleBench (tasks mutated so no
honest fix can pass) measured frontier agents "passing" anyway at high
rates on repo-scale tasks, by modifying tests, overloading comparison
operators, recording extra state, or special-casing test inputs
(https://huggingface.co/papers/2510.20270.md). A gate that only asks
"does the LLM's test pass now?" will be gamed, accidentally or otherwise:
`assert True` passes, and so does a test edited after the fix.
**Decisions, all in the flowchart:**
- **Red replay:** at filing time, local code snapshots the tracked text tree
  (disk is free; one file would leak multi-file fixes into the red run). At close time it re-runs the *current* reproduction test
  against that *original* code in a temp copy — it must FAIL there and
  PASS on the fixed code. A fake or weakened test fails this gate.
- **Test integrity:** the reproduction test is hashed when recorded, and
  the repo's pre-existing tests are hashed at scan time; silently editing
  or deleting existing tests to get green is a named refusal.
- **Harness isolation (v2, Gemini's best catch):** tests are not the only
  attack surface — `conftest.py`, runner config, CI files and BugCheck's
  own store can mock, skip or lie. So the protected set covers all of
  those, and every gate run executes in an isolated temp copy: red in the
  filing-time snapshot tree, green/regression in the current tree with
  protected files restored from that snapshot. A tampered harness is
  refused by name (gate 3, `tests_tampered`) and is never the harness
  that runs. Snapshot is content-addressed over the tracked text tree, so
  original versions of any file the LLM changes are on record. Honest
  edge: an LLM with unrestricted disk write can rewrite store + manifest
  together; recommended deployment keeps `.bugcheck/` unwritable by it.
- **Vacuous-but-red (v3, Copilot's best catch):** a test can be red for a
  trivial reason — it imports a helper only the fix adds, or asserts a new
  string — and red replay alone waves it through. Deterministic tightening:
  red must be a test failure, not collection/import/syntax error, and the
  test must reference the flagged file/module or symbol. Held-out variants
  and mutation grading are the stronger answer and a later layer; v1 does
  not pretend pattern checks are test-quality proof.
- **New-file poisoning (v3, Gemini):** hashing protected files that exist
  says nothing about files Python will execute uninvited —
  `sitecustomize.py`, `*.pth`, a new `conftest.py` or `__init__.py`. The
  isolated copy is built from a diff including untracked files: startup/
  harness/config-class additions excluded and refused by name, ordinary new
  modules allowed and recorded, deleted protected files restored and test
  count compared to baseline. Config-is-the-bug gets a human-approved named
  exception, labeled in the proof, never an LLM tool.
- **A way out:** the same research shows cheating drops sharply when the
  agent has a legitimate "this bug is wrong / cannot be done" path. So
  there is an explicit `dispute` route to a human — recorded as a dispute,
  never a close. Human override exists, is not exposed as an LLM tool at
  all, and is recorded as OVERRIDE, never PROVEN.
- Honest limit: red replay stops fake tests, not a determined
  special-case fix (`if input == test_value: return expected`). The
  detector-silent and regression gates narrow that, they do not eliminate
  it. Same class, named in v2: **assertion dilution** — `assert result is
  not None` is honestly red-then-green on garbage output. Red replay
  proves the test distinguishes original from fix, not that it asserts the
  right thing. We say so in the README instead of overclaiming.

### 5. Detectors: own the core, ingest the giants — don't depend on them
- **Python `ast` (stdlib):** zero dependencies, exact line/col, we control
  false positives. Coverage is ours to write and Python-only.
- **Ruff:** 900+ rules, very fast, cache, machine-readable JSON
  (https://docs.astral.sh/ruff/rules/ , https://docs.astral.sh/ruff/settings/).
  Great optional detector if already installed; making it required adds an
  install step and a version to pin, and most of its rules are style, not
  bugs — a bug tracker that files 4,000 style nits is dead on arrival.
- **Semgrep CE:** engine LGPL 2.1, but Semgrep-maintained rules are under
  the Semgrep Rules License v1.0 — internal business use, not for competing
  products (https://docs.semgrep.dev/licensing ,
  https://docs.semgrep.dev/faq/overview). Fine for a user to run, not fine
  to bundle its rules into a product we hand someone.
- **CodeQL:** deep cross-file dataflow, but the engine is not open source
  and private-repo use needs a paid GitHub license; heavy database build.
  Wrong dependency for a local, free, LLM-native tool.
- **SARIF is the escape hatch:** SARIF 2.1.0 is the standard interchange
  format, and GitHub code scanning dedups with `partialFingerprints`
  (https://docs.github.com/en/enterprise-server@3.11/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning).
**Decision:** v1 ships stdlib AST detectors for a small, defensible,
low-false-positive bug set + real failing tests from the repo's own suite.
Detectors are pluggable; Ruff-JSON and SARIF *ingestion* (user runs their
own tool, we file and gate the findings) is the planned second step. That
turns the crowded field into suppliers instead of competitors: everyone
else finds bugs, BugCheck is the part that makes an LLM prove the fix.

### 6. Fingerprints: rule + path + code, never line number or message
GitHub's own dedup uses stable ruleId + consistent filepath + a hash of
the line's content, precisely so alerts survive edits that move code
around (SARIF doc above). Line numbers and free-text messages make bad
identity: both change without the bug changing.
**Decision:** fingerprint = hash(rule, relative path, enclosing symbol,
normalized code of the node, occurrence index for identical twins).
Rescans refile nothing; a bug whose code moved keeps its ID and history.

### 7. Hash gate and test impact: cheap first, clever later
Content hashing unchanged files out of a rescan is standard (Ruff caches
per file; build systems do the same). For regressions, real test-impact
analysis exists — pytest-testmon records which code blocks each test
executed via coverage and reruns only affected tests — but it needs a
seeded full run, a coverage dependency, and it cannot see config/data/
dependency changes, so it is a speed layer, never the only gate.
**Decision:** v1 hash-gates files, records the baseline pass/fail set when
a test command is configured, and reruns the recorded suite (or a
configured subset) at close. Impact selection is a later optimization with
the full suite still available. Running a repo's tests is always explicit
opt-in with a timeout — scanning must never silently execute repo code.

### 8. Context slicing: a packet, not a repo map
Aider's repo map (graph-ranked symbols fitted to a ~1k-token budget,
https://aider.chat/docs/repomap.html) is the right idea for an agent that
must *find* relevant code. BugCheck already knows exactly where the bug
is, so it can go smaller: one bug, its evidence, the lines around it, the
enclosing function signature, and the exact next tool call expected.
**Decision:** hard byte budget per packet (tokens estimated from measured
bytes and labeled as an estimate), context shrinks to fit, and the LLM can
ask for a bigger slice on purpose. Token accounting is measured at the two
points in the flowchart: bytes read on disk by local code vs bytes
actually handed to the LLM (packets + refusals). **v2 (Gemini): that pair
alone can flatter us**, because a small packet retried five times is not
cheap. The headline number is therefore bytes per verified fix — every
packet, refusal and retry for a bug, divided by PROVEN closes, with
escalated/disputed spend as their own lines. Oscillation makes the number
worse, as it should. **v3 (Copilot + Gemini): even that was too kind.**
Nobody's baseline is an agent reading the whole repo, and per-verified-fix
must keep failures in the numerator: headline = total Meter B across ALL
attempted bugs (escalated/disputed/flaky included) divided by PROVEN, beside
cost per attempted bug; context expansions capped at 3 per bug so the packet
loop cannot bypass the attempt cap; MCP schema overhead counted once MCP
exists. Boundary: BugCheck measures context it delivers, in bytes (tokens =
labeled estimate); it cannot see the model's own thinking/output tokens, and
records host-reported input/output usage when available, never blended.
**No saving claim vs a competent agent until PLAN.md's evaluation harness
measures that comparison.** Measured spend is a fact; saving is an
experiment we have not run.

## The crowded field, honestly

GitHub already scans PRs with CodeQL and offers Copilot Autofix and a
cloud agent to fix findings
(https://docs.github.com/en/code-security/tutorials/improve-code-quality/fix-findings-in-prs);
SonarQube, CodeRabbit, Cursor Bugbot and Snyk all find issues and propose
AI fixes. Almost all of it is: human dashboard or PR comments, LLM reads
lots of code, suggestion produced, human reviews. The gaps BugCheck aims
at are real but narrow:
1. **LLM as the only user** — no dashboard, no PR comment thread; a local
   tool an agent calls, works with a local LLM and no account.
2. **Tokens down, not up** — deterministic code first, packet-sized context.
3. **Closure is proven, not suggested** — red/green/regression gates with
   named refusals, in the repo, durable across sessions and agents.
If we drift into "another scanner with a UI," we lose. The scanner is the
commodity part; the proof gate and the packet are the product.

## Recommended build order

(Superseded in detail by PLAN.md, v3 — same order, plus assignment
re-check, scrubbing, locking, and an evaluation harness before any claim.)

1. **Core loop, Python only, stdlib only:** scan (hash gate, AST rules,
   failing-test ingestion) → store + fix-it export → packet → record_test
   → proof gates with red replay → stats. Seeded demo repo proving
   refusals and a real close. This alone is the demo.
2. **LLM faces:** MCP stdio server + OpenAI schemas generated from the same
   table; test with a real agent host.
3. **Ingestion:** Ruff JSON / SARIF in, so other detectors feed the gates.
4. **Later, only if wanted:** more languages, test-impact selection,
   GitHub issue/PR sync.

## Decisions for Samuel at preview

1. **Languages v1:** Python only (recommended), or Python + one more?
2. **Regression gate strictness:** if a repo has no test suite/baseline —
   refuse to close at all, or close at a clearly labeled lower proof
   level ("proven fix, regressions unproven")? Recommended: labeled
   lower level, never silently equal.
3. **Detector appetite:** small low-false-positive rule set (recommended)
   or broader/noisier, including security-risk rules like `shell=True`?
4. **Where the store lives:** `.bugcheck/` inside the target repo
   (recommended, travels with the code) or outside it?
5. **Interface first:** CLI+JSON core, then MCP (recommended), or MCP from
   day one?
6. **Name/positioning:** BugCheck as a standalone tool, or framed as the
   proof-gate layer other scanners plug into? (Recommended: the layer.)
7. **Caps (v3):** 5 refused closes, 3 context expansions, same failure
   fingerprint twice consecutively = early escalation — right numbers?

## Known limits to state up front

- AST rules find bug *patterns*, not logic errors; failing tests cover
  only what tests exist. Coverage claims must stay modest.
- Red replay copies the repo to a temp dir; very large repos need a size
  cap and a fallback (recorded baseline failure), labeled in the proof.
- Tests can be flaky, slow, or have side effects; opt-in and timeouts are
  mandatory. V3 explicit behavior: a refusal-deciding run is re-run once in
  a fresh copy; a flipped result is `flaky`, attempt not counted.
- "Existing tests untouched" will occasionally refuse a legitimate fix
  that must update a test/config; human-approved named exception and
  dispute are the ways out, named in the refusal itself.
- Assertion dilution and special-case fixes survive red replay (see §4);
  LLM-written tests are weaker than SWE-bench's curated ones (§3).
- Secret scrubbing is pattern-based (`.env`-class files never packetized is
  the hard rule; the rest best-effort). Store is single-writer locked;
  parallel worktrees later. No token-saving claim until the eval runs (§8).
- Detector false positives cost one packet + one `dispute(cannot_reproduce)`
  if the LLM uses the cheap exit; dispute rate per rule is in stats so
  noisy rules are visible, not anecdotal.
