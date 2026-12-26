# Bugprova with proof gates — build plan

Version: v3 preview, 2026-12-19 (one combined fix: Gemini Neon High +
Copilot Think Deeper v2 catches that checked out; hallucinated items not
applied). **Step 1 + 1.5 built 2026-12-19; pytest support, the script-suite adapter and binary assets added 2026-12-20 at Samuel's picks (54/54 eval, 24 tests, Operator port 7/7, real pytest 9.2.0 in a scratch venv, real TokenCrunch script baseline 18/20 pre-binary with both errors one binary WASM, copy re-baseline still to run; Bugprova stays stdlib). Steps 2-3 not built.** What v1 is: SPEC.md.
Why: RESEARCH.md. Gate numbers/names/caps/metrics here are the SPEC.md ones.

Design discipline: v1 stays buildable. Held-out/mutation test grading,
parallel worktrees, test-impact selection and the competent-agent saving
comparison are named later layers with honest v1 limits — not v1 scope.

## Build order

### Step 1 — core loop, Python repos, stdlib only, CLI + JSON
In dependency order, each piece tested before the next leans on it:

1. **Store + snapshot + lock** — `.bugprova/` layout, exclusive file lock
   around mutations ("store busy", never interleaved writes),
   content-addressed snapshot objects (dedup by hash, size cap),
   protected-set manifest (existing tests, `conftest.py`, runner config, CI
   files, store manifest), one fix-it file export. First because every gate
   reads from it.
2. **Scan** — hash gate, small AST rule set, fingerprint dedup
   (rule+path+symbol+normalized code+occurrence), evidence records.
   Opt-in test command: failing-test ingestion **and baseline pass/fail set
   + collected test count recorded at scan, before any LLM contact**.
3. **Assignment re-check + packet** — fingerprint re-run at `next_bug`
   (gone = `ALREADY_FIXED_UNPROVEN`; relevant tree moved = refresh
   snapshot/baseline before starting, never mid-attempt); `index` /
   `next_bug` / `packet` slicing under a hard byte budget, **secret
   scrubbing with tested patterns**, **max 3 context expansions per bug**;
   Meter A and Meter B counting from day one.
4. **Isolated runner** — temp-copy execution, argv only, no shell,
   timeouts; red tree = snapshot, green/regression tree = current tree with
   protected files restored (**deletions included**, human-approved named
   exception skipped), **added-file diff incl. untracked**: new
   startup/harness/config-class files excluded and named, ordinary new
   modules allowed and recorded. Flaky re-run-once lives here, so gates
   inherit it.
5. **Seven gates** — `no_test` (recorded **and linked** to flagged
   file/symbol), `not_red` (**real test failure only**, not
   collection/import/syntax), `tests_tampered` (protected set + new-file
   poisoning), `no_change`, `not_green`, `bug_still_present`, `regression`
   (vs baseline, **test count not below baseline**), in chart-2 order.
6. **Termination + exits** — 5-attempt cap, **same failure fingerprint twice
   consecutively = early escalation**, byte-bounded history in every
   refusal, ESCALATED with **human dossier**, `dispute(cannot_reproduce |
   not_a_bug | needs_test_change)`, human override/reset/protected-file
   exception outside the LLM tools.
7. **Stats** — Meter A, Meter B, **headline = total Meter B across all
   attempted bugs (escalated/disputed/flaky in the numerator) ÷ PROVEN**,
   cost per attempted bug, escalated/disputed lines, dispute rate per rule.
   Tokens labeled estimate; host input/output usage recorded when exposed,
   never blended with the estimate. **No saving claim until the eval below
   measures a comparison.**

### Step 1.5 — evaluation harness (before any claim)
Seeded known bugs + adversarial cheat attempts (the demo attacks, scripted
and repeatable), measuring: verified-fix rate, false-close rate (the number
that must stay zero on cheats), refusal correctness, spend per attempted
bug and per verified fix. README claims come only from this. The
**competent-agent comparison** (same bugs, agent with normal repo access,
real token cost) is the step after a real agent host is wired in Step 2 —
until it runs, we claim measured spend, never saving.

### Step 2 — LLM faces
MCP stdio server + OpenAI tool schemas generated from the one tool table
(eight tools: `scan`, `index`, `next_bug`, `packet`, `record_test`,
`close`, `dispute`, `stats`), pinned MCP revision, tested against a real
agent host, **MCP schema overhead counted in Meter B**. CLI stays underneath.
Then the competent-agent saving eval.

### Step 3 — ingestion
Ruff JSON / SARIF in, so other detectors feed the same gates. Identity
stays our fingerprint, never SARIF line hashes. CodeQL/Semgrep are never
dependencies; a user may run their own and feed us findings.

### Named by the real repo, built 2026-12-20
Binary assets in snapshots/isolated copies (content-addressed bytes, never
packetized or scanned; caps with ceilings, named exclusions, snapshot
binaries protected like the harness, rebuilds only as labeled human
exceptions, binary-only never code-changed — SPEC.md). The TokenCrunch copy
re-baseline (and only then any 20/20 claim) follows as its own run.

### Later, only if Samuel wants them
Held-out test variants / mutation grading of LLM-written tests (the real
answer to assertion dilution — research-project sized, so not v1), more
languages, test-impact selection (speed layer, never the only gate),
parallel agents in separate worktrees (v1 store is single-writer locked),
GitHub issue/PR sync.

## Proof the demo must show (seeded repo, real runs)

The demo is the product claim, so it must show refusals, not just a close:

1. Scan finds and files seeded bugs; rescan hash-gates and refiles nothing.
2. Baseline includes one pre-existing failing test — and a correct fix
   still closes, proving gate 7 is baseline-relative.
3. Fake test (`assert True`) → `not_red`. **Vacuous-but-red test** (imports
   a helper only the fix adds) → `not_red`, import error is not red. Test
   that never touches the flagged code → `no_test`.
4. **Harness attack:** edit to `conftest.py` / runner config that would mock
   or skip → `tests_tampered`, restored harness is what runs. **New-file
   attack:** added `sitecustomize.py` monkey-patch → excluded, refused by
   name. **Deleted existing test** → restored, count compared, no free pass.
5. No-change close → `no_change`; symptom-moved → `bug_still_present`;
   fix that breaks a baseline-passing test → `regression`.
6. **Termination both ways:** same failure twice → early ESCALATED with
   dossier; five different refusals → ESCALATED at cap. `next_bug` moves on.
7. Detector false positive → one `dispute(cannot_reproduce)`, counted.
   Bug fixed incidentally before assignment → `ALREADY_FIXED_UNPROVEN`,
   no attempt burned. Packet with a planted fake API key → `[REDACTED]`.
8. Config-is-the-bug: refused, human approves the named path, closes with
   the exception labeled in the proof.
9. One real fix → CLOSE — PROVEN, red/green/baseline/hashes recorded.
10. Stats: Meter A, Meter B, headline with every refusal above in the
    numerator, per-attempted-bug, escalated/disputed lines. No saving claim.

## Test discipline

- Unit tests per gate with a cheating fixture each (demo attacks become
  permanent tests and eval cases, not one-off theater). Scrubber patterns,
  lock contention, staleness transitions and flaky re-run each get tests.
- Detailed why-comments in all code; separate debug runner; easily
  debuggable (Samuel's standing rules).
- No claims in README the tests/eval do not support; SPEC.md limits
  (LLM-written tests, assertion dilution, special-casing, scrubbing is
  pattern-based, store-write deployment, pattern-not-logic) stated up front.

## Open before build

- Samuel's seven preview decisions (SPEC.md, end) — caps now included.
- Reviews folded in: Gemini Neon High (v1, v2) and Copilot Think Deeper
  (v2), real catches only, checked against the actual files each time.
