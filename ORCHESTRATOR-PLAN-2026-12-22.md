# Bugprova — Orchestrator finish plan (Antigravity, Neon High, 2026-12-22)

Reconstructed from the Orchestrator conversation summary handed to the
Phase 1 worker; wording is Muse's, structure and decisions are the
Orchestrator's. Samuel reviews before any push (Phase 4).

## Finish line — six must-haves

1. **Repro-shape rules stop refusing honest fixes** (Phase 1A): the agent
   pilot's five false refusals (`repro_inspects_source` x3, `not_red` x2)
   replay to PASS, with a gen3 attack suite proving the redesign did not
   reopen the cheat holes it guards.
2. **State core on sqlite** (Phase 1B): the optional WAL store becomes the
   core store, or is explicitly rejected with the TOCTOU semantics written
   down — no permanent half-state. **DONE 2026-12-22: rejected, JSON +
   flock frozen as the v1 store** (drift guard landed and caught real
   drift; the cheap integration shape was prototyped and measured as a
   downgrade; full record in DESIGN-sqlite-state.md, Phase 1B decision).
3. **Tier-2 isolation** (Phase 1C): bwrap wrapping where available,
   `isolation_level` stamped honestly where it is not. **DONE 2026-12-22:**
   `bugprova_sandbox.py`, opt-in (`BUGPROVA_SANDBOX=1` / `require`),
   three-leg probe, namespace variants, store masked, `os_sandbox`
   stamped only when the probe passed; probes in tests/test_sandbox.py
   and eval cases `sbx_*`.
4. **Interactive gated loop measured** (Phase 2): n>=20 real bugs, gated
   arm vs ungated arm, refusals fed back with retry caps, raw provider
   usage recorded; false-close and cost-per-verified-fix numbers published
   either way.
5. **Packaging** (Phase 3): installable package, README with only measured
   claims, docs matching the shipped gates. **MOSTLY DONE 2026-12-22:**
   pyproject + setup.py (Operator adapter folded into the wheel as
   `bugprova_operator`), wheel built with all six modules in build/lib,
   contract tests (tests/test_contracts.py), SECURITY.md, EVAL.md,
   README updated to Phase 2 numbers, and the Phase 2 unittest-import
   repro-kind trap fixed (fix-it 1025-0001 FIXED+PROVEN; eval 161/161).
   **Owed, blocked on an execution-risk flag raised against the build
   output in the Phase 3 session:** clean-venv install of the wheel and
   the `smoke_installed.py` end-to-end run (script written and ready),
   and an sdist artifact in dist/ (the pip download route left only the
   wheel). Neither was run around the flag; see EVIDENCE-packaging.json.
   **Orchestrator Phase 3 blockers then cleared the same day:** label
   audit (ISSUE_PROVEN = origin, never prover; agent-only pin added),
   dead sqlite path stripped from the wheel (bugprova_state unshipped)
   with JSON+flock documented POSIX-local-only and fsync added beside
   the atomic replace, EVAL wording fixed (transcript bytes, never
   "cost"; intent-to-treat 17/20; django-13089 named), SECURITY loud
   on Tier-1 default, README Catches / Does Not Catch table naming
   xarray-6938 + django-11734, and the mutation dry-run recorded
   (likely 0/2; v1.1 lever is oracle independence, mutation NOT
   built). Post-blocker verification: unit 160/160, eval 161/161 with
   0 false closes, Operator 8/8. The dist/ wheel predates these fixes
   and is stale; rebuild joins the owed list above.
6. **Samuel review + push** (Phase 4): nothing reaches GitHub before
   Samuel reviews; his word is the push gate.

## Phases

- **Phase 1 (parallel):** 1A repro rules (this job) · 1B sqlite core ·
  1C bwrap Tier-2. Independent files, independent proofs.
- **Phase 2:** interactive A/B on n>=20 real bugs, pre-registered,
  contamination caveat mandatory, token marketing stays frozen until
  raw-usage numbers exist.
- **Phase 3:** packaging and pitch, claims limited to Phase 2 numbers.
- **Phase 4:** Samuel review, then push.

## Cut / parked list

Windows proof, local 9B work, era interpreters (3.9/3.10), token
marketing, mutation testing, CI replay — all parked until after the
finish line. They are not v1.

## Muse veto (recorded)

No LLM judge inside the gates. Every gate stays plain code a human can
audit; a model may file, fix and dispute, never decide.
