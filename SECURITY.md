# Bugprova — security model

Bugprova runs other people's code (test suites, reproductions) on
purpose. This file states exactly what confines that code, what does
not, and what a deployment must add. Anything not stated here as a
guarantee is not one.

> **DEFAULT = TIER 1 = NOT A SANDBOX.** Out of the box, code under
> test runs as your user, unsandboxed, in a copied tree. The Tier-2
> bubblewrap wrapper is **opt-in** (`BUGPROVA_SANDBOX=1`) and off by
> default, deliberately, so that a `PROVEN` stamp means the same thing
> on every machine. If you run code you do not trust, either enable
> Tier 2 and check the proof stamp says `os_sandbox`, or put Bugprova
> itself inside a container / separate OS user. There is no third
> option and no setting that changes this quietly.

## The one-paragraph version

Bugprova's gates are **integrity checks, not a sandbox**. At the
default tier, code under test runs as the invoking user, in an isolated
*copy* of the tree, with an allow-listed environment — and can still
write anywhere that user can write, read anything that user can read,
and open sockets. Post-run detection notices writes to the canonical
tree and refuses the proof; it does not prevent the write. Deployments
that run untrusted code need the Tier-2 wrapper or an OS boundary
around Bugprova itself.

## Tiers, as stamped in every proof

- **Tier 1 — `clean_worktree` (default).** Isolated copies per run;
  environment allow-list (PATH, system roots, home/temp, locale,
  PYTHONPATH behind the copy, plus human-configured script-suite env);
  fresh per-run TMPDIR; `PYTHONNOUSERSITE`, `PYTHONDONTWRITEBYTECODE`,
  `GIT_*` stripped. Post-run canonical-tree fingerprinting around red,
  green and suite runs: a run that added, removed or changed anything
  in scope refuses `canonical_tree_mutated`, is not re-run, and is
  never auto-restored. Proof stamps `canonical_tree_mutation:
  none_detected` — detection after the fact, never "sandboxed".
  Invisible to it: writes outside the repo root, writes inside
  `.git`/venvs/`node_modules`, mutate-and-restore-identical, a
  same-size secret edit with a forged mtime, and a concurrent human
  edit (which reads the same as a mutation — refused, not resolved).
- **Tier 2 — `os_sandbox` (opt-in, `BUGPROVA_SANDBOX=1`).** Gate runs
  execute under bubblewrap (`bugprova_sandbox.py`): network namespace
  off, filesystem read-only except the isolated copy and the run's
  temp dir, the canonical root re-bound read-only and its `.bugprova`
  store masked, so held-out material is unreadable and the real tree
  unwritable. A three-leg probe (executes / network really off /
  outside write does not land) must pass on the machine first; only
  then do proofs stamp `os_sandbox`. Where the probe fails, runs stay
  Tier 1 and stamps say so. `BUGPROVA_SANDBOX=require` makes an
  unavailable sandbox a named refusal instead of a Tier-1 run. Tier 2
  is never auto-detected, so a close means the same thing on every
  machine by default. Tier 2 confines writes, network and the store;
  it does not confine reads of the rest of the filesystem.
- **Tier 3 — CI replay.** Design only, not built.

## Held-out maintainer tests are a wire promise, not confinement

Packets, indexes, refusals and close results never carry maintainer
paths, commands, output or test names. But the frozen objects live in
`.bugprova/` inside the repo, and an agent with shell access to that
repo can read them. A benchmark or deployment that needs real held-out
keeps the store outside the agent's reach, or grades in its own tree.
A `close()` over held-out tests is a bounded oracle query; that is a
stated choice, right for grading and false-rejection replay.

## Secrets

- Secret-class files (`.env*`, key material, credential containers,
  key directories — exact list in SPEC.md) are never read, snapshotted
  or packetized, text or binary. Symlinks are never followed.
- Everything else that enters a packet passes pattern-based scrubbing
  with a redaction count. Pattern-based means best-effort: a secret in
  a shape no pattern names can pass. Do not point Bugprova at a repo
  whose non-secret-class files contain live credentials.
- Issue text (human-file-issue) is scrubbed and capped before storage.

## The store and the model

- The store is one JSON file plus an flock, and **v1 supports it on
  POSIX local filesystems only**. There is no database backend and no
  flag that selects one (the sqlite design was rejected for v1 and its
  module is not shipped). Writes are atomic (`os.replace`) and durable
  (fsync of the file before the rename, of the directory after it).
  On NFS/SMB, flock and fsync semantics vary by client and the
  single-writer promise is void — do not put a store there.
- Single-writer store lock; the CLI and the Operator adapter hold it.
  Direct Python API callers must hold `store_lock` themselves.
- An LLM with unrestricted write access to the repo can rewrite the
  store and its manifest together. Run Bugprova as a separate process
  with `.bugprova/` not writable by the model. The manifest is
  recomputed at gate 3, which catches a store edited *without* its
  manifest — not both edited consistently.
- Human-only operations (`human-override`, `human-reset`,
  `human-approve-path`, `human-approve-deletion`, `human-file-issue`,
  ingest/recheck) are **absent** from every LLM tool table (core, MCP,
  OpenAI, Operator) and that absence is test-pinned
  (`tests/test_contracts.py`, `tests/test_faces.py`). An override is
  recorded `OVERRIDE`, never `PROVEN`.

## Faces

- MCP: stdio only, pinned revision 2026-07-28, no HTTP, no auth —
  the invoking process is the trust boundary. Callers name a
  human-configured repo, never a path or a test command; unknown
  properties are refused before dispatch.
- OpenAI face: strict schemas, same validation and dispatch; tested
  locally, not yet sent to the live API.
- There is no edit tool on any face: the host edits code, the gates
  judge the claim.

## Test execution

Scanning never executes repo code. Suites run only from a
human-configured argv (no shell, timeouts, isolated copies) or a
human-configured frozen script-suite list. Bugprova never runs a
detector: Ruff/SARIF reports are human-supplied files, parsed as
claims, and gate 6 for external rules requires a fresh human recheck
bound to the flagged file's hash.

## Reporting

This is a pre-release project under its author's review; there is no
public tracker yet. Report issues to the author through the channel
you received the code from. Do not include live credentials in a
report — a redacted shape and a file:line reference are enough.
