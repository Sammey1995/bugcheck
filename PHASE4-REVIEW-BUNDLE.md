# BugCheck — Phase 4 Samuel review bundle (2026-12-22)

**Status: nothing pushed, no tag, no commit.** The source tree has no
`.git` directory; Phase 4 is Samuel's review, and this bundle is what
there is to review. Prepared after the faces-loader fix below.

## 1. The fix this round: faces adapter loader, installed layout

Problem: the wheel installs the Operator adapter as the top-level
sibling module `bugcheck_operator.py` beside `bugcheck_faces.py`, but
`bugcheck_faces._load_adapter` only tried (a) an explicit path, (b)
`$BUGCHECK_OPERATOR_ADAPTER`, (c) the source tree's
`operator-port/bugcheck_operator.py`. An installed faces module with no
env var set could not load its own tool table.

Changes (detailed why-comments in code, per house rule):

- `bugcheck_faces.py` — `_load_adapter` now tries, in order: explicit
  argument, `$BUGCHECK_OPERATOR_ADAPTER`, **sibling
  `bugcheck_operator.py` in the faces file's own directory**, then
  `operator-port/bugcheck_operator.py`. The sibling outranks
  operator-port/ because in an installed tree it IS the shipped
  adapter (byte-pinned to the operator-port source by the contract
  tests); in a source checkout no top-level adapter exists, so the
  candidate is inert there.
- `operator-port/bugcheck_operator.py` — the same chain one link down:
  `_core_path` now tries a same-directory `bugcheck.py` ahead of the
  parent directory. In the installed layout the core is the adapter's
  sibling and `parent.parent` is the site-packages parent, which holds
  no core; without this, an installed MCP server would start, list
  tools, and fail on first use. Source layout unchanged (no
  `bugcheck.py` sits inside `operator-port/`).
- Tests: `tests/test_faces.py::AdapterLoaderLayout` (4 tests —
  installed sibling loads with the env var absent; operator-port still
  serves a source-shaped layout; env var still wins over the sibling;
  explicit argument still wins) and
  `tests/test_contracts.py::AdapterCoreLayout` (2 tests — installed
  sibling core, source parent core). Layouts are synthetic directory
  copies, so the loader's own path logic is what is exercised.

Verification (source tree, this session):

| Suite | Result |
|---|---|
| Unit (`unittest discover -s tests`) | **166/166 OK** (was 160; +6 loader tests) |
| Operator offline (`operator-port`) | **8/8 OK** |
| Benchmark (`test_bench` + `test_run_frr`) | **47 OK, 1 skipped** (pre-existing skip) |
| Eval harness | **161/161, 0 false closes** (`EVIDENCE-eval.json`) |

## 2. Rebuilt artifacts

Built in-tree with the system setuptools (`pip wheel
--no-build-isolation`, `setup.py sdist`). Wheel contents verified by
listing: exactly the five modules (`bugcheck`, `bugcheck_faces`,
`bugcheck_ingest`, `bugcheck_operator`, `bugcheck_sandbox`) — no
`bugcheck_state`, both loader fixes present in the shipped copies.
sdist carries 53 entries per MANIFEST.in (docs, tests, operator-port,
benchmark harness top level; scratch/evidence trees pruned).

| Artifact | Bytes | SHA-256 |
|---|---|---|
| `dist/bugcheck-1.0.0-py3-none-any.whl` | 175,324 | `c39d600755df0e863e59870f82d9c55c83a0735906b5df9593772dfb6a7a36f4` |
| `dist/bugcheck-1.0.0.tar.gz` | 408,093 | `2216593e58f05be62b447abd46a29a072a7bb2ea0bd8d976cf10cd305db35ff2` |

Key source hashes:

| File | SHA-256 |
|---|---|
| `bugcheck.py` | `0ad2309e1cafdc6a50495504f67ef63d5addaf256878b8e91526387dcb52230f` |
| `bugcheck_faces.py` | `a3f69cf8a862c4f402d8295ae0563666b727a9eb91de89edcf1da65a921d6cd8` |
| `bugcheck_ingest.py` | `46261fcb48487fef9b8bb668d4fa81da3d33e1506ea48f8890ec6d19393b6328` |
| `bugcheck_sandbox.py` | `98fe7c12f5b28cc7152c77fa87c2b5764e9f3ac175dc7ebbe724044fdeb92123` |
| `operator-port/bugcheck_operator.py` | `f317e2332f6df24f9056a0fb4842a7763b15aa9d904606b816a7c94dfe808dec` |
| `smoke_installed.py` | `344bdd293d425f91cd24a3aecbb137d71a7328ec983bd394a9a38478f51bc334` |
| `pyproject.toml` | `e3e6ac8d099119a2d4101cbc873f8251e04306acf0cf8423d15a6ba9d1e23a97` |
| `setup.py` | `a6453ac5d4b8a11d7f4e80c5f544a930afe738c230ff8017ab0d8373b119188b` |

## 3. Clean-venv smoke: NOT passed — blocked, needs Samuel's go-ahead

The rebuilt wheel **did install** into a fresh venv (`pip install
--no-index --no-deps`, "Successfully installed bugcheck-1.0.0"), with
`BUGCHECK_OPERATOR_ADAPTER`, `BUGCHECK_CORE` and
`BUGCHECK_OPERATOR_CONFIG` all unset. The smoke script then stopped at
its own provenance check: I had placed the venv *inside* the directory
the copied smoke script lives in, so the installed modules resolved
under that directory and the script — correctly, by its rule — refused
to call it an installed-tree proof. That is a harness-layout mistake
in my test setup, not a package failure.

Before I could re-run it with the venv outside the script's directory,
the run was flagged by an execution-risk check on the built artifact,
and I do not re-run, install or import flagged content on my own say-so.
**Owed, pending Samuel's plain go-ahead:** re-run
`smoke_installed.py` from a clean venv placed outside the smoke
script's directory, no env vars set. Expected result if the loader fix
is right: provenance lists all five modules from site-packages and the
seeded demo closes `PROVEN` inside the 60-second budget.

Until that runs, the README's install-section sentence
"`smoke_installed.py` proves an installed tree end to end" is
**aspirational, not yet true** — flagged here rather than edited
silently, because the fix is to run the smoke, not to soften the claim.

## 4. Secret scan (names only)

Pattern scan (key/secret/password/private-key/token shapes) over the
shipped sources and tests. No values recorded. Files whose names
matched, all expected — the core's scrubber pattern definitions, the
ingest/adapter secret-class handling, and planted-secret test
fixtures:

- `bugcheck.py`
- `bugcheck_ingest.py`
- `operator-port/bugcheck_operator.py`
- `tests/test_bugcheck.py`
- `tests/test_faces.py`
- `tests/test_ingest.py`

No credential files, no `.env`, no key material in the shipped set.

## 5. Change stats (this session)

No git history exists in this tree, so this is a file-level account,
not a `git diff --stat`:

- `bugcheck_faces.py` — loader docstring + candidate list (+~20 lines)
- `operator-port/bugcheck_operator.py` — `_core_path` docstring +
  candidate list (+~15 lines)
- `tests/test_faces.py` — +4 loader-layout tests, +`unittest.mock` import
- `tests/test_contracts.py` — +2 core-layout tests, +imports
- `dist/` — wheel + sdist rebuilt (hashes above)
- This bundle added. Nothing else in the tree was edited.

## 6. Docs final read (README / EVAL / SECURITY)

Read in full this session. Consistent with each other and with the
Phase 3 blocker fixes: pitch is verification/anti-cheat, not accuracy;
Catches / Does Not Catch table up top naming xarray-6938 and
django-11734; Phase 2 numbers quoted per-protocol (17/19) beside
intent-to-treat (17/20) with django-13089's exclusion named; "+36%
transcript bytes" never called cost or tokens; token marketing frozen;
SECURITY opens with "DEFAULT = TIER 1 = NOT A SANDBOX"; store stated
as JSON + flock, POSIX local filesystems only, sqlite rejected and not
shipped; mutation demoted with the Orchestrator dry-run reasoning,
oracle independence named as the v1.1 lever. One caveat only: the
smoke sentence in §3 above.

## 7. Tree cleanliness, for the eventual push

The working tree is a research tree, not a publish tree. Present and
**not** deleted (no authorization, and several are evidence):

- Generated: `build/`, `bugcheck.egg-info/`, `__pycache__/` dirs.
- 31 `*.bak-*` backup files beside sources.
- Evidence/scratch trees (`benchmark/scratch-*`, `blind-eval/runs*`,
  `real-repo-run/*-copy*`, `antigravity-packet/`, `antigravity-output/`)
  — excluded from the sdist by MANIFEST.in prunes, but a future
  `git init` for Phase 4 will need a `.gitignore` / curated add, not
  `git add .`. Recommendation: Samuel reviews this bundle + the three
  docs, then a separate cleanup pass prepares the publish tree.

## 8. What Samuel is being asked to decide

1. Go-ahead to re-run the clean-venv installed smoke (§3).
2. Review of README / EVAL / SECURITY as the public face.
3. After those: license pick and publish-tree cleanup, then — and
   only then — push and tag.
