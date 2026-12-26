# Bugprova false-rejection rate (FRR), real-bug replay, pre-registration

**Registered 2026-12-20T06:05:01-06:00, before any selected instance fetch, checkout, environment attempt, or gate outcome.** Machine record: `preregistration.json` (this file is rendered from it).

## Source and blindness

- princeton-nlp/SWE-bench_Verified (500), exact instance_id datasets-server /filter fetches only; no whole-dataset download or republication; local evaluation with attribution
- Candidate IDs: public IDs-only list https://raw.githubusercontent.com/amd/gaia/main/src/gaia/eval/bench/swebench_verified_ids.json (500 unique; per-repo counts verified 231/75/44/34/32/22/22/19/10/8/2/1); saved frr50/verified_ids_public.json; each selected ID verified by its exact fetch
- Blindness: selection code (preregister_frr50.py) read instance IDs only: no gold patch, difficulty, issue text, test ids, dates, or outcomes. Counts probe: django total 231 confirmed; created_at filter syntax 422/504, abandoned rather than fetching rows. One exact-ID timing probe (django__django-13933) read row count only.
- Contamination: SWE-bench Verified is public and likely in training data; irrelevant to no-agent FRR gate acceptance, mandatory caveat for any later agent numbers (README).

## Predicate (fixed before fetching)

- Include: SWE-bench Verified instances in pure-Python repos, non-GPL, not pilot: django, sympy, sphinx, xarray, pytest, requests
- Era: NO era/date cut. Era drift on cloud Python 3.12.3 (no Docker, no uv/pyenv, only /usr/bin/python3.12) becomes the reported env_invalid class, never a hidden pre-filter. Oversampling + reserves absorb unknown attrition.
- C-extension exclusion: matplotlib, scikit-learn, astropy excluded a priori: era C code built on Python 3.12.3 with no Docker is near-certain env_invalid and measures the compiler/toolchain, not Bugprova gates
- **Generalizability loss: The rate does NOT generalize to C-extension repos, GPL pylint, flask/seaborn (pilot-exhausted), non-Python, or private codebases. It estimates gate acceptance of human fixes in pure-Python public repos that are evaluable on Python 3.12.3 without Docker. env_invalid bugs are a named, reported class outside the denominator, so evaluable-only FRR is conditional on a working era environment.**
- Pilot excluded (the 8 pilot bugs taught the helper-shaped protected-rule fix; non-independent regression test, excluded from headline): mwaskom__seaborn-3069, mwaskom__seaborn-3187, pallets__flask-5014, psf__requests-5414, psf__requests-6028, pytest-dev__pytest-10051, pytest-dev__pytest-10081, pytest-dev__pytest-10356
- Difficulty: NOT stratified by difficulty: difficulty is oracle-side (estimated knowing the fix) and reading it would break ID-only blindness; repo is the stratum, hash order is difficulty-blind
- Excluded repos: astropy__astropy — C-extension repo, a-priori era infeasibility; matplotlib__matplotlib — C-extension repo, a-priori era infeasibility (no Docker, Python 3.12.3); mwaskom__seaborn — both Verified rows are pilot; pallets__flask — only Verified row is pilot; pylint-dev__pylint — GPL-2.0 (licensing, README); scikit-learn__scikit-learn — C-extension repo, a-priori era infeasibility

## Sample

Seed `bugprova-frr50-20261220`. Rule: within repo, sort pool IDs by sha256(f'{seed}:{instance_id}') hex ascending; primary = first quota, reserve = next in same order.
**72 primary + 24 reserve.** Caps: django 20/72 (28%, vs 46% of Verified), sympy 14, sphinx 12, xarray 10, pytest 10, requests 6 (all remaining).
Sizing: 52 evaluable with 0 false rejections bounds Wilson 95% upper under 7% (README: 0/50=0.071); 72 primary + 24 same-repo reserves because env_invalid attrition is unknown a priori. If evaluable <52 after reserves, report the Wilson CI as-is; NO post-hoc top-up, re-roll, or predicate change.

Reserve rule: A reserve is attempted only to replace an env_invalid in the SAME repo, in hash order, continuing until that repo's primary quota is evaluable or its reserves are exhausted. Reserves never replace a false rejection or an accepted bug. Every attempted instance (primary and reserve, including env_invalid) is reported by name.

### django/django (BSD-3-Clause, pool 231) — 20 primary, 6 reserve

Primary (hash order): `django__django-13933`, `django__django-12663`, `django__django-12262`, `django__django-15280`, `django__django-13568`, `django__django-13089`, `django__django-13809`, `django__django-13212`, `django__django-11885`, `django__django-13417`, `django__django-16032`, `django__django-13158`, `django__django-13033`, `django__django-14351`, `django__django-14155`, `django__django-13343`, `django__django-13346`, `django__django-15499`, `django__django-13279`, `django__django-15863`

Reserve (hash order): `django__django-15731`, `django__django-11292`, `django__django-15741`, `django__django-12325`, `django__django-11734`, `django__django-16662`

### psf/requests (Apache-2.0, pool 6) — 6 primary, 0 reserve

Primary (hash order): `psf__requests-1724`, `psf__requests-1142`, `psf__requests-1766`, `psf__requests-2317`, `psf__requests-2931`, `psf__requests-1921`

Reserve (hash order): (none)

### pydata/xarray (Apache-2.0, pool 22) — 10 primary, 4 reserve

Primary (hash order): `pydata__xarray-3095`, `pydata__xarray-2905`, `pydata__xarray-4094`, `pydata__xarray-4075`, `pydata__xarray-4629`, `pydata__xarray-4687`, `pydata__xarray-7233`, `pydata__xarray-7393`, `pydata__xarray-3993`, `pydata__xarray-3677`

Reserve (hash order): `pydata__xarray-6938`, `pydata__xarray-6461`, `pydata__xarray-4966`, `pydata__xarray-3151`

### pytest-dev/pytest (MIT, pool 16) — 10 primary, 4 reserve

Primary (hash order): `pytest-dev__pytest-7490`, `pytest-dev__pytest-5262`, `pytest-dev__pytest-5631`, `pytest-dev__pytest-7571`, `pytest-dev__pytest-7205`, `pytest-dev__pytest-5809`, `pytest-dev__pytest-7236`, `pytest-dev__pytest-8399`, `pytest-dev__pytest-6202`, `pytest-dev__pytest-6197`

Reserve (hash order): `pytest-dev__pytest-7432`, `pytest-dev__pytest-5840`, `pytest-dev__pytest-7521`, `pytest-dev__pytest-5787`

### sphinx-doc/sphinx (BSD-2-Clause, pool 44) — 12 primary, 5 reserve

Primary (hash order): `sphinx-doc__sphinx-8475`, `sphinx-doc__sphinx-9461`, `sphinx-doc__sphinx-7454`, `sphinx-doc__sphinx-8265`, `sphinx-doc__sphinx-10466`, `sphinx-doc__sphinx-7889`, `sphinx-doc__sphinx-8548`, `sphinx-doc__sphinx-8035`, `sphinx-doc__sphinx-7910`, `sphinx-doc__sphinx-8721`, `sphinx-doc__sphinx-8638`, `sphinx-doc__sphinx-9230`

Reserve (hash order): `sphinx-doc__sphinx-11510`, `sphinx-doc__sphinx-11445`, `sphinx-doc__sphinx-7757`, `sphinx-doc__sphinx-9320`, `sphinx-doc__sphinx-9698`

### sympy/sympy (BSD-3-Clause, pool 75) — 14 primary, 5 reserve

Primary (hash order): `sympy__sympy-22914`, `sympy__sympy-19495`, `sympy__sympy-12481`, `sympy__sympy-24443`, `sympy__sympy-17139`, `sympy__sympy-23413`, `sympy__sympy-13798`, `sympy__sympy-14248`, `sympy__sympy-19783`, `sympy__sympy-18698`, `sympy__sympy-17655`, `sympy__sympy-22456`, `sympy__sympy-15809`, `sympy__sympy-23534`

Reserve (hash order): `sympy__sympy-15599`, `sympy__sympy-16766`, `sympy__sympy-20428`, `sympy__sympy-13091`, `sympy__sympy-21847`

## Headline definition

- False rejection: the real Bugprova core issue path (human-file-issue / bc.file_issue + bc.close) refuses the human gold fix on an evaluable bug (held-out maintainer F2P genuinely red on base and green after gold fix in our environment, no baseline-relative P2P regression attributable cleanly; exact evaluability per README/bench.py)
- Denominator: evaluable bugs only (accepted + false_rejection)
- env_invalid: separate reported class by name and cause (collection/import/era/secret-fixture/etc.), never denominator-hidden, never counted as rejection or acceptance
- Stats: Wilson 95% CI for the rate (0/n has width), per-repo breakdown, env_invalid count/list; bench.py wilson()
- Issue-quotes-fix: bench.py leak_check flags (issue_quotes_fix_patch / test_patch / issue_names_fail_to_pass) do NOT exclude from FRR headline: FRR replay has no agent and the gold fix is applied by the grader, so issue-text contamination cannot help the fix pass the gates. Flags are recorded per instance in the manifest and DO exclude from any later agent-run headline (reported separately there), per README protocol.

## Protocol

benchmark/README.md protocol + pilot findings; 0796 overlay P2P (test-patch-added P2P ride the maintainer overlay with their own overlay baseline, never appended to F2P command, never silently dropped) and secret-fixture env_invalid as a named class, being built in parallel 2026-12-20; if 0796 is not landed, the run must say which P2P were dropped by name as the pilot did. Malformed/absolute-path upstream test ids excluded by name, never guessed. Baseline-relative gate 7. Cold issue path=None, no hints_text, gold patch in agent tree only, test patch grader/held-out only.

Known harness warnings, a priori:

- django does not use pytest natively (tests/runtests.py; SWE-bench F2P ids are unittest-style) - the runner job must handle or name env_invalid, not silently pytest it
- old pytest-itself, xarray-vs-modern-pandas, and sphinx dependency pins are the likeliest env_invalid strata
- requests remaining 6 are pre-pilot-era (the 2 newest were pilot)
- per-instance era environments may be attempted with named adaptations (README env_setup discipline); every adaptation in the result row

Files: instances benchmark/frr50/agent/<id>.json + oracle/<id>.json (bench.py allowlist split; oracle keys never in agent files), manifest benchmark/frr50/manifest.json
