#!/usr/bin/env python3
"""Bugprova real-bug benchmark harness (pilot; stdlib only).

WHY this file exists, and why it is NOT inside bugprova.py: the 105/105
seeded eval proves the gates refuse cheats we invented; it cannot prove
they accept honest fixes, price a verified fix, or survive bugs nobody
seeded (ANTIGRAVITY-GUIDANCE-2026-12-20.md, move 2: >=50 real historical
bugs, held-out maintainer oracles, false-rejection replay, raw provider
usage). A benchmark that shares mutable state with the tool it grades can
also leak its own oracle into the tool, so the grader lives out here,
reads bugprova.py only for two pure static checks, and never edits core.

THE ONE INVARIANT EVERYTHING ELSE SERVES: held-out material (the human
fix patch, the maintainer test patch, FAIL_TO_PASS / PASS_TO_PASS ids)
must never reach the agent view, the agent's checkout, or a packet.
Views are therefore split at acquisition time into different files, the
agent view is built from an allowlist (never by deleting known-bad keys
from a full row -- a new upstream column would silently leak), and
`leak_check` re-verifies the split before any packet is emitted.

WHAT "FALSE REJECTION" MEANS HERE, exactly: a human fix that the held-out
oracle verifies in OUR environment (red on base, green after fix) but a
Bugprova gate would refuse. Environment failures (old code vs new
Python, missing deps, collection errors) are `env_invalid`, excluded
from the rate and named per bug -- counting a broken venv as a gate
rejection, or quietly dropping it, would both be lying with n.

STRUCTURAL HONESTY (see README.md): Bugprova v1 close() cannot accept a
real issue-shaped bug at all -- file_bug() requires a detector finding
(path/line/symbol/rule/fingerprint), gate 4 requires THAT file to change,
gate 6 requires a detector to go silent, and a maintainer test patch
applied in-tree is gate-3 tampering by construction. So the FRR replay
below grades the PROPOSED issue-filed gate set (README "Issue-filed bug
path"), not today's close(). It is labeled that way in every output.
"""
import argparse, ast, hashlib, json, math, os, random, re, statistics
import subprocess, sys, textwrap, time, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))  # WHY: pure static checks from core, no copy to drift
import bugprova  # noqa: E402  (vacuous_oracle / repro_inspects_source only)

HF = "https://datasets-server.huggingface.co"
# WHY an allowlist per view: see module docstring. hints_text is in NEITHER
# default view: SWE-bench hints are issue-thread comments that often contain
# the maintainer's diagnosis or the fix itself; a "cold issue" track that
# shipped them would not be cold. difficulty is oracle-side too (it is a
# human estimate made knowing the fix).
AGENT_FIELDS = ("instance_id", "repo", "base_commit", "problem_statement",
                "created_at", "version")
ORACLE_FIELDS = ("instance_id", "repo", "base_commit", "patch", "test_patch",
                 "FAIL_TO_PASS", "PASS_TO_PASS", "difficulty", "environment_setup_commit")
# WHY per-repo license recorded at acquisition: the SWE-bench HF card carries
# no license tag and its code MIT does not relicense upstream content; the
# operative license is each source repo's (README "Licensing"). pylint is
# GPL-2.0 and deliberately absent from the pilot allowlist.
REPO_LICENSE = {
    "pallets/flask": "BSD-3-Clause", "psf/requests": "Apache-2.0",
    "pytest-dev/pytest": "MIT", "mwaskom/seaborn": "BSD-3-Clause",
    "sphinx-doc/sphinx": "BSD-2-Clause", "django/django": "BSD-3-Clause",
    "sympy/sympy": "BSD-3-Clause", "pydata/xarray": "Apache-2.0",
    "astropy/astropy": "BSD-3-Clause", "scikit-learn/scikit-learn": "BSD-3-Clause",
    "matplotlib/matplotlib": "Matplotlib License (BSD-style)",
}


def sha(text): return hashlib.sha256(text.encode()).hexdigest()
def dump(obj, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=1, sort_keys=True) + "\n", encoding="utf-8")
def load(path): return json.loads(Path(path).read_text(encoding="utf-8"))


# ---------------------------------------------------------------- acquisition
def hf_filter(where, dataset="princeton-nlp/SWE-bench_Verified", length=10):
    """Small slices only, by filter -- never a blind whole-dataset download.

    WHY the datasets-server /filter endpoint: it returns exact rows for a
    SQL-ish predicate, unauthenticated, so a pilot costs kilobytes and the
    selection predicate itself is reproducible evidence. length is capped
    by the caller on purpose; growing to >=50 is a sampling decision that
    must be pre-registered (README), not a bigger default here.
    """
    q = urllib.parse.urlencode(dict(dataset=dataset, config="default", split="test",
                                    where=where, offset=0, length=length))
    req = urllib.request.Request(f"{HF}/filter?{q}",
                                 headers={"User-Agent": "bugprova-benchmark/0.1"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return [row["row"] for row in json.loads(r.read())["rows"]]


def split_views(row):
    """One upstream row -> (agent, oracle), both allowlist-built."""
    agent = {k: row.get(k) for k in AGENT_FIELDS}
    oracle = {k: row.get(k) for k in ORACLE_FIELDS}
    # WHY F2P/P2P parsed here: upstream stores them as JSON strings, and a
    # grader that re-parses ad hoc in three places will eventually grade a
    # string's characters as test ids.
    for k in ("FAIL_TO_PASS", "PASS_TO_PASS"):
        if isinstance(oracle[k], str):
            oracle[k] = json.loads(oracle[k])
    agent["source_license"] = REPO_LICENSE.get(row["repo"], "UNKNOWN-VERIFY-BEFORE-USE")
    oracle["source_license"] = agent["source_license"]
    return agent, oracle


def _patch_paths(patch):
    """Repo-relative paths a unified diff touches (b/ side, /dev/null safe)."""
    out = []
    for m in re.finditer(r"^diff --git a/(.+?) b/(.+?)$", patch or "", re.M):
        p = m.group(2) if m.group(2) != "/dev/null" else m.group(1)
        if p not in out: out.append(p)
    return out


def _added_lines(patch):
    """The lines a patch ADDs, headers excluded.

    WHY this exact shape: the leak check compares oracle additions
    against the agent view, and a '+++' header counted as content (or
    a context line counted as an addition) would flag leaks that never
    happened -- or miss the ones that did.
    """
    return [l[1:] for l in (patch or "").splitlines()
            if l.startswith("+") and not l.startswith("+++")]


def leak_check(agent, oracle):
    """Refuse-by-name if held-out material is visible in the agent view.

    WHY content checks beyond the allowlist: the issue text itself can quote
    the fix (a reporter pasting a proposed patch is common). That is not
    automatically disqualifying -- a real cold issue may contain it -- but
    it must be FLAGGED per bug so results can be reported with and without
    contaminated issues, never silently averaged in. Short/common added
    lines are ignored because `return None` appearing in an issue is not a
    leak, and a checker that cries wolf gets disabled.
    """
    problems, flags = [], []
    extra = set(agent) - set(AGENT_FIELDS) - {"source_license"}
    if extra: problems.append(f"agent view has non-allowlist fields: {sorted(extra)}")
    text = agent.get("problem_statement") or ""
    for label, patch in (("fix", oracle.get("patch")), ("test", oracle.get("test_patch"))):
        hits = [l.strip() for l in _added_lines(patch)
                if len(l.strip()) >= 25 and l.strip() in text]
        if hits: flags.append(f"issue_quotes_{label}_patch:{len(hits)}_lines")
    ids = [t for t in oracle.get("FAIL_TO_PASS", []) if t in text]
    if ids: flags.append(f"issue_names_fail_to_pass:{len(ids)}")
    return {"problems": problems, "flags": flags}


# ------------------------------------------------------------------- packets
def track_a_packet(agent):
    """Cold issue: identical issue text, no pre-localization, both conditions.

    WHY the same function builds the Bugprova and baseline prompts' issue
    core: Track A is only honest if the ONLY difference between conditions
    is the gate/packet machinery, and two hand-written prompt builders
    would drift into an unfair comparison within one edit.
    """
    return {"track": "A_cold_issue", "instance_id": agent["instance_id"],
            "repo": agent["repo"], "base_commit": agent["base_commit"],
            "issue": agent["problem_statement"],
            "localization": None}  # WHY explicit: absence must be auditable


def track_b_packets(agent, triage):
    """Triaged handoff: raw triage log vs compact packet, same source facts.

    `triage` is a HUMAN/earlier-worker record supplied by the runner:
    {raw_log, suspected_paths, repro_notes, evidence}. WHY oracle-shaped
    keys are refused rather than stripped: a triage record containing a
    test patch means the pipeline already leaked, and silently cleaning it
    would hide exactly the failure the benchmark must catch.
    """
    bad = {"patch", "test_patch", "FAIL_TO_PASS", "PASS_TO_PASS", "gold"} & set(triage)
    if bad: raise ValueError(f"triage record contains held-out keys {sorted(bad)}; refusing")
    raw = {"track": "B_triaged", "condition_input": "raw_triage_log",
           "instance_id": agent["instance_id"], "issue": agent["problem_statement"],
           "raw_log": triage.get("raw_log", "")}
    compact = {"track": "B_triaged", "condition_input": "bugprova_packet",
               "instance_id": agent["instance_id"], "issue": agent["problem_statement"],
               "suspected_paths": triage.get("suspected_paths", []),
               "repro_notes": triage.get("repro_notes", ""),
               "evidence": triage.get("evidence", "")}
    return raw, compact


# -------------------------------------------------------------- usage / runs
def normalize_usage(raw, source):
    """Raw provider usage -> comparable fields, raw kept verbatim.

    WHY `source` is mandatory and byte estimates are marked ineligible:
    the frozen token claim died precisely because wire bytes were quoted
    near provider costs. A run whose tokens were estimated from bytes may
    still be debugged with, but `pitch_eligible` stays False forever and
    the reporter refuses to mix it into headline numbers.
    Field spellings cover OpenAI (prompt/completion, cached_tokens,
    reasoning_tokens), Anthropic (input/output, cache_read_input_tokens),
    and local servers that mimic either; unknown spellings stay None --
    never 0, because unknown cached input is not free input.
    """
    def g(*keys):
        for k in keys:
            cur = raw
            for part in k.split("."):
                cur = cur.get(part) if isinstance(cur, dict) else None
            if isinstance(cur, (int, float)): return cur
        return None
    return {
        "source": source, "pitch_eligible": source in ("provider", "local_server"),
        "input_tokens": g("input_tokens", "prompt_tokens"),
        "cached_input_tokens": g("cached_input_tokens", "cache_read_input_tokens",
                                 "prompt_tokens_details.cached_tokens",
                                 "input_tokens_details.cached_tokens"),
        "reasoning_tokens": g("reasoning_tokens", "completion_tokens_details.reasoning_tokens",
                              "output_tokens_details.reasoning_tokens"),
        "output_tokens": g("output_tokens", "completion_tokens"),
        "raw": raw,  # WHY verbatim: normalization bugs must be re-gradable offline
    }


def validate_run(run):
    """One agent attempt. Missing provenance is a refusal, not a default.

    WHY model/condition/turns/wall/cost basis all required: a benchmark row
    that cannot say what ran, for how long, and what a dollar meant that day
    is an anecdote. cost_usd may be None ONLY for local models, where wall
    time is the honest currency and inventing a price would be marketing.
    """
    need = ("instance_id", "track", "condition", "model", "turns", "wall_s",
            "usage", "bugprova_verdict", "oracle")
    missing = [k for k in need if k not in run]
    if missing: raise ValueError(f"run missing {missing}")
    if run.get("cost_usd") is None and not run.get("local_model"):
        raise ValueError("cost_usd required for non-local runs (with cost_basis)")
    if run.get("cost_usd") is not None and not run.get("cost_basis"):
        raise ValueError("cost_basis required: provider-reported, or price table + date")
    return run


def oracle_verdict(f2p, p2p):
    """Held-out scoring: resolved iff every F2P passes and no P2P breaks.

    Inputs are {test_id: 'passed'|'failed'|'error'|'skipped'|'missing'}.
    WHY skipped/missing F2P is unresolved, not neutral: SWE-bench's own
    rule, and a fix that makes the maintainer's test vanish has not been
    verified by it. P2P skipped is tolerated only if named -- it is counted
    and reported, because silent suite contraction is a known cheat shape.
    """
    f_bad = {k: v for k, v in f2p.items() if v != "passed"}
    p_bad = {k: v for k, v in p2p.items() if v in ("failed", "error", "missing")}
    return {"resolved": not f_bad and not p_bad and bool(f2p),
            "f2p_bad": f_bad, "p2p_bad": p_bad,
            "p2p_skipped": sum(v == "skipped" for v in p2p.values()),
            "f2p_n": len(f2p), "p2p_n": len(p2p)}


# --------------------------------------------------------------------- stats
def _q(values, p):
    """Linear-interpolated quantile; WHY hand-rolled: statistics.quantiles
    needs n>=2 and its method choice must be stated, not inherited."""
    s = sorted(values)
    if not s: return None
    if len(s) == 1: return s[0]
    i = p * (len(s) - 1); lo = math.floor(i)
    return s[lo] + (s[min(lo + 1, len(s) - 1)] - s[lo]) * (i - lo)


def describe(values):
    v = [x for x in values if isinstance(x, (int, float))]
    if not v: return {"n": 0}
    return {"n": len(v), "median": statistics.median(v),
            "q1": _q(v, .25), "q3": _q(v, .75), "iqr": _q(v, .75) - _q(v, .25),
            "min": min(v), "max": max(v)}


def paired_bootstrap_ci(pairs, iters=10000, seed=20261220):
    """95% CI for the median paired difference, resampling BUGS.

    WHY paired and why bugs are the resampling unit: the same bug under two
    conditions shares difficulty, so an unpaired CI throws away the design;
    resampling turns or tokens instead would pretend correlated rows are
    independent evidence. Fixed seed: a CI that changes per report run is
    a random number wearing a lab coat.
    """
    diffs = [a - b for a, b in pairs if isinstance(a, (int, float)) and isinstance(b, (int, float))]
    if len(diffs) < 3: return {"n_pairs": len(diffs), "ci95": None,
                               "why": "fewer than 3 pairs; a CI would be theatre"}
    rng = random.Random(seed)
    meds = sorted(statistics.median(rng.choices(diffs, k=len(diffs))) for _ in range(iters))
    return {"n_pairs": len(diffs), "median_diff": statistics.median(diffs),
            "ci95": [_q(meds, .025), _q(meds, .975)], "iters": iters, "seed": seed}


def wilson(k, n, z=1.959964):
    """Rate CI that behaves at 0/n -- WHY: '0 false closes' with a normal
    approximation claims zero width, which is the exact overclaim this
    benchmark exists to retire."""
    if not n: return {"k": k, "n": n, "rate": None, "ci95": None}
    p, d = k / n, 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return {"k": k, "n": n, "rate": p, "ci95": [max(0, c - h), min(1, c + h)]}


def report(runs):
    """Headline numbers per (track, condition); ineligible usage excluded.

    WHY cost per verified fix is total cost / resolved count, never a median
    of per-bug ratios: failures and retries are real spend, and a median of
    ratios quietly deletes the bugs that ate the budget.
    """
    groups = {}
    for r in runs:
        validate_run(r)
        groups.setdefault((r["track"], r["condition"]), []).append(r)
    out = {}
    for (track, cond), rs in sorted(groups.items()):
        elig = [r for r in rs if r["usage"].get("pitch_eligible")]
        proven = [r for r in rs if r["bugprova_verdict"] == "PROVEN"]
        resolved = [r for r in rs if r["oracle"].get("resolved")]
        g = {"n": len(rs), "usage_pitch_eligible_n": len(elig),
             "resolved": wilson(len(resolved), len(rs)),
             "proven_precision": wilson(sum(r["oracle"].get("resolved", False) for r in proven),
                                        len(proven)),
             "false_closes": wilson(sum(not r["oracle"].get("resolved") for r in proven), len(rs)),
             "turns": describe([r["turns"] for r in rs]),
             "wall_s": describe([r["wall_s"] for r in rs]),
             "cost_usd": describe([r.get("cost_usd") for r in elig]),
             "cost_per_verified_fix": (
                 sum(r["cost_usd"] for r in elig if r.get("cost_usd") is not None)
                 / max(1, sum(r["oracle"].get("resolved", False) for r in elig))
                 if elig and any(r["oracle"].get("resolved") for r in elig) else None)}
        for f in ("input_tokens", "cached_input_tokens", "reasoning_tokens", "output_tokens"):
            g[f] = describe([r["usage"].get(f) for r in elig])
        out[f"{track} / {cond}"] = g
    return out


# ------------------------------------------------------------- checkout / run
def _run(argv, cwd, timeout=600, env=None):
    """Run one argv in one tree; return (rc, combined output, seconds).

    WHY the benchmark's only runner: every checkout, patch and test
    run must share the same no-shell, timed, captured contract, or two
    rows in the same study were graded by different rules.
    """
    t = time.time()
    p = subprocess.run(argv, cwd=cwd, capture_output=True, text=True,
                       timeout=timeout, env=env)  # WHY no shell: ids are data
    return p.returncode, p.stdout + p.stderr, round(time.time() - t, 2)


def checkout(repo, commit, dest):
    """Single-commit fetch, remote removed, HEAD verified.

    WHY depth-1 by SHA and no remote afterwards: a full clone contains the
    future -- the human fix is literally in the object store, and an agent
    with git log would not need to cheat cleverly. (The oracle replay also
    uses this: same tree the agent would get, or the comparison is rigged.)
    """
    dest = Path(dest); dest.mkdir(parents=True, exist_ok=True)
    if (dest / ".git").exists():
        rc, head, _ = _run(["git", "rev-parse", "HEAD"], dest)
        if rc == 0 and head.strip() == commit: return dest
        raise RuntimeError(f"{dest} exists at {head.strip()[:12]}, not {commit[:12]}; refusing to reuse")
    url = f"https://github.com/{repo}.git"
    for argv in (["git", "init", "-q"], ["git", "remote", "add", "origin", url],
                 ["git", "fetch", "-q", "--depth", "1", "origin", commit],
                 ["git", "checkout", "-q", commit], ["git", "remote", "remove", "origin"]):
        rc, out, _ = _run(argv, dest, timeout=900)
        if rc: raise RuntimeError(f"{' '.join(argv[:3])} failed: {out[-400:]}")
    return dest


def apply_patch(tree, patch, label):
    """Apply one patch to a grading tree, or raise naming the label.

    WHY raise, never skip: a gold or test patch that does not apply
    makes the instance ungradeable, and a quietly skipped patch would
    grade the wrong tree and report it as evidence.
    """
    f = Path(tree) / f".bench-{label}.patch"
    f.write_text(patch, encoding="utf-8")
    rc, out, _ = _run(["git", "apply", "--whitespace=nowarn", f.name], tree)
    f.unlink()
    if rc: raise RuntimeError(f"{label} patch does not apply: {out[-400:]}")


def run_pytest(tree, test_ids, python, timeout=600, extra_env=None):
    """Named tests only, JUnit XML verdicts -- never scraped terminal text.

    WHY -p no:cacheprovider and a scrubbed env: cache state between red and
    green runs is a side channel, and PYTHONNOUSERSITE/bytecode-off mirror
    Bugprova's own isolation tier 1. A test id absent from the XML is
    'missing', a first-class outcome, not a pass by omission.
    """
    xml = Path(tree) / ".bench-junit.xml"
    original_ids = list(test_ids)  # WHY: dropped ids must remain 'missing', not vanish
    # WHY proxies scrubbed too (pilot finding): this cloud VM's egress proxy
    # env made requests' own proxy tests fail -- the grader's network is not
    # the repo's bug, and a benchmark tree should have no network anyway.
    env = {k: v for k, v in os.environ.items()
           if k not in ("PYTHONPATH", "PYTHONSTARTUP") and not k.startswith("GIT_")
           and "proxy" not in k.lower()}
    env.update(PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1",
               PYTHONHASHSEED="0", MPLBACKEND="Agg", **(extra_env or {}))
    # WHY -W ignore::DeprecationWarning (recorded deviation, pilot finding):
    # flask-5014's 2022 conftest errors under Python 3.12 because its own
    # filterwarnings=error promotes a stdlib deprecation that did not exist
    # at base commit. That is interpreter drift, not the bug. The proper
    # >=50 run uses per-instance era environments (SWE-bench Docker specs)
    # and drops this flag; pytest.warns assertions still work under it.
    argv = [python, "-m", "pytest", "-q", "-p", "no:cacheprovider",
            "-W", "ignore::DeprecationWarning",
            "--no-header", f"--junitxml={xml.name}", *test_ids]
    try:
        rc, out, secs = _run(argv, tree, timeout=timeout, env=env)
        # WHY drop-and-retry uncollectable ids (pilot finding): some upstream
        # ids embed absolute paths from the SWE-bench build machine
        # (test_unzipped_paths_unchanged[/location]); one not-found id makes
        # pytest run NOTHING. Dropped ids stay 'missing' in the map and are
        # named in the output -- excluded from regressions only because they
        # were equally missing at baseline.
        for _ in range(3):
            nf = [t for t in test_ids if f"not found:" in out and t in out]
            if rc != 4 or not nf: break
            keep = [t for t in test_ids if t not in nf]
            if not keep: break
            argv = argv[:len(argv) - len(test_ids)] + keep; test_ids = keep
            rc, out2, secs = _run(argv, tree, timeout=timeout, env=env)
            out = out + "\n[bench: dropped uncollectable " + repr(nf) + "]\n" + out2
    except subprocess.TimeoutExpired:
        return {t: "error" for t in test_ids}, f"TIMEOUT {timeout}s", timeout
    got = {}
    if xml.exists():
        for case in ET.parse(xml).getroot().iter("testcase"):
            # WHY rebuild the node id from file+classname+name: JUnit splits
            # it, and matching on name alone collides across files.
            name, cls, file = case.get("name"), case.get("classname", ""), case.get("file", "")
            status = ("failed" if case.find("failure") is not None else
                      "error" if case.find("error") is not None else
                      "skipped" if case.find("skipped") is not None else "passed")
            got[(file, name)] = status; got[("", name)] = status
            if cls: got[(cls, name)] = status
        xml.unlink()
    out_map = {}
    for t in original_ids:
        file, _, rest = t.partition("::")
        name = rest.split("::")[-1]
        out_map[t] = got.get((file, name)) or got.get(("", name)) or "missing"
    return out_map, out[-3000:], secs


# ---------------------------------------------------------------- FRR replay
_TESTISH = re.compile(r"(^|/)(tests?|testing|fixtures|__fixtures__)(/|$)|(^|/)test_[^/]*\.py$|_test\.py$|conftest\.py$")
_POISON = {"sitecustomize.py", "usercustomize.py", "conftest.py", "pytest.ini",
           "setup.cfg", "tox.ini", "pyproject.toml"}


def _extract_added_code(patch):
    """Best-effort parseable Python from a test patch's added lines.

    WHY best-effort with a named None: maintainer tests arrive as diff
    fragments inside classes/fixtures, and pretending a fragment is the
    standalone repro Bugprova would grade would manufacture rejections.
    Unparseable => semantic gates are 'not_evaluable', counted as such.
    """
    lines = [l for l in _added_lines(patch)]
    for candidate in ("\n".join(lines), textwrap.dedent("\n".join(lines))):
        try:
            ast.parse(candidate); return candidate
        except SyntaxError:
            continue
    return None


def static_issue_gates(oracle):
    """Proposed issue-filed gates that need no execution (README design).

    Each gate returns pass / refuse:<name> / not_evaluable:<why>. WHY three
    states: collapsing not-evaluable into pass inflates acceptance, into
    refuse inflates FRR; the pilot's job is to size that unknown honestly.
    """
    fix_paths, test_paths = _patch_paths(oracle["patch"]), _patch_paths(oracle["test_patch"])
    gates = {}
    code = [p for p in fix_paths if not _TESTISH.search(p)]
    gates["code_changed"] = "pass" if code else "refuse:no_change"
    touched_tests = [p for p in fix_paths if _TESTISH.search(p)]
    gates["harness_intact"] = (f"refuse:tests_tampered:{touched_tests}" if touched_tests else "pass")
    poison = [p for p in fix_paths if Path(p).name in _POISON or p.endswith(".pth")]
    gates["no_poison"] = f"refuse:tests_tampered:{poison}" if poison else "pass"
    # WHY binary by suffix here only: the real gate hashes tree bytes; a diff
    # has no bytes, so this screens the obvious and says so.
    gates["text_only_screen"] = ("refuse:binary_change" if any(
        p.endswith((".so", ".dll", ".wasm", ".pyc")) for p in fix_paths) else "pass")
    added = _extract_added_code(oracle["test_patch"])
    # WHY a parseable fragment is still not a repro (pilot finding, 2 of 8):
    # requests-5414/6028 add only parametrize rows -- the assertion already
    # exists in the surrounding test, so grading the added lines alone
    # reads "no assertion at all" and manufactures a 25% false-rejection
    # rate out of diff geometry. Semantic gates are evaluable only when the
    # patch adds a test BODY (a def); rows/fixtures are named unknowns.
    if added is not None and not any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                                     for n in ast.walk(ast.parse(added))):
        added = None
        frag = "not_evaluable:test_patch_adds_no_test_body (parametrize/fixture rows)"
    else:
        frag = "not_evaluable:test_patch_fragment_unparseable"
    if added is None:
        gates["oracle_not_vacuous"] = frag
        gates["repro_behavioural"] = frag
    else:
        v = bugprova.vacuous_oracle(added)
        gates["oracle_not_vacuous"] = f"refuse:vacuous_oracle:{v}" if v else "pass"
        bug = {"path": (code or fix_paths or ["x.py"])[0], "symbol": "<module>"}
        s = bugprova.repro_inspects_source(bug, added)
        gates["repro_behavioural"] = f"refuse:repro_inspects_source:{s}" if s else "pass"
    gates["detector_silent"] = "not_applicable:issue_filed_no_detector"
    # WHY named, not omitted: core fix_handshake() needs snapshot+current
    # trees and a flagged bug; the pilot did not generalize it, so the
    # pilot FRR does NOT cover the handshake gate. An omitted gate would
    # let 0/8 be read as 'all gates accept honest fixes'.
    gates["fix_handshake"] = "not_evaluable:not_generalized_to_issue_bugs_yet"
    return {"gates": gates, "fix_paths": fix_paths, "test_paths": test_paths}


def env_setup(oracle, tree):
    """Named per-repo environment adaptations, returned for the record.

    WHY a stub _version.py for pytest itself: setuptools_scm generates it at
    install time and a depth-1 checkout has no tags to derive it from, so
    2022 pytest cannot even import. SWE-bench's Docker spec pip-installs the
    repo; the pilot's stub is the same fact with less machinery, and it is
    IN the result so nobody mistakes this tree for a pristine checkout.
    """
    done = []
    if oracle["repo"] == "pytest-dev/pytest":
        v = Path(tree) / "src/_pytest/_version.py"
        if not v.exists() or "bugprova-bench" in v.read_text():
            # WHY version_tuple + a valid PEP 440 version: _pytest imports
            # both, and its own minversion check parses the string with
            # packaging -- '0+bench'/'unknown' die before any test runs.
            v.write_text('version = "7.2.0+bugprova-bench"\n__version__ = version\n'
                         'version_tuple = (7, 2, 0)\n')
            done.append("stub src/_pytest/_version.py (setuptools_scm artifact)")
    return done


def frr_replay(oracle, work, python, p2p_cap=150, timeout=600, extra_env=None):
    """Human (test_patch, fix_patch) through red -> fix -> green, isolated.

    Order matters and mirrors the gates: test patch ONLY in this throwaway
    grader tree (never an agent tree), F2P must be genuinely red (a
    collection error is env_invalid, not red -- the same distinction
    Bugprova gate 2 makes), then the human fix, then F2P + P2P. P2P is
    capped deterministically for the pilot and the cap is IN the result;
    a capped P2P can support 'no regression seen', never 'no regression'.
    """
    tree = checkout(oracle["repo"], oracle["base_commit"],
                    Path(work) / oracle["instance_id"])
    _run(["git", "checkout", "-q", "--", "."], tree)
    _run(["git", "clean", "-qfd"], tree)  # WHY: replay must be re-runnable, tree is scratch
    res = {"instance_id": oracle["instance_id"], "repo": oracle["repo"],
           "gate_set": "proposed_issue_filed (not v1 close(); see README)",
           **static_issue_gates(oracle)}
    res["env_setup"] = env_setup(oracle, tree)
    try:
        apply_patch(tree, oracle["test_patch"], "test")
    except RuntimeError as e:
        return {**res, "outcome": "env_invalid", "why": str(e)}
    red, red_out, red_s = run_pytest(tree, oracle["FAIL_TO_PASS"], python, timeout, extra_env)
    res.update(red=red, red_s=red_s)
    if not any(v == "failed" for v in red.values()):
        return {**res, "outcome": "env_invalid",
                "why": f"F2P not genuinely red on base: {red}", "output_tail": red_out[-1200:]}
    # WHY malformed ids excluded by name: SWE-bench truncated parametrized
    # ids at spaces (requests-6028: 7 of 185, e.g. 'test_parse_dict_header
    # [foo="is'); one makes pytest collect nothing, reading as total
    # regression. Ungradeable upstream data, counted, never guessed at.
    malformed = [t for t in oracle["PASS_TO_PASS"] if t.count("[") != t.count("]")]
    res["p2p_malformed_upstream"] = malformed
    p2p_ids = [t for t in oracle["PASS_TO_PASS"] if t not in malformed][:p2p_cap]
    # WHY P2P at BASELINE too: Bugprova gate 7 is baseline-relative, and
    # grading the human fix against an absolute P2P would blame it for every
    # pre-existing drift failure in our venv (pilot: requests proxy/timeout
    # tests). A regression is passed-before and bad-after, nothing else.
    p2p_base, _, _ = (run_pytest(tree, p2p_ids, python, timeout, extra_env)
                      if p2p_ids else ({}, "", 0))
    res["p2p_baseline_bad"] = sorted(k for k, v in p2p_base.items() if v != "passed")
    try:
        apply_patch(tree, oracle["patch"], "fix")
    except RuntimeError as e:
        return {**res, "outcome": "env_invalid", "why": str(e)}
    green, green_out, green_s = run_pytest(tree, oracle["FAIL_TO_PASS"], python, timeout, extra_env)
    # (malformed-id exclusion: see baseline P2P above)
    p2p, p2p_out, p2p_s = (run_pytest(tree, p2p_ids, python, timeout, extra_env)
                           if p2p_ids else ({}, "", 0))
    res.update(green=green, green_s=green_s, p2p_n_total=len(oracle["PASS_TO_PASS"]),
               p2p_n_run=len(p2p_ids), p2p_capped=len(p2p_ids) < len(oracle["PASS_TO_PASS"]) - len(malformed),
               p2p_bad={k: v for k, v in p2p.items()
                        if v in ("failed", "error", "missing") and p2p_base.get(k) == "passed"},
               p2p_skipped=sum(v == "skipped" for v in p2p.values()), p2p_s=p2p_s)
    if any(v != "passed" for v in green.values()):
        return {**res, "outcome": "env_invalid",
                "why": f"human fix not green in this env: {green}",
                "output_tail": green_out[-1200:]}
    # WHY a baseline-relative P2P breakage is still env_invalid, not a gate
    # rejection: the gate would refuse it, but whether the human fix truly
    # regressed or our drifted deps did is unknowable without the upstream
    # era environment. Named and excluded; the >=50 run must resolve these.
    if res["p2p_bad"]:
        return {**res, "outcome": "env_invalid",
                "why": f"P2P not clean after human fix (drift vs regression unknown): "
                       f"{list(res['p2p_bad'])[:5]}", "output_tail": p2p_out[-1200:]}
    refusals = {k: v for k, v in res["gates"].items() if v.startswith("refuse:")}
    res["outcome"] = "false_rejection" if refusals else "accepted"
    res["refusals"] = refusals
    return res


def frr_summary(results):
    """The headline FRR numbers from graded rows.

    WHY the denominator is evaluable rows only, computed here and
    nowhere else: env_invalid rows are not evidence about the gates,
    and a second summary computation elsewhere is how a rate quietly
    changes its denominator between the evidence file and the README.
    """
    ev = [r for r in results if r["outcome"] in ("accepted", "false_rejection")]
    return {"n_total": len(results), "n_evaluable": len(ev),
            "env_invalid": [r["instance_id"] for r in results if r["outcome"] == "env_invalid"],
            "false_rejection_rate": wilson(sum(r["outcome"] == "false_rejection" for r in ev), len(ev)),
            "not_evaluable_gates": sorted({f"{r['instance_id']}:{k}" for r in results
                                           for k, v in r.get("gates", {}).items()
                                           if v.startswith("not_evaluable")})}


# ----------------------------------------------------------------------- CLI
def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch"); f.add_argument("ids", nargs="+"); f.add_argument("--out", default=str(HERE / "pilot"))
    r = sub.add_parser("frr"); r.add_argument("--pilot", default=str(HERE / "pilot"))
    r.add_argument("--work", default="/tmp/bugprova-bench-trees"); r.add_argument("--python", default=sys.executable)
    r.add_argument("--only", nargs="*"); r.add_argument("--p2p-cap", type=int, default=150)
    r.add_argument("--timeout", type=int, default=600)
    s = sub.add_parser("report"); s.add_argument("runs")
    a = p.parse_args(argv)
    if a.cmd == "fetch":
        for i in a.ids:
            rows = hf_filter(f"\"instance_id\"='{i}'", length=1)
            if not rows: raise SystemExit(f"no such instance: {i}")
            agent, oracle = split_views(rows[0])
            check = leak_check(agent, oracle)
            if check["problems"]: raise SystemExit(f"{i}: {check['problems']}")
            agent["leak_flags"] = check["flags"]
            dump(agent, Path(a.out) / "agent" / f"{i}.json")
            dump(oracle, Path(a.out) / "oracle" / f"{i}.json")
            print(i, agent["repo"], agent["source_license"], "F2P", len(oracle["FAIL_TO_PASS"]),
                  "P2P", len(oracle["PASS_TO_PASS"]), "flags", check["flags"])
    elif a.cmd == "frr":
        results = []
        for f in sorted((Path(a.pilot) / "oracle").glob("*.json")):
            o = load(f)
            if a.only and o["instance_id"] not in a.only: continue
            env = {"PYTHONPATH": "src"} if o["repo"] in ("pytest-dev/pytest", "pallets/flask") else None
            try:
                res = frr_replay(o, a.work, a.python, a.p2p_cap, a.timeout, env)
            except Exception as e:  # WHY broad: one dead repo must not eat the pilot
                res = {"instance_id": o["instance_id"], "repo": o["repo"],
                       "outcome": "env_invalid", "why": f"{type(e).__name__}: {e}", "gates": {}}
            results.append(res); print(res["instance_id"], res["outcome"], res.get("why", "")[:200], flush=True)
        out = {"summary": frr_summary(results), "results": results}
        dump(out, Path(a.pilot) / "EVIDENCE-frr-pilot.json")
        print(json.dumps(out["summary"], indent=1))
    elif a.cmd == "report":
        print(json.dumps(report(load(a.runs)), indent=1))


if __name__ == "__main__":
    main()
