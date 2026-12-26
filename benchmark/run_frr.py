#!/usr/bin/env python3
"""General real-core false-rejection (FRR) runner for a pre-registered list.

WHY this file exists beside run_core_pilot.py: the pilot runner is the
regression record for the 8 bugs that taught core its helper rule -- editing
it into a general tool would blur what was actually measured on 2026-12-20.
This runner is the >=50 instrument: same real core (bc.file_issue + bc.close,
cold issue, gold patch applied externally, test patch never in the agent
tree), plus the fix-it 0796-0001 protocol the pilot lacked, per-instance era
environments, and checkpointing so a multi-hour list survives a crash.

FIX-IT 0796-0001, THE TWO PROTOCOL RULES (pre-registered here, before any
>=50 instance is seen):

1. TEST-PATCH-ADDED P2P ARE GRADED, NOT DROPPED, AND NEVER APPENDED TO THE
   F2P COMMAND. Core gate 7 runs the suite WITHOUT the maintainer overlay
   (baseline-comparable; correct in core), so a PASS_TO_PASS id only the test
   patch creates cannot collect on base. The pilot dropped those by name
   (requests-5414: 1, pytest-10081: 3) -- weaker no-regression evidence and
   silently smaller denominators. Appending them to the maintainer F2P
   command would be worse: F2P green is absolute, so one overlay row already
   bad in a drifted environment would false-reject the human fix. Instead,
   every P2P id is classified BEFORE any pass/fail is seen (collection only,
   on base and on base+overlay, no fix anywhere):

     gate7_p2p        collectable on base, untouched by the test patch ->
                      core's gate-7 suite, no overlay
     superseded_overlay_p2p
                      collectable on base, but the test patch edits its
                      definition or shared class/file code (0964-0001,
                      django-12325 test_render: collection presence alone
                      graded the OLD test against a gold fix that stopped
                      satisfying it). Still handed to core's gate-7 suite
                      command -- core itself moves it to overlay grading,
                      baseline-relative and named in proof, so a future run
                      measures the shipping mechanism, not a benchmark
                      side-grader. Registered headline rows are NOT
                      reclassified or re-run for the headline; this class
                      exists for future studies and labeled diagnostics.
     overlay_p2p      not on base, collectable on base+test patch -> the
                      overlay check below
     ungradeable      malformed (upstream truncation, unbalanced brackets)
                      or collectable nowhere (e.g. absolute build-machine
                      path parameters); dropped BY NAME, with a reason, and
                      the dropped count is in every evidence row

   Classification is empirical, not shape-guessed: an id with an absolute
   path parameter that pytest CAN collect is graded where it collects; the
   absolute-path reason is only attached to ids collectable nowhere. The
   overlay check has its OWN overlay baseline: baseline tree + maintainer
   overlay run exactly those ids, then fixed tree + overlay, and the verdict
   is baseline-relative in gate 7's sense -- a row bad at overlay baseline
   cannot false-reject the human fix, passed-before/bad-after is regression
   evidence (re-run once on both sides before it counts, so one flake does
   not exclude a bug). A confirmed overlay regression means the human fix is
   not clean IN THIS ENVIRONMENT (drift vs true regression is unknowable
   without the upstream era environment, bench.py's standing rule), so the
   instance is env_invalid/overlay_regression with the core outcome kept
   beside it -- never silently accepted, never a gate false rejection.

2. SECRET-CLASS TEST FIXTURES ARE A NAMED ENV CLASS, NEVER A GATE VERDICT,
   AND THE EXCLUSION IS NOT WEAKENED. flask-5014 ships tests/test_apps/.env;
   core excludes secret-class files from snapshot/isolation by name, and so
   do this runner's grader copies (bc.secret_class, imported, never a local
   copy of the rule). Contents are never read. When a failure's output names
   an excluded secret-class path (or its basename in a missing-file error),
   the instance is env_invalid with env_invalid_class="secret_fixture".
   Mere presence of an excluded fixture proves nothing, so presence alone
   never earns the class -- the candidate paths are recorded in the row and
   the failure is classified by what its output actually shows. Any
   dummy-fixture route is Samuel's security call, not benchmark convenience.

ENV_INVALID IS ALWAYS CLASSED, never a bare bucket: checkout, interpreter,
deps, secret_fixture, timeout, upstream_ids, unsupported_runner,
overlay_regression, oracle_drift, patch, core_isolation, data, unknown.
Env-invalid instances are excluded from the rate and counted by class;
counting a broken venv as a gate rejection, or quietly dropping it, would
both be lying with n (bench.py).

HEADLINE RULES: the 8 pilot instances are EXCLUDED from the headline rate
even if a manifest lists them as headline -- they taught core its current
rules, so their acceptance is a regression test, not independent evidence.
They still run and are reported in their own section. The rate is a Wilson
95% CI over evaluable (accepted + false_rejection) headline instances, and
the summary says the headline is provisional while any
refusal_diagnostic_needed row exists.

SCOPE, STATED PLAINLY: pytest nodeids, plus (2026-12-20, proven on
non-registered canaries before any registered django/sympy instance ran)
two adapters that keep the 0796 protocol identical -- collection-only
classification, overlay baseline, named ungradeable ids -- and change only
how an upstream id becomes a runnable one and which real harness runs it:

  django  Upstream ids are `test_x (module.Class)` OR, for docstringed
          tests, the docstring's first line as a bare sentence (349 of the
          registered stratum's 2,825 ids, including primary F2P -- SWE-bench
          captured what unittest printed). Ids are mapped against Django's
          OWN collection of the test-patch apps (django_runtests.py list
          mode: real runtests setup, no test body runs); a docstring several
          collected tests share is ungradeable/ambiguous_docstring, never a
          guess. Tests run through the tree's own tests/runtests.py with
          unittest descriptions=False (see django_runtests.py for why that
          one display option is the whole adapter) and core judges them with
          its shipping unittest route, explicitly named -- no benchmark
          parser sits between Django and the gates.
  sympy   Upstream ids are bare function names. A name is mapped by AST to a
          definition in the test-patch test files first (the files upstream
          actually ran), else to a unique definition in the tree's test
          files; several definitions is ungradeable/ambiguous_test_name,
          none is ungradeable by name. The mapped nodeid then runs under
          real pytest, which sympy itself supports (its conftest/pytest.ini,
          sympy.testing.pytest XFAIL/SKIP become pytest marks) -- NOT
          bin/test, whose text core cannot parse and whose slow/xfail
          filtering pytest does not reproduce exactly: a slow test upstream
          never ran cannot be in PASS_TO_PASS, and an xfail is skipped in
          JUnit, so the graded ids keep their meaning; timeouts stay a
          named env class either way.

Anything else is env_invalid/unsupported_runner, named per instance. The
repo itself is imported from the tree under test via PYTHONPATH, never
pip-installed:
an editable install would make core's isolated red copy import the canonical
(fixed) tree, and a regular install a third copy of the code. Repos needing
compiled extensions built in-tree therefore need a manifest setup command
that builds in place, or they are out of scope until that is proven.

MANIFEST SCHEMA (canonical; the loader also accepts a top-level list,
{"instance_ids": [...]}, string instances, and env/venv/era_env aliases, so
a pre-registration written by another worker does not need retyping):

  {
    "schema_version": 1,
    "study": {"name": "...", "registered_at": "2026-12-20", ...},  // echoed
    "data_dir": "data",            // relative to the manifest; agent/ + oracle/
    "defaults": {"timeout_s": 600, "environment": {...}},           // optional
    "instances": [{
      "instance_id": "pallets__flask-5014",
      "repo": "pallets/flask", "base_commit": "<sha>",  // optional cross-check
      "headline": true,            // pilot 8 are forced out regardless
      "stratum": "...", "difficulty": "...",             // echoed, optional
      "agent_json": "...", "oracle_json": "...",         // optional overrides
      "checkout_source": "...",    // optional depth-1 tree to copy instead
                                   // of fetching (HEAD verified, tracked reset)
      "timeout_s": 600,            // per test run; checkout/venv have their own
      "environment": {
        "python": "/path/to/python",        // existing interpreter, OR:
        "python_version": "3.9",            // resolved as python3.9 on PATH
        "venv": {                           // optional era venv, built once
          "packages": ["pytest==7.4.4", "Werkzeug==2.2.3"],
          "requirements": ["requirements/tests.txt"],  // repo-relative
          "system_site_packages": false,
          "pip_args": []},
        "pythonpath": ["src", "."],         // default: auto, recorded
        "pytest_args": ["-W", "ignore::DeprecationWarning"],
        "env": {"MPLBACKEND": "Agg"},
        "setup_commands": [["{python}", "setup.py", "build_ext", "--inplace"]],
        "adaptations": ["free-text era deviations, copied into the row"]
      }
    }]
  }

RESUME: one evidence row file per instance under --out/rows/, written when
the instance finishes (never a half-row); a re-run skips finished instances
unless --rerun is given, and rebuilds the summary from the row files for
exactly the manifest's instances. Nothing is deleted anywhere: a tree that
already exists gets a fresh -attemptN directory, a venv whose spec hash
changed gets a fresh directory. Venvs are shared per identical spec digest
only when the spec is the whole input (venv_sharing: no tree requirements,
no setup_commands, no local/URL pip tokens) and reused only with a matching
completion marker, so a failed pip install is stepped over, never trusted;
pre-marker venvs therefore rebuild once into a fresh attempt. An
--env-specs timeout_s applies per test run unless the manifest named one
(apply_env_specs; the row records timeout_source). Scratch (checkouts,
grader copies, venvs, TMPDIR) lives under --scratch, inside the project by
default because /tmp was 100% full on 2026-12-20 -- check disk before a
>=50 run, each instance is roughly 4 tree copies plus its share of a venv.

Usage:
  python3 benchmark/run_frr.py --manifest benchmark/preregistration.json \\
      --scratch benchmark/scratch-frr --out benchmark/results-frr
  ... --only <id>...   --fetch-missing   --rerun   --summary-only
"""
import argparse
import ast
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))  # WHY: the real core, imported, never copied
sys.path.insert(0, str(HERE))         # WHY: bench.py's ids/wilson/checkout logic
import bench  # noqa: E402
import bugprova as bc  # noqa: E402

# WHY hardcoded, not manifest-trusted: these 8 taught core its helper rule
# (fix-it 0794-0001); a manifest typo must not be able to put them back into
# an "independent" rate. README "Pilot selection" is the record.
PILOT_8 = {
    "mwaskom__seaborn-3069", "mwaskom__seaborn-3187", "pallets__flask-5014",
    "psf__requests-5414", "psf__requests-6028", "pytest-dev__pytest-10051",
    "pytest-dev__pytest-10081", "pytest-dev__pytest-10356",
}
# WHY no deprecation flag by default (the pilot had one): an era venv is
# supposed to make interpreter drift go away, and a blanket -W ignore would
# hide whether it did. A manifest that needs the flag names it in
# pytest_args, where it is recorded as the adaptation it is.
# WHY no --no-header (runner gap, 2026-12-20): it is cosmetic, pytest
# <=5.4 rejects it outright (exit 4, proven on reserve pytest-5787), and
# when pytest itself is the repo under test the tree shadows the venv's
# modern pytest -- so the era pin does not save us. 10 of 14 registered
# pytest instances are <=5.4; one cosmetic flag would have classed most of
# a stratum env_invalid for a reason that has nothing to do with the gates.
# The header lines cost nothing: grading reads JUnit / collect-only ids,
# never the banner. Do not re-add version-gated cosmetics here; anything
# era-specific belongs in a spec's recorded pytest_args.
PYTEST_BASE = ["-m", "pytest", "-q", "-p", "no:cacheprovider"]
DEFAULT_TIMEOUT = 600


# --------------------------------------------------------------- pure logic
# WHY pure functions first, with no I/O: the classification and verdict rules
# are the pre-registered protocol, and protocol must be unit-testable on
# synthetic ids (test_run_frr.py) without a checkout, a venv, or a network.

def _absolute_shaped(test_id):
    """True if an id carries an absolute path (build-machine parameter).

    WHY only a reason label, never a classifier: `test_x[/etc]` can be a
    legitimate, collectable parameter. Shape explains an uncollectable id;
    collection decides where an id is graded.
    """
    return bool(test_id.startswith("/")
                or re.search(r"\[(?:/|[A-Za-z]:[\\/])", test_id)
                or re.search(r"::[^[]*\[(?:/|[A-Za-z]:[\\/])", test_id))


def malformed_reason(test_id):
    """Static ungradeable reason, or None if the id is worth collecting.

    WHY unbalanced brackets only (bench.py's verbatim pilot rule): SWE-bench
    truncated parametrized ids at spaces, and one such id makes pytest
    collect nothing. Anything subtler is left to empirical collection --
    a static rule cleverer than pytest would drop ids pytest can run.
    """
    if not isinstance(test_id, str) or not test_id.strip():
        return "empty_or_not_a_string"
    if test_id.count("[") != test_id.count("]"):
        return "malformed_truncated_upstream"
    return None


def is_pytest_id(test_id):
    """pytest nodeid shape: a .py file, ::, a test name.

    WHY checked before checkout: django/sympy ids run under different
    harnesses, and discovering that after building an era venv wastes the
    expensive part to learn a fact the id itself already states.
    """
    return isinstance(test_id, str) and bool(re.match(r"^[^:]+\.py::.+", test_id))


def classify_p2p(p2p_ids, base_collectable, overlay_collectable,
                 mapped=None, pre_ungradeable=None, superseded=None):
    """Pre-registered per-id classification (0796 rule 1). Pure.

    Inputs are the ids the harness could collect on base and on base+overlay
    (collection only -- no pass/fail has been seen when this runs, which is
    what makes the classification pre-registered rather than outcome-shopped).
    Every upstream id appears exactly once in `per_id`, duplicates included
    by name, so denominators can always be reconciled against PASS_TO_PASS.

    Adapters (django/sympy) pass `mapped` {upstream id: runner id} and
    `pre_ungradeable` {upstream id: reason}, and the collectable sets then
    hold RUNNER ids. WHY the upstream id stays the denominator's unit: a
    django docstring sentence and the label it mapped to are one registered
    test, and a row that listed only labels could never be reconciled
    against PASS_TO_PASS -- the exact audit 0796 exists to keep possible.
    `gate7_ids`/`overlay_ids` are runner ids (what a harness can be handed);
    `per_id` carries both spellings.

    `superseded` is {runner id: core row} from
    bc.maintainer_superseded_tests (0964-0001) -- the SAME static function
    core grades with, because a benchmark definition of "touched" beside
    core's would drift into measuring the drift. A superseded id collectable
    on base is its own class and STAYS in gate7_ids: core's suite command
    must name it for core to baseline it and move it to overlay grading.
    Moving it to this runner's overlay check instead would prove the
    benchmark, not the product. A superseded id collectable nowhere is
    ungradeable like any other; touched is not a rescue for absent.
    """
    per_id, seen, seen_runner = [], set(), set()
    for t in p2p_ids:
        if t in seen:
            # WHY named, not silently deduped: a denominator that shrinks
            # without a name is the 0796 failure in miniature.
            per_id.append({"id": t, "class": "ungradeable",
                           "reason": "duplicate_upstream"})
            continue
        seen.add(t)
        # WHY the bracket rule only without an adapter: it exists because
        # SWE-bench truncated pytest parametrize ids at spaces, and a
        # django docstring may legitimately hold an unbalanced bracket.
        # An adapter that mapped an id against real collection has already
        # answered the only question the static rule was guessing at.
        bad = (pre_ungradeable or {}).get(t) or (
            malformed_reason(t) if mapped is None else
            None if isinstance(t, str) and t.strip() else "empty_or_not_a_string")
        runner = (mapped or {}).get(t, t) if mapped is not None else t
        if bad:
            per_id.append({"id": t, "class": "ungradeable", "reason": bad})
        elif mapped is not None and t not in mapped:
            per_id.append({"id": t, "class": "ungradeable",
                           "reason": "uncollectable_on_base_and_overlay"})
        elif runner in seen_runner:
            # WHY named: two upstream spellings of one test (a docstring and
            # a dotted id) must not be handed to a harness twice and counted
            # as two tests' worth of no-regression evidence.
            per_id.append({"id": t, "runner_id": runner, "class": "ungradeable",
                           "reason": "duplicate_runner_id"})
        elif runner in base_collectable and runner in (superseded or {}):
            seen_runner.add(runner)
            row = superseded[runner]
            per_id.append({"id": t, "runner_id": runner,
                           "class": "superseded_overlay_p2p",
                           "reason": "maintainer_patch_touches_existing_test",
                           # WHY the core row rides along: which definition,
                           # which file, removed or changed is the audit a
                           # reader needs before trusting the class.
                           "superseded": row})
        elif runner in base_collectable:
            seen_runner.add(runner)
            per_id.append({"id": t, "runner_id": runner, "class": "gate7_p2p",
                           "reason": "collectable_on_base"})
        elif runner in overlay_collectable:
            seen_runner.add(runner)
            per_id.append({"id": t, "runner_id": runner, "class": "overlay_p2p",
                           "reason": "only_the_test_patch_creates_it"})
        else:
            per_id.append({"id": t, "runner_id": runner, "class": "ungradeable",
                           "reason": ("absolute_path_uncollectable" if _absolute_shaped(t)
                                      else "uncollectable_on_base_and_overlay")})
    counts = {c: sum(x["class"] == c for x in per_id)
              for c in ("gate7_p2p", "superseded_overlay_p2p",
                        "overlay_p2p", "ungradeable")}
    return {
        "per_id": per_id,
        "counts": {**counts, "p2p_total": len(p2p_ids),
                   # WHY in every row, by this exact name: 0796 says pilot
                   # denominators must never be quoted without dropped counts.
                   "dropped_by_name": counts["ungradeable"]},
        # WHY superseded ids are IN gate7_ids (0964-0001): they are handed
        # to core's suite command, and core -- not this runner -- grades
        # them with the overlay. superseded_ids names the subset so a row
        # never has to be re-derived from per_id to be audited.
        "gate7_ids": [x["runner_id"] for x in per_id
                      if x["class"] in ("gate7_p2p", "superseded_overlay_p2p")],
        "superseded_ids": [x["runner_id"] for x in per_id
                           if x["class"] == "superseded_overlay_p2p"],
        "overlay_ids": [x["runner_id"] for x in per_id if x["class"] == "overlay_p2p"],
        "dropped": [x for x in per_id if x["class"] == "ungradeable"],
    }


# ------------------------------------------------- django/sympy id mapping
# WHY pure, like the protocol above: which test an upstream id means must be
# decidable from collection/definitions alone and unit-testable on synthetic
# trees -- a mapping that needed a test to RUN would have seen pass/fail
# before classification, which is outcome-shopping with extra steps.
DJANGO_WRAPPER = HERE / "django_runtests.py"
_DJANGO_DOTTED = re.compile(r"^(\w+) \(([\w.]+)\)$")


def adapter_for(repo, f2p_ids):
    """'django' / 'sympy' / 'pytest' / None, by repo first, shape second.

    WHY repo, not shape alone: a django docstring id is a bare English
    sentence and a sympy id a bare word, so shape cannot tell either from
    garbage -- but the registered repo can, and an adapter guessed from a
    sentence would be exactly the improvisation 0796 refused. A repo with
    no adapter still runs when its ids are pytest nodeids.
    """
    if repo == "django/django":
        return "django"
    if repo == "sympy/sympy":
        return "sympy"
    if f2p_ids and all(is_pytest_id(t) for t in f2p_ids):
        return "pytest"
    return None


def patch_paths(patch):
    """New-side paths of a unified diff, sorted. Deletions (/dev/null) out."""
    return sorted({p for p in re.findall(r"^\+\+\+ b/(.+)$", patch or "", re.M)})


def django_label(test_id):
    """`test_x (mod.Class)` -> `mod.Class.test_x`, or None if not dotted.

    WHY both spellings: Python <=3.10 printed `test_x (mod.Class)` and
    3.11+ prints `test_x (mod.Class.test_x)`, so the registered stratum
    (2019-2023) and a modern canary carry different upstream spellings of
    the same test. The label Django's loader wants is the second one.
    """
    m = _DJANGO_DOTTED.match(test_id or "")
    if not m:
        return None
    method, dotted = m.groups()
    return dotted if dotted.endswith("." + method) else f"{dotted}.{method}"


def django_test_apps(oracle, ids):
    """Top-level test apps to collect: test-patch apps + dotted ids' apps.

    WHY the test patch defines the scope: upstream generated F2P/P2P by
    running the apps its test patch touches, so a docstring id (which names
    no app) can only be a test in one of those -- collecting all ~300
    Django test apps to find it would be slower AND wronger, manufacturing
    ambiguity from docstrings in apps nobody ran. Dotted ids add their own
    app in case a patch touches only product-side test helpers.
    """
    apps = {p.split("/")[1] for p in patch_paths(oracle.get("test_patch"))
            if p.startswith("tests/") and len(p.split("/")) > 2}
    apps |= {django_label(t).split(".")[0] for t in ids if django_label(t)}
    return sorted(apps)


def map_django_id(test_id, collected):
    """(label, None) / (None, reason) for one id against one tree's collection.

    `collected` is django_runtests.py list mode's [{id, doc}]. WHY a dotted
    id must be IN the collection, not merely well-formed: classification is
    empirical (0796) -- a label Django's loader cannot find on base is
    overlay or ungradeable, whatever its shape promises. WHY an ambiguous
    docstring is ungradeable rather than expanded to every match: cache and
    serializer tests inherit one docstringed method into many backend
    classes, and upstream recorded one id; grading all of them would invent
    denominator, picking one would invent evidence.
    """
    label = django_label(test_id)
    if label:
        return (label, None) if any(c["id"] == label for c in collected) \
            else (None, "not_collected")
    hits = sorted({c["id"] for c in collected if c.get("doc") == test_id})
    if len(hits) == 1:
        return hits[0], None
    if hits:
        return None, f"ambiguous_docstring:{len(hits)}_tests"
    return None, "not_collected"


def parse_unittest_grader(output, labels):
    """{label: status} from descriptions=False unittest -v output. Pure.

    WHY the grader needs its own reader when core has parse_unittest: core
    judges suites by named pass sets + count + skipped, deliberately, and
    a subTest failure (no verdict on the test's own line, one per failing
    subtest) correctly reads there as a lost named pass. The overlay check
    and the maintainer diagnostic need a per-id status instead, so this
    aggregates subtest verdicts onto their test and keeps skipped/xfail
    distinct from failed. It never decides a core gate -- core still reads
    unittest's raw stderr itself.

    Statuses: passed / failed (FAIL, and unexpected success, which unittest
    counts as a failure) / error / skipped / expected_failure / missing.
    A label with no line is missing, a first-class outcome: a test that
    vanished must not pass by omission.
    """
    verdict = {"ok": "passed", "FAIL": "failed", "ERROR": "error",
               "expected failure": "expected_failure",
               "unexpected success": "failed"}
    line = re.compile(
        r"^\s*(\w+) \(([\w.]+)\)(?: \([^)]*\))? \.\.\. "
        r"(ok|FAIL|ERROR|skipped\b.*|expected failure|unexpected success)?\s*$")
    got = {}
    for raw in (output or "").splitlines():
        m = line.match(raw)
        if not m or not m.group(3):
            continue  # a subTest parent line: its subtests carry the verdicts
        method, dotted, word = m.groups()
        label = dotted if dotted.endswith("." + method) else f"{dotted}.{method}"
        status = "skipped" if word.startswith("skipped") else verdict[word]
        # WHY worst wins: several subtests of one test may fail differently,
        # and an error among failures is still not a pass anyone may average.
        rank = {"passed": 0, "skipped": 1, "expected_failure": 1,
                "failed": 2, "error": 3}
        if label not in got or rank[status] > rank[got[label]]:
            got[label] = status
    # WHY the summary blocks as a backstop: output a test printed despite
    # --buffer can still mangle a verdict line, and unittest repeats every
    # failure as `FAIL: test_x (mod.Class.test_x)`. A block only fills a
    # label the lines missed; it never overrides a line.
    for word, method, dotted in re.findall(
            r"^(FAIL|ERROR): (\w+) \(([\w.]+)\)", output or "", re.M):
        label = dotted if dotted.endswith("." + method) else f"{dotted}.{method}"
        got.setdefault(label, "failed" if word == "FAIL" else "error")
    return {t: got.get(t, "missing") for t in labels}


def sympy_definitions(tree, files):
    """({name: [nodeid]}, {name: [nodeid] parametrized}, [unparseable files]).

    WHY AST, never import: mapping must not execute the tree (imports run
    module code and need era deps), and a definition is a static fact.
    Classes are included because sympy has Test* classes whose methods
    bin/test reported by bare name like everything else. Parametrized
    definitions are separated, not mapped: a bare upstream name cannot say
    which parameter rows upstream graded, and pytest would run them all
    under names the JUnit match cannot honestly call one test.
    """
    plain, parametrized, unparseable = {}, {}, []
    for rel in sorted(files):
        path = Path(tree) / rel
        if not path.exists():
            continue
        try:
            body = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            unparseable.append(rel)  # era syntax on 3.12: a named fact, not a crash
            continue

        def record(node, prefix):
            if not node.name.startswith("test"):
                return
            deco = " ".join(ast.unparse(d) for d in node.decorator_list)
            target = parametrized if "parametrize" in deco else plain
            target.setdefault(node.name, []).append(f"{rel}::{prefix}{node.name}")

        for node in body.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                record(node, "")
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        record(item, f"{node.name}::")
    return plain, parametrized, unparseable


def map_sympy_id(name, patch_defs, tree_defs):
    """(nodeid, None, where) / (None, reason, where) for one bare name. Pure.

    WHY test-patch files first: upstream ran exactly those files, and
    `test_args` is defined all over sympy -- whole-tree-first would call
    most of the stratum ambiguous for a question upstream already answered.
    WHY fall back to the tree at all: a test patch can touch a helper while
    the graded tests live beside it, and a unique tree definition is still
    a deterministic answer. Several definitions at the level that answers
    is ambiguous_test_name, never first-match: dict order is not evidence.
    """
    for where, (plain, parametrized, _) in (("test_patch_files", patch_defs),
                                            ("tree_test_files", tree_defs)):
        hits = sorted(set(plain.get(name) or []))
        if len(hits) == 1:
            return hits[0], None, where
        if hits:
            return None, f"ambiguous_test_name:{len(hits)}_definitions", where
        if parametrized.get(name):
            return None, "parametrized_bare_id", where
    return None, "no_test_definition", None


def overlay_verdict(baseline, fixed):
    """Baseline-relative overlay verdict (0796 rule 1). Pure.

    `baseline`/`fixed` are {id: passed|failed|error|skipped|missing} from the
    SAME ids on base+overlay and fixed+overlay. WHY baseline-relative and
    why skipped-after counts as bad: gate 7's semantics, deliberately --
    a row already bad in a drifted env must not false-reject the human fix,
    and a passing test that becomes skipped is a regression wearing a
    polite hat, not a neutral event.
    """
    ids = sorted(set(baseline) | set(fixed))
    regressions = [t for t in ids if baseline.get(t) == "passed" and fixed.get(t) != "passed"]
    return {
        "n": len(ids),
        "baseline": {t: baseline.get(t, "missing") for t in ids},
        "fixed": {t: fixed.get(t, "missing") for t in ids},
        "baseline_bad": [t for t in ids if baseline.get(t) != "passed"],
        "regressions": regressions,
        "improved": [t for t in ids if baseline.get(t) != "passed" and fixed.get(t) == "passed"],
        "passed_both": [t for t in ids if baseline.get(t) == fixed.get(t) == "passed"],
        "clean": not regressions,
    }


def secret_fixture_evidence(output, secret_paths):
    """Excluded secret-class paths a failure output actually names. Pure.

    WHY output must name it: flask carries tests/test_apps/.env whether or
    not a given failure has anything to do with it, and classifying by
    presence would turn every flask deps failure into a secret-fixture story.
    A full relative path counts anywhere; a bare basename counts only next
    to missing-file language, because ".env" appears in ordinary test names.
    Contents are never read here or anywhere -- paths only, by name.
    """
    out = output or ""
    hits = []
    for p in secret_paths or []:
        if p in out:
            hits.append(p)
            continue
        base = Path(p).name
        if base and re.search(
                r"(?i)(no such file|not found|missing|does not exist|filenotfound)"
                r"[^\n]{0,120}" + re.escape(base)
                + r"|" + re.escape(base)
                + r"[^\n]{0,120}(?i:no such file|not found|missing|does not exist)",
                out):
            hits.append(p)
    return hits


def classify_env_failure(output, secret_paths=(), timed_out=False):
    """Name the env_invalid class a failure output supports. Pure.

    WHY secret_fixture is checked first and unknown is a real answer: the
    classes exist so a >=50 summary can say what actually broke; guessing
    "deps" for everything would be the bare bucket again with a nicer name.
    """
    if timed_out:
        return "timeout"
    if secret_fixture_evidence(output, secret_paths):
        return "secret_fixture"
    out = output or ""
    if re.search(r"ModuleNotFoundError|No module named|ImportError: cannot import|"
                 r"DistributionNotFound|pkg_resources\.|No matching distribution", out):
        return "deps"
    if re.search(r"SyntaxError|IndentationError|requires Python|"
                 r"collections\.(Mapping|MutableMapping|Sequence|Iterable|Callable)|"
                 r"inspect\.getargspec|time\.clock|asyncio\.coroutine", out):
        return "interpreter"
    return "unknown"


def summarize(rows):
    """Headline + pilot + env classes from finished row files. Pure.

    WHY rebuilt from rows rather than accumulated in memory: resume means
    some rows were written by an earlier process, and a summary that only
    knows this process's instances would quietly shrink n after a crash.
    """
    def section(rs):
        ev = [r for r in rs if r.get("outcome") in ("accepted", "false_rejection")]
        return {
            "n": len(rs), "n_evaluable": len(ev),
            "accepted": [r["instance_id"] for r in rs if r.get("outcome") == "accepted"],
            "false_rejections": [r["instance_id"] for r in rs
                                 if r.get("outcome") == "false_rejection"],
            "false_rejection_rate": bench.wilson(
                sum(r.get("outcome") == "false_rejection" for r in ev), len(ev)),
            "refusal_diagnostic_needed": [r["instance_id"] for r in rs
                                          if r.get("outcome") == "refusal_diagnostic_needed"],
            "env_invalid_by_class": {
                c: [r["instance_id"] for r in rs if r.get("outcome") == "env_invalid"
                    and (r.get("env_invalid_class") or "unknown") == c]
                for c in sorted({r.get("env_invalid_class") or "unknown" for r in rs
                                 if r.get("outcome") == "env_invalid"})},
            "p2p_totals": {
                # WHY `or 0`: a row that failed before classification carries
                # None counts on purpose (unmeasured, not zero), and the
                # summary of a list containing one must not crash the list.
                k: sum(((r.get("id_classification") or {}).get("counts") or {}).get(k) or 0
                       for r in rs)
                for k in ("p2p_total", "gate7_p2p", "superseded_overlay_p2p",
                          "overlay_p2p", "dropped_by_name")},
            "overlay_regressions": [r["instance_id"] for r in rs
                                    if (r.get("overlay_check") or {}).get("confirmed_regressions")],
            "no_gate7_suite": [r["instance_id"] for r in rs if r.get("gate7_suite") == "none"],
            # WHY per-repo always (pre-registration stats): a pooled rate can
            # hide one repo supplying every rejection and another supplying
            # only env_invalid, which are different findings about the gates.
            "by_repo": {repo: {
                "attempted": len([r for r in rs if r.get("repo") == repo]),
                "evaluable": len([r for r in rs if r.get("repo") == repo
                                  and r.get("outcome") in ("accepted", "false_rejection")]),
                "false_rejections": [r["instance_id"] for r in rs if r.get("repo") == repo
                                     and r.get("outcome") == "false_rejection"],
                "env_invalid": {r["instance_id"]: r.get("env_invalid_class") for r in rs
                                if r.get("repo") == repo and r.get("outcome") == "env_invalid"},
                "rate": bench.wilson(
                    sum(r.get("outcome") == "false_rejection" for r in rs if r.get("repo") == repo),
                    len([r for r in rs if r.get("repo") == repo
                         and r.get("outcome") in ("accepted", "false_rejection")]))}
                for repo in sorted({r.get("repo") for r in rs if r.get("repo")})},
        }
    headline = [r for r in rows if r.get("headline")]
    pilot = [r for r in rows if r["instance_id"] in PILOT_8]
    other = [r for r in rows if not r.get("headline") and r["instance_id"] not in PILOT_8]
    h = section(headline)
    return {
        "headline": h,
        "headline_provisional": bool(h["refusal_diagnostic_needed"]),
        "why_provisional": ("refusal_diagnostic_needed rows must be resolved before "
                            "this rate is quoted" if h["refusal_diagnostic_needed"] else None),
        "pilot_8_excluded_from_headline": section(pilot),
        "non_headline_other": section(other),
        "n_rows": len(rows),
    }


# ------------------------------------------------------------------ manifest
def _timeout_s(value, where):
    """A positive whole number of seconds, or refuse loudly.

    WHY not int(value or DEFAULT): a typo'd "1800s", 0, or -1 quietly
    becoming 600 is the same failure shape as the inert era timeouts --
    the run looks configured and is not. A bad timeout is a config error
    to fix before a multi-hour run, never a per-instance env class.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ValueError(f"{where}: timeout_s {value!r} is not a number of seconds")
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{where}: timeout_s {value!r} is not a number of seconds")
    if n <= 0 or (isinstance(value, float) and value != n):
        raise ValueError(f"{where}: timeout_s {value!r} must be a positive whole number")
    return n


def apply_env_specs(manifest, specs, python=None):
    """Merge --env-specs under the manifest, timeout included. In place.

    WHY a named function, not CLI inline code: the 2026-12-20 gap lived
    exactly here -- env-specs merged into sp["environment"] only, while
    every test run reads spec["timeout_s"], so era-specs.json's per-
    instance 900/1800/2700/3600s were recorded and inert and a 2,398-P2P
    instance would have got 600s per run and read env_invalid/timeout by
    arithmetic. Mechanics tests must be able to call the real merge
    without running a benchmark, so it cannot stay buried in main().

    Precedence, most authoritative first:
      1. a timeout the MANIFEST named (instance or its defaults) -- the
         registration outranks a runner-side file, same rule as env;
      2. timeout_s/timeout in the merged environment, whose own order is
         manifest environment > env-specs instance > repo > defaults;
      3. DEFAULT_TIMEOUT.
    The winner is stamped as timeout_source and copied into every row, so
    a timeout row can always say whose number it died on.
    """
    specs = specs or {}
    for sp in manifest["instances"]:
        # WHY before the merge: a timeout inside the manifest's own
        # environment is still the registration talking, and the row
        # should not credit the era file for it.
        manifest_env_named = ("timeout_s" in sp["environment"]
                              or "timeout" in sp["environment"])
        merged = {**(specs.get("defaults") or {}),
                  **((specs.get("repos") or {}).get(sp.get("repo")) or {}),
                  **((specs.get("instances") or {}).get(sp["instance_id"]) or {}),
                  **sp["environment"]}
        if python and not merged.get("python") and not merged.get("python_version"):
            merged["python"] = python
        sp["environment"] = merged
        if sp.get("timeout_source") == "manifest":
            continue  # registered number; an era file must not move it
        named = merged.get("timeout_s")
        if named is None:
            named = merged.get("timeout")
        if named is not None:
            # WHY `is not None`, not truthiness: timeout_s=0 is a config
            # error _timeout_s must refuse, not a missing value to skip.
            sp["timeout_s"] = _timeout_s(named, sp["instance_id"])
            sp["timeout_source"] = "manifest" if manifest_env_named else "env_specs"
    return manifest


def load_manifest(path):
    """Canonical schema, tolerant ingestion (see module docstring).

    WHY tolerant: the pre-registration is another worker's artifact, and a
    runner that refuses it over `env` vs `environment` would be retyped by
    hand -- exactly how a pre-registered list stops being the registered one.
    Normalization is recorded per instance, never silent.
    """
    raw = bench.load(path)
    if isinstance(raw, list):
        raw = {"instances": raw}
    items = raw.get("instances") or raw.get("instance_ids") or raw.get("ids") or []
    if not items and isinstance(raw.get("strata"), dict):
        # WHY this shape, exactly: benchmark/preregistration.json as
        # registered 2026-12-20 (strata -> repo -> primary/reserve id lists,
        # data in frr50/). The runner adapts to the registration; the
        # registration is never retyped to suit the runner, because a
        # retyped list is no longer the list that was registered blind.
        raw.setdefault("data_dir", "frr50")
        for repo, stratum in raw["strata"].items():
            for role in ("primary", "reserve"):
                for n, iid in enumerate(stratum.get(role) or []):
                    items.append({"instance_id": iid, "repo": repo, "role": role,
                                  "stratum": repo, "order_in_stratum": n})
    defaults = raw.get("defaults") or {}
    instances = []
    for it in items:
        if isinstance(it, str):
            it = {"instance_id": it}
        it = dict(it)
        iid = it.get("instance_id") or it.get("id")
        if not iid:
            raise ValueError(f"manifest instance without instance_id: {it!r:.200}")
        env = {}
        for src in (defaults.get("environment") or defaults.get("env") or {},
                    it.get("environment") or it.get("env") or it.get("era_env") or {}):
            env = {**env, **src}
        if isinstance(it.get("venv"), dict) and "venv" not in env:
            env["venv"] = it["venv"]
        for k in ("python", "python_version", "pytest_args", "pythonpath"):
            if k in it and k not in env:
                env[k] = it[k]
        # WHY remember whether the manifest actually NAMED a timeout, not
        # just the number: --env-specs (apply_env_specs) may supply one
        # later, and a bare 600 cannot say whether it was registered or
        # merely the fallback. Without this bit the merge must either let
        # an era file override a registered timeout, or let the fallback
        # override the era file -- the second is exactly the 2026-12-20
        # gap (every era timeout_s recorded but inert, 600s for all).
        # WHY first-not-None, not `or`: a registered 0 must reach
        # _timeout_s and refuse, not fall through to the default.
        named = next((v for v in (it.get("timeout_s"), it.get("timeout"),
                                   defaults.get("timeout_s"),
                                   defaults.get("timeout")) if v is not None), None)
        instances.append({
            **it, "instance_id": iid, "environment": env,
            "timeout_s": (_timeout_s(named, iid) if named is not None
                          else DEFAULT_TIMEOUT),
            "timeout_source": "manifest" if named is not None else "default",
            # WHY pilot forced out here, once: every later consumer reads
            # `headline`, so the exclusion cannot be forgotten downstream.
            "headline": bool(it.get("headline", True)) and iid not in PILOT_8,
            "headline_excluded_reason": ("pilot_8_taught_core_its_rules" if iid in PILOT_8
                                         else None if it.get("headline", True)
                                         else "manifest_non_headline"),
        })
    if raw.get("seed"):
        # WHY: the registered order IS sha256(f"{seed}:{id}"), and
        # frr50/manifest.json lists instances sorted by id -- running its
        # reserves in file order would quietly break the reserve rule.
        # Primaries keep file order (all are attempted; order is cosmetic),
        # reserves are put back into registered hash order per repo.
        def hash_key(i):
            """The pre-registered selection order key for one reserve.

            WHY a hash of seed+id, never file order or a judgement call:
            the reserve rule was registered before any results existed,
            and an order a human could re-arrange after seeing outcomes
            would un-register it.
            """
            return hashlib.sha256(f"{raw['seed']}:{i['instance_id']}".encode()).hexdigest()
        prim = [i for i in instances if i.get("role", "primary") != "reserve"]
        res = sorted((i for i in instances if i.get("role") == "reserve"),
                     key=lambda i: (i.get("repo") or "", hash_key(i)))
        instances = prim + res
    ids = [i["instance_id"] for i in instances]
    if len(ids) != len(set(ids)):
        raise ValueError("manifest lists an instance twice; a duplicated bug is "
                         "double-counted evidence, refusing")
    return {"schema_version": raw.get("schema_version", 1),
            "study": raw.get("study") or {k: raw[k] for k in
                                          ("name", "title", "registered_at", "predicate",
                                           "sampling", "seed", "reserve_rule", "sizing",
                                           "headline", "contamination_caveat")
                                          if k in raw},
            # WHY "." when agent/ sits beside the manifest (frr50/manifest.json):
            # the data's actual location beats a default name.
            "data_dir": raw.get("data_dir") or (
                "." if (Path(path).resolve().parent / "agent").is_dir() else "data"),
            "instances": instances, "manifest_path": str(path)}


def _resolve(base, p):
    """Resolve a manifest path against the manifest's directory.

    WHY against the manifest, not the cwd: the same study must grade
    the same trees no matter where the runner was invoked from.
    """
    p = Path(p).expanduser()
    return p if p.is_absolute() else (Path(base) / p)


def load_instance_data(spec, manifest, fetch_missing=False):
    """(agent, oracle, where) from the manifest's data dir, pilot, or HF.

    WHY agent/oracle stay split files: bench.py's one invariant -- held-out
    material never reaches an agent view, and this runner reading both is a
    grader privilege that must not collapse the files back into one row.
    """
    mdir = Path(manifest["manifest_path"]).resolve().parent
    iid = spec["instance_id"]
    if spec.get("agent_json") and spec.get("oracle_json"):
        a, o = _resolve(mdir, spec["agent_json"]), _resolve(mdir, spec["oracle_json"])
        return bench.load(a), bench.load(o), str(a.parent.parent)
    for d in (_resolve(mdir, manifest["data_dir"]), HERE / "pilot"):
        if (d / "agent" / f"{iid}.json").exists() and (d / "oracle" / f"{iid}.json").exists():
            return (bench.load(d / "agent" / f"{iid}.json"),
                    bench.load(d / "oracle" / f"{iid}.json"), str(d))
    if not fetch_missing:
        raise FileNotFoundError(
            f"no agent/oracle JSON for {iid} under {manifest['data_dir']} or pilot/; "
            f"run bench.py fetch or pass --fetch-missing")
    rows = bench.hf_filter(f"\"instance_id\"='{iid}'", length=1)
    if not rows:
        raise FileNotFoundError(f"datasets-server has no instance {iid}")
    agent, oracle = bench.split_views(rows[0])
    check = bench.leak_check(agent, oracle)
    if check["problems"]:
        raise ValueError(f"{iid}: leak check {check['problems']}")
    agent["leak_flags"] = check["flags"]
    d = _resolve(mdir, manifest["data_dir"])
    bench.dump(agent, d / "agent" / f"{iid}.json")
    bench.dump(oracle, d / "oracle" / f"{iid}.json")
    return agent, oracle, f"{d} (fetched)"


# ------------------------------------------------------------------ plumbing
def _run(argv, cwd=None, timeout=600, env=None):
    """(exit, output, seconds, timed_out); timeout is data, not an exception.

    WHY: one hanging suite must become an env_invalid/timeout row, not kill
    a >=50 list at bug 31 with a traceback and no row for bug 31.
    """
    t0 = time.time()
    try:
        p = subprocess.run([str(x) for x in argv], cwd=cwd, capture_output=True,
                           text=True, timeout=timeout, env=env)  # no shell: ids are data
        return p.returncode, p.stdout + p.stderr, round(time.time() - t0, 2), False
    except OSError as e:
        # WHY data, like a timeout: a missing interpreter is an environment
        # fact for one row, not a traceback that eats the rest of the list.
        return 127, f"COULD NOT RUN {argv}: {e}", round(time.time() - t0, 2), False
    except subprocess.TimeoutExpired as e:
        out = ((e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes)
               else e.stdout or "")
        return None, out + f"\nTIMEOUT after {timeout}s", round(time.time() - t0, 2), True


def _git(tree, *args):
    """One git command against one grading tree; (rc, output).

    WHY -C and argv form: the tree is data from a manifest, and a
    shell or a cwd-dependent git would let a path act as a command.
    """
    p = subprocess.run(["git", "-C", str(tree), *args], capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()


def _fresh_dir(path):
    """`path`, or path-attemptN if it exists. Nothing is ever deleted here.

    WHY: a partial tree from a crashed run is evidence about the crash, and
    Samuel's standing rule is no recursive deletes -- a fresh directory
    costs disk, which is the cheap thing in this trade.
    """
    path = Path(path)
    if not path.exists():
        return path
    n = 2
    while (path.parent / f"{path.name}-attempt{n}").exists():
        n += 1
    return path.parent / f"{path.name}-attempt{n}"


def scrubbed_copy(src, dest):
    """Grader copy mirroring core isolation: no .git, no store, no secrets.

    WHY mirror core rather than copy everything: an overlay check that passes
    only because tests/test_apps/.env or .git was present would verify a tree
    core never sees, and its disagreement with core would be unexplainable.
    Secret-class paths are skipped by NAME (bc.secret_class) and returned as
    names; contents are never read. Symlinks are skipped too, as core does.
    Known remaining gap, stated in rows: core also caps snapshot size and
    binaries, this copy does not -- so a core refusal the grader cannot
    reproduce may be a cap, which is a core limitation, not grader error.
    """
    src, dest = Path(src), Path(dest)
    skipped_secret, skipped_other = [], []

    def ignore(dirpath, names):
        out = []
        for n in names:
            p = Path(dirpath) / n
            rel = p.relative_to(src).as_posix()
            if n in (".git", ".bugprova", "__pycache__", ".pytest_cache") or n.endswith(".pyc"):
                out.append(n)
            elif bc.secret_class(rel):
                skipped_secret.append(rel); out.append(n)
            elif p.is_symlink():
                skipped_other.append(f"{rel} (symlink)"); out.append(n)
        return out
    shutil.copytree(src, dest, ignore=ignore)
    return sorted(skipped_secret), sorted(skipped_other)


def test_env(tree, spec_env, pythonpath, scratch_tmp):
    """Scrubbed grader env, as close to core's isolation as a copy can get.

    WHY allow-listed from bc.ENV_ALLOW, not inherited-minus-proxies: this
    VM's egress proxy already failed requests' own proxy tests once
    (bench.py pilot finding), and the next inherited surprise is unknowable.
    """
    env = {k: v for k, v in os.environ.items() if k.upper() in bc.ENV_ALLOW}
    pp = ":".join(str(Path(tree) / p) if p != "." else str(tree) for p in pythonpath)
    env.update(PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1",
               PYTHONHASHSEED="0", MPLBACKEND="Agg", PYTHONPATH=pp,
               TMPDIR=str(scratch_tmp), TEMP=str(scratch_tmp), TMP=str(scratch_tmp))
    env.update({k: str(v).replace("{BUGPROVA_TREE}", str(tree))
                for k, v in (spec_env.get("env") or {}).items()})
    return env


def human_env(spec_env, pythonpath):
    """Env configured at filing; {BUGPROVA_TREE} is core's isolated copy.

    WHY PYTHONPATH always explicit, even for flat layouts: the tree under
    test must shadow any installed copy of the same package in the venv --
    an installed copy is a different program (run_core_pilot.py).
    """
    env = {"MPLBACKEND": "Agg", "PYTHONHASHSEED": "0",
           "PYTHONPATH": ":".join("{BUGPROVA_TREE}" if p == "."
                                  else "{BUGPROVA_TREE}/" + p for p in pythonpath)}
    env.update({k: str(v) for k, v in (spec_env.get("env") or {}).items()})
    return env


def collect(tree, ids, python, pytest_args, env, timeout):
    """(collectable, not_found, info) -- collection only, no test runs.

    WHY drop-and-retry not-found ids: one uncollectable id makes pytest
    collect NOTHING (exit 4), so ids must be separated before any suite is
    configured. WHY a collection ERROR (exit 2 etc.) is returned, not retried
    away: a conftest that cannot import is an environment fact about the
    whole instance, and dropping files until pytest is happy would grade a
    suite nobody registered.
    """
    keep, dropped, rounds = list(ids), [], []
    for _ in range(8):  # bounded: pytest names all not-found at once; non-convergence is a fact to report
        if not keep:
            return [], dropped, {"rounds": rounds, "final_exit": 0, "output_tail": ""}
        rc, out, secs, timed = _run(
            [python, *PYTEST_BASE, *pytest_args, "--collect-only", *keep],
            cwd=tree, timeout=timeout, env=env)
        rounds.append({"exit": rc, "ids": len(keep), "s": secs})
        if timed:
            return [], dropped, {"rounds": rounds, "final_exit": None,
                                 "timed_out": True, "output_tail": out[-1500:]}
        nf = [t for t in keep if "not found:" in out and t in out]
        if rc == 4 and nf:
            dropped += nf
            keep = [t for t in keep if t not in nf]
            continue
        if rc == 0:
            return keep, dropped, {"rounds": rounds, "final_exit": 0, "output_tail": ""}
        return [], dropped, {"rounds": rounds, "final_exit": rc,
                             "output_tail": out[-2500:]}
    return [], dropped, {"rounds": rounds, "final_exit": "did_not_converge",
                         "output_tail": ""}


def run_ids(tree, ids, python, pytest_args, env, timeout, kind="pytest"):
    """({id: status}, info) for named ids, JUnit xunit1, class-aware match.

    WHY not bench.run_pytest: it keys cases by (file, name), so two classes
    in one file with a same-named test overwrite each other -- tolerable in
    an 8-bug pilot, a silent wrong verdict at >=50. Here a case must match
    file + name + (class segment, when the id has one); an id with no case
    is 'missing', a first-class outcome, never a pass by omission. Django
    labels go to the runtests wrapper instead (same return shape, so the
    overlay and diagnostic logic above the harness never forks).
    """
    if not ids:
        return {}, {"exit": None, "s": 0, "output_tail": "", "n": 0}
    if kind == "django":
        rc, out, secs, timed = _run(
            [python, str(DJANGO_WRAPPER), "run", *ids],
            cwd=tree, timeout=timeout, env=env)
        got = parse_unittest_grader(out, ids)
        # WHY `unrunnable` beside the raw exit: runtests exits 1 for a failed
        # suite AND for an uncaught ImportError, so the exit alone cannot
        # tell a verdict from a crash. No `Ran N tests` means no suite ran,
        # whatever the exit says -- callers must class that as environment,
        # never read every id as baseline-bad and pass the overlay vacuously.
        ran = re.findall(r"^Ran (\d+) tests? in ", out, re.M)
        return got, {"exit": rc, "s": secs, "timed_out": timed, "n": len(ids),
                     "cases": sum(v != "missing" for v in got.values()),
                     "ran": int(ran[-1]) if ran else None,
                     "unrunnable": not ran,
                     "output_tail": out[-2500:] if not ran or timed else out[-600:]}
    xml = Path(tree) / ".frr-junit.xml"
    rc, out, secs, timed = _run(
        [python, *PYTEST_BASE, *pytest_args, "-o", "junit_family=xunit1",
         f"--junitxml={xml.name}", *ids], cwd=tree, timeout=timeout, env=env)
    cases = []
    if xml.exists():
        try:
            for c in ET.parse(xml).getroot().iter("testcase"):
                cases.append({
                    "file": c.get("file", ""), "classname": c.get("classname", ""),
                    "name": c.get("name", ""),
                    "status": ("failed" if c.find("failure") is not None else
                               "error" if c.find("error") is not None else
                               "skipped" if c.find("skipped") is not None else "passed")})
        except ET.ParseError:
            cases = []
        xml.unlink()  # WHY ours, named, in a scratch copy: a stale report must not grade the next run
    got = {}
    for t in ids:
        parts = t.split("::")
        file, name = parts[0], parts[-1]
        cls = parts[1] if len(parts) > 2 else None
        hits = [c for c in cases if c["name"] == name
                and (not c["file"] or c["file"] == file or c["file"].endswith("/" + file))
                and (cls is None or c["classname"] == cls
                     or c["classname"].endswith("." + cls))]
        got[t] = hits[0]["status"] if len(hits) == 1 else (
            "error" if len(hits) > 1 else "missing")
    return got, {"exit": rc, "s": secs, "timed_out": timed, "n": len(ids),
                 "cases": len(cases),
                 "output_tail": out[-2500:] if rc not in (0, 1) or timed else out[-600:]}


# ------------------------------------------------------------- test plans
# WHY one plan per harness, one shape out: run_instance's protocol (overlay
# baseline, cold filing, gold patch, close, overlay fixed, verdicts) must
# not fork per repo, or the strata stop being one study. A plan answers only
# what collection can answer -- which runner ids the F2P are, and the 0796
# gate7/overlay/ungradeable split -- before any pass/fail exists anywhere.

def superseded_runner_ids(oracle, base_copy, overlay_base, candidate_ids, kind):
    """({runner id: core row}, unmapped_shared_paths) for one test patch.

    WHY core's function over the grader copies, before collection verdicts
    are read (0964-0001): "the patch touches this existing test" is a
    static fact about base vs base+overlay, and classifying it after
    pass/fail would be outcome-shopping. WHY both diff sides for paths:
    patch_paths keeps only the new side, and a maintainer-DELETED test file
    is exactly a superseded case that must be named, not lost. Only the
    touched files are read -- the copies are whole repos, the question is
    not.
    """
    paths = sorted({p for p in re.findall(
        r"^(?:---|\+\+\+) [ab]/(.+)$", oracle.get("test_patch") or "", re.M)})
    def texts(tree):
        return {p: (Path(tree) / p).read_text(encoding="utf-8", errors="replace")
                for p in paths if (Path(tree) / p).is_file()}
    found = bc.maintainer_superseded_tests(
        texts(base_copy), texts(overlay_base), paths, candidate_ids,
        runner="unittest" if kind == "django" else "pytest")
    return {x["id"]: x for x in found["superseded"]}, found["unmapped_shared_paths"]


def _pytest_plan(p2p, base_copy, overlay_base, python, pargs, e, pp, tmp,
                 timeout, secret_paths, mapped=None, pre_ungradeable=None,
                 superseded=None):
    """0796 collection for pytest nodeids (the pilot path, adapters included)."""
    if mapped is None:
        clean = [t for t in p2p if not malformed_reason(t)]
    else:
        clean = [mapped[t] for t in p2p if t in mapped]
    # WHY duplicates collapsed for pytest only: classify_p2p still names
    # every upstream occurrence, pytest just must not see an id twice.
    clean = list(dict.fromkeys(clean))
    base_ok, _, base_info = collect(base_copy, clean, python, pargs,
                                    test_env(base_copy, e, pp, tmp), timeout)
    if base_info["final_exit"] != 0:
        raise EnvInvalid(classify_env_failure(base_info["output_tail"], secret_paths,
                                              base_info.get("timed_out")),
                         f"P2P collection on base failed exit={base_info['final_exit']}: "
                         f"{base_info['output_tail'][-800:]}")
    rest = [t for t in clean if t not in set(base_ok)]
    over_ok, over_info = [], {"final_exit": 0, "rounds": [], "output_tail": ""}
    if rest:
        over_ok, _, over_info = collect(overlay_base, rest, python, pargs,
                                        test_env(overlay_base, e, pp, tmp), timeout)
        if over_info["final_exit"] != 0:
            raise EnvInvalid(classify_env_failure(over_info["output_tail"], secret_paths,
                                                  over_info.get("timed_out")),
                             f"P2P collection on base+overlay failed "
                             f"exit={over_info['final_exit']}: {over_info['output_tail'][-800:]}")
    return (classify_p2p(p2p, set(base_ok), set(over_ok), mapped, pre_ungradeable,
                         superseded=superseded),
            base_info, over_info)


def collect_django(tree, apps, python, env, timeout):
    """([{id, doc}], info) from django_runtests.py list mode; no test runs.

    WHY absent apps are skipped by name, not handed to runtests: a test
    patch may create the app, so base legitimately lacks it, and Django's
    loader would turn that protocol fact into a crash. WHY _FailedTest
    load failures ride in info: an app that cannot import collects nothing,
    and ids then read uncollectable -- the row must say why.
    """
    present = [a for a in apps if (Path(tree) / "tests" / a).is_dir()]
    info = {"apps_requested": apps, "apps_present": present}
    if not present:
        return [], {**info, "final_exit": 0, "note": "no test app in this tree",
                    "output_tail": ""}
    rc, out, secs, timed = _run([python, str(DJANGO_WRAPPER), "list", *present],
                                cwd=tree, timeout=timeout, env=env)
    marker = [l for l in out.splitlines() if l.startswith("FRR_DJANGO_TESTS_JSON=")]
    info.update(final_exit=rc, s=secs, timed_out=timed, output_tail=out[-2500:])
    if timed or not marker:
        info["final_exit"] = None if timed else (rc if rc else "no_collection_marker")
        return [], info
    got = json.loads(marker[-1].split("=", 1)[1])
    info.update(final_exit=0, collected=len(got["tests"]),
                failed_loads=got["failed_loads"], output_tail=out[-600:])
    return got["tests"], info


def plan_tests(kind, oracle, base_copy, overlay_base, python, pargs, e, pp, tmp,
               timeout, secret_paths):
    """{classification, f2p_runner_ids, f2p_mapping, row_fields} or EnvInvalid.

    An F2P no adapter can name is env_invalid/upstream_ids, never
    unsupported_runner and never a dropped deciding test: the harness works,
    this instance's deciding id is ambiguous or absent, and a reserve rule
    reading the class deserves to know which.
    """
    f2p, p2p = oracle["FAIL_TO_PASS"], oracle["PASS_TO_PASS"]
    if kind == "pytest":
        sup, unmapped = superseded_runner_ids(oracle, base_copy, overlay_base,
                                              p2p, kind)
        cls, bi, oi = _pytest_plan(p2p, base_copy, overlay_base, python, pargs,
                                   e, pp, tmp, timeout, secret_paths,
                                   superseded=sup)
        return {"classification": cls, "f2p_runner_ids": list(f2p),
                "f2p_mapping": {t: t for t in f2p},
                "row_fields": {"collect_base": bi, "collect_overlay": oi,
                               "superseded_unmapped_shared_paths": unmapped}}

    if kind == "django":
        apps = django_test_apps(oracle, f2p + p2p)
        if not apps:
            raise EnvInvalid("upstream_ids",
                             "test patch touches no tests/<app> and no F2P/P2P id "
                             "is dotted; there is no Django app to collect")
        base_tests, bi = collect_django(base_copy, apps, python,
                                        test_env(base_copy, e, pp, tmp), timeout)
        if bi["final_exit"] != 0:
            raise EnvInvalid(classify_env_failure(bi["output_tail"], secret_paths,
                                                  bi.get("timed_out")),
                             f"Django collection on base failed exit={bi['final_exit']}: "
                             f"{bi['output_tail'][-800:]}")
        over_tests, oi = collect_django(overlay_base, apps, python,
                                        test_env(overlay_base, e, pp, tmp), timeout)
        if oi["final_exit"] != 0:
            raise EnvInvalid(classify_env_failure(oi["output_tail"], secret_paths,
                                                  oi.get("timed_out")),
                             f"Django collection on base+overlay failed "
                             f"exit={oi['final_exit']}: {oi['output_tail'][-800:]}")
        f2p_map, f2p_bad = {}, {}
        for t in f2p:  # WHY overlay: the deciding tests exist there by construction
            label, why = map_django_id(t, over_tests)
            (f2p_map if label else f2p_bad)[t] = label or why
        if f2p_bad:
            raise EnvInvalid("upstream_ids",
                             f"F2P cannot be named against Django's own collection "
                             f"of {apps}: {f2p_bad}")
        mapped, pre, base_ok, over_ok = {}, {}, set(), set()
        for t in dict.fromkeys(p2p):
            label, why = map_django_id(t, base_tests)
            if label:
                mapped[t] = label; base_ok.add(label); continue
            if why != "not_collected":
                # WHY ambiguity on base ends it: a docstring several base
                # tests share does not become one test because the overlay
                # happens to collect fewer.
                pre[t] = why; continue
            label, why = map_django_id(t, over_tests)
            if label:
                mapped[t] = label; over_ok.add(label)
            elif why != "not_collected":
                pre[t] = why
        sup, unmapped = superseded_runner_ids(oracle, base_copy, overlay_base,
                                              list(mapped.values()), kind)
        return {"classification": classify_p2p(p2p, base_ok, over_ok, mapped, pre,
                                               superseded=sup),
                "f2p_runner_ids": [f2p_map[t] for t in f2p], "f2p_mapping": f2p_map,
                "row_fields": {"collect_base": bi, "collect_overlay": oi,
                               "superseded_unmapped_shared_paths": unmapped,
                               "adapter_detail": {
                                   "test_apps": apps,
                                   "harness": "tree tests/runtests.py via "
                                              "benchmark/django_runtests.py "
                                              "(descriptions=False; results untouched)",
                                   "docstring_ids": sum(django_label(t) is None
                                                        for t in f2p + p2p)}}}

    # sympy: definitions from the OVERLAY tree (where upstream ran them), then
    # ordinary pytest collection decides base vs overlay per mapped nodeid.
    patch_files = [p for p in patch_paths(oracle.get("test_patch"))
                   if p.endswith(".py")]
    tree_files = sorted(p.relative_to(overlay_base).as_posix()
                        for p in Path(overlay_base).rglob("test_*.py")
                        if "tests" in p.parts)
    patch_defs = sympy_definitions(overlay_base, patch_files)
    tree_defs = sympy_definitions(overlay_base, tree_files)
    f2p_map, f2p_bad, where = {}, {}, {}
    for t in f2p:
        nodeid, why, w = map_sympy_id(t, patch_defs, tree_defs)
        (f2p_map if nodeid else f2p_bad)[t] = nodeid or why
        where[t] = w
    if f2p_bad:
        raise EnvInvalid("upstream_ids",
                         f"bare F2P names cannot be mapped deterministically: {f2p_bad}")
    mapped, pre = {}, {}
    for t in dict.fromkeys(p2p):
        nodeid, why, w = map_sympy_id(t, patch_defs, tree_defs)
        if nodeid:
            mapped[t] = nodeid; where[t] = w
        else:
            pre[t] = why
    sup, unmapped = superseded_runner_ids(oracle, base_copy, overlay_base,
                                          list(mapped.values()), kind)
    cls, bi, oi = _pytest_plan(p2p, base_copy, overlay_base, python, pargs, e, pp,
                               tmp, timeout, secret_paths, mapped, pre,
                               superseded=sup)
    return {"classification": cls, "f2p_runner_ids": [f2p_map[t] for t in f2p],
            "f2p_mapping": f2p_map,
            "row_fields": {"collect_base": bi, "collect_overlay": oi,
                           "superseded_unmapped_shared_paths": unmapped,
                           "adapter_detail": {
                               "test_patch_files": patch_files,
                               "mapped_from": {w: sum(v == w for v in where.values())
                                               for w in ("test_patch_files",
                                                         "tree_test_files")},
                               "unparseable_test_files": tree_defs[2],
                               "harness": "real pytest on mapped nodeids (sympy's "
                                          "own conftest/marks), not bin/test"}}}


# ------------------------------------------------------------------ era env
# WHY a completion marker, not bin/python existing: `python -m venv`
# creates bin/python BEFORE pip runs, so the old reused=vpy.exists()
# happily reused a venv whose pip install failed, timed out, or was
# killed mid-run -- a broken environment wearing a finished one's name.
# Per-instance that poisoned one row; shared per spec it would poison a
# whole era group, which is why sharing and the marker land together.
VENV_COMPLETE = ".bugprova-venv-complete.json"


def venv_digest(python, venv_spec):
    """Spec identity: base interpreter + the whole venv spec, canonical JSON.

    WHY 16 hex, not the old 10: a shared name is now trusted across
    instances, so a digest collision no longer wastes a directory -- it
    silently runs one era's tests in another era's packages. WHY the
    interpreter path is in it: same pins on a different Python are a
    different environment, however identical the package list reads.
    """
    return hashlib.sha256(json.dumps(
        {"python": str(python), "venv": venv_spec},
        sort_keys=True).encode()).hexdigest()[:16]


def venv_sharing(env):
    """(shareable, why) -- may instances with this spec share one venv?

    WHY only spec-CONTAINED venvs share (2026-12-20): the digest can only
    vouch for what is in the spec. A tree-relative requirements file can
    differ per instance (and can itself include other files or local
    wheels the digest never saw), setup_commands run with the venv's
    python and may install into it -- current era ones only write the
    tree, but this code cannot prove that of arbitrary commands -- and a
    local-path/URL package can change bytes under an unchanged spec.
    Any of those keeps the old per-instance venv: slower, still correct,
    and the reason is recorded in the row rather than guessed later.
    Registered era-specs: 82/96 share (12 specs), the 14 pytest-itself
    instances keep small per-instance venvs because they carry setup.
    """
    venv = env.get("venv") or {}
    if venv.get("requirements"):
        return False, "tree-relative requirements (contents not in the digest)"
    if env.get("setup_commands"):
        return False, "setup_commands may mutate the venv"
    for tok in list(venv.get("packages") or []) + list(venv.get("pip_args") or []):
        t = str(tok)
        if "://" in t or "/" in t or "\\" in t or t.startswith("."):
            return False, f"local/URL pip token {t!r} (bytes not in the digest)"
    return True, "spec-contained (interpreter + pinned spec are the whole input)"


def venv_dir(scratch, name, digest):
    """(dir, reused) -- a COMPLETE venv of this digest, else a fresh name.

    WHY scan attempts before building: attempt1 may be a pip failure kept
    as evidence (nothing is deleted here) while attempt2 finished; the
    next instance must find the finished one, not build attempt3 forever.
    WHY the marker must name THIS digest: a marker alone only says some
    build finished, and directories get copied around scratch by humans.
    """
    base = Path(scratch) / "venvs" / name
    n = 1
    while True:
        d = base if n == 1 else base.parent / f"{base.name}-attempt{n}"
        if not d.exists():
            return d, False
        marker = d / VENV_COMPLETE
        try:
            done = json.loads(marker.read_text()) if marker.exists() else {}
        except (OSError, ValueError):
            done = {}  # unreadable marker proves nothing; treat as unfinished
        if (d / "bin" / "python").exists() and done.get("spec_hash") == digest:
            return d, True
        n += 1  # unfinished/foreign: kept untouched, never deleted, never trusted


def prepare_environment(spec, tree, scratch, scratch_tmp, needs_pytest=True):
    """(python, env_record) or raise EnvInvalid(class, why).

    WHY era venvs are spec-hashed, shared only per identical spec: one venv
    for EVERYTHING was the pilot's named weakness (pytest-10081: 25/57
    already bad), and a venv reused after its spec changed would be an
    environment nobody registered -- but 96 builds of 14 specs (the old
    per-instance name) bought no extra correctness where the spec is the
    whole input, only ~12 GB and pip time. venv_sharing draws that line;
    anything the digest cannot vouch for stays per-instance. The runner is
    serial and the repo is imported from the tree, never installed, so a
    shared venv's only writers should be its own build; the per-row pip
    freeze below is the receipt that would expose a test suite that
    mutated it anyway. Adaptations -- the manifest's free text, the flag
    list, the auto PYTHONPATH, the freeze -- all land in the row, because
    an era environment is a claim and claims need receipts.
    """
    e = spec["environment"]
    rec = {"requested": e, "adaptations": list(e.get("adaptations") or [])}
    version = str(e.get("python_version") or "")
    python = e.get("python")
    if not python and version:
        python = shutil.which(f"python{version}") or shutil.which(
            "python" + ".".join(version.split(".")[:2]))
        if not python:
            raise EnvInvalid("interpreter",
                             f"manifest asks Python {version}; no python{version} "
                             f"on this VM (have {sys.version.split()[0]}). Install the "
                             f"era interpreter or re-register the instance.")
    python = str(python or sys.executable)
    rc, out, _, _ = _run([python, "-c", "import sys;print('.'.join(map(str,sys.version_info[:3])))"],
                         timeout=60)
    if rc:
        raise EnvInvalid("interpreter", f"{python} does not run: {out[-300:]}")
    rec["base_python"], rec["base_python_version"] = python, out.strip()
    if version and not out.strip().startswith(version.rstrip(".")):
        raise EnvInvalid("interpreter",
                         f"manifest asks Python {version}, {python} is {out.strip()}")

    venv_spec = e.get("venv")
    if venv_spec:
        digest = venv_digest(python, venv_spec)
        shared, why_shared = venv_sharing(e)
        # WHY spec- in the name: a human listing scratch/venvs must be able
        # to tell a group venv from an instance's at a glance, and no
        # instance id can collide with the prefix by accident.
        name = f"spec-{digest}" if shared else f"{spec['instance_id']}-{digest}"
        vdir, reused = venv_dir(scratch, name, digest)
        vpy = vdir / "bin" / "python"
        rec["venv"] = {"dir": str(vdir), "spec_hash": digest, "reused": reused,
                       "shared_per_spec": shared, "sharing_why": why_shared}
        if venv_spec.get("system_site_packages"):
            # WHY outside the build branch: this adaptation used to be
            # recorded only on the row that BUILT the venv, so every reused
            # row claimed fully pinned deps it did not have.
            rec["adaptations"].append("venv --system-site-packages (deps not fully pinned)")
        if not reused:
            try:
                # WHY claim atomically: this runner is serial, but two
                # runner processes on one scratch would otherwise both
                # see "no venv yet" and pip-install into the same shared
                # directory. Losing loudly beats a merged environment
                # nobody can name. (venv builds fine into an empty dir.)
                vdir.mkdir(parents=True)
            except FileExistsError:
                raise EnvInvalid("interpreter",
                                 f"venv dir {vdir} claimed concurrently; "
                                 f"one runner per scratch, or re-run")
            argv = [python, "-m", "venv"]
            if venv_spec.get("system_site_packages"):
                argv.append("--system-site-packages")
            rc, out, secs, timed = _run([*argv, str(vdir)], timeout=600)
            if rc or timed:
                raise EnvInvalid("interpreter", f"venv creation failed: {out[-500:]}")
            reqs = []
            for r in venv_spec.get("requirements") or []:
                p = Path(tree) / r
                if not p.exists():
                    raise EnvInvalid("deps", f"manifest requirements file absent in tree: {r}")
                reqs += ["-r", str(p)]
            pkgs = list(venv_spec.get("packages") or [])
            if pkgs or reqs:
                # WHY no pip self-upgrade, no repo install: see module scope.
                # TMPDIR is the scratch one -- /tmp full must not read as deps.
                pip_env = {**os.environ, "TMPDIR": str(scratch_tmp),
                           "PIP_DISABLE_PIP_VERSION_CHECK": "1"}
                rc, out, secs, timed = _run(
                    [str(vpy), "-m", "pip", "install", "-q",
                     *(venv_spec.get("pip_args") or []), *reqs, *pkgs],
                    timeout=int(e.get("venv_timeout_s") or 1800), env=pip_env)
                rec["venv"]["pip_install_s"] = secs
                if timed:
                    raise EnvInvalid("timeout", f"pip install timed out: {out[-500:]}")
                if rc:
                    raise EnvInvalid("deps", f"pip install failed: {out[-1200:]}")
            # WHY marker LAST, only on full success: every raise above must
            # leave an unmarked directory that venv_dir steps over, or a
            # failed pip install becomes the group's environment. Written
            # via replace so a crash mid-write cannot leave a marker that
            # parses as something it never said.
            marker = vdir / VENV_COMPLETE
            part = vdir / (VENV_COMPLETE + ".part")
            part.write_text(json.dumps(
                {"spec_hash": digest, "python": python, "venv": venv_spec,
                 "built_for": spec["instance_id"], "shared_per_spec": shared,
                 "built_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}, indent=1))
            os.replace(part, marker)
        python = str(vpy)
    rec["python"] = python
    rc, out, _, _ = _run([python, "-m", "pip", "freeze"], timeout=120)
    # WHY freeze or its absence, both recorded: "era venv" without a package
    # list is a vibe, and a python with no pip is itself an environment fact.
    rec["pip_freeze"] = out.strip().splitlines() if rc == 0 else None
    rc, out, _, _ = _run([python, "-m", "pytest", "--version"], timeout=120)
    if rc and needs_pytest:
        # WHY only when the harness is pytest: Django's own suite is unittest,
        # and requiring pytest in its era venv would class a perfectly good
        # Django environment env_invalid/deps for a tool nothing will run.
        raise EnvInvalid("deps", f"pytest not runnable in {python}: {out[-400:]}")
    # WHY the line that starts with pytest, not the last line: a plugin in
    # the pilot venv prints a flasgger warning after the version, and the
    # row recorded the warning as the version on the first proof run.
    rec["pytest_version"] = next((l.strip() for l in out.splitlines()
                                  if l.strip().startswith("pytest ")), None)

    if e.get("pythonpath"):
        rec["pythonpath"] = list(e["pythonpath"])
    else:
        # WHY src only when src/ holds packages: a docs src/ on PYTHONPATH
        # can shadow stdlib names, and auto means recorded, never invisible.
        src = Path(tree) / "src"
        has_pkg = src.is_dir() and any(p.is_dir() and (p / "__init__.py").exists()
                                       for p in src.iterdir())
        rec["pythonpath"] = ["src", "."] if has_pkg else ["."]
        rec["adaptations"].append(f"pythonpath auto-detected: {rec['pythonpath']}")
    rec["pytest_args"] = list(e.get("pytest_args") or [])
    if rec["pytest_args"]:
        rec["adaptations"].append(f"pytest_args: {rec['pytest_args']}")
    for cmd in e.get("setup_commands") or []:
        argv = [str(x).replace("{python}", python).replace("{tree}", str(tree)) for x in cmd]
        rc, out, secs, timed = _run(argv, cwd=tree, timeout=int(e.get("setup_timeout_s") or 1800),
                                    env=test_env(tree, e, rec["pythonpath"], scratch_tmp))
        rec.setdefault("setup_commands_run", []).append(
            {"argv": argv, "exit": rc, "s": secs})
        if timed or rc:
            raise EnvInvalid("timeout" if timed else "deps",
                             f"setup command {argv} failed: {out[-1000:]}")
    return python, rec


class EnvInvalid(Exception):
    """An environment failure with its class attached at the raise site.

    WHY a typed exception: the class is known where the failure happens
    (pip vs interpreter vs checkout) and only guessable where it is caught.
    """
    def __init__(self, cls, why):
        super().__init__(why)
        self.cls, self.why = cls, why


# ----------------------------------------------------------------- instance
def _suite_counts(block):
    """Project a suite result block to the counts an evidence row keeps.

    WHY a projection, not the raw block: evidence rows must be
    comparable across runners and eras, and the raw block carries
    runner-shaped extras that would make two identical outcomes read
    as different rows. Counts only -- never test names the row's
    audience has not earned (held-out rows rely on this).
    """
    if not block:
        return None
    return {"exit": block.get("exit"), "count": block.get("count"),
            "passed": len(block.get("passed") or []),
            "failures": block.get("failures"), "errors": block.get("errors"),
            "skipped": block.get("skipped"), "skipped_count": block.get("skipped_count"),
            "parse_error": block.get("parse_error"),
            "canonical_mutation": block.get("canonical_mutation")}


def run_instance(spec, manifest, scratch, fetch_missing=False):
    """One instance, whole protocol, one evidence row. Never raises for env.

    Order is the protocol: data -> checkout -> era env -> collect-only
    classification (base, then base+overlay; no fix, no pass/fail seen) ->
    overlay baseline -> file cold in core -> gold patch externally -> close
    -> overlay fixed -> verdicts. A failure at any step is a classed row,
    because a missing row and a crashed list look identical in a summary.
    """
    iid, timeout = spec["instance_id"], spec["timeout_s"]
    scratch = Path(scratch)
    tmp = scratch / "tmp"; tmp.mkdir(parents=True, exist_ok=True)
    res = {"instance_id": iid, "headline": spec["headline"],
           "headline_excluded_reason": spec.get("headline_excluded_reason"),
           "stratum": spec.get("stratum"), "difficulty": spec.get("difficulty"),
           "role": spec.get("role", "primary"), "repo_registered": spec.get("repo"),
           "gate_set": "real core bc.file_issue + bc.close + 0796 overlay P2P check",
           "protocol": "run_frr.py 0796-0001: gate7/overlay/ungradeable per id, "
                       "overlay baseline-relative, secret_fixture named class",
           # WHY source beside the number: 600-from-default and
           # 600-registered are different claims, and a timeout row that
           # cannot say whose number it died on cannot be audited.
           "timeout_s": timeout, "timeout_source": spec.get("timeout_source"),
           "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
           # WHY a skeleton from birth: even a checkout failure row carries
           # the dropped-by-name field, so no reader has to guess whether
           # its absence means zero or unmeasured.
           "id_classification": {"counts": {"p2p_total": None, "gate7_p2p": None,
                                            "superseded_overlay_p2p": None,
                                            "overlay_p2p": None, "ungradeable": None,
                                            "dropped_by_name": None},
                                 "per_id": [], "note": "not reached"}}
    t_start = time.time()
    try:
        agent, oracle, where = load_instance_data(spec, manifest, fetch_missing)
    except Exception as e:
        return _finish(res, "env_invalid", "data", f"{type(e).__name__}: {e}", t_start)
    res.update(repo=oracle["repo"], base_commit=oracle["base_commit"],
               source_license=oracle.get("source_license"), data_source=where,
               leak_flags=agent.get("leak_flags"), f2p_ids=oracle["FAIL_TO_PASS"])
    res["id_classification"]["counts"]["p2p_total"] = len(oracle["PASS_TO_PASS"])
    for k in ("repo", "base_commit"):
        if spec.get(k) and spec[k] != oracle[k]:
            return _finish(res, "env_invalid", "data",
                           f"manifest {k}={spec[k]} != oracle {oracle[k]}; "
                           f"the registered instance and the data disagree", t_start)
    kind = adapter_for(oracle["repo"], oracle["FAIL_TO_PASS"])
    res["adapter"] = kind
    # WHY in every row: core's text snapshot cap decides whether a large
    # repo's red copy even imports, and a refusal row that does not name the
    # cap in effect cannot be compared against a later core that changed it.
    res["core_snapshot_cap_bytes"] = bc.SNAPSHOT_CAP
    # WHY the bracket rule is pytest-only here too (classify_p2p): a django
    # docstring F2P is a sentence, and calling it malformed for a bracket
    # would env_invalid a deciding test Django's collection could name.
    bad_f2p = ([t for t in oracle["FAIL_TO_PASS"] if malformed_reason(t)]
               if kind == "pytest" else
               [t for t in oracle["FAIL_TO_PASS"]
                if not isinstance(t, str) or not t.strip()])
    if bad_f2p or not oracle["FAIL_TO_PASS"]:
        return _finish(res, "env_invalid", "upstream_ids",
                       f"F2P malformed/empty: {bad_f2p or 'no F2P ids'}", t_start)
    if kind is None:
        return _finish(res, "env_invalid", "unsupported_runner",
                       f"no adapter for {oracle['repo']} and F2P are not pytest "
                       f"nodeids: {oracle['FAIL_TO_PASS'][:3]}", t_start)

    try:
        # ---- checkout (fresh directory; nothing deleted, ever)
        tree = _fresh_dir(scratch / "trees" / iid)
        if spec.get("checkout_source"):
            src = _resolve(Path(manifest["manifest_path"]).resolve().parent,
                           spec["checkout_source"])
            try:
                shutil.copytree(src, tree, ignore=shutil.ignore_patterns(
                    ".bugprova", "__pycache__", ".pytest_cache"))
            except Exception as ex:
                raise EnvInvalid("checkout", f"checkout_source copy failed: {ex}")
            res["checkout"] = f"copied depth-1 tree from {src} (tracked reset)"
        else:
            try:
                bench.checkout(oracle["repo"], oracle["base_commit"], tree)
            except Exception as ex:
                raise EnvInvalid("checkout", f"depth-1 fetch failed: {ex}")
            res["checkout"] = "depth-1 fetch by SHA, remote removed"
        rc, head = _git(tree, "rev-parse", "HEAD")
        if rc or head != oracle["base_commit"]:
            raise EnvInvalid("checkout", f"HEAD {head[:12]} != base {oracle['base_commit'][:12]}")
        _git(tree, "checkout", "-q", "--", ".")  # tracked only; untracked listed, never deleted
        _, status = _git(tree, "status", "--porcelain", "--ignored")
        res["tree"], res["tree_status_before_filing"] = str(tree), status.splitlines()
        res["env_setup"] = bench.env_setup(oracle, tree)

        python, env_rec = prepare_environment(spec, tree, scratch, tmp,
                                              needs_pytest=kind != "django")
        res["environment"] = env_rec
        e, pp, pargs = spec["environment"], env_rec["pythonpath"], env_rec["pytest_args"]

        # ---- grader copies + collect-only classification (0796 rule 1)
        grader = _fresh_dir(scratch / "grader" / iid)
        base_copy, overlay_base, overlay_fixed = (grader / "base", grader / "overlay-baseline",
                                                  grader / "overlay-fixed")
        secret_paths, skipped = scrubbed_copy(tree, base_copy)
        scrubbed_copy(tree, overlay_base)
        scrubbed_copy(tree, overlay_fixed)
        res["secret_class_excluded"] = secret_paths
        res["grader_copy_skipped"] = skipped
        res["grader_copy_note"] = ("no .git/.bugprova/secret-class/symlinks, mirroring core "
                                   "isolation; core also caps snapshot size/binaries, this "
                                   "copy does not")
        try:
            bench.apply_patch(overlay_base, oracle["test_patch"], "test")
            bench.apply_patch(overlay_fixed, oracle["test_patch"], "test")
        except Exception as ex:
            raise EnvInvalid("patch", f"test patch does not apply to base copy: {ex}")

        plan = plan_tests(kind, oracle, base_copy, overlay_base, python, pargs,
                          e, pp, tmp, timeout, secret_paths)
        res.update(plan["row_fields"])
        cls = plan["classification"]
        res["id_classification"] = cls
        res["f2p_runner_ids"] = plan["f2p_runner_ids"]
        res["f2p_mapping"] = plan["f2p_mapping"]
        res["gate7_suite"] = "p2p" if cls["gate7_ids"] else "none"

        # ---- overlay baseline, BEFORE the fix exists anywhere in a tree
        overlay_baseline, ob_info = run_ids(overlay_base, cls["overlay_ids"], python,
                                            pargs, test_env(overlay_base, e, pp, tmp), timeout, kind=kind)
        if ob_info.get("timed_out"):
            raise EnvInvalid("timeout", "overlay baseline run timed out")
        if cls["overlay_ids"] and (ob_info["exit"] not in (0, 1) or ob_info.get("unrunnable")):
            # WHY not baseline_bad: a collection crash produces no cases, and
            # calling that "bad at baseline" would let the overlay check
            # pass vacuously -- the exact silent denominator 0796 exists to end.
            raise EnvInvalid(classify_env_failure(ob_info["output_tail"], secret_paths),
                             f"overlay baseline unrunnable exit={ob_info['exit']}: "
                             f"{ob_info['output_tail'][-800:]}")
        res["overlay_baseline_run"] = ob_info

        # ---- real core, cold issue, gold patch externally
        text = agent.get("problem_statement") or ""
        title, _, body = text.partition("\n")
        env = human_env(e, pp)
        # WHY the wrapper by absolute benchmark path, never copied into the
        # tree: it is the human-configured test command (like the venv
        # python), and a copy inside the tree would be a file a fix could
        # edit between baseline and gate 7. WHY runner="unittest" spelled
        # out both times: core would otherwise call a wrapper it cannot see
        # inside "plain" for maintainer tests, and a plain script's exit
        # code alone is a weaker contract than unittest's named stderr --
        # the wrapper's whole point is that core gets the real one.
        prefix = ([python, str(DJANGO_WRAPPER), "run"] if kind == "django"
                  else [python, *PYTEST_BASE, *pargs])
        core_runner = "unittest" if kind == "django" else None
        res["core_commands"] = {"suite_prefix": prefix, "runner": core_runner or "pytest"}
        r = bc.Repo(tree)
        t0 = time.time()
        try:
            filed = bc.file_issue(
                r, title.strip() or iid, body, path=None,
                # WHY None when no gate7 ids: a harness command with no ids
                # runs the WHOLE suite, a suite nobody registered.
                test_command=([*prefix, *cls["gate7_ids"]]
                              if cls["gate7_ids"] else None),
                test_env=env, timeout=timeout, runner=core_runner,
                maintainer_tests={"command": [*prefix, *plan["f2p_runner_ids"]],
                                  **({"runner": "unittest"} if core_runner else {}),
                                  "patch": oracle["test_patch"],
                                  "held_out": True, "env": env})
        except Exception as ex:
            raise EnvInvalid("core_isolation", f"file_issue {type(ex).__name__}: {ex}")
        res["file_s"], res["filed"] = round(time.time() - t0, 2), filed
        bug = r.db["bugs"][filed["id"]]
        res["baseline"] = _suite_counts(bug.get("baseline"))
        res["snapshot_truncated"] = bug.get("snapshot_truncated")
        res["excluded_files"] = bug.get("excluded_files")
        res["protected_n"] = len(bug.get("protected") or [])
        base = res["baseline"] or {}
        if cls["gate7_ids"] and (base.get("parse_error") or not base.get("count")
                                 or base.get("exit") not in (0, 1)):
            # WHY a grader diagnostic instead of a guess: core withholds suite
            # output, and secret-fixture vs deps vs core-cap cannot be told
            # apart from an exit code. Same ids, scrubbed copy, output kept.
            _, dinfo = run_ids(base_copy, cls["gate7_ids"], python, pargs,
                               test_env(base_copy, e, pp, tmp), timeout, kind=kind)
            res["baseline_diagnostic"] = dinfo
            if dinfo["exit"] in (0, 1) and dinfo["cases"]:
                res["core_bug_suspect"] = True
                return _finish(res, "refusal_diagnostic_needed", None,
                               f"core baseline unrunnable (exit={base.get('exit')} "
                               f"count={base.get('count')} parse_error={base.get('parse_error')}) "
                               f"but the scrubbed grader copy runs it -- core isolation "
                               f"(snapshot cap/binaries?) must be explained before this "
                               f"instance is classed", t_start)
            raise EnvInvalid(classify_env_failure(dinfo["output_tail"], secret_paths,
                                                  dinfo.get("timed_out")),
                             f"gate-7 baseline unrunnable in core and grader copy: "
                             f"{dinfo['output_tail'][-800:]}")

        try:
            bench.apply_patch(tree, oracle["patch"], "fix")
            bench.apply_patch(overlay_fixed, oracle["patch"], "fix")
        except Exception as ex:
            raise EnvInvalid("patch", f"gold patch: {ex}")
        _, status = _git(tree, "status", "--porcelain")
        res["tree_status_after_gold"] = status.splitlines()
        t0 = time.time()
        try:
            out = bc.close(r, bug, timeout=timeout)
        except Exception as ex:
            res["core_bug_suspect"] = True
            return _finish(res, "refusal_diagnostic_needed", None,
                           f"close raised {type(ex).__name__}: {ex}", t_start)
        res["close_s"], res["close_result"] = round(time.time() - t0, 2), out
        proof = bug.get("proof") or {}
        if proof:
            maint = proof.get("maintainer_tests") or {}
            res["proof"] = {k: proof.get(k) for k in
                            ("level", "gate6", "evidence", "localization", "changed_files",
                             "red_exit", "green_exit", "isolation_level",
                             "canonical_tree_mutation", "snapshot_truncated", "new_modules")}
            res["proof"].update(
                maintainer_red_exit=maint.get("red_exit"),
                maintainer_green_exit=maint.get("green_exit"),
                maintainer_patch_hash=maint.get("patch_hash"),
                regression_suite_overlay=maint.get("regression_suite_overlay"),
                # WHY the whole record (0964-0001): a row whose P2P included
                # maintainer-touched tests must say which, and how core
                # graded each, beside the rate it contributes to.
                superseded_by_maintainer=maint.get("superseded_by_maintainer"),
                regression_run=_suite_counts(proof.get("regression_run")))

        # ---- overlay fixed + confirmed-regression rule
        overlay_fixed_map, of_info = run_ids(overlay_fixed, cls["overlay_ids"], python,
                                             pargs, test_env(overlay_fixed, e, pp, tmp), timeout,
                                             kind=kind)
        if of_info.get("timed_out"):
            raise EnvInvalid("timeout", "overlay fixed run timed out")
        if cls["overlay_ids"] and (of_info["exit"] not in (0, 1) or of_info.get("unrunnable")):
            raise EnvInvalid(classify_env_failure(of_info["output_tail"], secret_paths),
                             f"overlay fixed unrunnable exit={of_info['exit']}: "
                             f"{of_info['output_tail'][-800:]}")
        verdict = overlay_verdict(overlay_baseline, overlay_fixed_map)
        verdict["baseline_run"], verdict["fixed_run"] = ob_info, of_info
        verdict["confirmed_regressions"], verdict["flaky"] = [], []
        if verdict["regressions"]:
            # WHY both sides re-run: a regression is passed-before AND
            # bad-after, so confirming only the fixed side could confirm a
            # baseline flake into an exclusion.
            rb, _ = run_ids(overlay_base, verdict["regressions"], python, pargs,
                            test_env(overlay_base, e, pp, tmp), timeout, kind=kind)
            rf, _ = run_ids(overlay_fixed, verdict["regressions"], python, pargs,
                            test_env(overlay_fixed, e, pp, tmp), timeout, kind=kind)
            verdict["rerun"] = {"baseline": rb, "fixed": rf}
            for t in verdict["regressions"]:
                (verdict["confirmed_regressions"] if rb.get(t) == "passed"
                 and rf.get(t) != "passed" else verdict["flaky"]).append(t)
        res["overlay_check"] = verdict

        # ---- outcome, pre-registered (module docstring)
        if out.get("status") == "ISSUE_PROVEN":
            core_outcome = "accepted"
        elif out.get("refused") in ("maintainer_not_red", "maintainer_not_green"):
            core_outcome = _diagnose_maintainer(res, plan["f2p_runner_ids"], kind,
                                                overlay_base, overlay_fixed,
                                                python, pargs, e, pp, tmp, timeout,
                                                secret_paths)
            if isinstance(core_outcome, tuple):  # (env class, why)
                res["core_outcome"] = f"refused:{out['refused']}"
                return _finish(res, "env_invalid", core_outcome[0], core_outcome[1], t_start)
        elif out.get("refused"):
            core_outcome = "false_rejection"
            res["refused"] = out["refused"]
        else:
            return _finish(res, "refusal_diagnostic_needed", None,
                           f"unexpected close result: {out}", t_start)
        res["core_outcome"] = core_outcome
        if verdict["confirmed_regressions"]:
            return _finish(res, "env_invalid", "overlay_regression",
                           f"overlay P2P passed at overlay baseline and bad after the "
                           f"human fix, confirmed on re-run: "
                           f"{verdict['confirmed_regressions']} (drift vs true regression "
                           f"unknowable without the upstream era env; core outcome kept "
                           f"in core_outcome)", t_start)
        return _finish(res, core_outcome, None, None, t_start)
    except EnvInvalid as ex:
        return _finish(res, "env_invalid", ex.cls, ex.why, t_start)
    except Exception as ex:  # WHY broad: one dead instance must not eat the list, and its row must say so
        return _finish(res, "env_invalid", "unknown",
                       f"runner {type(ex).__name__}: {ex}", t_start)


def _diagnose_maintainer(res, f2p_runner_ids, kind, overlay_base, overlay_fixed,
                         python, pargs, e, pp, tmp, timeout, secret_paths):
    """Core withheld held-out output; the grader copies can say what happened.

    Returns "false_rejection" only when the scrubbed grader verifies the
    human fix (F2P genuinely red on base+overlay, all green on fixed+overlay)
    and core refused anyway -- that is the FRR definition, snapshot caps and
    all. Setup/collection errors are env, classed by output (secret_fixture
    first); an oracle that is not red or not green in this environment is
    oracle_drift, never a gate verdict.
    """
    red, rinfo = run_ids(overlay_base, f2p_runner_ids, python, pargs,
                         test_env(overlay_base, e, pp, tmp), timeout, kind=kind)
    green, ginfo = run_ids(overlay_fixed, f2p_runner_ids, python, pargs,
                           test_env(overlay_fixed, e, pp, tmp), timeout, kind=kind)
    res["maintainer_diagnostic"] = {"red": red, "red_run": rinfo,
                                    "green": green, "green_run": ginfo}
    out = rinfo["output_tail"] + "\n" + ginfo["output_tail"]
    if rinfo.get("timed_out") or ginfo.get("timed_out"):
        return "timeout", "F2P diagnostic run timed out"
    secret = secret_fixture_evidence(out, secret_paths)
    if secret:
        return ("secret_fixture",
                f"F2P needs excluded secret-class fixture(s) {secret}; core exclusion "
                f"stands, this is an environment class, not a gate verdict")
    if rinfo.get("unrunnable") or ginfo.get("unrunnable"):
        return (classify_env_failure(out, secret_paths),
                f"F2P suite did not run in grader copy: red={red} green={green}")
    # WHY unittest ERROR is not pytest error: pytest reserves error for
    # setup/collection (a test-body exception is a failure), while unittest
    # calls every test-body exception ERROR -- and a django bug whose symptom
    # is AttributeError is the commonest red there is. Classing it env would
    # hide exactly the refusals this diagnostic exists to judge. Core's
    # classify_maintainer already reads it as a real failure; so does this.
    bad_status = ("missing",) if kind == "django" else ("error", "missing")
    if any(v in bad_status for v in list(red.values()) + list(green.values())):
        return (classify_env_failure(out, secret_paths),
                f"F2P setup/collection error in grader copy: red={red} green={green}")
    if not any(v in ("failed", "error") for v in red.values()):
        return "oracle_drift", f"F2P not genuinely red on base in this env: {red}"
    if any(v != "passed" for v in green.values()):
        return "oracle_drift", f"human fix not green in this env: {green}"
    res["refused"] = (res.get("close_result") or {}).get("refused")
    res["false_rejection_note"] = ("grader verifies red->green in scrubbed copies; "
                                   "core refused the maintainer tests anyway")
    return "false_rejection"


def _finish(res, outcome, env_class, why, t_start):
    """Stamp one instance row with its final outcome and wall time.

    WHY a single exit door: every row -- accepted, rejected, or
    env_invalid -- must carry the same closing fields, because a row
    missing its outcome is indistinguishable from a lost row in the
    summary, and lost rows are how denominators quietly shrink.
    """
    res["outcome"] = outcome
    if env_class:
        res["env_invalid_class"] = env_class
    if why:
        res["why"] = why
    res["wall_s"] = round(time.time() - t_start, 2)
    return res


def next_reserve(specs, rows_by_id):
    """The pre-registered reserve rule, as a pure decision. One id or None.

    Registration (2026-12-20): a reserve is attempted only to replace an
    env_invalid in the SAME repo, in hash order, until that repo's primary
    quota is evaluable or its reserves are exhausted; reserves never replace
    a false rejection or an accepted bug. WHY pure and why one at a time:
    the decision depends on outcomes, so it must be unit-testable and must
    be re-made after every reserve row -- precomputing a reserve list from
    primary outcomes alone would attempt reserves a first evaluable reserve
    already made unnecessary. A refusal_diagnostic_needed primary is NOT
    env_invalid, so it earns no reserve; an env_invalid reserve leaves the
    original env_invalid unreplaced, so the next reserve is still justified.
    """
    repos = []
    for sp in specs:
        if sp.get("repo") and sp["repo"] not in repos:
            repos.append(sp["repo"])
    for repo in repos:
        primary = [sp for sp in specs if sp.get("repo") == repo
                   and sp.get("role", "primary") == "primary"]
        reserves = [sp for sp in specs if sp.get("repo") == repo
                    and sp.get("role") == "reserve"]
        if any(sp["instance_id"] not in rows_by_id for sp in primary):
            continue  # primaries first: no reserve decision on partial outcomes
        env_primary = sum(rows_by_id[sp["instance_id"]].get("outcome") == "env_invalid"
                          for sp in primary)
        attempted = [sp for sp in reserves if sp["instance_id"] in rows_by_id]
        evaluable_reserves = sum(
            rows_by_id[sp["instance_id"]].get("outcome") in ("accepted", "false_rejection")
            for sp in attempted)
        if evaluable_reserves >= env_primary:
            continue
        for sp in reserves:  # manifest order is hash order; never re-sorted here
            if sp["instance_id"] not in rows_by_id:
                return sp
    return None


# ----------------------------------------------------------------------- CLI
def main(argv=None):
    """CLI entry: run (or summarise) the pre-registered FRR study.

    WHY the manifest is the default input, not a bug list: the study's
    honesty comes from grading exactly the instances registered before
    results existed; a handier input would invite a quieter selection.
    """
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--manifest", default=str(HERE / "preregistration.json"))
    p.add_argument("--scratch", default=str(HERE / "scratch-frr"))
    p.add_argument("--out", default=str(HERE / "results-frr"))
    p.add_argument("--only", nargs="*")
    p.add_argument("--fetch-missing", action="store_true",
                   help="fetch absent agent/oracle JSON from datasets-server, by exact id")
    p.add_argument("--rerun", action="store_true",
                   help="re-run instances that already have a row (fresh tree; row replaced)")
    p.add_argument("--summary-only", action="store_true")
    p.add_argument("--python", help="default interpreter when a manifest instance "
                                     "names none (the registration carries no env specs)")
    p.add_argument("--env-specs", help='JSON {"defaults":{...},"repos":{repo:{...}},'
                                       '"instances":{id:{...}}} era environments, merged '
                                       "under any environment the manifest itself names")
    p.add_argument("--note", default="")
    a = p.parse_args(argv)
    manifest = load_manifest(a.manifest)
    if a.env_specs or a.python:
        # WHY specs merge UNDER the manifest: a pre-registration that names
        # an environment outranks a runner-side file, and --python is only a
        # default for instances that name no interpreter at all. The merge
        # itself (timeout_s included -- it was inert here until 2026-12-20)
        # is apply_env_specs, so tests exercise this exact path.
        apply_env_specs(manifest, bench.load(a.env_specs) if a.env_specs else {},
                        python=a.python)
    # WHY resolved: venv and wrapper paths derived from scratch are handed
    # to subprocesses whose cwd is an isolated tree, where a relative
    # scratch path names nothing (found by the first era-venv canary).
    scratch, out = Path(a.scratch).resolve(), Path(a.out).resolve()
    tmp = scratch / "tmp"; tmp.mkdir(parents=True, exist_ok=True)
    (out / "rows").mkdir(parents=True, exist_ok=True)
    # WHY both env and tempfile.tempdir: /tmp was 100% full, and core's
    # isolated copies come from tempfile -- an already-cached tempdir would
    # miss the env var alone (run_core_pilot.py).
    os.environ.update(TMPDIR=str(tmp), TEMP=str(tmp), TMP=str(tmp))
    tempfile.tempdir = str(tmp)
    disk = shutil.disk_usage(scratch)
    print(f"manifest {a.manifest}: {len(manifest['instances'])} instances, "
          f"{sum(i['headline'] for i in manifest['instances'])} headline; "
          f"scratch free {disk.free // 2**30} GiB", flush=True)

    def attempt(spec):
        iid = spec["instance_id"]
        row_path = out / "rows" / f"{iid}.json"
        if row_path.exists() and not a.rerun:
            print(iid, "skip (row exists; --rerun to redo)", flush=True)
            return bench.load(row_path)
        row = run_instance(spec, manifest, scratch, a.fetch_missing)
        # WHY write-then-replace: a crash mid-write must not leave a
        # truncated row that resume then trusts as finished.
        part = row_path.with_suffix(".json.part")
        bench.dump(row, part)
        os.replace(part, row_path)
        c = (row.get("id_classification") or {}).get("counts") or {}
        print(iid, spec.get("role", "primary"), row["outcome"],
              row.get("env_invalid_class", ""), row.get("refused", ""),
              f"P2P gate7={c.get('gate7_p2p')} superseded={c.get('superseded_overlay_p2p')} "
              f"overlay={c.get('overlay_p2p')} "
              f"dropped={c.get('dropped_by_name')}/{c.get('p2p_total')}",
              f"{row.get('wall_s')}s", str(row.get("why", ""))[:160], flush=True)
        return row

    if not a.summary_only:
        if a.only:
            # WHY --only bypasses the reserve rule, loudly: it is a diagnostic
            # door, and a diagnostic row for a reserve must not be mistaken
            # for a rule-justified attempt -- the summary lists attempted
            # reserves, and the run note must say if this door was used.
            print(f"--only {a.only}: reserve rule bypassed (diagnostic)", flush=True)
            for spec in manifest["instances"]:
                if spec["instance_id"] in a.only:
                    attempt(spec)
        else:
            rows_by_id = {}
            for spec in manifest["instances"]:
                if spec.get("role", "primary") == "primary":
                    rows_by_id[spec["instance_id"]] = attempt(spec)
            for spec in manifest["instances"]:  # reserves attempted by an earlier process
                rp = out / "rows" / f"{spec['instance_id']}.json"
                if spec["instance_id"] not in rows_by_id and rp.exists() and not a.rerun:
                    rows_by_id[spec["instance_id"]] = bench.load(rp)
            while True:
                spec = next_reserve(manifest["instances"], rows_by_id)
                if spec is None:
                    break
                rows_by_id[spec["instance_id"]] = attempt(spec)

    rows = [bench.load(out / "rows" / f"{i['instance_id']}.json")
            for i in manifest["instances"]
            if (out / "rows" / f"{i['instance_id']}.json").exists()]
    missing = [i["instance_id"] for i in manifest["instances"]
               if not (out / "rows" / f"{i['instance_id']}.json").exists()]
    summary = {
        "what": "real-core FRR replay, 0796-0001 protocol (run_frr.py)",
        "date": time.strftime("%Y-%m-%d"), "note": a.note,
        "manifest": a.manifest, "study": manifest["study"],
        "manifest_instances": [i["instance_id"] for i in manifest["instances"]],
        "missing_rows": missing,
        # WHY split: a reserve the rule never justified is a correct
        # non-attempt, a missing primary is an unfinished run.
        "reserves_not_attempted": [i["instance_id"] for i in manifest["instances"]
                                   if i.get("role") == "reserve"
                                   and i["instance_id"] in missing],
        "primaries_missing": [i["instance_id"] for i in manifest["instances"]
                              if i.get("role", "primary") == "primary"
                              and i["instance_id"] in missing],
        "held_out": "wire promise, not confinement (.bugprova readable in scratch); "
                    "no agent here -- gold patch applied by the grader",
        "scope": "pytest nodeids + django (own runtests.py, core unittest route) + "
                 "sympy (AST-mapped nodeids under pytest); repo imported from the "
                 "tree, never pip-installed; "
                 "pilot 8 excluded from headline",
        **summarize(rows)}
    bench.dump(summary, out / "SUMMARY.json")
    print(json.dumps(summary["headline"], indent=1))
    print(f"rows {len(rows)}/{len(manifest['instances'])} -> {out}/SUMMARY.json")
    return summary


if __name__ == "__main__":
    main()
