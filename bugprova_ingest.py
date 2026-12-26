#!/usr/bin/env python3
"""Ruff JSON / SARIF 2.1.0 ingestion for Bugprova (PLAN.md step 3).

WHY a separate module, and why Bugprova never runs the detector: Ruff,
CodeQL and Semgrep are other people's programs with other people's
versions, configs and licences. Making one a dependency would break the
stdlib-only promise and quietly make Bugprova vouch for a tool it did not
choose. A maintainer runs their own detector, with their own config, and
feeds us the report; this module turns that report into ordinary Bugprova
bugs through the existing store (same snapshot, baseline, protected set,
file_bug), so every gate downstream is the gate native bugs already face.
No subprocess, no network, no detector execution happens here.

WHY identity is ours, never the report's: SARIF partialFingerprints and
line hashes are the producing tool's idea of sameness (often literally a
hash of the source line, so a trailing comment is a "new" bug and a moved
line is a "fixed" one). They are ignored on purpose. A finding here is
signed the way bugprova.detect signs one: namespaced rule, repo-relative
path, enclosing symbol, and -- for Python -- the canonical AST of the
flagged statement (comments, whitespace and line moves keep the identity),
plus an occurrence index for identical twins. The code line shown in a
packet is read from the repo file, never copied from the report, because
a report is a claim about a tree and the tree is right there.

GATE 6, HONESTLY (the decision this module exists around): Bugprova cannot
rerun a detector it does not depend on, so "detector silent" for an
external bug is NOT something close() may assume -- and the naive wiring
would have assumed exactly that, because the native AST detector never
fires a ruff:/sarif: rule, so fingerprint_present would have read False
forever (a fake PROVEN at gate 6, and ALREADY_FIXED_UNPROVEN at
assignment). Instead:

- An external bug with no fresh recheck reads as PRESENT, never absent.
- close() refuses it by name, `detector_recheck_required`, without burning
  an attempt: the missing step is a human's, not the model's failure.
- A human reruns the same tool and records the fresh report with
  `human-recheck <bug-id> <report>` -- per bug, on purpose, so silence is
  never inferred in bulk from an empty report whose coverage nobody
  stated. The recheck is bound to the flagged file's current hash (edit
  the file afterwards and it is stale, and gate 6 asks again), must come
  from the same format and tool, and is silent only if no finding of the
  same rule remains in the flagged symbol -- the native gate's
  conservative twin rule, suppressions included: a SARIF suppression is
  the detector still seeing it, not silence.
- Only then may the other six gates close it, PROVEN only with a suite
  baseline exactly as native bugs require, and the proof carries
  external_detector + detector_recheck (report hash included) forever.

THE TRUST BOUNDARY, stated not hidden: human-ingest and human-recheck are
human commands, absent from the LLM tool table (bugprova.TOOLS) like
human-approve-path. Bugprova cannot verify that the human really ran the
tool, over the whole repo, with the same config, or that a `# noqa` did
not mute Ruff -- that is the same trust class as every other human
exception, and it is why the proof is labeled instead of plain. What
Bugprova does verify itself is everything else: red replay in the
snapshot, green now, harness intact, baseline held. A muted detector
plus a genuine red/green reproduction still had to fix the behaviour the
test demonstrates; a forged report from the model is not a route, because
the model is never given this command.

LIMITS: first physical location per SARIF result; message text is capped
and treated as a claim (the packet scrubs it); non-Python and unparseable
files get symbol <module> and a whitespace-collapsed line as signature
material, so their recheck is conservative per rule+file; a Python symbol
is the innermost def/class NAME (native bugs use the same), so same-named
methods in one file share gate 6's twin rule; detector excludes silence
ingestion exactly as they silence scan (fixtures must never be "fixed"),
but a recheck ignores excludes, because an exclude added after filing
must not mask a finding that is still there.
"""
import argparse, ast, json, os, re, sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

sys.path.insert(0, str(Path(__file__).parent))
import bugprova as bc

# WHY caps with names, like the core's: a report is evidence, not a backup
# system, and an unbounded JSON list is a memory bug a maintainer can hand
# us by accident (a monorepo CodeQL run) or anyone can hand us on purpose.
REPORT_CAP = 20 * 1024 * 1024
MAX_FINDINGS = 10000
MESSAGE_CAP = 300    # WHY: a packet's why is a sentence, not a tool's essay
CODE_CAP = 400       # WHY: minified JS is one line; the packet budget is real

class IngestError(ValueError):
    """A named refusal of a whole report or call, never a traceback.

    WHY a code beside the message: the caller is a maintainer scripting a
    pipeline, and "malformed_report" is matchable where prose is not.
    """
    def __init__(self, code, why):
        """Carry the machine-matchable code beside the human message.

        WHY both: a pipeline scripts on the code; a maintainer reads
        the prose. Either alone would force one audience to parse the
        other's format.
        """
        super().__init__(why)
        self.code = code

def _clean(text, cap):
    """Report text made packet-safe: no control characters, hard cap.

    WHY control characters go first: a message is untrusted text headed
    for an LLM packet and a human fix-it file, and escape sequences help
    neither reader. Scrubbing secrets stays the packet's job (one place).
    """
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(text or "")).strip()
    return text if len(text) <= cap else text[:cap - 1] + "…"

def _name(value):
    """A tool or rule name, or None. WHY strict-ish: these names become
    half a bug's identity and a store key a human reads; a 4 KB rule id
    with newlines in it is a malformed report, not a rule."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > 200 or re.search(r"[\x00-\x1f\x7f]", value):
        return None
    return value

# ------------------------------------------------------------------- paths
def _repo_rel(r, uri, base=None):
    """(repo-relative posix path, None) or (None, named refusal).

    WHY lexical containment before anything reads a file: a report is
    untrusted input, and `../../.ssh/id_rsa` or an absolute path into a
    neighbour repo must refuse by name here, not be discovered later as a
    snapshot. The text tree is the second wall (symlinks, secret classes
    and binaries never enter it), but a path that escapes is refused as
    an escape, not as a mysterious absence.
    """
    if not isinstance(uri, str) or not uri.strip() or "\x00" in uri:
        return None, "missing_path"
    uri = uri.strip()
    if base and not uri.startswith(("/", "\\")) and "://" not in uri:
        # WHY only relative uris take the base: SARIF says an absolute uri
        # stands alone, and gluing a base onto one invents a path.
        uri = base.rstrip("/") + "/" + uri.lstrip("/")
    split = urlsplit(uri)
    if split.scheme == "file":
        if split.netloc not in ("", "localhost"):
            return None, "unsupported_uri"   # file://otherhost/ is not this repo
        uri = split.path
        if os.name == "nt" and re.match(r"^/[A-Za-z]:/", uri):
            # WHY strip the leading slash, Windows only: a file URI
            # spells a drive path file:///C:/..., and urlsplit leaves
            # that slash in the path. Path("/C:/...") on Windows is
            # rooted but DRIVELESS, so the candidate below silently
            # lost its drive, missed the tree, and a real finding was
            # rejected not_in_text_tree (measured on JAXPC, v1.0.2 run:
            # a SARIF uriBaseId resolved through Path.as_uri()). This
            # is the same strip urllib.request.url2pathname performs.
            # POSIX keeps the slash: there /C:/... is a literal path.
            uri = uri[1:]
    elif split.scheme and len(split.scheme) > 1:
        # WHY one letter passes: C:\... is a Windows drive, judged below by
        # containment like any absolute path, not a scheme to fetch.
        return None, "unsupported_uri"
    uri = unquote(uri).replace("\\", "/")
    p = Path(uri)
    cand = Path(os.path.normpath(p if p.is_absolute() or re.match(r"^[A-Za-z]:/", uri)
                                 else r.root / p))
    for c in (cand, cand.resolve()):
        # WHY lexical first, resolved second: a report written through a
        # symlinked spelling of the repo (/tmp vs /private/tmp) is the
        # same repo, but resolution must never be what lets a path OUT --
        # both candidates still have to land inside the root.
        if c != r.root and c.is_relative_to(r.root):
            return c.relative_to(r.root).as_posix(), None
    return None, "path_escape"

# -------------------------------------------------------------- identity
def _range(node):
    """(first, last) line, decorators included.

    WHY decorators: a detector flagging @lru_cache() flags the function,
    and Python puts FunctionDef.lineno on the def line below it -- without
    this the finding lands at <module> and gate 6 guards the whole file.
    """
    lo = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])
    return lo, node.end_lineno or node.lineno

def _locate(rel, text, line):
    """(symbol, signature material) for a line, from the repo file itself.

    WHY the AST statement, not the line: identity must survive comments
    and line moves (the core detector's A02 lesson). WHY the header only
    when the line is in a compound statement's header: a finding on a def
    or if line signed by the whole body would change identity when any
    line of the body changed, which is churn, not identity.
    """
    code = text.splitlines()[line - 1]
    if rel.endswith(".py"):
        try:
            tree = ast.parse(text)
        except SyntaxError:
            tree = None
        if tree is not None:
            defs = [n for n in ast.walk(tree)
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                    and _range(n)[0] <= line <= _range(n)[1]]
            # WHY smallest span wins: that is the innermost def, the symbol
            # a reader would name; ties go to the later start (deeper).
            defs.sort(key=lambda n: (_range(n)[1] - _range(n)[0], -_range(n)[0]))
            symbol = defs[0].name if defs else "<module>"
            stmts = [n for n in ast.walk(tree) if isinstance(n, ast.stmt)
                     and _range(n)[0] <= line <= _range(n)[1]]
            if stmts:
                stmts.sort(key=lambda n: (_range(n)[1] - _range(n)[0], -_range(n)[0]))
                n = stmts[0]
                body = getattr(n, "body", None)
                if isinstance(body, list) and body and line < _range(body[0])[0]:
                    head = {f: ast.dump(v) if isinstance(v, ast.AST) else
                            [ast.dump(x) if isinstance(x, ast.AST) else x for x in v]
                            if isinstance(v, list) else v
                            for f, v in ast.iter_fields(n)
                            if f not in ("body", "orelse", "finalbody", "handlers")}
                    return symbol, ["ast-header", type(n).__name__, head]
                return symbol, ["ast", ast.dump(n)]
            return symbol, ["line", " ".join(code.split())]
    # WHY collapsed whitespace and <module> for the rest: no parser for the
    # language means no symbol we can prove, and inventing one from a regex
    # would make gate 6 guard a guess. Conservative per rule+file instead.
    return "<module>", ["line", " ".join(code.split())]

# ---------------------------------------------------------------- parsing
def _raw_ruff(report):
    """Ruff --output-format json: a flat list of diagnostics.

    WHY code is required: Ruff emits code null for some syntax errors, and
    a rule-less bug has no identity and no gate 6 -- the native detector
    already files syntax-error with a real fingerprint, so refusing by
    name loses nothing.
    """
    raw, rejected = [], []
    for i, d in enumerate(report):
        if not isinstance(d, dict):
            rejected.append({"index": i, "reason": "malformed_entry"}); continue
        code = _name(d.get("code"))
        loc = d.get("location") if isinstance(d.get("location"), dict) else {}
        if not code:
            rejected.append({"index": i, "reason": "missing_rule"}); continue
        raw.append({"index": i, "tool": "ruff", "tool_version": None,
                    "rule_id": code, "rule": f"ruff:{code}",
                    "uri": d.get("filename"), "base": None,
                    "line": loc.get("row"), "message": d.get("message"),
                    "level": None, "suppressed": False})
    return "ruff", [{"name": "ruff", "version": None}], raw, rejected, []

def _raw_sarif(report):
    """SARIF 2.1.0, the subset real tools emit, refusals named.

    WHY version pinned: SARIF 1.0 has a different shape, and guessing at
    both is how a parser silently files half a report. partialFingerprints
    are deliberately never read (see module docstring: identity is ours).
    """
    if report.get("version") != "2.1.0":
        raise IngestError("unsupported_sarif_version",
                          f"SARIF version {report.get('version')!r}; 2.1.0 only")
    runs = report.get("runs")
    if not isinstance(runs, list) or not runs:
        raise IngestError("malformed_report", "SARIF report has no runs list")
    raw, rejected, skipped, tools = [], [], [], []
    for ri, run in enumerate(runs):
        if not isinstance(run, dict):
            raise IngestError("malformed_report", f"SARIF run {ri} is not an object")
        driver = ((run.get("tool") or {}).get("driver") or {}) \
            if isinstance(run.get("tool"), dict) else {}
        tool = _name(driver.get("name"))
        if not tool:
            raise IngestError("malformed_report", f"SARIF run {ri} names no tool")
        version = _name(driver.get("version") or driver.get("semanticVersion"))
        if {"name": tool, "version": version} not in tools:
            tools.append({"name": tool, "version": version})
        rules = driver.get("rules") if isinstance(driver.get("rules"), list) else []
        artifacts = run.get("artifacts") if isinstance(run.get("artifacts"), list) else []
        bases = run.get("originalUriBaseIds") \
            if isinstance(run.get("originalUriBaseIds"), dict) else {}
        results = run.get("results") or []
        if not isinstance(results, list):
            raise IngestError("malformed_report", f"SARIF run {ri} results is not a list")
        for i, res in enumerate(results):
            at = {"run": ri, "index": i}
            if not isinstance(res, dict):
                rejected.append({**at, "reason": "malformed_entry"}); continue
            if (res.get("kind") or "fail") != "fail":
                # WHY skipped, not rejected: pass/informational results are
                # a well-formed report saying "not a bug", and filing them
                # would teach the model to ignore the tracker.
                skipped.append({**at, "reason": f"kind_{_clean(res.get('kind'), 30)}"})
                continue
            rule_ref = res.get("rule") if isinstance(res.get("rule"), dict) else {}
            rule_id = _name(res.get("ruleId") or rule_ref.get("id"))
            if not rule_id:
                idx = res.get("ruleIndex")
                if idx is None and isinstance(res.get("rule"), dict):
                    idx = res["rule"].get("index")
                if isinstance(idx, int) and 0 <= idx < len(rules) \
                        and isinstance(rules[idx], dict):
                    rule_id = _name(rules[idx].get("id") or rules[idx].get("name"))
            if not rule_id:
                rejected.append({**at, "reason": "missing_rule"}); continue
            locs = res.get("locations") if isinstance(res.get("locations"), list) else []
            phys = next((x["physicalLocation"] for x in locs if isinstance(x, dict)
                         and isinstance(x.get("physicalLocation"), dict)), None)
            if phys is None:
                rejected.append({**at, "reason": "missing_location",
                                 "rule": f"sarif:{tool}/{rule_id}"}); continue
            art = phys.get("artifactLocation") \
                if isinstance(phys.get("artifactLocation"), dict) else {}
            uri, base_id = art.get("uri"), art.get("uriBaseId")
            if not uri and isinstance(art.get("index"), int) \
                    and 0 <= art["index"] < len(artifacts):
                loc = (artifacts[art["index"]] or {}).get("location") or {}
                uri, base_id = loc.get("uri"), base_id or loc.get("uriBaseId")
            base = None
            if base_id:
                entry = bases.get(base_id)
                if isinstance(entry, dict) and entry.get("uri"):
                    base = entry["uri"]
                elif base_id != "SRCROOT":
                    # WHY SRCROOT alone may go unresolved: it is SARIF's own
                    # name for "the repo root", which is the one base we
                    # know. Any other unknown base is a path we would be
                    # inventing, so it refuses by name.
                    rejected.append({**at, "reason": "unknown_uri_base",
                                     "rule": f"sarif:{tool}/{rule_id}"}); continue
            region = phys.get("region") if isinstance(phys.get("region"), dict) else {}
            msg = res.get("message") if isinstance(res.get("message"), dict) else {}
            raw.append({**at, "tool": tool, "tool_version": version,
                        "rule_id": rule_id, "rule": f"sarif:{tool}/{rule_id}",
                        "uri": uri, "base": base, "line": region.get("startLine"),
                        "message": msg.get("text"), "level": _name(res.get("level")),
                        "suppressed": bool(res.get("suppressions"))})
    return "sarif", tools, raw, rejected, skipped

def parse_report(r, report, tree, report_hash=None, apply_excludes=True):
    """Report -> Bugprova findings against the CURRENT tree, plus refusals.

    WHY against the tree, always: a finding whose file is gone, secret-
    class, binary, symlinked or shorter than its line is a claim about a
    repo that is not this one, and filing it would snapshot evidence that
    never contained the bug. Each such entry is refused by name; the rest
    of a well-formed report still files, because one stale path in a
    400-finding CodeQL run must not lose the other 399.
    """
    if isinstance(report, list):
        fmt, tools, raw, rejected, skipped = _raw_ruff(report)
    elif isinstance(report, dict) and ("runs" in report or "version" in report):
        fmt, tools, raw, rejected, skipped = _raw_sarif(report)
    else:
        raise IngestError("malformed_report",
                          "expected a Ruff JSON list or a SARIF 2.1.0 object")
    if len(raw) > MAX_FINDINGS:
        raise IngestError("report_too_large",
                          f"{len(raw)} findings; cap {MAX_FINDINGS} per report")
    patterns = bc.excludes_in_effect(r) if apply_excludes else []
    findings, seen = [], set()
    for x in raw:
        at = {k: x[k] for k in ("run", "index") if k in x}
        rel, bad = _repo_rel(r, x["uri"], x["base"])
        if bad:
            rejected.append({**at, "reason": bad, "rule": x["rule"]}); continue
        if bc.secret_class(rel):
            # WHY named before the tree check: "secret_class" tells the
            # maintainer their detector is reading keys; "not in tree"
            # would read as a Bugprova bug.
            rejected.append({**at, "reason": "secret_class", "rule": x["rule"],
                             "path": rel}); continue
        if rel not in tree:
            why = next((e["reason"] for e in tree.excluded_files
                        if e["path"] == rel), "not_in_text_tree")
            rejected.append({**at, "reason": why, "rule": x["rule"], "path": rel})
            continue
        line = x["line"]
        lines = tree[rel].splitlines()
        if not isinstance(line, int) or isinstance(line, bool) or not 1 <= line <= len(lines):
            rejected.append({**at, "reason": "line_out_of_range", "rule": x["rule"],
                             "path": rel, "line": line if isinstance(line, int) else None})
            continue
        if bc.detector_excluded(rel, patterns):
            skipped.append({**at, "reason": "detector_excluded", "rule": x["rule"],
                            "path": rel}); continue
        symbol, material = _locate(rel, tree[rel], line)
        key = bc.compact([x["rule"], rel, symbol, material])
        exact = (key, line)
        if exact in seen:
            # WHY exact duplicates die before occurrence counting: a tool
            # emitting one diagnostic twice is one bug, and letting the
            # copy take occurrence 1 would file a twin that does not exist.
            skipped.append({**at, "reason": "duplicate_entry", "rule": x["rule"],
                            "path": rel, "line": line}); continue
        seen.add(exact)
        msg = _clean(x["message"], MESSAGE_CAP)
        findings.append({
            "rule": x["rule"], "path": rel, "line": line, "symbol": symbol,
            # WHY from the repo, capped: see CODE_CAP; a report's snippet
            # is never trusted over the file the gates will snapshot.
            "code": _clean(lines[line - 1].strip(), CODE_CAP),
            "why": f"External detector {x['tool']} reported {x['rule_id']}"
                   + (f": {msg}" if msg else " (no message in report)"),
            "external": {"format": fmt, "tool": x["tool"],
                         "tool_version": x["tool_version"], "rule_id": x["rule_id"],
                         "level": x["level"], "report_hash": report_hash},
            "_key": key, "_suppressed": x["suppressed"]})
    # WHY sorted before occurrences: identical twins get the same indexes
    # whatever order the tool emitted them in, so re-ingesting the same
    # tree dedups instead of refiling the twins swapped.
    findings.sort(key=lambda f: (f["path"], f["line"], f["rule"]))
    counts = {}
    for f in findings:
        key = f.pop("_key")
        f["occurrence"] = counts.get(key, 0); counts[key] = f["occurrence"] + 1
        f["fingerprint"] = bc.sha(bc.compact([key, f["occurrence"]]))[:24]
    return {"format": fmt, "tools": tools, "findings": findings,
            "rejected": rejected, "skipped": skipped}

def _load(path):
    """Report bytes -> (parsed JSON, sha256). WHY the hash travels: proof
    must name exactly which report a human supplied, and a filename cannot."""
    data = Path(path).read_bytes()
    if len(data) > REPORT_CAP:
        raise IngestError("report_too_large", f"{len(data)} bytes; cap {REPORT_CAP}")
    try:
        return json.loads(data.decode("utf-8")), bc.sha(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise IngestError("malformed_report", f"not UTF-8 JSON: {e}") from e

def _baseline(r, tree):
    """The scan baseline rule, reused: fresh exactly when the tree moved.

    WHY not bc.scan(): scan also files native bugs and rewrites file
    hashes, and a maintainer feeding us a Ruff report did not ask for a
    scan. WHY not the stored baseline blindly: a baseline recorded for a
    tree that no longer exists is gate 7 comparing against a ghost.
    """
    tree_hash = bc.tree_digest(tree)
    if bc.suite_configured(r) and (r.db.get("baseline") is None
                                   or tree_hash != r.db.get("baseline_tree_hash")):
        r.db["baseline"] = bc.baseline_of(
            bc.run_suite(r, tree, bc.valid_timeout(
                r.db.get("test_timeout", bc.DEFAULT_TIMEOUT))), bc.runner_of(r))
        r.db["baseline_tree_hash"] = tree_hash
    return r.db.get("baseline")

def ingest(r, report_path):
    """File a human-supplied report's findings through the existing store."""
    report, report_hash = _load(report_path)
    tree = r.tree(count_meter=True)
    got = parse_report(r, report, tree, report_hash)
    baseline = _baseline(r, tree)
    known = {b["fingerprint"] for b in r.db["bugs"].values()}
    filed, duplicates, suppressed = [], 0, 0
    for f in got["findings"]:
        if f.pop("_suppressed"):
            suppressed += 1; continue   # the maintainer already muted it there
        if f["fingerprint"] in known:
            duplicates += 1; continue
        filed.append(bc.file_bug(r, f, tree, baseline)["id"])
        known.add(f["fingerprint"])
    r.save()
    return {"format": got["format"], "tools": got["tools"],
            "report_hash": report_hash, "filed": filed,
            "duplicates": duplicates, "suppressed": suppressed,
            "rejected": got["rejected"][:100], "rejected_count": len(got["rejected"]),
            "skipped": got["skipped"][:100], "skipped_count": len(got["skipped"]),
            "detector_excludes": bc.excludes_in_effect(r),
            "gate_6": "close needs human-recheck with a fresh same-tool report; "
                      "Bugprova never runs the detector"}

def recheck(r, bug, report_path):
    """Record a human's fresh same-tool report as this bug's gate 6 evidence.

    WHY per bug and hash-bound: see the module docstring. WHY a rejected
    entry of the SAME rule (or an unidentifiable one) refuses the whole
    recheck: a finding we could not place might be this bug wearing a path
    we refused, and silence built on an unread entry is not silence.
    Unrelated refusals (a dependency outside the repo) are counted, not
    fatal, or real CodeQL reports could never recheck anything.
    """
    ext = bug.get("external")
    if not ext:
        raise IngestError("not_external",
                          f"{bug['id']} is a native bug; gate 6 reruns its detector itself")
    report, report_hash = _load(report_path)
    tree = r.tree()
    if bug["path"] not in tree:
        raise IngestError("flagged_file_missing",
                          f"{bug['path']} is not in the text tree; there is "
                          "nothing to bind a recheck to")
    got = parse_report(r, report, tree, report_hash, apply_excludes=False)
    if got["format"] != ext["format"] or \
            ext["tool"].casefold() not in {t["name"].casefold() for t in got["tools"]}:
        raise IngestError("tool_mismatch",
                          f"bug was filed by {ext['format']} tool {ext['tool']!r}; "
                          f"report is {got['format']} from "
                          f"{[t['name'] for t in got['tools']]}. Silence from a "
                          "different detector is not this detector's silence.")
    blocking = [x for x in got["rejected"] if x.get("rule") is None
                or x["rule"].casefold() == bug["rule"].casefold()]
    if blocking:
        raise IngestError("recheck_unreadable",
                          f"report entries Bugprova could not place, any of "
                          f"which might be this bug: {blocking[:10]}")
    # WHY tool casefolded but rule_id exact: a tool that renames itself
    # Semgrep -> semgrep between versions must not read as silent because
    # the namespace changed case, while rule ids really are case-sensitive.
    matching = [f for f in got["findings"]
                if f["external"]["rule_id"] == ext["rule_id"]
                and f["external"]["tool"].casefold() == ext["tool"].casefold()
                and f["path"] == bug["path"]
                and (f["symbol"] == bug["symbol"]
                     or f["fingerprint"] == bug["fingerprint"])]
    tool = next(t for t in got["tools"] if t["name"].casefold() == ext["tool"].casefold())
    bug["detector_recheck"] = {
        "silent": not matching, "human_supplied": True, "format": got["format"],
        "tool": tool["name"], "tool_version": tool["version"],
        "report_hash": report_hash, "file_hash": bc.sha(tree[bug["path"]]),
        "findings_in_report": len(got["findings"]), "matching": len(matching),
        # WHY counted where a reader sees it: a suppressed match is why
        # this is not silent, and that must not look like a parser bug.
        "suppressed_matching": sum(1 for f in matching if f["_suppressed"]),
        "rejected_unrelated": len(got["rejected"]), "at": bc.now()}
    bug["history"].append({"event": "detector_recheck",
                           "silent": not matching, "at": bc.now()})
    r.save()
    return {"id": bug["id"], "detector_recheck": bug["detector_recheck"],
            "next": "close, while the flagged file is still this exact hash"
                    if not matching else "the detector still fires; fix, rerun, recheck"}

# --------------------------------------------------------------------- CLI
def main(argv=None):
    """CLI entry: the human-only ingest and recheck doors.

    WHY these commands live on their own CLI, not in the tool table:
    ingestion is a human attesting "I ran this detector" -- putting it
    where an LLM caller could reach it would let a model file its own
    oracle.
    """
    p = argparse.ArgumentParser(
        prog="bugprova_ingest",
        description="Human-only Ruff/SARIF ingestion. Bugprova never runs "
                    "the detector; you run yours and feed it the report.")
    p.add_argument("--repo", default=".")
    sub = p.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("human-ingest", help="file a Ruff JSON or SARIF 2.1.0 report")
    q.add_argument("report")
    q = sub.add_parser("human-recheck",
                       help="record a fresh same-tool report, rerun by you over "
                            "at least the flagged file, as one bug's gate 6")
    q.add_argument("id"); q.add_argument("report")
    a = p.parse_args(argv)
    r = bc.Repo(a.repo)
    with bc.store_lock(r.store):
        r.db = r._load()   # WHY reload under lock, like the core CLI
        try:
            if a.cmd == "human-ingest":
                out = ingest(r, a.report)
            else:
                bug = r.db["bugs"].get(a.id)
                if bug is None:
                    print(bc.compact({"error": "no_such_bug", "id": a.id})); return 2
                out = recheck(r, bug, a.report)
        except IngestError as e:
            print(bc.compact({"error": e.code, "why": str(e)})); return 2
        except OSError as e:
            print(bc.compact({"error": "report_unreadable", "why": str(e)})); return 2
    print(bc.compact(out))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
