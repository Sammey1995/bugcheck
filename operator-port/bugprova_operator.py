#!/usr/bin/env python3
"""Bugprova as a first-class tool of The Operator -- adapter, never a fork.

WHY THIS SHAPE (read from The Operator's actual code, Dec 20, 2026):
The Operator's MCP surface in operator/panel.py is a TOOLS list of
{name, description, inputSchema} dicts plus _dispatch(panel, name, args),
where an unknown name raises KeyError specifically so serve() can map it --
and only it -- to JSON-RPC -32602, and a result dict whose "status" is not
None/"ok" is flagged isError on the wire. This module matches that contract
exactly: BUGPROVA_TOOLS in the same shape, dispatch() raising KeyError for
names it does not own, and every result wrapped {"status": "ok", ...} --
because a Bugprova refusal (not_red, tests_tampered, ...) and a PROVEN close
are both SUCCESSFUL tool calls carrying a verdict, and letting the core's
own status field reach the top level would make serve() report a proven fix
as a machinery error.

WHY THE SEAT NEVER NAMES A PATH OR A COMMAND: Bugprova's CLI takes --repo
and an opt-in test-command argv because a maintainer runs it. An Operator
tool is called by an LLM, and an LLM-supplied test command is arbitrary
code execution wearing a test suite's clothes, while an LLM-supplied repo
path is a read of any tree on the machine, packet scrubbing or not. So the
human configures named repos once (path, test command, runner, timeout,
budget); tools take only the NAME. Unconfigured name = named refusal, never
a guess. Test execution stays what it was in the core: opt-in by that human
configuration, argv, no shell, isolated copy, timeout.

WHY ONE CORE: the adapter imports bugprova.py from a resolved location and
reports its SHA-256. A vendored copy inside The Operator would drift from
the proof-gated original silently, and a drifted gate is worse than no
gate because it still says PROVEN.

WHO CALLS THIS: the driving agent (Muse, a local LLM host, any MCP client)
through The Operator's MCP server. Browser seats do not call MCP tools;
they receive the scrubbed packet in a prompt from the driver, which is the
point -- one packet, not a repo, whichever seat is asked.

HUMAN PATHS ARE ABSENT, not disabled: human-override, human-reset,
human-approve-path and human-file-issue (2026-12-20: filing an issue, with
or without maintainer tests, is assigning the homework) appear in no tool
schema and dispatch() raises KeyError for them, so there is no argument an
LLM can send that reaches them. An issue a human filed is ordinary work
here -- packet, record_test, close -- and held-out maintainer tests stay
out of every result the core returns.

DEFAULTS: nothing here changes The Operator's seats, order, thinking,
judge, or config. Registration is explicit (register() or the three-line
wiring in WIRING.md) and repos default to none configured.
"""

import hashlib
import importlib.util
import json
import os
import tempfile
from pathlib import Path

# WHY prefixed tool names: The Operator already owns ask_*, panel_* and
# tokencrunch_*; "close" or "stats" unprefixed would collide in a host that
# merges several MCP servers and would read as Operator-wide operations.
PREFIX = "bugprova_"
TOOL_NAMES = ("scan", "index", "next_bug", "packet", "record_test",
              "close", "dispute", "stats")

# WHY hard ceilings above the human config: a config typo (budget 400000,
# timeout 86400) must not quietly turn a token-budgeted packet into a repo
# dump or a gate run into an all-day hang. The human can lower, not raise
# past these, without editing code and saying so in a diff.
MAX_BUDGET_BYTES = 16000
MAX_TIMEOUT_S = 300
MAX_TEST_BYTES = 65536
MAX_INDEX = 200


def _core_path(explicit=None):
    """Resolve the single Bugprova core, in a stated order.

    WHY env first, then sibling: an installed Operator will not sit beside
    this project, so BUGPROVA_CORE is the production route; the sibling
    fallback makes this package run where it was built, which is where its
    tests prove it. No search of the filesystem: finding *a* bugprova.py
    somewhere is not finding *the* core.

    WHY the same-directory candidate, ahead of parent.parent: the wheel
    ships this adapter as the top-level module bugprova_operator.py beside
    bugprova.py itself (setup.py folds this file into the build), so in an
    installed tree the core is a sibling, and parent.parent is the
    site-packages parent -- a directory that holds no bugprova.py. In the
    source layout (operator-port/) no bugprova.py sits beside this file,
    so the candidate is inert there and parent.parent still serves
    development. Without it, an installed faces server would load this
    adapter and then fail to find the core unless BUGPROVA_CORE was set.
    """
    here = Path(__file__).resolve().parent
    candidates = [explicit, os.environ.get("BUGPROVA_CORE"),
                  str(here / "bugprova.py"),
                  str(here.parent / "bugprova.py")]
    for c in candidates:
        if c and Path(c).is_file():
            return Path(c).resolve()
    raise FileNotFoundError(
        "Bugprova core not found: set BUGPROVA_CORE to bugprova.py "
        f"(tried {[c for c in candidates if c]})")


def load_core(explicit=None):
    """Import the core by path and pin its identity.

    WHY importlib by path instead of sys.path surgery: The Operator's entry
    points already fight one stdlib-shadowing battle (operator/); adding
    directories to sys.path from an adapter could shadow something else on
    a fleet install. A private module name keeps this load invisible.
    """
    path = _core_path(explicit)
    spec = importlib.util.spec_from_file_location("bugprova_core_single_source", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.__bugprova_core_path__ = str(path)
    mod.__bugprova_core_sha256__ = hashlib.sha256(path.read_bytes()).hexdigest()
    return mod


def _schema(props, required):
    """One tool schema, built from the shared repo property.

    WHY one builder (see also the inline note): the repo-name wording is
    the security boundary in schema form -- it teaches the caller that
    repos are named, never pathed -- so it must be identical in all
    eight tools, which only a single builder guarantees.
    """
    # WHY one builder: eight hand-copied schemas drift in their repo-name
    # wording, and the wording is where an LLM learns it cannot send paths.
    base = {"repo": {"type": "string", "description":
            "Configured repo NAME (human-configured in The Operator). "
            "Paths and test commands are never accepted from a caller."}}
    base.update(props)
    return {"type": "object", "properties": base,
            "required": ["repo", *required]}


_ID = {"id": {"type": "string", "description": "Bug id, e.g. 0001-0001"}}
BUGPROVA_TOOLS = [
    {"name": PREFIX + "scan", "description":
        "Deterministic local scan of a configured Python repo: hash gate "
        "(unchanged files skipped), low-noise AST bug rules, and -- only if "
        "the human configured a test command or script suites -- a baseline run in an "
        "isolated copy. Files bugs with evidence; returns counts and filed "
        "ids only, never file contents (binary assets are carried into "
        "isolated copies under human-configured caps; their bytes are never "
        "returned). Scanning never executes repo code "
        "unless that command was configured.",
     "inputSchema": _schema({}, [])},
    {"name": PREFIX + "index", "description":
        "Sliced bug index (id, status, rule, path, line), capped. Never "
        "the whole store, never evidence bodies.",
     "inputSchema": _schema({"limit": {"type": "integer", "default": 50}}, [])},
    {"name": PREFIX + "next_bug", "description":
        "The next open bug as ONE token-budgeted, secret-scrubbed evidence "
        "packet, after an assignment re-check (incidentally fixed bugs are "
        "skipped without burning an attempt). This is the normal way an "
        "agent or seat meets a bug: one packet, not the repo.",
     "inputSchema": _schema({}, [])},
    {"name": PREFIX + "packet", "description":
        "Packet for one named bug. Packets are incremental: expand=true "
        "sends ONLY lines not yet delivered for this bug, with their ranges "
        "(capped at 3 expansions, counted in spend; nothing new is a cheap "
        "named answer). full=true is the lost-context way back: it re-sends "
        "the header and every delivered range, counted and metered, and "
        "uses no expansion. Never both.",
     "inputSchema": _schema({**_ID, "expand": {"type": "boolean", "default": False},
                             "full": {"type": "boolean", "default": False}}, ["id"])},
    {"name": PREFIX + "record_test", "description":
        "Record a reproduction test (its TEXT, not a path) for one bug. It "
        "must touch the flagged file/symbol (for a human-filed issue: import "
        "or run this repo's code) and really fail on the original snapshot "
        "at close time; import/syntax errors are not red.",
     "inputSchema": _schema({**_ID, "test_text": {"type": "string"}}, ["id", "test_text"])},
    {"name": PREFIX + "close", "description":
        "Ask the seven code-checked proof gates to close a bug: test "
        "recorded+linked, real red in the filing-time snapshot, harness not "
        "gamed (protected restored, no new sitecustomize/.pth/conftest), "
        "code changed, green now, detector silent (a human-filed issue has "
        "no detector: gate 6 not applicable by name, label issue_proven, "
        "never PROVEN), no baseline regressions. "
        "Any NO returns a small named refusal with attempt history; 5 "
        "attempts max, same failure twice escalates to a human with a "
        "dossier. The caller's say-so is not a gate.",
     "inputSchema": _schema(_ID, ["id"])},
    {"name": PREFIX + "dispute", "description":
        "The legitimate way out: cannot_reproduce, not_a_bug, or "
        "needs_test_change, with a reason. Recorded and counted, never a "
        "close -- cheating drops when an honest exit exists.",
     "inputSchema": _schema({**_ID,
        "kind": {"type": "string",
                 "enum": ["cannot_reproduce", "not_a_bug", "needs_test_change"]},
        "reason": {"type": "string"}}, ["id", "kind", "reason"])},
    {"name": PREFIX + "stats", "description":
        "Measured spend only: bytes read on disk, bytes handed to LLMs, "
        "spend per PROVEN fix and per attempted bug; issue_proven counted "
        "separately, never blended. No saving claim until a "
        "competent-agent comparison is measured.",
     "inputSchema": _schema({}, [])},
]


class BugprovaTools:
    """Configured repos + the eight tools, Operator-dispatch shaped."""

    def __init__(self, repos=None, core=None, core_path=None):
        # WHY config is data the human hands in (dict or JSON file path via
        # from_config), never discovered: discovery would decide for the
        # human which trees an LLM may ask about.
        self.core = core or load_core(core_path)
        self.repos = {}
        for name, cfg in (repos or {}).items():
            self.repos[name] = self._validate(name, cfg)

    @classmethod
    def from_config(cls, path=None):
        """Build the tool set from the human's config file (or env name).

        WHY config is the ONLY way repos enter: a repo a caller could
        name into existence would carry a caller-chosen path and test
        command -- the two things this adapter exists to keep human-only.
        """
        path = path or os.environ.get("BUGPROVA_OPERATOR_CONFIG")
        if not path:
            return cls(repos={})  # WHY empty, not error: unconfigured is a
            # legitimate install state; tools refuse by name when called.
        data = json.loads(Path(path).read_text())
        return cls(repos=data.get("repos", {}), core_path=data.get("core"))

    def _validate(self, name, cfg):
        """Validate one human-configured repo; return its stored form.

        WHY this is a security surface, not plumbing: everything a
        caller can ever reach flows from what passes here -- the path,
        the argv (never a shell string), the runner, the caps. A shape
        accepted here silently becomes executable configuration later,
        so every check fails at startup, by repo name, before any tool
        exists to call.
        """
        # WHY fail at startup, loudly: a bad test command discovered at
        # close time reads as a bug's refusal instead of a config error.
        if not isinstance(cfg, dict) or not cfg.get("path"):
            raise ValueError(f"bugprova repo {name!r}: needs a path")
        cmd = cfg.get("test_command")
        if cmd is not None and not (isinstance(cmd, list) and cmd
                                    and all(isinstance(x, str) for x in cmd)):
            raise ValueError(f"bugprova repo {name!r}: test_command must be "
                             "an argv list of strings, never a shell string")
        if cfg.get("runner") not in (None, "unittest", "pytest", "script"):
            raise ValueError(f"bugprova repo {name!r}: runner unittest|pytest|script")
        # WHY script suites are validated by the CORE's normalizer, here at
        # startup: the adapter must not grow a second opinion about what a
        # suite list is, and a bad list is a config error, not a gate refusal.
        # They live only in this human config -- no tool schema mentions
        # them, so a caller can no more supply script suites than a command.
        suites = cfg.get("script_suites")
        if suites is not None:
            if cmd is not None:
                raise ValueError(f"bugprova repo {name!r}: test_command or "
                                 "script_suites, not both")
            suites = self.core.normalize_script_suites(suites)
        excludes = cfg.get("excludes")
        if excludes is not None and not (isinstance(excludes, list)
                                         and all(isinstance(x, str) for x in excludes)):
            raise ValueError(f"bugprova repo {name!r}: excludes must be pattern strings")
        if cfg.get("default_excludes") not in (None, True, False):
            raise ValueError(f"bugprova repo {name!r}: default_excludes must be a boolean")
        # WHY binary caps are validated by the CORE normalizer at startup and
        # live only here: a caller who could raise a cap could pull an
        # arbitrarily large binary into evidence, and one who could lower it
        # could exclude the engine a suite needs. No schema mentions them.
        caps = None
        if cfg.get("binary_file_cap_bytes") is not None \
                or cfg.get("binary_total_cap_bytes") is not None:
            caps = self.core.normalize_binary_caps(cfg.get("binary_file_cap_bytes"),
                                                   cfg.get("binary_total_cap_bytes"))
        # WHY the snapshot cap lives only in this human config (0823-0001),
        # validated by the core normalizer at startup: a caller who could
        # lower it could cut the product out of the evidence, and one who
        # could raise it could turn proof into an archive. No tool schema
        # mentions it, and dispatch reads it from cfg, never from args.
        snapshot_cap = (self.core.normalize_snapshot_cap(cfg["snapshot_cap_bytes"])
                        if cfg.get("snapshot_cap_bytes") is not None else None)
        return {
            "path": str(Path(cfg["path"]).expanduser()),
            "test_command": cmd,
            "script_suites": suites,
            "excludes": excludes,
            "default_excludes": cfg.get("default_excludes"),
            "binary_caps": caps,
            "snapshot_cap_bytes": snapshot_cap,
            "runner": cfg.get("runner"),
            # WHY human config only, like the command: a src-layout suite
            # needs PYTHONPATH={BUGPROVA_TREE}/src, and a caller who could
            # set env could point runs at code outside the copy.
            "test_env": cfg.get("test_env"),
            "timeout": max(1, min(int(cfg.get("timeout_s", 15)), MAX_TIMEOUT_S)),
            # WHY None when unconfigured (2026-12-20): the core's class
            # default (detector slice vs issue text) is the designed size;
            # a budget a human typed still wins, under the same ceiling.
            "budget": (max(500, min(int(cfg["budget_bytes"]), MAX_BUDGET_BYTES))
                       if cfg.get("budget_bytes") is not None else None),
        }

    # -- dispatch ---------------------------------------------------------
    def dispatch(self, name, args):
        """Operator _dispatch contract: KeyError for names not owned here.

        WHY KeyError and only KeyError for unknown names: panel.py serve()
        maps KeyError to -32602 (bad params) and everything else to -32603
        (machinery). Human-only paths land here too -- they are unknown
        tools, which is the strongest statement the wire can make.
        """
        if not isinstance(name, str) or not name.startswith(PREFIX) \
                or name[len(PREFIX):] not in TOOL_NAMES:
            raise KeyError(f"unknown tool: {name}")
        tool = name[len(PREFIX):]
        args = args or {}
        cfg = self.repos.get(args.get("repo"))
        if cfg is None:
            return self._ok(tool, {"refused": "unconfigured_repo",
                "detail": "repo must be a human-configured name; configured: "
                          f"{sorted(self.repos)}"})
        c = self.core
        r = c.Repo(cfg["path"])
        # WHY the core's own store lock and reload-under-lock, copied from
        # its CLI: Operator serve() runs each MCP call on its own thread, so
        # two seats' drivers really can arrive at once.
        with c.store_lock(r.store):
            r.db = r._load()
            if cfg.get("snapshot_cap_bytes") is not None:
                # WHY applied from human config on any tool, saved only on
                # change (core): a cap the human raised must also govern an
                # assignment refresh in next_bug, not only the next scan.
                c.human_set_snapshot_cap(r, cfg["snapshot_cap_bytes"])
            bug = r.db["bugs"].get(args.get("id", ""))
            if tool in ("packet", "record_test", "close", "dispute") and bug is None:
                return self._ok(tool, {"refused": "no_such_bug", "id": args.get("id")})
            if tool == "scan":
                try:
                    out = c.scan(r, cfg["test_command"], timeout=cfg["timeout"],
                                 runner=cfg["runner"], script_suites=cfg["script_suites"],
                                 excludes=cfg["excludes"],
                                 default_excludes=cfg["default_excludes"],
                                 binary_file_cap=(cfg["binary_caps"] or {}).get("file_bytes"),
                                 binary_total_cap=(cfg["binary_caps"] or {}).get("total_bytes"),
                                 test_env=cfg.get("test_env"))
                except (c.SnapshotTruncatedProduct, c.SnapshotDiskSpace) as e:
                    # WHY a verdict, not machinery (0823-0001), counts and
                    # bytes only: the seat cannot fix this -- only a human
                    # can raise the cap -- and thousands of product paths
                    # would be unbudgeted context about someone else's knob.
                    # WHY paths and the cut sample stay out: counts and bytes
                    # are the verdict a seat needs; the store path and product
                    # names are maintainer output. Cap and disk keep separate
                    # sentences because their fixes differ (clear vs free).
                    return self._ok(tool, {"refused": e.code,
                        **{k: v for k, v in e.detail.items()
                           if k not in ("would_cut_sample", "path")},
                        "detail": ("the disk cannot hold the snapshot "
                                   "evidence; nothing was written. A human "
                                   "must free space or move the store."
                                   if e.code == "snapshot_disk_space" else
                                   "protected/test/product/runtime text does "
                                   "not fit the human-configured snapshot cap; "
                                   "nothing was filed. A human must raise or "
                                   "clear snapshot_cap_bytes.")})
                # WHY trimmed: the CLI's changed-file list and full baseline
                # are maintainer output; to an LLM they are unbudgeted context
                # the packet exists to prevent.
                base = out.get("baseline") or {}
                out = {"filed": out["filed"], "changed_files": len(out["changed_files"]),
                       "hash_gated_files": out["hash_gated_files"],
                       "runner": out.get("runner"), "meter_a": out["meter_a"],
                       "detector_excluded_files": out.get("detector_excluded_files"),
                       # WHY counts only: asset and excluded paths are
                       # maintainer output (secret-class names included);
                       # the packet names snapshot binaries under its budget.
                       "binary_assets": len(out.get("binary_assets") or []),
                       "binary_bytes": out.get("binary_bytes"),
                       "excluded_files": len(out.get("excluded_files") or []),
                       "baseline": {k: (len(base[k]) if isinstance(base.get(k), list)
                                        else base.get(k))
                                    for k in ("passed", "failed", "count")} if base else None}
            elif tool == "index":
                limit = max(1, min(int(args.get("limit") or 50), MAX_INDEX))
                bugs = sorted(r.db["bugs"].values(), key=lambda b: b["id"])
                out = {"total": len(bugs), "bugs": [
                    {"id": b["id"], "status": b["status"], "rule": b["rule"],
                     "path": b["path"], "line": b["line"]} for b in bugs[:limit]]}
                r.meter(out); r.save()
            elif tool == "next_bug":
                out = c.next_bug(r, cfg["budget"])
            elif tool == "packet":
                # WHY expand+full is refused here by name, not raised: the core
                # raises ValueError for a programmer, a seat gets a verdict.
                out = ({"refused": "expand_or_full_not_both"}
                       if args.get("expand") and args.get("full") else
                       c.packet(r, bug, cfg["budget"], bool(args.get("expand")),
                                full=bool(args.get("full"))))
            elif tool == "record_test":
                text = args.get("test_text") or ""
                if not text or len(text.encode()) > MAX_TEST_BYTES:
                    return self._ok(tool, {"refused": "bad_test_text",
                        "detail": f"test_text required, at most {MAX_TEST_BYTES} bytes"})
                # WHY a temp file into the core's record_test: the core owns
                # hashing and store layout; reimplementing either here is how
                # adapters drift from the gates they front.
                with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
                    f.write(text); tmp = f.name
                try:
                    out = c.record_test(r, bug, tmp)
                except ValueError as e:
                    # WHY a verdict, not machinery (Antigravity A07): the core
                    # now refuses secret-class sources and malformed store
                    # ids by raising; a seat gets the refusal by name.
                    out = {"refused": "bad_record_test", "detail": str(e)}
                finally:
                    os.unlink(tmp)  # our own scratch, named exactly
            elif tool == "close":
                out = c.close(r, bug, timeout=cfg["timeout"])
            elif tool == "dispute":
                kind = args.get("kind")
                if kind not in ("cannot_reproduce", "not_a_bug", "needs_test_change"):
                    return self._ok(tool, {"refused": "bad_dispute_kind", "kind": kind})
                bug["status"] = "DISPUTED"
                bug["history"].append({"event": "dispute", "kind": kind,
                    "reason": str(args.get("reason", ""))[:500], "at": c.now()})
                out = {"id": bug["id"], "status": "DISPUTED", "kind": kind}
                r.meter(out, bug); r.save()
            else:  # stats
                out = c.stats(r)
        return self._ok(tool, out)

    def _ok(self, tool, result):
        """Wrap a core result in the Operator envelope.

        WHY the core hash rides in every envelope: a verdict is only as
        trustworthy as the exact gate code that produced it, and the
        panel must be able to name that code without trusting the adapter.
        """
        # WHY the envelope: see module docstring -- verdicts are not errors,
        # and core identity rides along so a proven close names the exact
        # gate code that proved it.
        return {"status": "ok", "engine": "bugprova", "tool": PREFIX + tool,
                "core_sha256": self.core.__bugprova_core_sha256__[:16],
                "result": result}


def register(panel_module, tools=None):
    """Attach to a loaded the_operator.panel module, explicitly.

    WHY a function the human/wiring calls, not import-time magic: importing
    an adapter must never change a running panel's surface. Idempotent, and
    it refuses a name collision rather than overwriting an Operator tool.
    The wrapped _dispatch tries Bugprova names first and lets every other
    name -- including unknown ones -- reach the original, so Operator error
    semantics stay the Operator's.
    """
    tools = tools or BugprovaTools.from_config()
    existing = {t["name"] for t in panel_module.TOOLS}
    mine = {t["name"] for t in BUGPROVA_TOOLS}
    if existing & mine and not getattr(panel_module, "_bugprova_registered", False):
        raise ValueError(f"tool name collision: {sorted(existing & mine)}")
    if getattr(panel_module, "_bugprova_registered", False):
        return tools
    panel_module.TOOLS.extend(BUGPROVA_TOOLS)
    original = panel_module._dispatch

    def _dispatch(panel, name, args):
        """Route only Bugprova-prefixed names to Bugprova.

        WHY everything else falls through untouched: the adapter is a
        guest in the panel's dispatch; swallowing or re-shaping another
        tool's call (or its errors) would make the adapter a silent
        change to tools it does not own.
        """
        if isinstance(name, str) and name.startswith(PREFIX):
            return tools.dispatch(name, args)
        return original(panel, name, args)

    panel_module._dispatch = _dispatch
    panel_module._bugprova_registered = True
    return tools
