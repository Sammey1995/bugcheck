#!/usr/bin/env python3
"""BugCheck's MCP and OpenAI faces -- generated, never a second tool table.

WHY THIS FILE EXISTS: The Operator adapter
(operator-port/bugcheck_operator.py) already owns THE tool table --
BUGCHECK_TOOLS, eight tools over human-configured named repos, dispatch()
raising KeyError for names it does not own, human-override/reset/
approve-path absent rather than disabled. A hand-written MCP server and a
hand-written OpenAI schema list would be two more copies of that table, and
copies drift: a description tightened in one place, a property added in
another, and soon one face accepts what another refuses. So both faces here
are pure functions of BUGCHECK_TOOLS, imported by path, and the tests prove
names, property sets, types, required lists and enums identical to the
table, and descriptions identical across these two faces. If a tool's
SEMANTICS change, they change in the adapter, once.

WHY WIRE TEXT IS TERSE, AND WHY IT LIVES HERE (Dec 20, 2026, schema shrink):
the adapter's descriptions are written for The Operator's long-lived panel,
where verbose guidance is read once and kept. These faces pay for their
schemas per MCP session and per OpenAI request, and the verbose table
measured 5,154 bytes of MCP tools/list -- more than a whole real-repo proof
loop, which made any token claim incredible. So presentation is separated
from semantics: _WIRE_TEXT below carries one terse description per tool,
spending bytes only where a mistake costs an attempt (repro must be truly
red, expand/full never both, five close attempts, repo is a name and never
a path/command), while read-only self-describing tools get a phrase.
Guidance that is not action-relevant (hash gates, binary caps, scrubbing,
dossiers) stays in the adapter, the packet and the named refusals, which
teach it at the moment it matters instead of taxing every session. This is
NOT a second tool table: names, properties, types, required and enums still
come only from the adapter, the terse text applies only while a tool's
property set is exactly the reviewed one (any drift falls back to the
adapter's verbose text and fails the coverage test, never silently strips
new documentation), and safety never depended on prose in the first place --
additionalProperties: false, argument validation and config-only paths
enforce it; the text only saves the model a wasted call. The Operator face
still serves the verbose table; moving terse text into the adapter itself
is the cleaner end state if the panel ever stops wanting the long form.

WHY THE MCP REVISION IS PINNED, AND TO WHAT: protocol revision 2026-07-28
(current at build time, verified against the official specification
Dec 20, 2026). That revision is STATELESS: there is no initialize handshake
and no session to remember a version in, so every request carries its own
protocol version and client capabilities in params._meta, and the server
checks them on every request, not once. Pinning one revision and refusing
others by name (-32022, with supported/requested) is deliberate: silently
answering a legacy client in a dialect it half-understands is how a proof
gate ends up reporting verdicts nobody parsed. Legacy (initialize-based)
clients are therefore NOT served here; they need a bridge or an update, and
the refusal says which revision this server speaks.

WHY STDLIB ONLY: the core and the adapter are stdlib-only so BugCheck runs
anywhere Python does, with no install step to go wrong. An MCP SDK dependency
for three methods over newline-delimited JSON would trade that away and add
a supply chain to a tool whose whole job is not taking claims on trust.

WHY VERDICTS ARE NOT ERRORS: a refused close (not_red, tests_tampered, ...)
and a PROVEN close are both successful calls carrying a verdict -- the same
rule the adapter's {"status": "ok", ...} envelope encodes. On the MCP wire
that means isError false for every verdict, including refusals and
unconfigured-repo answers. isError true is reserved for calls the machinery
could not run as asked (invalid argument shapes), and JSON-RPC errors for
protocol problems (unknown tool/method, bad version, unparseable line).
Marking a refusal isError would teach hosts to retry or discard exactly the
answer the agent most needs to read.

WHY ARGUMENTS ARE VALIDATED HERE, BEFORE DISPATCH: the adapter already
ignores smuggled keys (config is the only source of paths and commands), so
nothing unsafe reaches the core either way. But silently ignoring
{"path": "/etc"} leaves the caller believing the path was used, and leaves
no trace that it tried. These faces reject unknown properties and wrong
primitive types by name, before dispatch, so smuggling is a named,
actionable error instead of a quiet no-op. The schemas say the same thing up
front (additionalProperties: false), so a well-behaved host never sends them.

WHO EDITS CODE: not BugCheck. There is deliberately no edit/write tool in
the table; the host agent edits the repo with its own tools between calls,
and BugCheck only scans, packets, records tests and judges closes. A judge
that can also edit the evidence is not a judge.

CONFIG: the human's JSON file, same shape and same loader as The Operator
adapter (BugCheckTools.from_config) -- --config PATH, else the
BUGCHECK_OPERATOR_CONFIG environment variable. One env name for every face,
because two names would eventually point at two files. No config at all is
a legitimate state: zero repos, every tool refusing by name.

USAGE:
    python3 bugcheck_faces.py mcp --config repos.json   # stdio MCP server
    python3 bugcheck_faces.py openai                    # OpenAI tool schemas
    python3 bugcheck_faces.py tools                     # MCP tools/list result
    python3 bugcheck_faces.py overhead                  # measured schema bytes
"""

import argparse
import copy
import importlib.util
import json
import os
import sys
import traceback
from pathlib import Path

# WHY constants, stated once: the pinned revision and the namespaced _meta
# keys appear in validation, discovery and error data; a typo in any one
# copy would make the server refuse the very clients it advertises to.
MCP_PROTOCOL_VERSION = "2026-07-28"
META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CLIENT_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"
SERVER_NAME = "bugcheck"
# WHY the faces carry their own version: the core has no version string (its
# SHA-256 rides in every result envelope, which is the stronger identity);
# this number versions the wire behaviour in this file only.
SERVER_VERSION = "1.1.0"  # 1.1: terse wire text, duplicate serverInfo alias
# dropped; semantics, tools and protocol behaviour unchanged from 1.0.
# WHY a cache hint at all, and why private: the tool table is fixed for the
# life of the process, so re-listing it per call is wasted context; private
# because this server fronts a human's local config and no shared cache
# should serve one machine's discovery answer to another.
TTL_MS = 300_000
CACHE_SCOPE = "private"

# WHY this short: discover is cold-start bytes too, and everything cut here
# is either in a tool description (presented with it), in a named refusal
# (taught when it happens), or marketing. What remains is what a model
# cannot infer from schemas alone: the loop order, that editing is the
# host's job, and that a refusal is an answer, not a failure to retry.
INSTRUCTIONS = (
    "Loop: scan, next_bug, record_test, edit via host tools (no edit tool "
    "here), close. Refusals are successful named verdicts: fix what they "
    "name. repo=configured name only."
)

# Terse wire descriptions, one per reviewed tool (see docstring). WHY the
# property tuple rides along: it is the review stamp. Terse text was checked
# against exactly those properties; if the adapter adds one, its
# documentation may be load-bearing, so that tool falls back to verbose
# adapter text until a human re-reviews it here. WHY no property
# descriptions at all: the old table spent 1,000 bytes on them, 912 of it
# repeating "configured NAME, never paths" eight times to a model that is
# shown all eight schemas together. That sentence now rides once, on scan
# (the first tool, and the only one that can execute configured tests);
# every other property is self-named (id, limit, expand, full, test_text,
# kind, reason) or explained in its tool's description. WHY defaults are
# dropped on the wire too: optional means omit it, the core's default
# applies either way, and OpenAI strict mode cannot carry defaults at all --
# keeping them only on MCP would make the faces differ for no behaviour.
_WIRE_TEXT = {
    # Load-bearing: execution awareness + the one copy of name-not-path.
    "bugcheck_scan": (
        "Scan/file bugs; ids only; configured tests may run. "
        "All tools: repo=name, never path/command.", ("repo",)),
    # Read-only and self-describing: a phrase is all it earns.
    "bugcheck_index": ("Capped bug index.", ("repo", "limit")),
    "bugcheck_next_bug": ("Next open bug: budgeted packet.", ("repo",)),
    # Load-bearing: expand/full confusion burns expansions and metered bytes.
    "bugcheck_packet": (
        "Packet by id. expand=undelivered (max3); full=resend. Not both.",
        ("repo", "id", "expand", "full")),
    # Load-bearing: a vacuous or import-error repro wastes a close attempt.
    "bugcheck_record_test": (
        "Repro text, not path. Must touch repo code, truly fail on "
        "original (import/syntax not red).", ("repo", "id", "test_text")),
    # Load-bearing: what is judged, and that attempts are finite.
    "bugcheck_close": (
        "Proof gates: red before, green now, untampered, no regressions. "
        "5 attempts max.", ("repo", "id")),
    # The enum spells the kinds; only "not a close" needs saying.
    "bugcheck_dispute": ("Honest exit; never a close.",
                         ("repo", "id", "kind", "reason")),
    "bugcheck_stats": ("Spend; PROVEN/issue_proven separate.", ("repo",)),
}


def _wire_tool(tool):
    """(description, inputSchema copy) as these faces present one tool.

    WHY fallback instead of raising on drift: a proof-gate server that
    refuses to start because the adapter grew a property takes the whole
    session down over presentation. Verbose-but-correct beats dead; the
    coverage test is where drift fails loudly, before release. WHY a deep
    copy either way: hosts and tests mutate returned schemas, and the
    adapter table must never feel it.
    """
    schema = copy.deepcopy(tool["inputSchema"])
    terse = _WIRE_TEXT.get(tool["name"])
    if terse is None or tuple(schema["properties"]) != terse[1]:
        return tool["description"], schema
    for spec in schema["properties"].values():
        spec.pop("description", None)  # see _WIRE_TEXT: said once, on scan
        spec.pop("default", None)      # optional = omit; core default applies
    return terse[0], schema


def _load_adapter(explicit=None):
    """Import the Operator adapter by path -- the single tool table.

    WHY by path with a private module name, mirroring the adapter's own core
    load: sys.path surgery from a server entry point can shadow unrelated
    modules, and a plain `import bugcheck_operator` would find whatever
    copy happened to be installed, which is the drift this file exists to
    prevent. BUGCHECK_OPERATOR_ADAPTER covers installs where the faces do
    not sit beside operator-port/; no filesystem search, for the adapter's
    stated reason -- finding *an* adapter is not finding *the* adapter.

    WHY the sibling candidate, and why it outranks operator-port/: the
    wheel installs the adapter as the top-level module bugcheck_operator.py
    in the SAME directory as this file (setup.py folds the operator-port
    source into the build; pyproject.toml explains the flat layout). An
    installed faces module therefore has the adapter beside it and no
    operator-port/ directory at all -- without this candidate the installed
    package could only load its own tool table if the human set the env
    var, which the clean-venv smoke proved by failing. The sibling is tried
    before operator-port/ because in an installed tree the sibling IS the
    shipped adapter, byte-pinned to the operator-port source by the
    contract tests; in a source checkout no top-level bugcheck_operator.py
    exists beside this file, so the candidate is inert there and the
    operator-port path still serves development. Explicit argument and the
    env var stay ahead of both: a human who names an adapter file means
    that file.
    """
    here = Path(__file__).resolve().parent
    candidates = [explicit, os.environ.get("BUGCHECK_OPERATOR_ADAPTER"),
                  str(here / "bugcheck_operator.py"),
                  str(here / "operator-port" / "bugcheck_operator.py")]
    for c in candidates:
        if c and Path(c).is_file():
            path = Path(c).resolve()
            break
    else:
        raise FileNotFoundError(
            "BugCheck Operator adapter not found: set "
            "BUGCHECK_OPERATOR_ADAPTER to bugcheck_operator.py "
            f"(tried {[c for c in candidates if c]})")
    spec = importlib.util.spec_from_file_location(
        "bugcheck_operator_single_source", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


adapter = _load_adapter()
BUGCHECK_TOOLS = adapter.BUGCHECK_TOOLS  # WHY re-exported, not copied: tests
# and hosts comparing faces against the table must compare against the same
# objects the faces were generated from, not a snapshot taken at import.


# ---------------------------------------------------------------------------
# Argument validation, shared by both faces
# ---------------------------------------------------------------------------

# WHY bool is checked before int everywhere below: in Python bool IS an int,
# so isinstance(True, int) is true, and {"limit": true} would sail through an
# integer check and become limit=1 -- a wrong type silently reinterpreted.
_PRIMITIVE_CHECKS = {
    "string": lambda v: isinstance(v, str),
    "boolean": lambda v: isinstance(v, bool),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
}


def tool_by_name(name):
    """The table entry for a tool name, or None.

    WHY a lookup over the live table instead of a cached dict built at
    import: eight entries cost nothing to scan, and a cache is one more
    thing that could disagree with the table it caches.
    """
    for tool in BUGCHECK_TOOLS:
        if tool["name"] == name:
            return tool
    return None


def validate_arguments(name, args):
    """Named argument errors for one call, [] when the shape is clean.

    WHY a list of every problem, not the first: the caller is usually an LLM
    paying a round trip per correction; naming the unknown key, the missing
    key and the wrong type in one answer lets it fix the call once. WHY this
    checks shape only (known keys, required keys, primitive types, enums):
    meaning -- is this repo configured, does this bug exist -- belongs to
    dispatch and the core, whose refusals are verdicts. A face that started
    judging meaning would be a second gate with its own opinions.
    """
    tool = tool_by_name(name)
    if tool is None:
        return [f"unknown tool: {name}"]
    if not isinstance(args, dict):
        return [f"arguments must be an object, got {type(args).__name__}"]
    schema = tool["inputSchema"]
    props = schema["properties"]
    errors = []
    for key in args:
        if key not in props:
            # WHY named individually and bluntly: "path"/"test_command" here
            # is the smuggling case, and the error is the trace it leaves.
            errors.append(
                f"unknown property {key!r} for {name} "
                f"(allowed: {sorted(props)}); paths and commands are "
                "human-configured, never caller-supplied")
    for key in schema.get("required", []):
        if key not in args:
            errors.append(f"missing required property {key!r} for {name}")
    for key, value in args.items():
        spec = props.get(key)
        if spec is None:
            continue  # already named above; a type error too would be noise
        want = spec.get("type")
        check = _PRIMITIVE_CHECKS.get(want)
        if check is not None and not check(value):
            errors.append(
                f"property {key!r} for {name} must be {want}, "
                f"got {type(value).__name__}")
        elif "enum" in spec and value not in spec["enum"]:
            errors.append(
                f"property {key!r} for {name} must be one of "
                f"{spec['enum']}, got {value!r}")
    return errors


# ---------------------------------------------------------------------------
# MCP face (revision 2026-07-28, stateless, stdio)
# ---------------------------------------------------------------------------

def mcp_tools():
    """tools/list entries generated from the one table.

    WHY additionalProperties: false is added here rather than in the adapter:
    The Operator's panel merges many servers' tools and its contract predates
    this face; tightening the shared table from here would change another
    host's surface as a side effect. The MCP schema states what this face
    enforces. WHY deep copies: a host (or a test) mutating a returned schema
    must not mutate the table every other face generates from.
    """
    tools = []
    for tool in BUGCHECK_TOOLS:
        description, schema = _wire_tool(tool)
        schema["additionalProperties"] = False
        tools.append({"name": tool["name"],
                      "description": description,
                      "inputSchema": schema})
    return tools


def _discover_result():
    """The MCP server/discover result for the pinned protocol revision.

    WHY a builder, not a literal at the call site: discover is the
    contract a host reads before trusting any tool here, and its shape
    (pinned version, tools-only capability) must be testable without a
    subprocess -- and identical for every caller.
    """
    info = {"name": SERVER_NAME, "version": SERVER_VERSION}
    return {
        "resultType": "complete",
        "supportedVersions": [MCP_PROTOCOL_VERSION],
        # WHY tools {} and nothing else: no resources, prompts or logging
        # exist here, and advertising a capability to look complete would
        # invite calls that can only fail.
        "capabilities": {"tools": {}},
        # WHY only the namespaced spelling (1.1 dropped a plain alias):
        # the alias duplicated the same object in every cold start for
        # readers the pinned revision does not define.
        "_meta": {META_SERVER_INFO: info},
        "instructions": INSTRUCTIONS,
        "ttlMs": TTL_MS,
        "cacheScope": CACHE_SCOPE,
    }


def _tools_list_result():
    """The MCP tools/list result: the eight tools, one page, with TTL.

    WHY the TTL/cache fields ride here: schema bytes are session
    overhead the host may cache, and the result is where a host learns
    it may -- a bare tool list would invite a refetch per call.
    """
    # WHY no nextCursor, ever: eight tools are one page; a cursor parameter
    # from a client is accepted and ignored rather than refused, because
    # refusing pagination bookkeeping would break generic hosts for nothing.
    return {"resultType": "complete", "tools": mcp_tools(),
            "ttlMs": TTL_MS, "cacheScope": CACHE_SCOPE}


def _call_result(payload, is_error):
    """A tools/call result carrying the same payload twice, on purpose.

    WHY content text AND structuredContent: structuredContent is what a
    program should parse; the text block is what hosts that only render
    content will show the model. Sending only one loses half the hosts.
    Compact separators because this JSON is model context, and BugCheck
    counts bytes handed to LLMs -- pretty-printing would spend them on
    whitespace.
    """
    return {"resultType": "complete", "isError": is_error,
            "content": [{"type": "text",
                         "text": json.dumps(payload, separators=(",", ":"),
                                            ensure_ascii=False)}],
            "structuredContent": payload}


def _rpc_error(req_id, code, message, data=None):
    """One JSON-RPC error envelope.

    WHY errors are built only here: a refusal is a successful verdict
    in this protocol, while a malformed call is an error -- two shapes
    a hand-rolled dict at a call site would eventually confuse.
    """
    error = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": error}


def _rpc_result(req_id, result):
    """One JSON-RPC result envelope; see _rpc_error for why one builder."""
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def handle_mcp_message(tools, message):
    """One decoded JSON-RPC message in, one response dict or None out.

    WHY separated from the stdio loop: the protocol rules (stateless _meta,
    version pin, verdicts vs errors) are testable without a subprocess, and
    the subprocess tests then prove the wire, not re-prove the rules. None
    means "say nothing" -- notifications get no reply, even malformed ones,
    because JSON-RPC gives a notification no id to reply to.
    """
    if not isinstance(message, dict):
        # WHY batches land here too: stdio MCP is one message per line; an
        # array is a client speaking a different transport, named as such.
        return _rpc_error(None, -32600,
                          "invalid request: one JSON-RPC object per line")
    is_request = "id" in message
    if not is_request:
        return None  # notification: no reply, whatever it says
    req_id = message.get("id")
    method = message.get("method")
    if message.get("jsonrpc") != "2.0" or not isinstance(method, str):
        return _rpc_error(req_id, -32600,
                          "invalid request: needs jsonrpc '2.0' and a method")
    params = message.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return _rpc_error(req_id, -32602, "invalid params: params must be an object")

    # WHY _meta is checked before the method is even looked at: stateless
    # means there is no earlier handshake to fall back on, so a request
    # without a version cannot be interpreted at all -- answering its method
    # anyway would be guessing which dialect the caller meant.
    meta = params.get("_meta")
    if not isinstance(meta, dict):
        meta = {}
    version = meta.get(META_PROTOCOL_VERSION)
    capabilities = meta.get(META_CLIENT_CAPABILITIES)
    missing = [k for k, v in ((META_PROTOCOL_VERSION, version),
                              (META_CLIENT_CAPABILITIES, capabilities))
               if v is None]
    if missing:
        return _rpc_error(
            req_id, -32602,
            "invalid params: every request must carry params._meta with "
            + " and ".join(missing)
            + f" (this server is stateless, revision {MCP_PROTOCOL_VERSION}; "
              "there is no initialize handshake)",
            data={"missing": missing, "supported": [MCP_PROTOCOL_VERSION]})
    if not isinstance(capabilities, dict):
        return _rpc_error(req_id, -32602,
                          f"invalid params: {META_CLIENT_CAPABILITIES} must be an object")
    if not isinstance(version, str):
        return _rpc_error(req_id, -32602,
                          f"invalid params: {META_PROTOCOL_VERSION} must be a string")
    if version != MCP_PROTOCOL_VERSION:
        # WHY -32022 with both sides named: the client can only recover if it
        # learns what IS supported, and a human reading a log needs to see
        # what was asked for. A legacy initialize client never gets here --
        # it sends no _meta and is refused above, with the revision named.
        return _rpc_error(
            req_id, -32022,
            f"unsupported protocol version: {version}",
            data={"supported": [MCP_PROTOCOL_VERSION], "requested": version})

    if method == "server/discover":
        return _rpc_result(req_id, _discover_result())
    if method == "tools/list":
        return _rpc_result(req_id, _tools_list_result())
    if method == "tools/call":
        name = params.get("name")
        if not isinstance(name, str) or tool_by_name(name) is None:
            # WHY -32602, matching the adapter's KeyError contract: human
            # paths (bugcheck_human_override and friends) land here as plain
            # unknown tools, which is the strongest statement the wire can
            # make -- they do not exist, rather than existing but forbidden.
            return _rpc_error(req_id, -32602, f"unknown tool: {name}",
                              data={"tools": [t["name"] for t in BUGCHECK_TOOLS]})
        args = params.get("arguments", {})
        errors = validate_arguments(name, args)
        if errors:
            # WHY isError true, not a JSON-RPC error: the call was addressed
            # correctly and the model can fix its own arguments, so the
            # correction belongs in the model's context as a tool result,
            # not in the host's protocol layer where the model never sees it.
            return _rpc_result(req_id, _call_result(
                {"error": "invalid_arguments", "tool": name,
                 "detail": errors}, is_error=True))
        try:
            envelope = tools.dispatch(name, args)
        except KeyError as e:  # belt and braces: table checked above, but
            # dispatch stays the authority on what it owns.
            return _rpc_error(req_id, -32602, str(e))
        # WHY isError false unconditionally here: every dispatch return is a
        # verdict (PROVEN, a named refusal, a packet, counts). See docstring.
        return _rpc_result(req_id, _call_result(envelope, is_error=False))
    # WHY no ping: the stateless revision's liveness story is the transport
    # itself, and inventing methods a revision does not define is how
    # "compatible" servers quietly stop being compatible.
    return _rpc_error(req_id, -32601, f"method not found: {method}")


def serve_mcp(tools, stdin=None, stdout=None):
    """Newline-delimited JSON on stdio: one line in, at most one line out.

    WHY stdout is protocol-only and every diagnostic goes to stderr: a single
    stray print on stdout corrupts the stream for the host, and the failure
    looks like the host's bug. WHY each line is fenced in its own try: a gate
    server that dies on one malformed call takes the whole session's proof
    loop with it; a named -32603 for that call, traceback on stderr, and the
    loop still answering is strictly more useful.
    """
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue  # blank keep-alive lines are not messages
        try:
            message = json.loads(line)
        except ValueError as e:
            response = _rpc_error(None, -32700, f"parse error: {e}")
        else:
            try:
                response = handle_mcp_message(tools, message)
            except Exception as e:  # machinery, named; never a dead loop
                traceback.print_exc(file=sys.stderr)
                req_id = message.get("id") if isinstance(message, dict) else None
                response = (_rpc_error(req_id, -32603,
                                       f"internal error: {type(e).__name__}: {e}")
                            if isinstance(message, dict) and "id" in message
                            else None)
        if response is not None:
            stdout.write(json.dumps(response, separators=(",", ":"),
                                    ensure_ascii=False) + "\n")
            stdout.flush()  # WHY: a buffered verdict is a hung host


# ---------------------------------------------------------------------------
# OpenAI face (Responses API, flat function tools, strict)
# ---------------------------------------------------------------------------

def _strict_property(spec, required):
    """One property in OpenAI strict-mode shape.

    WHY the transformation is exactly this: strict mode requires every
    property to be listed in required and additionalProperties false, so an
    optional property is expressed as required-but-nullable (type [T, "null"])
    and the model sends null for "not supplied". Defaults are dropped because
    strict schemas do not carry them -- the core's own defaults still apply
    when the dispatcher strips the null. An optional enum would also need
    null inside the enum or the nullable type could never be exercised; no
    tool has one today, and handling it anyway keeps a future table edit from
    silently generating an invalid schema.
    """
    out = {k: copy.deepcopy(v) for k, v in spec.items() if k != "default"}
    if not required:
        t = out.get("type")
        if isinstance(t, str):
            out["type"] = [t, "null"]
        elif isinstance(t, list) and "null" not in t:
            out["type"] = [*t, "null"]
        if "enum" in out and None not in out["enum"]:
            out["enum"] = [*out["enum"], None]
    return out


def openai_tools():
    """Responses API flat function tools generated from the one table.

    WHY flat (type/name/description/parameters at top level): that is the
    Responses API shape; the older Chat Completions nesting under "function"
    is a different face and generating it here unasked would be a third
    surface to keep honest. WHY strict true: it is the OpenAI-side equivalent
    of additionalProperties false plus guaranteed shape -- the model cannot
    emit a path key the schema does not name, which is the same promise the
    MCP face enforces by validation.
    """
    tools = []
    for tool in BUGCHECK_TOOLS:
        # WHY the same _wire_tool as MCP: descriptions identical across
        # faces is a tested invariant, and one function is how it stays one.
        description, schema = _wire_tool(tool)
        required = set(schema.get("required", []))
        props = {k: _strict_property(v, k in required)
                 for k, v in schema["properties"].items()}
        tools.append({
            "type": "function",
            "name": tool["name"],
            "description": description,
            "parameters": {
                "type": "object",
                "properties": props,
                # WHY table order, all of them: strict mode demands every
                # property; keeping the table's order keeps diffs readable.
                "required": list(schema["properties"]),
                "additionalProperties": False,
            },
            "strict": True,
        })
    return tools


def openai_dispatch(tools, name, arguments):
    """Route one OpenAI function call to the same dispatch as every face.

    WHY this exists beside the schemas: schemas alone leave every host to
    re-implement null-stripping and validation, and re-implementations are
    where a smuggled key eventually gets through. WHY arguments may be a JSON
    string: that is what a Responses API function_call item actually carries,
    so accepting only dicts would push a json.loads (and its failure modes)
    into every caller. WHY nulls are stripped, top level only: null is
    strict mode's spelling of "not supplied" for the flat properties this
    table has; recursing would invent semantics for nested data no tool takes.

    Returns the adapter's verdict envelope, or {"status": "error", ...} for
    invalid arguments -- a value the host can hand straight back to the model
    as the function output, which is where corrections happen. Unknown tool
    names raise KeyError, the adapter's own contract, because a host routing
    a name BugCheck does not own has a wiring bug, not a model mistake.
    """
    if tool_by_name(name) is None:
        raise KeyError(f"unknown tool: {name}")
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments) if arguments.strip() else {}
        except ValueError as e:
            return {"status": "error", "error": "invalid_arguments",
                    "tool": name, "detail": [f"arguments are not JSON: {e}"]}
    if isinstance(arguments, dict):
        arguments = {k: v for k, v in arguments.items() if v is not None}
    errors = validate_arguments(name, arguments)
    if errors:
        return {"status": "error", "error": "invalid_arguments",
                "tool": name, "detail": errors}
    return tools.dispatch(name, arguments)


# ---------------------------------------------------------------------------
# Measured overhead
# ---------------------------------------------------------------------------

def _bytes(obj):
    """UTF-8 byte length of obj's compact JSON -- the meter's unit.

    WHY compact separators and UTF-8, everywhere: a byte count taken
    any other way (pretty JSON, character count) would disagree with
    the bytes a host actually receives, and the accounting is the claim.
    """
    return len(json.dumps(obj, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8"))


def schema_overhead():
    """Measured schema bytes, with the accounting stated beside the numbers.

    WHY this is a function and not a number in a README: descriptions change
    in the table, and a copied byte count goes stale silently. WHY the note
    travels with the numbers: BugCheck's per-bug Meter B counts bytes handed
    to LLMs during the proof loop (packets, refusals, counts); schema bytes
    are session/request overhead OUTSIDE that meter, and quoting either
    without saying so would flatter the other. MCP tools/list is normally
    fetched once per session (and carries a cache TTL); OpenAI schemas ride
    in every Responses request unless the host's caching covers them, so the
    two numbers are not the same kind of cost.
    """
    listing = _tools_list_result()
    discover = _discover_result()
    return {
        "tools": len(BUGCHECK_TOOLS),
        "mcp_protocol_version": MCP_PROTOCOL_VERSION,
        "mcp_tools_list_result_bytes": _bytes(listing),
        "mcp_tools_list_wire_bytes": _bytes(_rpc_result(1, listing)) + 1,
        "mcp_discover_result_bytes": _bytes(discover),
        # WHY a named cold-start field: "schema bytes" quoted without the
        # discover that precedes them understates a real session's first
        # exchange. Both responses, envelopes and newlines included; the
        # client's own requests are the host's bytes, not counted here.
        "mcp_cold_start_wire_bytes": (_bytes(_rpc_result(1, discover)) + 1
                                      + _bytes(_rpc_result(2, listing)) + 1),
        "openai_tools_bytes": _bytes(openai_tools()),
        "per_tool_mcp_bytes": {t["name"]: _bytes(t) for t in mcp_tools()},
        "per_tool_openai_bytes": {t["name"]: _bytes(t) for t in openai_tools()},
        "encoding": "compact JSON (separators , and :), UTF-8; wire bytes "
                    "include the JSON-RPC envelope (id 1) and the newline",
        "accounting": "schema/discovery overhead is NOT in per-bug Meter B "
                      "(which counts proof-loop bytes: packets, refusals, "
                      "counts). MCP tools/list: once per session, cacheable "
                      f"(ttlMs {TTL_MS}). OpenAI schemas: sent per Responses "
                      "request unless host caching covers them.",
        # WHY stated in the payload, not just a README: whoever builds a
        # full-trajectory benchmark will read this dict, and the two easy
        # errors are forgetting schemas entirely and converting bytes to
        # tokens by a rule of thumb. Provider usage already includes the
        # schemas actually sent; these bytes are for attribution, and the
        # core's stats stay proof-loop-only on purpose (faces do not edit
        # core meters to make a headline).
        "full_trajectory_accounting":
            "session overhead = mcp_cold_start_wire_bytes once per MCP "
            "session (less if the host caches tools/list), or "
            "openai_tools_bytes per Responses request (cached input priced "
            "separately by the provider). Provider-reported tokens are "
            "authoritative and already include schemas sent; never convert "
            "these bytes to tokens by formula, and never add them to "
            "Meter B as if both were tokens.",
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    """CLI entry for the faces: serve MCP, or print a face's schemas.

    WHY printing schemas is a command at all: the measured-overhead
    numbers in the docs are produced by running this, not by copying a
    count out of the source.
    """
    parser = argparse.ArgumentParser(
        description="BugCheck MCP (2026-07-28, stdio) and OpenAI faces, "
                    "generated from the Operator adapter's one tool table.")
    sub = parser.add_subparsers(dest="command", required=True)
    mcp = sub.add_parser("mcp", help="serve MCP over stdio (stdout is protocol only)")
    mcp.add_argument("--config", default=None,
                     help="human JSON config (same shape as the Operator "
                          "adapter's); default: $BUGCHECK_OPERATOR_CONFIG, "
                          "else zero repos, tools refuse by name")
    sub.add_parser("openai", help="print OpenAI Responses API tool schemas as JSON")
    sub.add_parser("tools", help="print the MCP tools/list result as JSON")
    sub.add_parser("overhead", help="print measured schema overhead bytes as JSON")
    args = parser.parse_args(argv)

    if args.command == "mcp":
        try:
            tools = adapter.BugCheckTools.from_config(args.config)
        except Exception as e:
            # WHY stderr and a nonzero exit, before any protocol byte: a bad
            # human config is a startup error for the human, and printing it
            # on stdout would hand the host a corrupt first line instead.
            print(f"bugcheck_faces: config error: {e}", file=sys.stderr)
            return 2
        print(f"bugcheck_faces: MCP {MCP_PROTOCOL_VERSION} stdio, "
              f"{len(BUGCHECK_TOOLS)} tools, repos {sorted(tools.repos)}",
              file=sys.stderr)
        serve_mcp(tools)
        return 0
    payload = {"openai": openai_tools, "tools": _tools_list_result,
               "overhead": schema_overhead}[args.command]()
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
