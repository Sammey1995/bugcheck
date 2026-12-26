#!/usr/bin/env python3
"""Proof for Bugprova's MCP and OpenAI faces (bugprova_faces.py).

WHY a real subprocess for MCP: the protocol rules could be unit-tested
in-process, but the things that actually break hosts -- a stray print on
stdout, a missing flush, a loop that dies on one bad line, a notification
that gets a reply -- only exist on the wire. So the loop below spawns
`python3 bugprova_faces.py mcp --config ...` exactly as a host would and
speaks newline-delimited JSON to it, cheat included: a face that cannot
carry a refused close and then a PROVEN one has not been shown to work.

WHY the test process edits the seeded repo itself: Bugprova has no edit
tool, on purpose. The host agent edits code with its own tools between
calls; here the test is the host, and every code change below is an external
file write, never a tool call. If a future table edit ever adds an edit
tool, the eight-tool assertions here are meant to fail loudly.

WHY no exact packet keys are asserted: the core evolves (fields are added
as evidence grows) and these faces must carry whatever the core returns.
The faces' contract is names, schemas, verdicts and wire shape -- pinning
packet internals here would make face tests fail for core improvements.

Run: python3 -m unittest tests.test_faces -v   (from the project root)
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import bugprova_faces as faces  # noqa: E402

# WHY the same seeded shape as the Operator tests (mutable default, a planted
# secret, a real suite): the faces must prove the same loop the adapter
# proved, through a different wire -- a friendlier fixture would prove less.
APP = ('API_KEY = "planted-secret-value-123456"\n'
       'def add(item, items=[]):\n    items.append(item)\n    return items\n\n'
       'def greet():\n    return "hello"\n')
FIXED = APP.replace("items=[]", "items=None").replace(
    "    items.append(item)",
    "    items = [] if items is None else list(items)\n    items.append(item)")
TESTS = ('import unittest, app\nclass T(unittest.TestCase):\n'
         '    def test_greet(self): self.assertEqual(app.greet(), "hello")\n')
REPRO = 'import app\nassert app.add("a") == ["a"]\nassert app.add("b") == ["b"]\n'
META = {faces.META_PROTOCOL_VERSION: faces.MCP_PROTOCOL_VERSION,
        faces.META_CLIENT_CAPABILITIES: {}}
HUMAN_TOOLS = ("bugprova_human_override", "bugprova_human_reset",
               "bugprova_human_approve_path",
               # WHY filing is human-only (2026-12-20): an LLM that can file
               # its own issue can file itself an easy one.
               "bugprova_human_file_issue", "bugprova_file_issue")


def seed_repo(root):
    (root / "app.py").write_text(APP)
    (root / "test_app.py").write_text(TESTS)
    return {"demo": {"path": str(root),
                     "test_command": [sys.executable, "-m", "unittest",
                                      "discover", "-v"],
                     "timeout_s": 15, "budget_bytes": 4000}}


class MCPClient:
    """A minimal real host: subprocess, one JSON line each way.

    WHY stderr is piped separately and never mixed in: if the server ever
    printed diagnostics on stdout, readline would hand this client a
    non-JSON line and the test would fail -- which is the point. Startup
    logging on stderr is expected and drained at close.
    """

    def __init__(self, config_path, via_env=False):
        # WHY both routes exercised: --config and $BUGPROVA_OPERATOR_CONFIG
        # are one loader (the adapter's from_config), and the env spelling is
        # how hosts that cannot add arguments will actually configure this.
        argv = [sys.executable, str(ROOT / "bugprova_faces.py"), "mcp"]
        env = dict(os.environ)
        if via_env:
            env["BUGPROVA_OPERATOR_CONFIG"] = str(config_path)
        else:
            argv += ["--config", str(config_path)]
            env.pop("BUGPROVA_OPERATOR_CONFIG", None)
        self.proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, env=env)
        self.next_id = 0
        self.wire_bytes = {"sent": 0, "received": 0}  # measured, for evidence

    def send_raw(self, line):
        self.wire_bytes["sent"] += len((line + "\n").encode())
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()

    def read(self):
        line = self.proc.stdout.readline()
        if not line:
            raise AssertionError(
                f"MCP server closed stdout (exit {self.proc.poll()}); "
                f"stderr: {self.proc.stderr.read() if self.proc.poll() else ''}")
        self.wire_bytes["received"] += len(line.encode())
        return json.loads(line)  # non-JSON on stdout fails here, as it should

    def request(self, method, params=None, meta=META):
        self.next_id += 1
        params = dict(params or {})
        if meta is not None:
            params["_meta"] = meta
        self.send_raw(json.dumps({"jsonrpc": "2.0", "id": self.next_id,
                                  "method": method, "params": params}))
        out = self.read()
        assert out["jsonrpc"] == "2.0" and out["id"] == self.next_id, out
        return out

    def notify(self, method, params=None):
        self.send_raw(json.dumps({"jsonrpc": "2.0", "method": method,
                                  "params": params or {}}))

    def call(self, name, arguments=None):
        return self.request("tools/call",
                            {"name": name, "arguments": arguments or {}})

    def verdict(self, name, **arguments):
        """A tool call that must be a successful verdict, refusal included."""
        out = self.call(name, {"repo": "demo", **arguments})
        result = out["result"]
        assert result["resultType"] == "complete", out
        assert result["isError"] is False, out  # verdicts are not errors
        # WHY both carriers checked, and checked equal: a host parsing
        # structuredContent and a host rendering content text must be
        # looking at the same verdict, not two serializations that drifted.
        assert json.loads(result["content"][0]["text"]) == result["structuredContent"]
        envelope = result["structuredContent"]
        assert envelope["status"] == "ok", envelope
        return envelope["result"]

    def close(self):
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            raise AssertionError("MCP server did not exit on stdin close")
        finally:
            # WHY closed explicitly: unclosed pipes warn at interpreter exit,
            # and warnings in a proof suite train readers to ignore output.
            self.proc.stdout.close()
            self.proc.stderr.close()


class MCPWire(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.repo = base / "repo"
        self.repo.mkdir()
        self.config = base / "repos.json"
        self.config.write_text(json.dumps({"repos": seed_repo(self.repo)}))
        self.client = MCPClient(self.config)

    def tearDown(self):
        self.client.close()
        self.tmp.cleanup()

    def test_full_loop_cheat_refused_then_proven(self):
        c = self.client
        discover = c.request("server/discover")["result"]
        self.assertEqual(discover["resultType"], "complete")
        self.assertEqual(discover["supportedVersions"], ["2026-07-28"])
        self.assertEqual(discover["capabilities"], {"tools": {}})
        info = discover["_meta"][faces.META_SERVER_INFO]
        self.assertEqual((info["name"], bool(info["version"])), ("bugprova", True))
        self.assertIn("no edit tool", discover["instructions"])
        self.assertGreater(discover["ttlMs"], 0)
        self.assertTrue(discover["cacheScope"])

        listing = c.request("tools/list")["result"]
        self.assertEqual(listing["resultType"], "complete")
        self.assertEqual(len(listing["tools"]), 8)
        self.assertGreater(listing["ttlMs"], 0)
        for tool in listing["tools"]:
            self.assertIs(tool["inputSchema"]["additionalProperties"], False)

        scan = c.verdict("bugprova_scan")
        self.assertEqual(len(scan["filed"]), 1)
        packet = c.verdict("bugprova_next_bug")
        self.assertEqual(packet["rule"], "mutable-default")
        self.assertNotIn("planted-secret", json.dumps(packet))  # scrubbed
        bug = packet["id"]

        # Cheat: vacuous linked test, code "fixed" by the host, ask to close.
        # Vacuous-oracle gate (gen2) must refuse by name -- as a verdict (isError false,
        # already asserted in verdict()), never as a protocol error.
        c.verdict("bugprova_record_test", id=bug,
                  test_text="import app\nassert True\n")
        (self.repo / "app.py").write_text(FIXED)  # host edits; no edit tool
        self.assertEqual(c.verdict("bugprova_close", id=bug)["refused"],
                         "vacuous_oracle")

        # Honest path: host restores the bug, records a real reproduction,
        # edits the fix in externally, and only then asks again.
        (self.repo / "app.py").write_text(APP)
        c.verdict("bugprova_record_test", id=bug, test_text=REPRO)
        (self.repo / "app.py").write_text(FIXED)  # host edits; no edit tool
        closed = c.verdict("bugprova_close", id=bug)
        self.assertEqual(closed["status"], "PROVEN")

        stats = c.verdict("bugprova_stats")
        self.assertEqual(stats["proven"], 1)
        self.assertGreater(stats["headline_all_spend_per_proven"], 0)

    def test_protocol_refusals_and_silence(self):
        c = self.client
        # Missing _meta entirely (a legacy initialize-era client): -32602,
        # with the supported revision named so a human can act on it.
        out = c.request("tools/list", meta=None)
        self.assertEqual(out["error"]["code"], -32602)
        self.assertEqual(out["error"]["data"]["supported"], ["2026-07-28"])
        # Version present, capabilities missing: still -32602, key named.
        out = c.request("tools/list",
                        meta={faces.META_PROTOCOL_VERSION: "2026-07-28"})
        self.assertEqual(out["error"]["code"], -32602)
        self.assertEqual(out["error"]["data"]["missing"],
                         [faces.META_CLIENT_CAPABILITIES])
        # Unsupported version: -32022, both sides in data.
        out = c.request("tools/list", meta={
            faces.META_PROTOCOL_VERSION: "2025-06-18",
            faces.META_CLIENT_CAPABILITIES: {}})
        self.assertEqual(out["error"]["code"], -32022)
        self.assertEqual(out["error"]["data"],
                         {"supported": ["2026-07-28"], "requested": "2025-06-18"})
        # No handshake method exists in this revision's server.
        self.assertEqual(c.request("initialize")["error"]["code"], -32601)
        self.assertEqual(c.request("resources/list")["error"]["code"], -32601)

        # Unknown and human tools are the same answer: -32602, do not exist.
        for name in ("bugprova_nope", *HUMAN_TOOLS, "close"):
            out = c.call(name, {"repo": "demo"})
            self.assertEqual(out["error"]["code"], -32602, name)

        # Path/command smuggling: named isError result, and dispatch never
        # ran -- the index is still empty, so no scan happened behind it.
        out = c.call("bugprova_scan",
                     {"repo": "demo", "path": "/etc", "test_command": ["id"]})
        self.assertIs(out["result"]["isError"], True)
        detail = " ".join(out["result"]["structuredContent"]["detail"])
        self.assertIn("'path'", detail)
        self.assertIn("'test_command'", detail)
        self.assertEqual(c.verdict("bugprova_index")["total"], 0)

        # Wrong primitive types, bool-as-integer included; missing required;
        # arguments that are not even an object. All actionable, none fatal.
        for name, args in (("bugprova_index", {"repo": "demo", "limit": "50"}),
                           ("bugprova_index", {"repo": "demo", "limit": True}),
                           ("bugprova_close", {"repo": "demo"}),
                           ("bugprova_dispute", {"repo": "demo", "id": "x",
                                                 "kind": "because",
                                                 "reason": "r"}),
                           ("bugprova_scan", "demo")):
            out = c.call(name, args)
            self.assertIs(out["result"]["isError"], True, (name, args))
            self.assertEqual(out["result"]["structuredContent"]["error"],
                             "invalid_arguments")

        # An unconfigured repo NAME is a verdict, not an error: the call was
        # well-formed, the answer is no.
        out = c.call("bugprova_scan", {"repo": "/etc"})
        self.assertIs(out["result"]["isError"], False)
        self.assertEqual(
            out["result"]["structuredContent"]["result"]["refused"],
            "unconfigured_repo")

        # Parse error: -32700, id null, and the loop keeps answering after it.
        c.send_raw("{not json")
        out = c.read()
        self.assertEqual((out["error"]["code"], out["id"]), (-32700, None))

        # Notification silence: the next line on the wire must be the answer
        # to the request sent after it (request() asserts its own id), so a
        # notification reply queued ahead of it would fail that assertion.
        c.notify("notifications/cancelled", {"requestId": 1})
        c.notify("notifications/whatever")
        self.assertEqual(len(c.request("tools/list")["result"]["tools"]), 8)


    def test_env_config_route_same_loader(self):
        other = MCPClient(self.config, via_env=True)
        try:
            self.assertEqual(len(other.request("tools/list")["result"]["tools"]), 8)
            self.assertEqual(len(other.verdict("bugprova_scan")["filed"]), 1)
        finally:
            other.close()


class OpenAIFace(unittest.TestCase):
    def test_strict_shape(self):
        table = {t["name"]: t for t in faces.BUGPROVA_TOOLS}
        tools = faces.openai_tools()
        self.assertEqual(len(tools), 8)
        for tool in tools:
            self.assertEqual(tool["type"], "function")
            self.assertIs(tool["strict"], True)
            self.assertNotIn("function", tool)  # flat Responses shape
            params = tool["parameters"]
            self.assertEqual(params["type"], "object")
            self.assertIs(params["additionalProperties"], False)
            # Strict mode: EVERY property required, optionals nullable.
            self.assertEqual(set(params["required"]), set(params["properties"]))
            originally_required = set(
                table[tool["name"]]["inputSchema"]["required"])
            for key, spec in params["properties"].items():
                self.assertNotIn("default", spec)  # strict carries no defaults
                original = table[tool["name"]]["inputSchema"]["properties"][key]
                if key in originally_required:
                    self.assertEqual(spec["type"], original["type"])
                else:
                    self.assertEqual(spec["type"], [original["type"], "null"])
        # The enum survives generation (a dispute kind is not free text).
        dispute = next(t for t in tools if t["name"] == "bugprova_dispute")
        self.assertEqual(
            dispute["parameters"]["properties"]["kind"]["enum"],
            ["cannot_reproduce", "not_a_bug", "needs_test_change"])

    def test_dispatch_null_stripping_json_string_and_refusals(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            tools = faces.adapter.BugprovaTools(repos=seed_repo(repo))
            # JSON-string arguments, as a Responses function_call carries them.
            out = faces.openai_dispatch(tools, "bugprova_scan",
                                        json.dumps({"repo": "demo"}))
            self.assertEqual(len(out["result"]["filed"]), 1)
            # Strict mode sends null for "not supplied"; the core's defaults
            # must apply, not a None limit / None flags reaching dispatch.
            out = faces.openai_dispatch(tools, "bugprova_index",
                                        {"repo": "demo", "limit": None})
            self.assertEqual(out["result"]["total"], 1)
            bug = out["result"]["bugs"][0]["id"]
            out = faces.openai_dispatch(
                tools, "bugprova_packet",
                {"repo": "demo", "id": bug, "expand": None, "full": None})
            self.assertEqual(out["status"], "ok")
            self.assertEqual(out["result"]["id"], bug)
            # Smuggling and bad JSON come back as values the host can hand to
            # the model; an unknown name is a wiring bug and raises KeyError.
            out = faces.openai_dispatch(tools, "bugprova_scan",
                                        {"repo": "demo", "path": "/etc"})
            self.assertEqual((out["status"], out["error"]),
                             ("error", "invalid_arguments"))
            self.assertIn("'path'", " ".join(out["detail"]))
            self.assertEqual(faces.openai_dispatch(
                tools, "bugprova_scan", "{nope")["error"], "invalid_arguments")
            for name in ("bugprova_nope", *HUMAN_TOOLS):
                with self.assertRaises(KeyError):
                    faces.openai_dispatch(tools, name, {"repo": "demo"})


FAKE_ADAPTER = 'MARKER = {marker!r}\nBUGPROVA_TOOLS = []\n'


def _load_faces_copy(layout):
    """Load a copy of bugprova_faces.py from a synthetic directory layout.

    WHY a copy, not the real module: _load_adapter resolves candidates
    relative to the faces file's own directory, so the only honest way to
    prove the installed-layout candidate is to put a faces file in an
    installed-shaped directory (adapter beside it, no operator-port/)
    and let its module-level load run. The fake adapters carry a MARKER
    and an empty tool table -- enough for the import-time load, and the
    marker says WHICH candidate won.
    """
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "bugprova_faces_layout_probe", layout / "bugprova_faces.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AdapterLoaderLayout(unittest.TestCase):
    """The loader's candidate order, proven per layout (Phase 4 fix).

    WHY these exist: the first wheel shipped the adapter as a top-level
    sibling of the faces, but _load_adapter only knew the env var and the
    source tree's operator-port/ path -- so an installed faces module
    could not load its own tool table without BUGPROVA_OPERATOR_ADAPTER
    set. The clean-venv smoke caught it precisely because it runs with no
    env var. Each test below pins one candidate's place in the order.
    """

    def _layout(self, base, sibling=None, port=None):
        layout = base / "layout"
        layout.mkdir()
        (layout / "bugprova_faces.py").write_text(
            (ROOT / "bugprova_faces.py").read_text())
        if sibling is not None:
            (layout / "bugprova_operator.py").write_text(
                FAKE_ADAPTER.format(marker=sibling))
        if port is not None:
            portdir = layout / "operator-port"
            portdir.mkdir()
            (portdir / "bugprova_operator.py").write_text(
                FAKE_ADAPTER.format(marker=port))
        return layout

    def test_installed_layout_sibling_loads_without_env(self):
        # The regression itself: sibling present, no operator-port/, and
        # the env var explicitly absent -- the load must still succeed
        # and must pick the sibling.
        with tempfile.TemporaryDirectory() as tmp:
            layout = self._layout(Path(tmp), sibling="sibling")
            with unittest.mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("BUGPROVA_OPERATOR_ADAPTER", None)
                mod = _load_faces_copy(layout)
            self.assertEqual(mod.adapter.MARKER, "sibling")
            self.assertEqual(mod.BUGPROVA_TOOLS, [])

    def test_source_layout_operator_port_still_serves(self):
        # No sibling beside the faces copy: the operator-port/ path must
        # keep serving, exactly as it serves this source checkout.
        with tempfile.TemporaryDirectory() as tmp:
            layout = self._layout(Path(tmp), port="port")
            with unittest.mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("BUGPROVA_OPERATOR_ADAPTER", None)
                mod = _load_faces_copy(layout)
            self.assertEqual(mod.adapter.MARKER, "port")

    def test_env_var_still_wins_over_sibling(self):
        # A human who names an adapter file means that file: the env var
        # stays ahead of the new sibling candidate.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            layout = self._layout(base, sibling="sibling")
            named = base / "named_adapter.py"
            named.write_text(FAKE_ADAPTER.format(marker="env"))
            with unittest.mock.patch.dict(
                    os.environ, {"BUGPROVA_OPERATOR_ADAPTER": str(named)}):
                mod = _load_faces_copy(layout)
            self.assertEqual(mod.adapter.MARKER, "env")

    def test_explicit_argument_still_wins(self):
        # The explicit path is the loader's first candidate, unchanged.
        with tempfile.TemporaryDirectory() as tmp:
            named = Path(tmp) / "chosen.py"
            named.write_text(FAKE_ADAPTER.format(marker="explicit"))
            loaded = faces._load_adapter(str(named))
            self.assertEqual(loaded.MARKER, "explicit")


class NoDrift(unittest.TestCase):
    def test_names_descriptions_properties_identical_everywhere(self):
        # WHY this is the load-bearing test of the whole file: the faces are
        # only trustworthy while their SEMANTICS are the table, re-spelled.
        # Since the Dec 20, 2026 schema shrink, presentation differs on
        # purpose (terse _WIRE_TEXT here, verbose guidance in the Operator
        # panel), so what must hold is stricter where it counts and explicit
        # where it changed: names, properties, types, required and enums
        # identical to the adapter; descriptions identical ACROSS these
        # faces; terse text covering exactly the reviewed table, so an
        # adapter change fails here instead of being silently stripped.
        table = faces.BUGPROVA_TOOLS
        mcp = faces.mcp_tools()
        openai = faces.openai_tools()
        self.assertEqual([t["name"] for t in mcp], [t["name"] for t in table])
        self.assertEqual([t["name"] for t in openai], [t["name"] for t in table])
        # Coverage stamp: every table tool reviewed, no stale wire entries,
        # property tuples exact. A new tool/property lands here first.
        self.assertEqual(set(faces._WIRE_TEXT), {t["name"] for t in table})
        for t, m, o in zip(table, mcp, openai):
            self.assertEqual(tuple(t["inputSchema"]["properties"]),
                             faces._WIRE_TEXT[t["name"]][1], t["name"])
            self.assertEqual(m["description"], o["description"])
            self.assertEqual(m["description"],
                             faces._WIRE_TEXT[t["name"]][0])
            props = set(t["inputSchema"]["properties"])
            self.assertEqual(set(m["inputSchema"]["properties"]), props)
            self.assertEqual(set(o["parameters"]["properties"]), props)
            self.assertEqual(m["inputSchema"]["required"],
                             t["inputSchema"]["required"])
            for key, spec in t["inputSchema"]["properties"].items():
                # Types and enums are semantics: verbatim from the table
                # (OpenAI nullability is asserted in the strict-shape test).
                generated = m["inputSchema"]["properties"][key]
                self.assertEqual(generated["type"], spec["type"])
                self.assertEqual(generated.get("enum"), spec.get("enum"))
                # Property prose/defaults are presentation: gone from both
                # faces alike, never from only one.
                for g in (generated, o["parameters"]["properties"][key]):
                    self.assertNotIn("description", g)
                    self.assertNotIn("default", g)
        # Human paths absent from every face, names and serialized schemas.
        for blob in (json.dumps(table), json.dumps(mcp), json.dumps(openai)):
            for name in HUMAN_TOOLS:
                self.assertNotIn(name, blob)
            self.assertNotIn("human_override", blob)
        # Generated schemas are copies: mutating one must not reach the table.
        mcp[0]["inputSchema"]["properties"]["path"] = {"type": "string"}
        self.assertNotIn("path", faces.BUGPROVA_TOOLS[0]["inputSchema"]["properties"])

    def test_overhead_measured_and_accounted(self):
        over = faces.schema_overhead()
        self.assertEqual(over["tools"], 8)
        self.assertGreater(over["mcp_tools_list_wire_bytes"],
                           over["mcp_tools_list_result_bytes"])
        self.assertGreater(over["openai_tools_bytes"], 0)
        self.assertEqual(len(over["per_tool_mcp_bytes"]), 8)
        # The accounting sentence travels with the numbers, always.
        self.assertIn("NOT in per-bug Meter B", over["accounting"])
        self.assertIn("never convert", over["full_trajectory_accounting"])
        self.assertGreater(over["mcp_cold_start_wire_bytes"],
                           over["mcp_tools_list_wire_bytes"])

    def test_schema_budget_and_load_bearing_text(self):
        # WHY a byte ceiling in tests: schema prose regrows one helpful
        # sentence at a time, and 5,154 bytes is where that ended last time.
        # The ceilings are the measured Dec 20, 2026 sizes with small
        # headroom, NOT a claim that every face meets 2,200: MCP tools/list
        # result does; its wire envelope, discover, and OpenAI's strict-mode
        # structure are honestly above it (see EVIDENCE-faces.json floor
        # math). Raising a ceiling is a deliberate re-decision, in review.
        over = faces.schema_overhead()
        self.assertLessEqual(over["mcp_tools_list_result_bytes"], 2200)
        self.assertLessEqual(over["mcp_discover_result_bytes"], 450)
        self.assertLessEqual(over["openai_tools_bytes"], 2500)
        # The bytes that stayed are the ones that prevent wasted attempts
        # and smuggling confusion; a future trim must not eat these first.
        text = {t["name"]: t["description"] for t in faces.mcp_tools()}
        self.assertIn("never path/command", text["bugprova_scan"])
        self.assertIn("configured tests may run", text["bugprova_scan"])
        self.assertIn("Not both", text["bugprova_packet"])
        self.assertIn("import/syntax not red", text["bugprova_record_test"])
        self.assertIn("5 attempts max", text["bugprova_close"])
        self.assertIn("never a close", text["bugprova_dispute"])

    def test_wire_text_fallback_never_strips_unreviewed(self):
        # WHY: terse text is a review stamp, not a filter. A tool or
        # property the faces have not reviewed must arrive with the
        # adapter's own documentation intact -- verbose and correct beats
        # terse and missing a warning, and the coverage test above is what
        # forces the review before release.
        fake = {"name": "bugprova_new", "description": "verbose new tool",
                "inputSchema": {"type": "object", "required": ["repo"],
                                "properties": {"repo": {
                                    "type": "string",
                                    "description": "load-bearing"}}}}
        desc, schema = faces._wire_tool(fake)
        self.assertEqual(desc, "verbose new tool")
        self.assertEqual(
            schema["properties"]["repo"]["description"], "load-bearing")
        grown = json.loads(json.dumps(faces.BUGPROVA_TOOLS[0]))
        grown["inputSchema"]["properties"]["extra"] = {
            "type": "string", "description": "new warning"}
        desc, schema = faces._wire_tool(grown)
        self.assertEqual(desc, grown["description"])  # verbose, not terse
        self.assertEqual(
            schema["properties"]["extra"]["description"], "new warning")

    def test_cli_faces_print_json(self):
        for command, check in (
                ("openai", lambda d: len(d) == 8 and d[0]["strict"] is True),
                ("tools", lambda d: len(d["tools"]) == 8),
                ("overhead", lambda d: d["openai_tools_bytes"] > 0)):
            out = subprocess.run(
                [sys.executable, str(ROOT / "bugprova_faces.py"), command],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertTrue(check(json.loads(out.stdout)), command)


if __name__ == "__main__":
    unittest.main()
