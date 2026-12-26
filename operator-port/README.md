# Bugprova for The Operator (integration package, Dec 20, 2026)

Bugprova's eight LLM tools on The Operator's MCP surface, as an **adapter**
over the single core (`../bugprova.py`, SHA-256 reported in every result) --
never a fork.

## Why a package, not wired in place tonight

The official tree (`~/workspace/the-operator/repo`) is dirty and in flux:
dozens of modified files including `operator/panel.py` itself (touched
hours before this port), and `~/workspace/operator-next/` was being specced
the same hour. Editing panel.py, manifests, or HASHES.txt under in-flight
jobs is how ports stomp people. So: clean package, exact wiring in
`WIRING.md`, and the proof imports the **real** panel module and registers
in memory only. Nothing in the official tree was written.

## Interface (matched to panel.py, not assumed)

- `BUGPROVA_TOOLS`: same `{name, description, inputSchema}` shape as
  `TOOLS`; names `bugprova_scan|index|next_bug|packet|record_test|close|
  dispute|stats`.
- `dispatch(name, args)`: KeyError for names not owned (serve() maps that,
  only that, to -32602). Results `{"status":"ok","engine":"bugprova",
  "tool":...,"core_sha256":...,"result":...}` -- a named refusal or a
  PROVEN close is a verdict, never a wire error.
- `register(panel_module, tools)`: explicit, idempotent, collision-refusing,
  appends after existing tools, wraps `_dispatch` so Operator names and
  unknown names keep Operator semantics.

## Safety the CLI did not need and an LLM tool does

- Callers name a **human-configured repo**, never a path or test command.
  An LLM-supplied test command is arbitrary execution; an LLM-supplied path
  is any tree on the machine. Unconfigured = named refusal.
- `record_test` takes test **text** (capped), not a path to read.
- Scan/index output trimmed and capped; packets scrubbed and byte-budgeted
  by the core before any seat sees them; budget/timeout have hard ceilings.
- Test execution: human-configured argv only, no shell, isolated copy,
  timeout -- the core's rules, unchanged. Store lock held (serve() threads).
- Human-only override/reset/approve-path: in no schema, KeyError in
  dispatch. Absent, not disabled.
- No defaults changed: seats, order, thinking, judge, config untouched;
  repos default to none. Test pins DEFAULT_SEATS/SEATS identical.

Who calls it: the driving agent through The Operator's MCP server (Muse, a
local-LLM host, any MCP client). Browser seats receive the scrubbed packet
from the driver -- one packet, not a repo, whichever seat is asked. There
is deliberately no code-edit tool: fixing stays the agent's own route, and
`bugprova_close` is where the claim gets checked.

## Proof (offline, no sign-ins, no panel consult)

`test_bugprova_operator_offline.py` -- 5/5: full loop (scan filed 1, packet
517 bytes with planted secret redacted, vacuous-test cheat refused
`not_red`, real fix PROVEN, stats 1,043 measured bytes per proven fix in
the tiny demo, no saving claim), human paths KeyError, path/command
smuggling refused/ignored, bad config fails at startup, and registration
into the real `the_operator.panel` in memory (+8 tools, order/defaults
untouched, scan through Operator `_dispatch`, unknown still KeyError).
Bugprova suite 15/15. Operator `test_offline.py` 309/309, untouched.

Limits: core limits stand (Python patterns, LLM-written tests, pattern
scrubbing). Live seat round-trip (packet -> seat -> fix -> gates) not run:
that needs sign-ins/panel and Samuel's go. Fleet sync, manifests, and
in-place wiring wait for the Operator tree to settle.

## Script suites (Dec 20, 2026, same day)

Inherited from the core with **no tool-surface break**: same eight tools, same
schemas (scan description now says "test command or script suites"). Human
config gains `script_suites` (validated at startup by the core's own
normalizer; test_command XOR script_suites), `excludes`, `default_excludes`,
and `runner: "script"`. No schema mentions any of them, and the offline test
proves a caller smuggling `script_suites`/`test_command` beside a valid name
still gets only the configured suite -- including a FAIL-but-exit-0 suite
refusing a regression through the adapter, then PROVEN. Port tests 6/6.

## Binary assets (Dec 20, 2026, same day)

Inherited from the core with **no tool-surface break**: same eight tools and
schemas. Human config gains `binary_file_cap_bytes` /
`binary_total_cap_bytes`, validated at startup by the core normalizer under
its hard ceilings; no schema mentions them, so a caller can neither raise a
cap to pull a huge binary into evidence nor lower one to exclude an engine.
Scan output gives the LLM counts only (asset/excluded paths are maintainer
output); packets name snapshot binaries by path/short-hash/size under the
budget, never bytes. The offline test proves smuggled caps are ignored, a
binary-dependent suite baselines through the adapter, and a rigged-engine
swap is `tests_tampered`. Port tests 7/7.

## Snapshot cap (0823-0001, Dec 20, 2026)

Same eight tools and schemas again. Human config gains
`snapshot_cap_bytes`, validated at startup by the core normalizer (default
128 MiB in core, 512 MiB hard ceiling), applied from config on any tool so
an assignment refresh obeys it too; no schema mentions it and a smuggled
caller argument changes nothing (eval- and unit-pinned). A scan whose
protected/test/product/runtime tree does not fit returns the named verdict
`snapshot_truncated_product` with counts and bytes only — only a human can
raise the cap, and the seat is told so.
