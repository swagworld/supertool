# Would an MCP server work for any AI?

Short answer: **one MCP server works across every host that speaks MCP** -
that is what the protocol is for - but "any AI" is three different questions
and only one of them is about the protocol. This file answers all three
against the current spec and against what was measured building the server
in `mcp_server/`.

---

## 1. The protocol question: settled

Facts taken from the live specification (`modelcontextprotocol.io`, current
revision **2026-07-28**; the previous revisions 2025-11-25, 2025-06-18,
2025-03-26 and 2024-11-05 are still in the docs):

* MCP is JSON-RPC 2.0 over two transports: **stdio** (local) and
  **streamable HTTP** (remote).
* The version is negotiated **per request** in `_meta`
  (`io.modelcontextprotocol/protocolVersion`), and a server may support
  several versions at once. A client may call `server/discover` first to
  get the supported versions, capabilities and identity in one round trip.
* Backward compatibility with the handshake-based revisions (2025-11-25 and
  earlier) is specified, so an old client and a new server still talk.
* The hosts named in the docs include Claude.ai, Claude Desktop, ChatGPT
  and IDEs; the SDKs exist for TypeScript, Python, C#, Go, Rust, Ruby,
  Java, Swift, PHP and Kotlin (Tier 1 for the first six).
* There is a **registry** (preview) with a `server.json` format, backed by
  Anthropic, GitHub, PulseMCP and Microsoft.

So: write the server once, it works in every MCP-speaking host. The port
is real.

## 2. The design question: this is where it actually breaks

A host puts every tool name, description and schema into the model's
context. Thirty-two analyzers means thirty-two tool definitions, and the
model spends its attention on the menu instead of the sample. The
portability of the protocol does not help you there.

The rules that keep one server good on every host:

| rule | why it matters across hosts |
|---|---|
| **8–10 tools, not 50** | the tool list is context. `analyze(kind=...)` collapses six analyzers into one entry. |
| **Return a dict** | the payload lands in `structuredContent` for hosts that understand it, and as JSON text for hosts that do not. Both are served. |
| **Return `summary` + payload** | the one-line summary survives a host that truncates, the payload survives a host that does not. |
| **Bound every call** | `string_decrypt` takes 25 s, `report_gen` 46 s. Hosts have their own timeouts; a tool that overruns looks like a broken server. |
| **Job pattern for the slow one** | `report` returns a job id, `report_status` returns the result. Polling is understood by every host; a 45 s blocking call is not. |
| **No client features required** | sampling, roots and elicitation are not everywhere. A server that requires elicitation breaks on hosts without it. |
| **stdout is the protocol** | one `print()` in a stdio server corrupts the JSON-RPC stream. |
| **stdin is the protocol too** | see below - this one cost an afternoon. |

### The Windows stdin trap (measured, not guessed)

A stdio server owns its stdin: that pipe carries the JSON-RPC stream.
A child process that inherits it **blocks on startup** waiting for input
that never comes.

Measured in this kit, from inside the server, same child, same command:

| how the child was spawned | result |
|---|---|
| inherited stdin (the default) | hangs for the full timeout, **no output at all** |
| `stdin=DEVNULL` | returns in 50 ms |

`cmd /c echo hi` worked either way, which is what made it look like a
tool problem rather than a handle problem. Every tool timed out at
exactly 120 s - my own timeout - while the same child ran in 0.03 s from a
plain shell. Fix: `subprocess.run(..., stdin=subprocess.DEVNULL)` for every
child. It is in `mcp_server/server.py` and it is the first thing to check
when a stdio MCP server "works but every tool times out".

## 3. Adding all of them: yes, and the spec has a mechanism for it

The tool list does not have to be fixed. From the current spec:

* `tools/list` supports **pagination** and **caching**.
* A server that declares `capabilities.tools.listChanged: true` **emits
  notifications when the available tools change**, and the set "MAY change
  over time".
* The SDK has `send_tool_list_changed()` on the session, and FastMCP has
  `add_tool()` / `remove_tool()`.

So the whole surface can be real tools, changed at run time. In this kit:

| what | how many | how |
|---|---|---|
| core surface | 10 | always on |
| the whole surface | **74** | `catalog` lists them (32 analyzers, 17 core scripts, 25 HEXPYRION modules) |
| escape hatch | any one | `run(name, path, args)` |
| promoted to real tools | any subset | `enable("entropy_map,crypto_id")` - registers them and sends `notifications/tools/list_changed` |
| all of them | 74 | `enable("all")` |

Measured with a stock client: `tools/list` returned 14 tools, `enable` added
three and the notification went out, the list went to 17, the promoted tools
answered directly with their own JSON schemas, and `disable` brought it back
to 14.

**But read the rule before you do it.** The tool list is context the model
reads on every request - 74 tool definitions is roughly 10–15k tokens of
menu before the model sees the sample. The shape that works is the small
default surface, the catalog on demand, and promotion for the few the
session actually needs. `enable("all")` is right for a dedicated analysis
box and wrong for a chat window.

## 4. The coverage question: the ones that are not MCP
An MCP server reaches every MCP host. It does not reach an agent that only
has a shell, and it does not carry your knowledge on its own. Two more
layers close that:

**Agent Skills** - `SKILL.md` plus a `references/` folder, an open format
("works with any agent that implements the standard"). Anthropic ships the
`mcp-server-dev` plugin this way (`build-mcp-server`, `build-mcp-app`,
`build-mcpb`). Your `SUPERTOOL.md`, `PLAYBOOK.md` and `lookat.md` are
already reference material in that shape: the decision tree becomes the
skill, the per-tool notes become the references. Any agent that can read a
markdown file gets your playbook.

**The CLI** - every tool in the kit is already a command with `--json`.
An agent with a bash tool can use the kit with no protocol at all. That
is the layer that covers every AI, including the ones nobody has written
an MCP client for.

**MCPB** (`.mcpb`) packages a local server with its runtime as one
archive, so a buyer installs it without Node or Python. That is the
packaging for the paid tier.

## The three layers to ship

| layer | what | reaches | effort |
|---|---|---|---|
| 1 | CLI + a skill pack (`SKILL.md` + `references/`) | any agent with a shell | 1 day |
| 2 | the MCP server in `mcp_server/` (stdio, 10 tools) | every MCP host | **done** |
| 3 | hosted streamable HTTP + OAuth + licence keys | teams, and your own agent service | 2 days |

Layer 1 is free and is the lead magnet. Layer 2 is the product. Layer 3 is
the recurring revenue and it is the one place a hosted copy of your kit is
defensible - which is also why your own code should be BSL rather than MIT
if a hosted version is the plan.

## What is in `mcp_server/`

```
mcp_server/server.py        the server: 10 tools over the CLIs, stdio or http
mcp_server/test_client.py   drives it from a stock MCP client (proof)
mcp_server/server.json      registry manifest (server.json format)
mcp_server/README.md        install config per host, the three rules, hosting
```

Verified end to end with the SDK's own client: handshake, `tools/list`
(10 tools), then `doctor`, `route`, `triage`, `analyze`, `report` +
`report_status` - all returning real data from the kit.
