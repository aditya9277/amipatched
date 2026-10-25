# Using amipatched with AI agents

amipatched ships an MCP server: `amipatched mcp`. It talks over stdin/stdout (stdio) and never opens a network port. Any agent that supports local MCP servers can use it. Agents without MCP can drive the CLI with `--json` instead (see [`AGENTS.md`](../AGENTS.md)).

Whatever agent you use, **fixes only happen after you click in amipatched's own popup** (or type a code in your terminal). The agent can ask; it can't approve. [`docs/AGENTS-INTEGRATION.md`](../docs/AGENTS-INTEGRATION.md) explains why, and the opt-in that changes it.

## Pick your agent

| Agent | Folder | One-line setup |
|---|---|---|
| Claude Code | [`claude/`](claude/README.md) | `claude mcp add --transport stdio --scope user amipatched -- amipatched mcp` |
| OpenAI Codex CLI | [`codex/`](codex/README.md) | `codex mcp add amipatched -- amipatched mcp` |
| Cursor | [`cursor/`](cursor/README.md) | copy `mcp.json` to `~/.cursor/mcp.json` |
| Gemini CLI | [`gemini/`](gemini/README.md) | `gemini mcp add -s user amipatched amipatched mcp` |
| VS Code + GitHub Copilot, Copilot CLI | [`vscode/`](vscode/README.md) | `code --add-mcp '{"name":"amipatched","type":"stdio","command":"amipatched","args":["mcp"]}'` |
| Windsurf / Devin Desktop | [`windsurf/`](windsurf/README.md) | `devin mcp add amipatched -- amipatched mcp` |
| Cline | [`cline/`](cline/README.md) | add to `cline_mcp_settings.json` |
| Grok (xAI Grok Build, community grok-cli) | [`grok/`](grok/README.md) | `grok mcp add amipatched -- amipatched mcp` |
| Anything else | [`generic/`](generic/README.md) | `{"mcpServers":{"amipatched":{"command":"amipatched","args":["mcp"]}}}` |

Every config here was checked against the vendor's official docs on 2026-10-26. Each folder's README links the page it was checked against and says plainly what could not be verified. Agent tools change fast: if a format looks wrong, the vendor's docs win.

## Two settings worth getting right

**1. Tool timeout.** `request_apply` waits up to 5 minutes for you to decide in the popup. Some agents give up on a tool call after 30 or 60 seconds. Each folder shows how to raise it to 10 minutes where the agent allows it.

| Agent | Default tool timeout | What we set |
|---|---|---|
| Claude Code | very long (documented as about 28 hours) | nothing |
| Codex CLI | 60 s | `tool_timeout_sec = 600` |
| Gemini CLI | 600 000 ms (10 min) | nothing |
| Copilot CLI | 30 000 ms | `--timeout 600000` |
| Cline | 60 s | `"timeout": 600` |
| Grok Build | 6000 s | nothing |
| Cursor, VS Code, Devin Desktop | not documented | nothing (see below) |

If a call times out anyway, nothing breaks: the popup stays amipatched's, and you can always run `amipatched apply <plan-id>` in your own terminal.

**2. One click, not two.** By default your agent asks "allow this tool call?" and then amipatched shows its popup. That's two prompts for one decision. amipatched's popup is the one that matters (it shows amipatched's own description of the change, not the agent's), so it's reasonable to allowlist amipatched in your agent and keep only amipatched's popup. Each folder shows how.

Only allowlist amipatched's own commands and tools. Never allowlist package managers (`npm`, `pip`, `brew`, ...) for an agent you use with amipatched: that's exactly the path that skips the backup, verification and undo.

## Instructions for any agent

[`prompts/amipatched-agent-guide.md`](prompts/amipatched-agent-guide.md) is a short, vendor-neutral block you can paste into any agent's custom instructions. The MCP server also sends the same rules to every agent when it connects.
