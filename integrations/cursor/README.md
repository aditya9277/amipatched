# Cursor

## 1. Add the MCP server

Copy [`mcp.json`](mcp.json) to `~/.cursor/mcp.json` (all projects) or `.cursor/mcp.json` (one project). If the file already exists, add the `amipatched` entry under `mcpServers`:

```json
{
  "mcpServers": {
    "amipatched": { "type": "stdio", "command": "amipatched", "args": ["mcp"] }
  }
}
```

Then open Cursor Settings, MCP, and check that amipatched is enabled.

## 2. Instructions

Cursor reads `AGENTS.md` in the project root (and subdirectories). For projects without one, add [`../prompts/amipatched-agent-guide.md`](../prompts/amipatched-agent-guide.md) as a rule in `.cursor/rules/`.

## 3. One click instead of two (optional)

Cursor's allowlists live in `~/.cursor/permissions.json` (or `<workspace>/.cursor/permissions.json`) and apply when a Run Mode that uses the allowlist is on. [`permissions.json`](permissions.json) allows amipatched's MCP tools and its own subcommands:

```json
{ "mcpAllowlist": ["amipatched:*"], "terminalAllowlist": ["amipatched apply", "amipatched plan"] }
```

Terminal entries are prefix matches. amipatched still shows its own popup before changing anything.

The Cursor CLI uses a different file (`~/.cursor/cli-config.json`) with entries like `"Shell(amipatched)"` and `"Mcp(amipatched:*)"`; see its permissions page below.

## Timeouts

Cursor doesn't document an MCP tool timeout. If `request_apply` times out before you decide, run `amipatched apply <plan-id>` in a terminal.

## Sources (checked 2026-10-26)

- MCP config: https://cursor.com/docs/context/mcp
- Permissions / allowlists: https://cursor.com/docs/reference/permissions and https://cursor.com/docs/agent/security/run-modes
- Cursor CLI permissions: https://cursor.com/docs/cli/reference/permissions
- AGENTS.md and rules: https://cursor.com/docs/context/rules

Doc conflict: Cursor's field table marks `"type": "stdio"` as required while its own example omits it. We include it.
