# Any MCP client

amipatched's MCP server is a local stdio server:

- **command:** `amipatched`
- **args:** `["mcp"]`
- **transport:** stdio (newline-delimited JSON-RPC on stdin/stdout)
- **env:** none needed
- **network:** none; it never listens on a port

Most clients accept this shape ([`mcp.json`](mcp.json)):

```json
{
  "mcpServers": {
    "amipatched": { "command": "amipatched", "args": ["mcp"] }
  }
}
```

Variations:

- Some clients want `"type": "stdio"` in the entry (Cursor, Claude Code's `.mcp.json`).
- VS Code's own format uses a top-level `servers` key instead of `mcpServers`.
- TOML-based clients (Codex, Grok Build) use `[mcp_servers.amipatched]` with `command` and `args`.

If amipatched isn't on the client's `PATH` (GUI apps on macOS often get a minimal `PATH`), use the full path from `which amipatched`, for example `/opt/homebrew/bin/amipatched`.

## Checklist for any client

1. **Timeout:** allow at least 5 minutes per tool call; `request_apply` waits that long for the human. 10 minutes is a good setting.
2. **Instructions:** the server sends its rules at connection time. Clients that ignore server instructions should get [`../prompts/amipatched-agent-guide.md`](../prompts/amipatched-agent-guide.md) as custom instructions.
3. **Approvals:** it's fine to auto-approve amipatched's tools in the client, since amipatched asks the human itself before changing anything. Don't auto-approve package managers.

## What the server offers

Eight tools: `scan`, `report`, `explain`, `plan` (read-only), `request_apply`, `request_undo` (ask the human), `history`, `status`. Every result has a short text summary followed by the full JSON, and the same JSON as MCP structured content. Tool details: [`AGENTS.md`](../../AGENTS.md#via-mcp-recommended).

Source for the common shape: https://modelcontextprotocol.io/docs/develop/connect-local-servers (checked 2026-10-26).
