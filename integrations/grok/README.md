# Grok

Two different tools install a command called `grok`. Check which one you have.

## xAI Grok Build (official)

Installed from x.ai (`curl -fsSL https://x.ai/cli/install.sh | bash`).

```sh
grok mcp add amipatched -- amipatched mcp                  # you, every project
grok mcp add --scope project amipatched -- amipatched mcp  # this project (.grok/config.toml)
```

Or add [`config.toml`](config.toml) to `~/.grok/config.toml`:

```toml
[mcp_servers.amipatched]
command = "amipatched"
args = ["mcp"]
```

The default tool timeout (6000 s) already covers `request_apply`. Grok Build also picks up servers from `~/.claude.json`, `.cursor/mcp.json` and a project `.mcp.json`, so if you've set amipatched up for Claude Code or Cursor it may already be there. Tools are named `amipatched__<tool>`.

Grok Build reads `AGENTS.md` (and `CLAUDE.md`, `.grok/rules/`) from the repo root down to the current directory.

Allowlisting: Grok Build documents permission rules for shell commands, for example `{ action = "allow", tool = "bash", pattern = "amipatched apply *" }` under `[permission]`. We couldn't verify which file holds `[permission]` or the syntax for MCP tools, so we don't ship a snippet.

## Community grok-cli (superagent-ai, npm `grok-dev`)

Not affiliated with xAI. Add the server in the TUI with `/mcps`. Its README also mentions `.grok/settings.json` (`mcpServers`), but the current source stores servers in `~/.grok/user-settings.json` as a list:

```json
{ "mcp": { "servers": [ { "id": "amipatched", "label": "amipatched", "enabled": true, "transport": "stdio", "command": "amipatched", "args": ["mcp"] } ] } }
```

We found no `grok mcp add` command in this project. It reads `AGENTS.md` from the git root down.

## Sources (checked 2026-10-26)

- Grok Build launch: https://x.ai/news/grok-build-cli
- Grok Build MCP: https://docs.x.ai/build/features/mcp-servers
- Grok Build project rules: https://docs.x.ai/build/features/project-rules
- Grok Build permissions: https://docs.x.ai/build/features/permissions
- Community grok-cli: https://github.com/superagent-ai/grok-cli (README and `src/utils/settings.ts`)

If neither matches what you have, use the generic stdio setup in [`../generic/`](../generic/README.md): the command is `amipatched` with the single argument `mcp`.
