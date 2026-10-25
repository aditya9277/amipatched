# Windsurf (now Devin Desktop)

Windsurf became **Devin Desktop** in June 2026, and its Cascade agent was removed in September 2026; Devin Local is now the agent. The setup below is for Devin Desktop and the Devin CLI. If you still run an older Windsurf with Cascade, see the legacy note at the end.

## 1. Add the MCP server

```sh
devin mcp add amipatched -- amipatched mcp            # you, every project
devin mcp add -s project amipatched -- amipatched mcp # this project (.devin/mcp_config.json)
```

Or write [`mcp_config.json`](mcp_config.json) to `~/.config/devin/mcp_config.json` (user) or `.devin/mcp_config.json` (project):

```json
{ "mcpServers": { "amipatched": { "command": "amipatched", "args": ["mcp"] } } }
```

## 2. Instructions

Devin Local supports `AGENTS.md` files, so this repository's rules apply automatically. Elsewhere, add [`../prompts/amipatched-agent-guide.md`](../prompts/amipatched-agent-guide.md) to your rules.

## 3. One click instead of two (optional)

Devin's permissions live in `.devin/config.json` or `~/.config/devin/config.json`. [`config.json`](config.json) allows amipatched's MCP tools and its own subcommands (`Exec` is a whole-word prefix match):

```json
{ "permissions": { "allow": ["mcp__amipatched__*", "Exec(amipatched apply)"] } }
```

amipatched still shows its own popup before changing anything. The MCP tool timeout isn't documented; if `request_apply` times out, run `amipatched apply <plan-id>` in a terminal.

## Legacy Windsurf / Cascade

The legacy Cascade docs use the same `mcpServers` format at `~/.config/devin/mcp_config.json` (`%APPDATA%\devin\mcp_config.json` on Windows). Older Windsurf versions used `~/.codeium/windsurf/mcp_config.json`; that path is no longer in the docs and we couldn't verify whether it's still read. Cascade's command allowlist was managed in the UI; the `windsurf.cascadeCommandsAllowList` setting mentioned in older posts is not in the official docs.

## Sources (checked 2026-10-26)

- Rename and Cascade removal: https://docs.devin.ai/desktop/changelog
- Devin CLI MCP config: https://docs.devin.ai/cli/extensibility/mcp/configuration
- Devin permissions: https://docs.devin.ai/cli/reference/permissions
- Devin Local (rules, AGENTS.md): https://docs.devin.ai/desktop/devin-local
- Legacy Cascade MCP: https://docs.devin.ai/desktop/cascade/mcp and AGENTS.md: https://docs.windsurf.com/windsurf/cascade/agents-md

Doc conflict: the Devin Local page mentions `.devin/config.json` for MCP servers; the CLI docs say servers moved to `mcp_config.json` (old entries migrate automatically). We follow the CLI docs.
