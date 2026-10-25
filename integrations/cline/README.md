# Cline

## 1. Add the MCP server

In Cline, open "Configure MCP Servers" and add the `amipatched` entry from [`cline_mcp_settings.json`](cline_mcp_settings.json):

```json
{
  "mcpServers": {
    "amipatched": {
      "command": "amipatched",
      "args": ["mcp"],
      "disabled": false,
      "timeout": 600,
      "autoApprove": []
    }
  }
}
```

`timeout` is in seconds. Cline's default is 60, which is too short for `request_apply` (it waits up to 5 minutes for you); 600 gives you 10 minutes. The Cline CLI keeps this file at `~/.cline/data/settings/cline_mcp_settings.json` (override with `CLINE_MCP_SETTINGS_PATH`).

## 2. Instructions

Cline reads `AGENTS.md` at the project root and `~/.agents/AGENTS.md`, as well as `.clinerules/`. To use amipatched's rules everywhere, put [`../prompts/amipatched-agent-guide.md`](../prompts/amipatched-agent-guide.md) in `~/.agents/AGENTS.md`.

## 3. One click instead of two (optional)

`autoApprove` lists tools Cline may call without asking. The example file lists all eight amipatched tools. That's acceptable because `request_apply` and `request_undo` still need your click in amipatched's popup. Start with an empty list if you prefer to see each call.

## Sources (checked 2026-10-26)

- MCP overview and settings format: https://docs.cline.bot/mcp/mcp-overview
- Rules and AGENTS.md: https://docs.cline.bot/customization/cline-rules

Not in the docs: the `timeout` field (seconds, default 60, range 1–3600) comes from Cline's source code (`DEFAULT_MCP_TIMEOUT_SECONDS` in the cline repository), not from its documentation.
