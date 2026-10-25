# VS Code + GitHub Copilot, and Copilot CLI

## VS Code (Copilot agent mode)

### 1. Add the MCP server

```sh
code --add-mcp '{"name":"amipatched","type":"stdio","command":"amipatched","args":["mcp"]}'
```

That adds it to your user profile. For one workspace, commit [`mcp.json`](mcp.json) as `.vscode/mcp.json`. VS Code's format uses `servers`, not `mcpServers`:

```json
{ "servers": { "amipatched": { "type": "stdio", "command": "amipatched", "args": ["mcp"] } } }
```

VS Code also accepts a portable `.mcp.json` at the workspace root with the common `mcpServers` shape (see [`../generic/mcp.json`](../generic/mcp.json)). The VS Code guide labels `.vscode/mcp.json` as deprecated in its guided flow, while its reference page doesn't; both work today.

### 2. Instructions

Copilot in VS Code reads the workspace-root `AGENTS.md` by default (`chat.useAgentsMdFile`). It also reads `.github/copilot-instructions.md`; you can paste [`../prompts/amipatched-agent-guide.md`](../prompts/amipatched-agent-guide.md) there.

### 3. One click instead of two (optional)

- **MCP tools:** use "Chat: Manage Tool Approval" and allow the amipatched tools. (The settings format for per-MCP-tool approval isn't documented, so we don't give a JSON snippet.)
- **Terminal:** merge [`settings.json`](settings.json) into your user settings. It auto-approves only amipatched's own subcommands:

```json
{ "chat.tools.terminal.autoApprove": { "/^amipatched (scan|report|explain|plan|apply|undo|history|doctor)\\b/": true } }
```

amipatched still shows its own popup before changing anything. Don't turn on `chat.tools.global.autoApprove`.

VS Code doesn't document an MCP tool timeout. If `request_apply` times out, run `amipatched apply <plan-id>` in a terminal.

## Copilot CLI

```sh
copilot mcp add --timeout 600000 amipatched -- amipatched mcp
```

The default timeout is 30 000 ms, too short for `request_apply`. This writes to `~/.copilot/mcp-config.json`; [`copilot-cli-mcp-config.json`](copilot-cli-mcp-config.json) shows the entry. To skip Copilot CLI's own prompt for amipatched, start it with `--allow-tool='amipatched'` (all amipatched MCP tools) or `--allow-tool='shell(amipatched:*)'` (the CLI). Copilot CLI reads `AGENTS.md` from the git root and current directory.

## Sources (checked 2026-10-26)

- VS Code MCP configuration: https://code.visualstudio.com/docs/copilot/reference/mcp-configuration and https://code.visualstudio.com/docs/copilot/customization/mcp-servers
- Custom instructions / AGENTS.md: https://code.visualstudio.com/docs/copilot/customization/custom-instructions
- Approvals: https://code.visualstudio.com/docs/agents/run/approvals
- Copilot CLI commands and MCP: https://docs.github.com/en/copilot/reference/cli-command-reference and https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers

Not verified: whether Copilot CLI's JSON file accepts `"type": "stdio"` as well as the documented `"type": "local"`; we use `"local"`.
