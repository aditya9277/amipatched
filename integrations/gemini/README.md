# Gemini CLI

## 1. Add the MCP server

```sh
gemini mcp add -s user amipatched amipatched mcp
```

There's no `--` before the command. `-s user` makes it available everywhere (the default scope is `project`).

Or merge [`settings.json`](settings.json) into `~/.gemini/settings.json`:

```json
{
  "mcpServers": {
    "amipatched": { "command": "amipatched", "args": ["mcp"], "timeout": 600000 }
  }
}
```

The default timeout is already 600 000 ms (10 minutes), which covers `request_apply`'s 5-minute wait. Gemini names the tools `mcp_amipatched_<tool>`.

## 2. Instructions

Gemini CLI reads `GEMINI.md` by default, not `AGENTS.md`. To make it read this repository's `AGENTS.md` too, add this to your settings (included in [`settings.json`](settings.json)):

```json
{ "context": { "fileName": ["AGENTS.md", "GEMINI.md"] } }
```

Or paste [`../prompts/amipatched-agent-guide.md`](../prompts/amipatched-agent-guide.md) into `~/.gemini/GEMINI.md`.

## 3. One click instead of two (optional)

Two options:

- **MCP:** set `"trust": true` on the `amipatched` server entry. Gemini then skips its own confirmation for amipatched's tools. That's acceptable here because `request_apply` and `request_undo` still need your click in amipatched's popup. Don't use `trust: true` for servers that can change things on their own.
- **Shell:** save [`amipatched.toml`](amipatched.toml) as `~/.gemini/policies/amipatched.toml`. It allows `amipatched scan`, `plan`, `apply` and friends through `run_shell_command`.

## Sources (checked 2026-10-26)

- MCP servers, `gemini mcp add`, `timeout`, `trust`: https://geminicli.com/docs/tools/mcp-server/
- Settings reference (`tools.allowed`, `context.fileName`, alias naming): https://geminicli.com/docs/reference/configuration/
- Context files: https://geminicli.com/docs/cli/gemini-md/
- Policy engine: https://geminicli.com/docs/reference/policy-engine/

Not verified: the policy file follows the documented `[[rule]]` schema (`toolName`, `commandPrefix`, `decision`, `priority`), but the docs only show `deny` and `ask_user` examples. The older settings `autoAccept` and `coreTools` no longer appear in the settings reference.
