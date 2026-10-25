# OpenAI Codex CLI

## 1. Add the MCP server

```sh
codex mcp add amipatched -- amipatched mcp
```

Then raise the tool timeout (Codex's default is 60 seconds; `request_apply` waits up to 5 minutes for your decision). In `~/.codex/config.toml`:

```toml
[mcp_servers.amipatched]
command = "amipatched"
args = ["mcp"]
tool_timeout_sec = 600
```

The same block is in [`config.toml`](config.toml). You can write it by hand instead of using `codex mcp add`.

## 2. Instructions

Codex reads `AGENTS.md` files automatically (global `~/.codex/AGENTS.md`, then from the project root down to the current directory). To use amipatched's rules everywhere, append [`../prompts/amipatched-agent-guide.md`](../prompts/amipatched-agent-guide.md) to `~/.codex/AGENTS.md`.

## 3. One click instead of two (optional)

Codex asks before running commands it doesn't recognize. To let it run amipatched's own subcommands without its prompt (amipatched still shows its own popup before changing anything), save [`amipatched.rules`](amipatched.rules) as `~/.codex/rules/amipatched.rules`:

```python
prefix_rule(pattern=["amipatched", "apply"], decision="allow")
```

For MCP tools, Codex can set approval per server (`default_tools_approval_mode`) and per tool (`[mcp_servers.amipatched.tools.<tool>] approval_mode`). We don't list a value here because the documented values (`auto`, `prompt`, `writes`, `approve`) aren't explained precisely enough for us to recommend one; check the config reference below.

## Sources (checked 2026-10-26)

The Codex docs moved from developers.openai.com to learn.chatgpt.com in 2026.

- MCP setup and `codex mcp add`: https://learn.chatgpt.com/docs/extend/mcp?surface=cli
- `config.toml` keys (`tool_timeout_sec` default 60 s, `startup_timeout_sec` default 10 s, approval modes): https://learn.chatgpt.com/docs/config-file/config-reference
- Command rules (`prefix_rule`, `allow`/`prompt`/`forbidden`): https://learn.chatgpt.com/docs/agent-configuration/rules
- AGENTS.md: https://learn.chatgpt.com/docs/agent-configuration/agents-md

Not verified: the rules file above uses the documented `prefix_rule` syntax, but the docs' own example uses `decision="prompt"`, not `"allow"`. `approval_policy = "untrusted"` from older blog posts is no longer supported.
