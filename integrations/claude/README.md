# Claude Code

## 1. Add the MCP server

For all your projects:

```sh
claude mcp add --transport stdio --scope user amipatched -- amipatched mcp
```

Everything after `--` is the command Claude Code runs. Scopes: `local` (default: just you, this project), `project` (shared through `.mcp.json` in the repo), `user` (just you, every project).

To share it with a team through the repository instead, commit [`mcp.json`](mcp.json) as `.mcp.json` at the repo root. Claude Code asks each person to approve project servers the first time.

Check it's connected: run `/mcp` inside Claude Code.

## 2. Add the skill (optional, recommended)

The skill teaches Claude when and how to use amipatched: explain first, plan, describe, then request the apply.

```sh
mkdir -p ~/.claude/skills/amipatched
cp skills/amipatched/SKILL.md ~/.claude/skills/amipatched/SKILL.md
```

Or put it in a project at `.claude/skills/amipatched/SKILL.md`.

## 3. One click instead of two (optional)

By default Claude Code asks before each tool call, and then amipatched shows its own popup. To keep only amipatched's popup, merge [`settings.json`](settings.json) into `~/.claude/settings.json` (or the project's `.claude/settings.json`). It allows amipatched's MCP tools and its own CLI subcommands, nothing else.

```json
{ "permissions": { "allow": ["mcp__amipatched__*", "Bash(amipatched apply *)"] } }
```

`Bash(amipatched apply *)` also matches the bare command. Don't add package managers to this list.

## Timeouts

Claude Code's default MCP tool timeout is very long, so `request_apply` can wait the full 5 minutes for you. If you've set `MCP_TOOL_TIMEOUT` lower, add `"timeout": 600000` (milliseconds) to the server's entry.

## Notes

- Claude Code reads this repository's `AGENTS.md` when there's no `CLAUDE.md` (Claude Code v2.1.277 or newer).
- If Claude runs `amipatched apply` in a sandboxed shell with no display, amipatched can't show its popup and says so. Run `amipatched apply <plan-id>` in your own terminal.

## Sources (checked 2026-10-26)

- MCP setup, scopes, `.mcp.json`, timeouts: https://code.claude.com/docs/en/mcp
- Permission rules (`Bash(...)`, `mcp__server__*`): https://code.claude.com/docs/en/permissions
- Skills (locations, frontmatter): https://code.claude.com/docs/en/skills
- AGENTS.md support: https://code.claude.com/docs/en/memory
