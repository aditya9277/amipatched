// Package mcp serves amipatched over the Model Context Protocol (stdio only),
// so any MCP-capable agent (Claude, Codex, Cursor, Gemini, Grok, Copilot, …)
// can scan, explain, plan, and request applies.
//
// Tools: scan, report, explain, plan, request_apply, request_undo, history,
// status. request_* never change anything by themselves: they trigger
// amipatched's own human-approval flow (unless the human opted into
// consent: agent). Untrusted upstream text is returned in fields named
// untrusted_* and flagged when it looks like a prompt injection.
package mcp

import (
	"context"
	"io"

	"github.com/amipatched/amipatched/internal/app"
)

// Serve runs the MCP server on the given streams until ctx is done or the
// client disconnects. There is no network listener.
func Serve(ctx context.Context, a *app.App, in io.Reader, out io.Writer) error {
	return serve(ctx, a, in, out)
}
