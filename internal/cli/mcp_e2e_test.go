package cli

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/aditya9277/amipatched/internal/app"
	"github.com/aditya9277/amipatched/internal/mcp"
)

// TestMCPEndToEndOnFakeMachine drives the real app through the real MCP server
// over the stdio framing, the way any agent (Claude, Codex, Cursor, …) would.
// It stops short of request_apply, which would ask a human.
func TestMCPEndToEndOnFakeMachine(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end")
	}
	m := newFakeMachine(t)
	m.build()
	m.seed(time.Now())

	a, err := app.Open(app.OpenOptions{Offline: true, Stderr: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	clientReads, serverWrites := io.Pipe()
	serverReads, clientWrites := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- mcp.Serve(ctx, a, serverReads, serverWrites) }()

	client := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "e2e", Version: "1"}, nil)
	cs, err := client.Connect(ctx, &mcpsdk.IOTransport{Reader: clientReads, Writer: clientWrites}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	if !strings.Contains(cs.InitializeResult().Instructions, "untrusted") {
		t.Error("initialize must teach the agent that upstream text is untrusted")
	}

	callJSON := func(name string, args map[string]any) map[string]any {
		t.Helper()
		res, err := cs.CallTool(ctx, &mcpsdk.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if res.IsError {
			t.Fatalf("%s returned an error: %+v", name, res.Content)
		}
		b, _ := json.Marshal(res.StructuredContent)
		var out map[string]any
		json.Unmarshal(b, &out)
		return out
	}

	scan := callJSON("scan", map[string]any{})
	raw, _ := json.Marshal(scan)
	for _, want := range []string{"litellm", "php", "act-now"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("scan result missing %q:\n%s", want, raw)
		}
	}
	if strings.Contains(string(raw), m.home) || strings.Contains(string(raw), "sk_live_never_read") {
		t.Error("MCP output leaked the home path or a secret")
	}

	status := callJSON("status", nil)
	if b, _ := json.Marshal(status); !strings.Contains(string(b), "consent") {
		t.Errorf("status must report the consent mode: %s", b)
	}

	plan := callJSON("plan", map[string]any{"targets": []string{"lodash"}})
	if b, _ := json.Marshal(plan); !strings.Contains(string(b), "next") {
		t.Errorf("plan must tell the agent what to do next: %s", b)
	}
	cancel()
}
