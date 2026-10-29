package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/amipatched/amipatched/internal/app"
)

// TestNoApprovalBypassFlag enforces guarantee G4 at the CLI surface: no command
// may grow a flag that skips human approval (--yes, --force, --no-confirm, …).
func TestNoApprovalBypassFlag(t *testing.T) {
	code := 0
	root := newRoot(&globals{}, io.Discard, io.Discard, &code)
	forbidden := []string{"yes", "y", "force", "no-confirm", "noconfirm", "assume-yes", "auto-approve", "approve", "skip-approval", "non-interactive", "unattended", "agree"}
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		check := func(f *pflag.Flag) {
			for _, bad := range forbidden {
				if f.Name == bad || f.Shorthand == bad {
					t.Errorf("command %q has forbidden flag --%s", c.CommandPath(), f.Name)
				}
			}
		}
		c.Flags().VisitAll(check)
		c.PersistentFlags().VisitAll(check)
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
}

func TestHelpMentionsHumanApproval(t *testing.T) {
	var out bytes.Buffer
	code := Main([]string{"apply", "--help"}, &out, io.Discard)
	if code != ExitOK || !strings.Contains(out.String(), "human") || !strings.Contains(out.String(), "no --yes") {
		t.Fatalf("apply help must explain the approval rule:\n%s", out.String())
	}
}

func TestVersionJSON(t *testing.T) {
	var out bytes.Buffer
	if code := Main([]string{"--json", "version"}, &out, io.Discard); code != ExitOK || !strings.Contains(out.String(), `"version"`) {
		t.Fatalf("version: %d %s", code, out.String())
	}
}

func TestWriteOutcomesApprovedButFailedIsAnError(t *testing.T) {
	code := ExitOK
	outs := []app.ApplyOutcome{{Decision: "approved", Error: "the machine changed since this plan was made"}}
	if err := writeOutcomes(&globals{json: true}, nil, io.Discard, outs, &code); err != nil {
		t.Fatal(err)
	}
	if code != ExitError {
		t.Fatalf("exit code %d, want %d", code, ExitError)
	}
}

func TestEditExclude(t *testing.T) {
	home, _ := os.UserHomeDir()
	list := editExclude(nil, "~/Work", true)
	list = editExclude(list, filepath.Join(home, "Work"), true) // same folder, other spelling
	if len(list) != 1 || list[0] != "~/Work" {
		t.Fatalf("add: %v", list)
	}
	list = editExclude(list, "~/old", true)
	list = editExclude(list, filepath.Join(home, "Work"), false)
	if len(list) != 1 || list[0] != "~/old" {
		t.Fatalf("remove: %v", list)
	}
}
