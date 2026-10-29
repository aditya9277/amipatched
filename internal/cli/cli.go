// Package cli is amipatched's command-line interface. Every command has
// human-readable output by default and stable JSON with --json, so scripts and
// AI agents of any vendor can drive it.
package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"

	"github.com/amipatched/amipatched/internal/app"
	"github.com/amipatched/amipatched/internal/config"
	"github.com/amipatched/amipatched/internal/mcp"
	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/report"
	"github.com/amipatched/amipatched/internal/schedule"
)

// Exit codes.
const (
	ExitOK       = 0
	ExitError    = 1
	ExitActNow   = 3 // --exit-code: findings in "act now"
	ExitDeclined = 4 // apply/undo: the human declined or no approval was possible
)

type globals struct {
	json    bool
	offline bool
	verbose bool
	noColor bool
}

// Main runs the CLI and returns the process exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	g := &globals{}
	code := ExitOK
	root := newRoot(g, stdout, stderr, &code)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)
	if err := root.ExecuteContext(ctx); err != nil {
		if g.json {
			_ = json.NewEncoder(stdout).Encode(map[string]string{"error": err.Error()})
		} else {
			fmt.Fprintln(stderr, "amipatched:", err)
		}
		if code == ExitOK {
			code = ExitError
		}
	}
	return code
}

func newRoot(g *globals, stdout, stderr io.Writer, code *int) *cobra.Command {
	var exitCode, local bool
	var only, exclude []string
	var all bool
	root := &cobra.Command{
		Use:   "amipatched",
		Short: "Am I patched? Find what's vulnerable on your machine, understand it, and fix it safely.",
		Long: `amipatched scans your machine (projects, installed runtimes, global packages,
Homebrew, containers, editor extensions, OS packages), checks them against
vulnerability, exploitation and end-of-life data, explains what matters in
plain language, and fixes things only after a human approves.

Running amipatched with no command is the same as "amipatched scan".`,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd.Context(), g, stdout, stderr, scanFlags{only: only, exclude: exclude, all: all, exitCode: exitCode, local: local}, code)
		},
	}
	pf := root.PersistentFlags()
	pf.BoolVar(&g.json, "json", false, "machine-readable JSON output (for scripts and AI agents)")
	pf.BoolVar(&g.offline, "offline", false, "never use the network; use cached advisory data")
	pf.BoolVarP(&g.verbose, "verbose", "v", false, "show progress")
	pf.BoolVar(&g.noColor, "no-color", false, "disable colors")
	root.Flags().StringSliceVar(&only, "only", nil, "limit the scan: "+strings.Join(model.AllCategories, ","))
	root.Flags().BoolVar(&all, "all", false, "show every finding, including low-priority ones")
	root.Flags().BoolVar(&exitCode, "exit-code", false, "exit with status 3 when something needs action now")
	root.Flags().BoolVar(&local, "local", false, localFlagHelp)
	root.Flags().StringSliceVar(&exclude, "exclude", nil, "folders to skip for this scan (every scan: amipatched config exclude add)")

	root.AddCommand(
		cmdScan(g, stdout, stderr, code), cmdReport(g, stdout, stderr), cmdExplain(g, stdout, stderr),
		cmdPlan(g, stdout, stderr), cmdApply(g, stdout, stderr, code), cmdUndo(g, stdout, stderr, code),
		cmdHistory(g, stdout, stderr), cmdSync(g, stdout, stderr), cmdWatch(g, stdout, stderr),
		cmdDoctor(g, stdout, stderr), cmdConfig(g, stdout, stderr), cmdMCP(g, stdout, stderr),
		cmdServerCheck(g, stdout, stderr, code), cmdVersion(g, stdout),
	)
	return root
}

func openApp(g *globals, stderr io.Writer) (*app.App, error) {
	return app.Open(app.OpenOptions{Offline: g.offline, Verbose: g.verbose, Stderr: stderr})
}

func renderOpts(g *globals, a *app.App, w io.Writer) report.Options {
	color := !g.noColor && os.Getenv("NO_COLOR") == ""
	if f, ok := w.(*os.File); !ok || !isatty.IsTerminal(f.Fd()) {
		color = false
	}
	return report.Options{Home: a.Paths.Home, Color: color}
}

func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

const localFlagHelp = "local mode for this run: download advisory data and match on this machine, so no package names are sent (online is the default; run \"amipatched config set online false\" to make local permanent)"

type scanFlags struct {
	only, roots, exclude []string
	probe, local, all    bool
	exitCode             bool
	format, out          string
	share                bool
}

func runScan(ctx context.Context, g *globals, stdout, stderr io.Writer, f scanFlags, code *int) error {
	a, err := openApp(g, stderr)
	if err != nil {
		return err
	}
	defer a.Close()
	if !g.json && !g.verbose {
		fmt.Fprintln(stderr, "Scanning your machine (read-only)…")
	}
	res, err := a.Run(ctx, app.ScanOptions{Only: f.only, Roots: expand(f.roots), Exclude: expand(f.exclude), Probe: f.probe, Local: f.local})
	if err != nil {
		return err
	}
	if f.exitCode && res.Report.Counts[model.BucketActNow] > 0 {
		*code = ExitActNow
	}
	return writeReport(g, a, stdout, res.Report, f)
}

func writeReport(g *globals, a *app.App, stdout io.Writer, r *model.Report, f scanFlags) error {
	w := stdout
	if f.out != "" {
		file, err := os.OpenFile(f.out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		defer file.Close()
		w = file
	}
	opt := renderOpts(g, a, w)
	opt.All, opt.Share = f.all, f.share
	format := f.format
	if g.json {
		format = "json"
	}
	switch format {
	case "", "term", "terminal":
		return report.Terminal(w, r, opt)
	case "md", "markdown":
		return report.Markdown(w, r, opt)
	case "json":
		return report.JSON(w, r, opt)
	}
	return fmt.Errorf("unknown format %q (term, md, json)", format)
}

func expand(in []string) []string {
	out := make([]string, 0, len(in))
	for _, p := range in {
		out = append(out, config.ExpandHome(p))
	}
	return out
}

func cmdScan(g *globals, stdout, stderr io.Writer, code *int) *cobra.Command {
	var f scanFlags
	c := &cobra.Command{
		Use:   "scan",
		Short: "Scan this machine (read-only) and show what needs attention",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd.Context(), g, stdout, stderr, f, code)
		},
	}
	c.Flags().StringSliceVar(&f.only, "only", nil, "limit the scan: "+strings.Join(model.AllCategories, ","))
	c.Flags().StringSliceVar(&f.roots, "roots", nil, "project directories to walk (default: auto-detect)")
	c.Flags().StringSliceVar(&f.exclude, "exclude", nil, "folders to skip for this scan (every scan: amipatched config exclude add)")
	c.Flags().BoolVar(&f.probe, "probe", false, "allow running known runtime binaries to confirm versions")
	c.Flags().BoolVar(&f.local, "local", false, localFlagHelp)
	c.Flags().BoolVar(&f.all, "all", false, "show every finding")
	c.Flags().BoolVar(&f.exitCode, "exit-code", false, "exit with status 3 when something needs action now")
	c.Flags().StringVar(&f.format, "format", "term", "output format: term, md, json")
	c.Flags().StringVar(&f.out, "out", "", "write the report to a file (0600)")
	c.Flags().BoolVar(&f.share, "share", false, "redact project names, usernames and hostnames for sharing")
	return c
}

func cmdReport(g *globals, stdout, stderr io.Writer) *cobra.Command {
	var f scanFlags
	c := &cobra.Command{
		Use:   "report",
		Short: "Show the latest report again without rescanning",
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := openApp(g, stderr)
			if err != nil {
				return err
			}
			defer a.Close()
			r, err := a.LatestReport(cmd.Context())
			if err != nil {
				return err
			}
			return writeReport(g, a, stdout, r, f)
		},
	}
	c.Flags().StringVar(&f.format, "format", "term", "output format: term, md, json")
	c.Flags().StringVar(&f.out, "out", "", "write the report to a file (0600)")
	c.Flags().BoolVar(&f.all, "all", false, "show every finding")
	c.Flags().BoolVar(&f.share, "share", false, "redact project names, usernames and hostnames for sharing")
	return c
}

func cmdExplain(g *globals, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "explain <finding-id>",
		Short: "Explain one finding in plain language: what it is, why it matters, what to do",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := openApp(g, stderr)
			if err != nil {
				return err
			}
			defer a.Close()
			f, err := a.Finding(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if g.json {
				return printJSON(stdout, f)
			}
			return report.Explain(stdout, f, renderOpts(g, a, stdout))
		},
	}
}

func cmdPlan(g *globals, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "plan [finding-id | name | all]...",
		Short: "Propose fixes (changes nothing). Shows exact commands, risk and whether each step can be undone",
		Long: `Plan builds a fix plan for the given findings (by ID, by name such as "php"
or "lodash", or "all" for every fixable finding outside the low-priority
bucket). Nothing is changed. Apply the plan with "amipatched apply <plan-id>".`,
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := openApp(g, stderr)
			if err != nil {
				return err
			}
			defer a.Close()
			p, err := a.Plan(cmd.Context(), args)
			if err != nil {
				return err
			}
			if g.json {
				return printJSON(stdout, p)
			}
			if err := report.PlanText(stdout, p, renderOpts(g, a, stdout)); err != nil {
				return err
			}
			if len(p.Steps) > 0 {
				fmt.Fprintf(stdout, "\nTo apply: amipatched apply %s\n", p.ID)
			}
			return nil
		},
	}
}

func cmdApply(g *globals, stdout, stderr io.Writer, code *int) *cobra.Command {
	var o app.ApplyOptions
	var timeout time.Duration
	c := &cobra.Command{
		Use:   "apply <plan-id>",
		Short: "Apply a plan after a human approves it (popup, or a typed code over SSH)",
		Long: `Apply runs a plan created by "amipatched plan". Before anything changes,
amipatched itself asks a human: a system popup on desktops, or a short code
typed at the terminal when there is no display. AI agents may run this
command; the human still decides. There is no --yes flag.

Before running, amipatched re-checks that the machine still matches the plan
(the rescan): if a lockfile or version changed, it stops and asks you to plan again.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := openApp(g, stderr)
			if err != nil {
				return err
			}
			defer a.Close()
			o.Timeout = timeout
			outs, err := a.Apply(cmd.Context(), args[0], o)
			if err != nil {
				return err
			}
			return writeOutcomes(g, a, stdout, outs, code)
		},
	}
	c.Flags().BoolVar(&o.ForceTTY, "tty", false, "ask for approval in this terminal instead of a popup")
	c.Flags().BoolVar(&o.Branch, "branch", false, "create a git branch amipatched/<plan-id> in each project first")
	c.Flags().StringSliceVar(&o.StepIDs, "step", nil, "apply only these step IDs")
	c.Flags().DurationVar(&timeout, "timeout", 5*time.Minute, "how long to wait for a decision")
	return c
}

func writeOutcomes(g *globals, a *app.App, stdout io.Writer, outs []app.ApplyOutcome, code *int) error {
	declined := false
	for _, o := range outs {
		switch {
		case o.Decision == "error", o.Decision == "approved" && o.Change == nil && o.Error != "":
			// Approved (or attempted) but amipatched couldn't run it: an error, not a success.
			*code = ExitError
		case o.Decision != "approved":
			declined = true
		}
		if o.Change != nil && o.Change.Status != model.ChangeApplied && o.Change.Status != model.ChangeUndone {
			*code = ExitError
		}
	}
	if declined && *code == ExitOK {
		*code = ExitDeclined
	}
	if g.json {
		return printJSON(stdout, map[string]any{"outcomes": outs})
	}
	opt := renderOpts(g, a, stdout)
	for _, o := range outs {
		switch {
		case o.Change != nil:
			if err := report.ChangeText(stdout, o.Change, opt); err != nil {
				return err
			}
		case o.Decision == "approved":
			fmt.Fprintf(stdout, "Approved, but amipatched couldn't run it: %s\nNothing was changed.\n", o.Error)
		case o.Decision == "no_channel":
			fmt.Fprintln(stdout, "Approval needed, but there's no display or terminal here. Run this in your own terminal:")
			fmt.Fprintln(stdout, "  amipatched apply <plan-id>")
		default:
			fmt.Fprintf(stdout, "Not applied (%s). %s\n", strings.ReplaceAll(o.Decision, "_", " "), o.Error)
		}
	}
	return nil
}

func cmdUndo(g *globals, stdout, stderr io.Writer, code *int) *cobra.Command {
	var o app.ApplyOptions
	c := &cobra.Command{
		Use:   "undo <change-id>",
		Short: "Reverse a change amipatched made (after human approval)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := openApp(g, stderr)
			if err != nil {
				return err
			}
			defer a.Close()
			outs, err := a.Undo(cmd.Context(), args[0], o)
			if err != nil {
				return err
			}
			return writeOutcomes(g, a, stdout, outs, code)
		},
	}
	c.Flags().BoolVar(&o.ForceTTY, "tty", false, "ask for approval in this terminal instead of a popup")
	return c
}

func cmdHistory(g *globals, stdout, stderr io.Writer) *cobra.Command {
	var n int
	c := &cobra.Command{
		Use:   "history",
		Short: "List changes amipatched has made (newest first)",
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := openApp(g, stderr)
			if err != nil {
				return err
			}
			defer a.Close()
			cs, err := a.History(cmd.Context(), n)
			if err != nil {
				return err
			}
			if g.json {
				if cs == nil {
					cs = []model.Change{} // an empty list, never null, for scripts and agents
				}
				return printJSON(stdout, cs)
			}
			if len(cs) == 0 {
				fmt.Fprintln(stdout, "No changes yet.")
				return nil
			}
			undone := app.UndoneBy(cs)
			for _, c := range cs {
				note := ""
				if by := undone[c.ID]; by != "" {
					note = " (undone by " + by + ")"
				}
				fmt.Fprintf(stdout, "%s  %s  %-12s %s%s\n", c.ID, c.StartedAt.Local().Format("2006-01-02 15:04"), c.Status, c.Summary, note)
			}
			fmt.Fprintln(stdout, "\nUndo a change: amipatched undo <change-id>")
			return nil
		},
	}
	c.Flags().IntVarP(&n, "limit", "n", 20, "number of changes to show")
	return c
}

func cmdSync(g *globals, stdout, stderr io.Writer) *cobra.Command {
	var force bool
	var sources []string
	c := &cobra.Command{
		Use:   "sync",
		Short: "Download fresh advisory data (only public data is fetched; nothing about you is sent)",
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := openApp(g, stderr)
			if err != nil {
				return err
			}
			defer a.Close()
			rep, err := a.Sync(cmd.Context(), force, sources)
			if err != nil {
				return err
			}
			if g.json {
				return printJSON(stdout, rep)
			}
			for _, s := range rep.Sources {
				status := fmt.Sprintf("%d records", s.Records)
				if s.NotModified {
					status = "up to date"
				}
				if s.Error != "" {
					status = "FAILED: " + s.Error
				}
				fmt.Fprintf(stdout, "  %-22s %s\n", s.Name, status)
			}
			if a.MatchMode(false) == model.MatchOnline {
				fmt.Fprintln(stdout, "Online mode: packages are checked with OSV.dev when you scan, so the large OSV downloads are skipped (`--source osv` fetches them anyway).")
			}
			return nil
		},
	}
	c.Flags().BoolVar(&force, "refresh", false, "re-download even if cached data is fresh")
	c.Flags().StringSliceVar(&sources, "source", nil, "only these sources")
	return c
}

func cmdWatch(g *globals, stdout, stderr io.Writer) *cobra.Command {
	var install, uninstall, status, tick bool
	c := &cobra.Command{
		Use:   "watch",
		Short: "Background checks: install/uninstall the scheduled job, or run one tick",
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := openApp(g, stderr)
			if err != nil {
				return err
			}
			defer a.Close()
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			job := schedule.Job{Exe: exe, Every: time.Hour, Home: a.Paths.Home, LogDir: a.Paths.State}
			switch {
			case install:
				st, err := schedule.Install(job)
				if err != nil {
					return err
				}
				if g.json {
					return printJSON(stdout, st)
				}
				fmt.Fprintf(stdout, "Background checks installed (%s). amipatched will sync advisory data every %s and notify you only when something needs action now.\n", st.Mechanism, a.Cfg.Watch.SyncEvery)
			case uninstall:
				if err := schedule.Uninstall(job); err != nil {
					return err
				}
				fmt.Fprintln(stdout, "Background checks removed.")
			case tick:
				tr, err := a.WatchTick(cmd.Context())
				if err != nil {
					return err
				}
				return printJSON(stdout, tr)
			default:
				_ = status
				st, err := schedule.Query(job)
				if err != nil {
					return err
				}
				if g.json {
					return printJSON(stdout, st)
				}
				if st.Installed {
					fmt.Fprintf(stdout, "Background checks: installed (%s)\n", st.Mechanism)
				} else {
					fmt.Fprintln(stdout, "Background checks: not installed. Run: amipatched watch --install")
				}
			}
			return nil
		},
	}
	c.Flags().BoolVar(&install, "install", false, "install the scheduled job (runs as you, never as root)")
	c.Flags().BoolVar(&uninstall, "uninstall", false, "remove the scheduled job")
	c.Flags().BoolVar(&status, "status", false, "show whether the job is installed")
	c.Flags().BoolVar(&tick, "tick", false, "run one check now (what the scheduler runs)")
	return c
}

func cmdDoctor(g *globals, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check amipatched's own health, data freshness, privacy and consent settings",
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := openApp(g, stderr)
			if err != nil {
				return err
			}
			defer a.Close()
			cs := a.Doctor(cmd.Context())
			if g.json {
				return printJSON(stdout, cs)
			}
			marks := map[string]string{"ok": "✓", "warn": "!", "fail": "✗", "info": "·"}
			for _, c := range cs {
				fmt.Fprintf(stdout, " %s %-15s %s\n", marks[c.Status], c.Name, c.Detail)
				if c.Fix != "" {
					fmt.Fprintf(stdout, "   %-15s → %s\n", "", c.Fix)
				}
			}
			return nil
		},
	}
}

func cmdConfig(g *globals, stdout, stderr io.Writer) *cobra.Command {
	c := &cobra.Command{Use: "config", Short: "Show or change settings"}
	c.AddCommand(&cobra.Command{
		Use: "path", Short: "Print the config file path",
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := openApp(g, stderr)
			if err != nil {
				return err
			}
			defer a.Close()
			fmt.Fprintln(stdout, a.Paths.ConfigFile())
			return nil
		},
	}, &cobra.Command{
		Use: "show", Short: "Print the effective config",
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := openApp(g, stderr)
			if err != nil {
				return err
			}
			defer a.Close()
			return printJSON(stdout, a.Cfg)
		},
	}, &cobra.Command{
		Use:   "set <key> <value>",
		Short: "Set roots, exclude, online (true = default; false = local mode), cooldown_hours, dormant_days or consent",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := openApp(g, stderr)
			if err != nil {
				return err
			}
			defer a.Close()
			if err := setConfig(a.Cfg, args[0], args[1]); err != nil {
				return err
			}
			if err := a.Cfg.Save(a.Paths.ConfigFile()); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Saved %s.\n", args[0])
			if a.Cfg.Elevated() && args[0] == "consent" {
				fmt.Fprintln(stdout, "This setting needs a one-time human approval before it takes effect: amipatched config approve")
			}
			return nil
		},
	}, cmdConfigApprove(g, stdout, stderr), cmdConfigExclude(g, stdout, stderr))
	return c
}

// cmdConfigExclude manages folders every scan skips. Skipped folders are
// never read, so nothing from them reaches a report or OSV.dev.
func cmdConfigExclude(g *globals, stdout, stderr io.Writer) *cobra.Command {
	c := &cobra.Command{Use: "exclude", Short: "Folders every scan skips (add, remove, list)"}
	change := func(add bool) func(cmd *cobra.Command, args []string) error {
		return func(cmd *cobra.Command, args []string) error {
			a, err := openApp(g, stderr)
			if err != nil {
				return err
			}
			defer a.Close()
			for _, arg := range args {
				a.Cfg.Exclude = editExclude(a.Cfg.Exclude, arg, add)
			}
			if err := a.Cfg.Save(a.Paths.ConfigFile()); err != nil {
				return err
			}
			return printExclude(g, stdout, a.Cfg.Exclude)
		}
	}
	c.AddCommand(&cobra.Command{
		Use: "add <folder>...", Short: "Skip these folders in every scan (e.g. ~/Work)",
		Args: cobra.MinimumNArgs(1), RunE: change(true),
	}, &cobra.Command{
		Use: "remove <folder>...", Short: "Stop skipping these folders",
		Args: cobra.MinimumNArgs(1), RunE: change(false),
	}, &cobra.Command{
		Use: "list", Short: "Show the folders every scan skips",
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := openApp(g, stderr)
			if err != nil {
				return err
			}
			defer a.Close()
			return printExclude(g, stdout, a.Cfg.Exclude)
		},
	})
	return c
}

// editExclude adds or removes one folder. Entries are compared after ~
// expansion, so "~/Work" and "/Users/me/Work" are the same folder.
func editExclude(list []string, folder string, add bool) []string {
	want := filepath.Clean(config.ExpandHome(folder))
	var out []string
	found := false
	for _, e := range list {
		if filepath.Clean(config.ExpandHome(e)) == want {
			found = true
			if !add {
				continue
			}
		}
		out = append(out, e)
	}
	if add && !found {
		out = append(out, folder)
	}
	return out
}

func printExclude(g *globals, stdout io.Writer, list []string) error {
	if g.json {
		if list == nil {
			list = []string{}
		}
		return printJSON(stdout, map[string][]string{"exclude": list})
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "No folders are skipped.")
		return nil
	}
	fmt.Fprintln(stdout, "Every scan skips:")
	for _, e := range list {
		fmt.Fprintln(stdout, "  "+e)
	}
	return nil
}

func cmdConfigApprove(g *globals, stdout, stderr io.Writer) *cobra.Command {
	var tty bool
	c := &cobra.Command{
		Use:   "approve",
		Short: "Approve elevated settings (consent: agent, auto-apply policies) as a human",
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := openApp(g, stderr)
			if err != nil {
				return err
			}
			defer a.Close()
			if err := a.ApproveConfig(cmd.Context(), tty); err != nil {
				return err
			}
			fmt.Fprintln(stdout, "Approved. If the config file changes, amipatched will ask again.")
			return nil
		},
	}
	c.Flags().BoolVar(&tty, "tty", false, "approve in this terminal instead of a popup")
	return c
}

func setConfig(c *config.Config, key, val string) error {
	switch key {
	case "roots":
		c.Roots = splitList(val)
	case "exclude":
		c.Exclude = splitList(val)
	case "online":
		switch strings.ToLower(val) {
		case "true", "yes", "1":
			c.Online = true
		case "false", "no", "0":
			c.Online = false
		default:
			return fmt.Errorf("online must be true (default: check packages with OSV.dev) or false (local mode)")
		}
	case "cooldown_hours":
		var h float64
		if _, err := fmt.Sscanf(val, "%g", &h); err != nil {
			return err
		}
		c.CooldownHours = h
	case "dormant_days":
		var d int
		if _, err := fmt.Sscanf(val, "%d", &d); err != nil {
			return err
		}
		c.DormantDays = d
	case "consent":
		c.Consent = val
	default:
		return fmt.Errorf("unknown or non-settable key %q (edit policies in the config file)", key)
	}
	return c.Validate()
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func cmdMCP(g *globals, stdout, stderr io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "mcp",
		Short: "Run the MCP server on stdio (for Claude, Codex, Cursor, Gemini, Grok and other agents)",
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := openApp(g, stderr)
			if err != nil {
				return err
			}
			defer a.Close()
			return mcp.Serve(cmd.Context(), a, os.Stdin, stdout)
		},
	}
}

func cmdServerCheck(g *globals, stdout, stderr io.Writer, code *int) *cobra.Command {
	var exitCode, local bool
	c := &cobra.Command{
		Use:   "server-check",
		Short: "Headless check for servers/VPS: runtimes, OS packages, trust, posture; Markdown to stdout",
		RunE: func(cmd *cobra.Command, args []string) error {
			a, err := openApp(g, stderr)
			if err != nil {
				return err
			}
			defer a.Close()
			res, err := a.Run(cmd.Context(), app.ScanOptions{Only: []string{model.CatRuntimes, model.CatOS, model.CatTrust, model.CatPosture, model.CatProjects, model.CatContainers}, Local: local})
			if err != nil {
				return err
			}
			if exitCode && res.Report.Counts[model.BucketActNow] > 0 {
				*code = ExitActNow
			}
			f := scanFlags{format: "md"}
			return writeReport(g, a, stdout, res.Report, f)
		},
	}
	c.Flags().BoolVar(&exitCode, "exit-code", false, "exit with status 3 when something needs action now")
	c.Flags().BoolVar(&local, "local", false, localFlagHelp)
	return c
}

func cmdVersion(g *globals, stdout io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		RunE: func(cmd *cobra.Command, args []string) error {
			if g.json {
				return printJSON(stdout, map[string]string{"version": app.BuildVersion()})
			}
			fmt.Fprintln(stdout, "amipatched", app.BuildVersion())
			return nil
		},
	}
}
