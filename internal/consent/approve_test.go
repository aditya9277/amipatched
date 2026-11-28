package consent

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aditya9277/amipatched/internal/config"
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/safeexec"
)

func request(t *testing.T, p *model.Plan) Request {
	return Request{Plan: p, Mode: config.ConsentHuman, Timeout: time.Minute, Store: memStore(t), Action: "apply"}
}

func TestApproveRefusesTamperedPlan(t *testing.T) {
	p := testPlan(testStep("s1", model.RiskPatch))
	p.Steps[0].Commands[0].Argv = append(p.Steps[0].Commands[0].Argv, "--evil") // changed after sealing
	if _, err := approve(context.Background(), request(t, p)); err == nil || !strings.Contains(err.Error(), "hash") {
		t.Fatalf("got %v, want a hash mismatch error", err)
	}
	p.Hash = ""
	if _, err := approve(context.Background(), request(t, p)); err == nil {
		t.Fatal("an unsealed plan must be refused")
	}
}

func TestResolveSteps(t *testing.T) {
	low1, low2 := testStep("a", model.RiskPatch), testStep("b", model.RiskMinor)
	major := testStep("c", model.RiskMajor)
	blocked := testStep("d", model.RiskPatch)
	blocked.Blocked = "attestation downgrade"
	p := testPlan(low1, major, low2, blocked)

	got, err := resolveSteps(p, []string{"b", "a", "a"})
	if err != nil || !slices.Equal(stepIDs(got), []string{"a", "b"}) {
		t.Errorf("subset: %v %v (want plan order, no duplicates)", stepIDs(got), err)
	}
	if got, err := resolveSteps(p, []string{"c"}); err != nil || !slices.Equal(stepIDs(got), []string{"c"}) {
		t.Errorf("high-risk alone: %v %v", stepIDs(got), err)
	}
	for _, want := range [][]string{{"a", "c"}, {"c", "b"}, nil} { // nil = all runnable = mixed
		if _, err := resolveSteps(p, want); err == nil || !strings.Contains(err.Error(), "on its own") {
			t.Errorf("%v: got %v, want a mixed-risk refusal", want, err)
		}
	}
	if _, err := resolveSteps(p, []string{"d"}); err == nil {
		t.Error("a blocked step must be refused")
	}
	if _, err := resolveSteps(p, []string{"zz"}); err == nil {
		t.Error("an unknown step must be refused")
	}
	if got, err := resolveSteps(testPlan(low1, low2, blocked), nil); err != nil || !slices.Equal(stepIDs(got), []string{"a", "b"}) {
		t.Errorf("empty = all runnable: %v %v", stepIDs(got), err)
	}
	if _, err := resolveSteps(testPlan(blocked), nil); err == nil {
		t.Error("a plan with only blocked steps has nothing to approve")
	}
}

func TestSplitByRisk(t *testing.T) {
	blocked := testStep("x", model.RiskPatch)
	blocked.Blocked = "no"
	p := testPlan(
		testStep("sys", model.RiskSystem), testStep("p1", model.RiskPatch), blocked,
		testStep("maj", model.RiskMajor), testStep("m1", model.RiskMinor), testStep("rt", model.RiskRuntime),
		testStep("sw", model.RiskSwitch),
	)
	want := [][]string{{"p1", "m1", "rt"}, {"sys"}, {"maj"}, {"sw"}}
	if got := splitByRisk(p); !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := splitByRisk(testPlan(testStep("maj", model.RiskMajor))); !slices.EqualFunc(got, [][]string{{"maj"}}, slices.Equal) {
		t.Errorf("only high: %v", got)
	}
	if splitByRisk(nil) != nil {
		t.Error("nil plan")
	}
	// Every batch SplitByRisk produces must be accepted by approve's check.
	for _, b := range want {
		if _, err := resolveSteps(p, b); err != nil {
			t.Errorf("batch %v refused: %v", b, err)
		}
	}
}

func TestAgentMode(t *testing.T) {
	p := testPlan(testStep("s1", model.RiskPatch), testStep("s2", model.RiskPatch))
	req := request(t, p)
	req.Mode = config.ConsentAgent
	ap, err := approve(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if ap.Channel != model.ApprovalAgent || ap.PlanID != p.ID || ap.PlanHash != p.Hash || !slices.Equal(ap.StepIDs, []string{"s1", "s2"}) || ap.At.IsZero() {
		t.Errorf("approval = %+v", ap)
	}
	if outcomes(t, req.Store, "approved") != 1 {
		t.Error("agent approval must be recorded")
	}
	// Agent mode still refuses mixed batches and tampered plans.
	req.Plan = testPlan(testStep("s1", model.RiskPatch), testStep("s2", model.RiskMajor))
	if _, err := approve(context.Background(), req); err == nil {
		t.Error("agent mode must not approve a mixed-risk batch")
	}
}

func TestApproveWithDialog(t *testing.T) {
	f := &fakeDialog{results: []*safeexec.Result{clicked(buttonUpdate), clicked(buttonUpdate)}}
	f.install(t)
	p := testPlan(testStep("s1", model.RiskPatch))
	req := request(t, p)
	ap, err := approve(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if ap.Channel != model.ApprovalDialog || ap.PlanHash != p.Hash || !slices.Equal(ap.StepIDs, []string{"s1"}) {
		t.Errorf("approval = %+v", ap)
	}
	if len(f.boxes) != 1 || !f.boxes[0].ShowCommands || f.boxes[0].Confirm != buttonUpdate || !strings.Contains(f.boxes[0].Text, "amipatched wants to update 1 thing") {
		t.Errorf("dialog boxes = %+v", f.boxes)
	}
	if outcomes(t, req.Store, "requested") != 1 || outcomes(t, req.Store, "approved") != 1 {
		t.Error("requested and approved must be recorded")
	}
	// The busy lock was released, so a second request is shown.
	if _, err := approve(context.Background(), req); err != nil {
		t.Errorf("second request: %v; the lock must be released", err)
	}
}

func TestShowCommandsThenUpdate(t *testing.T) {
	f := &fakeDialog{results: []*safeexec.Result{clicked(buttonShowCommands), clicked(buttonUpdate)}}
	f.install(t)
	if _, err := approve(context.Background(), request(t, testPlan(testStep("s1", model.RiskPatch)))); err != nil {
		t.Fatal(err)
	}
	if len(f.boxes) != 2 {
		t.Fatalf("want 2 dialogs, got %d", len(f.boxes))
	}
	second := f.boxes[1]
	if second.ShowCommands || !strings.Contains(second.Text, "$ /opt/homebrew/bin/brew upgrade php@8.3") || second.Confirm != buttonUpdate {
		t.Errorf("commands dialog = %+v", second)
	}
}

func TestDeclinesAndRateLimit(t *testing.T) {
	f := &fakeDialog{results: []*safeexec.Result{clicked(buttonCancel), {Stdout: []byte("cancelled")}}}
	f.install(t)
	p := testPlan(testStep("s1", model.RiskPatch))
	req := request(t, p)
	t0 := time.Now()
	at := func(d time.Duration) { setSeam(t, &now, func() time.Time { return t0.Add(d) }) }

	at(0)
	if _, err := approve(context.Background(), req); !errors.Is(err, ErrDeclined) {
		t.Fatalf("first: got %v, want ErrDeclined", err)
	}
	at(9 * time.Minute)
	if _, err := approve(context.Background(), req); !errors.Is(err, ErrDeclined) {
		t.Fatalf("second: got %v, want ErrDeclined", err)
	}
	// Third request: refused without showing anything.
	if _, err := approve(context.Background(), req); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("got %v, want ErrRateLimited", err)
	}
	if len(f.boxes) != 2 {
		t.Errorf("a rate-limited request must not show a dialog (%d shown)", len(f.boxes))
	}
	if outcomes(t, req.Store, "declined") != 2 || outcomes(t, req.Store, "rate_limited") != 1 {
		t.Error("declines and the refusal must be recorded")
	}
	// At minute 10.5 only one decline is inside the 10-minute window, but
	// the refusal lasts 10 minutes after the second decline (minute 19).
	at(10*time.Minute + 30*time.Second)
	if _, err := approve(context.Background(), req); !errors.Is(err, ErrRateLimited) {
		t.Errorf("1.5 minutes after the 2nd decline: got %v, want ErrRateLimited", err)
	}
	at(19*time.Minute + 30*time.Second)
	f.results = []*safeexec.Result{clicked(buttonUpdate)}
	if _, err := approve(context.Background(), req); err != nil {
		t.Errorf("after the cooldown: %v", err)
	}
}

func TestTimeoutIsRecorded(t *testing.T) {
	f := &fakeDialog{results: []*safeexec.Result{{Stdout: []byte("gave up")}}}
	f.install(t)
	req := request(t, testPlan(testStep("s1", model.RiskPatch)))
	if _, err := approve(context.Background(), req); !errors.Is(err, ErrTimeout) {
		t.Fatalf("got %v, want ErrTimeout", err)
	}
	if outcomes(t, req.Store, "timed_out") != 1 || outcomes(t, req.Store, "declined") != 0 {
		t.Error("a timeout is recorded as timed_out, not as a decline")
	}
}

func TestBusyLock(t *testing.T) {
	st := memStore(t)
	ctx := context.Background()
	at := time.Now()
	release, err := acquirePending(ctx, st, at, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acquirePending(ctx, st, at.Add(time.Minute), time.Minute); !errors.Is(err, ErrBusy) {
		t.Errorf("second request while one is open: got %v, want ErrBusy", err)
	}
	v, _ := st.GetMeta(ctx, metaPending)
	if exp, _ := strconv.ParseInt(strings.SplitN(v, ":", 2)[0], 10, 64); exp != at.Add(time.Minute+pendingGrace).Unix() {
		t.Errorf("marker %q should hold the expiry time", v)
	}
	// An expired marker (crashed process) doesn't block forever.
	release2, err := acquirePending(ctx, st, at.Add(2*time.Minute), time.Minute)
	if err != nil {
		t.Fatalf("expired marker: %v", err)
	}
	release() // the first owner's release must not clear the second owner's lock
	if _, err := acquirePending(ctx, st, at.Add(2*time.Minute), time.Minute); !errors.Is(err, ErrBusy) {
		t.Errorf("a stale owner released someone else's lock: %v", err)
	}
	release2()
	r3, err := acquirePending(ctx, st, at.Add(2*time.Minute), time.Minute)
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	r3()
}

func TestBusyRefusesSecondApproval(t *testing.T) {
	f := &fakeDialog{}
	f.install(t)
	req := request(t, testPlan(testStep("s1", model.RiskPatch)))
	release, err := acquirePending(context.Background(), req.Store, time.Now(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, err := approve(context.Background(), req); !errors.Is(err, ErrBusy) {
		t.Errorf("got %v, want ErrBusy", err)
	}
	if len(f.boxes) != 0 {
		t.Error("no dialog while another request is open")
	}
}

// humanTerminal plays a person at the terminal: it reads the code amipatched
// printed and types it back.
type humanTerminal struct {
	fakeTerminal
	typed bool
}

var codeRE = regexp.MustCompile(`Type ([A-Z0-9]{4}) and press Enter`)

func (h *humanTerminal) Read(p []byte) (int, error) {
	for !h.typed {
		if m := codeRE.FindStringSubmatch(h.out.String()); m != nil {
			h.typed = true
			return copy(p, strings.ToLower(m[1])+"\n"), nil
		}
		time.Sleep(time.Millisecond)
	}
	select {} // then stay silent
}

func TestTerminalChannel(t *testing.T) {
	term := &humanTerminal{}
	setSeam(t, &openTerminal, func() (terminal, error) { return term, nil })
	req := request(t, testPlan(testStep("s1", model.RiskPatch)))
	ap, err := approve(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if ap.Channel != model.ApprovalTTY {
		t.Errorf("channel = %s", ap.Channel)
	}
}

func TestForceTTYSkipsDialog(t *testing.T) {
	f := &fakeDialog{results: []*safeexec.Result{clicked(buttonUpdate)}}
	f.install(t)
	term := &humanTerminal{}
	setSeam(t, &openTerminal, func() (terminal, error) { return term, nil })
	req := request(t, testPlan(testStep("s1", model.RiskPatch)))
	req.ForceTTY = true
	ap, err := approve(context.Background(), req)
	if err != nil || ap.Channel != model.ApprovalTTY || len(f.boxes) != 0 {
		t.Errorf("ap=%+v err=%v dialogs=%d", ap, err, len(f.boxes))
	}
}

func TestBrokenDialogFallsBackToTerminal(t *testing.T) {
	f := &fakeDialog{results: []*safeexec.Result{{ExitCode: 1, Stderr: []byte("No user interaction allowed. (-1713)")}}}
	f.install(t)
	term := &humanTerminal{}
	setSeam(t, &openTerminal, func() (terminal, error) { return term, nil })
	ap, err := approve(context.Background(), request(t, testPlan(testStep("s1", model.RiskPatch))))
	if err != nil || ap.Channel != model.ApprovalTTY {
		t.Errorf("ap=%+v err=%v", ap, err)
	}
}

func TestNoChannel(t *testing.T) {
	// TestMain's defaults: no dialog tools and no terminal.
	req := request(t, testPlan(testStep("s1", model.RiskPatch)))
	if _, err := approve(context.Background(), req); !errors.Is(err, ErrNoChannel) {
		t.Errorf("got %v, want ErrNoChannel", err)
	}
	f := &fakeDialog{err: errors.New("exec failed")}
	f.install(t)
	if _, err := approve(context.Background(), req); !errors.Is(err, ErrNoChannel) {
		t.Errorf("dialog failed and no terminal: got %v, want ErrNoChannel", err)
	}
}

func TestAvailable(t *testing.T) {
	if got := available(false); got != "" {
		t.Errorf("nothing available: %q", got)
	}
	setSeam(t, &openTerminal, func() (terminal, error) { return &fakeTerminal{}, nil })
	if got := available(false); got != "tty" {
		t.Errorf("terminal only: %q", got)
	}
	(&fakeDialog{}).install(t)
	if got := available(false); got != "dialog" {
		t.Errorf("dialog: %q", got)
	}
	if got := available(true); got != "tty" {
		t.Errorf("forced tty: %q", got)
	}
}

func TestRemoteSessionDisablesDialogs(t *testing.T) {
	setSeam(t, &systemPath, func(name string) (string, error) { return "/usr/bin/" + name, nil })
	setSeam(t, &getenv, func(k string) string {
		switch k {
		case "SSH_CONNECTION":
			return "10.0.0.2 5555 10.0.0.1 22"
		case "DISPLAY":
			return ":0"
		}
		return ""
	})
	if got := platformDialogs(); got != nil {
		t.Errorf("over SSH there must be no dialog, got %d backends", len(got))
	}
}

func TestConfigApproval(t *testing.T) {
	st := memStore(t)
	ctx := context.Background()
	if configApproved(ctx, st, "h1") {
		t.Fatal("nothing approved yet")
	}
	f := &fakeDialog{results: []*safeexec.Result{clicked(buttonApprove), clicked(buttonCancel)}}
	f.install(t)
	if err := approveConfig(ctx, st, "Let AI agents apply fixes.", "h1", false); err != nil {
		t.Fatal(err)
	}
	box := f.boxes[0]
	if box.Confirm != buttonApprove || box.ShowCommands || !box.Caution || !strings.Contains(box.Text, "amipatched settings change") {
		t.Errorf("settings dialog = %+v", box)
	}
	if !configApproved(ctx, st, "h1") || configApproved(ctx, st, "h2") || configApproved(ctx, st, "") {
		t.Error("only the approved hash counts")
	}
	if err := approveConfig(ctx, st, "Widen the policy.", "h2", false); !errors.Is(err, ErrDeclined) {
		t.Errorf("declined settings change: %v", err)
	}
	if !configApproved(ctx, st, "h1") || configApproved(ctx, st, "h2") {
		t.Error("a declined change must not replace the approved hash")
	}
	if err := approveConfig(ctx, st, "x", "", false); err == nil {
		t.Error("empty hash must be refused")
	}
}

func TestClampTimeout(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{0: defaultTimeout, -time.Second: defaultTimeout, time.Second: 10 * time.Second, time.Hour: maxTimeout, 2 * time.Minute: 2 * time.Minute} {
		if got := clampTimeout(in); got != want {
			t.Errorf("clampTimeout(%v) = %v, want %v", in, got, want)
		}
	}
}
