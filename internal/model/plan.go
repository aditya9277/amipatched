package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// RiskClass is how likely an update is to break something.
type RiskClass string

const (
	RiskPatch   RiskClass = "patch"           // same release line, low risk
	RiskMinor   RiskClass = "minor"           // medium risk
	RiskMajor   RiskClass = "major"           // high risk, always explicit
	RiskRuntime RiskClass = "runtime-install" // side-by-side runtime install
	RiskSwitch  RiskClass = "runtime-switch"  // changing which runtime a project uses
	RiskSystem  RiskClass = "system"          // needs sudo / system package manager
)

// RiskRank orders risk classes, higher is riskier.
func RiskRank(r RiskClass) int {
	switch r {
	case RiskPatch:
		return 0
	case RiskRuntime:
		return 1
	case RiskMinor:
		return 2
	case RiskSwitch:
		return 3
	case RiskMajor:
		return 4
	case RiskSystem:
		return 5
	}
	return 5
}

// HighRisk reports classes that must never be bundled with others in one approval.
func HighRisk(r RiskClass) bool { return r == RiskMajor || r == RiskSwitch || r == RiskSystem }

// Reversibility says whether and how a step can be undone.
type Reversibility string

const (
	Reversible       Reversibility = "reversible"        // journal restore or pin switch, offline
	ReversibleOnline Reversibility = "reversible-online" // restore needs network re-install
	Irreversible     Reversibility = "irreversible"
)

// ReversibilityRank orders reversibility, higher is worse.
func ReversibilityRank(r Reversibility) int {
	switch r {
	case Reversible:
		return 0
	case ReversibleOnline:
		return 1
	}
	return 2
}

// Precondition must still hold at apply time, or the plan is stale.
type Precondition struct {
	Kind     string `json:"kind"`     // "file-sha256", "file-absent", "binary-sha256", "item-version"
	Target   string `json:"target"`   // path, or item name for item-version
	Expected string `json:"expected"` // hash or version
}

// CooldownStatus records release-age gating for a proposed version.
type CooldownStatus struct {
	PublishedAt *time.Time `json:"published_at,omitempty"`
	AgeHours    float64    `json:"age_hours,omitempty"`
	Required    float64    `json:"required_hours"`
	Bypassed    bool       `json:"bypassed"`
	Reason      string     `json:"reason,omitempty"`
	Unknown     bool       `json:"unknown,omitempty"` // publish time could not be determined
}

// ProvenanceStatus records attestation continuity for a proposed version.
type ProvenanceStatus struct {
	Checked   bool   `json:"checked"`
	Previous  bool   `json:"previous_had_attestation"`
	Current   bool   `json:"current_has_attestation"`
	Downgrade bool   `json:"downgrade"`
	Note      string `json:"note,omitempty"`
}

// UndoSpec says how to reverse a step.
type UndoSpec struct {
	Kind  string     `json:"kind"`            // "restore-files", "argv", "none"
	Argv  [][]string `json:"argv,omitempty"`  // commands to run after restoring files (e.g. "npm ci --ignore-scripts")
	Files []string   `json:"files,omitempty"` // files restored from the journal
	Note  string     `json:"note,omitempty"`
}

// StepTarget names what a step changes.
type StepTarget struct {
	ItemID  string `json:"item_id,omitempty"`
	Name    string `json:"name"`
	From    string `json:"from,omitempty"`
	To      string `json:"to,omitempty"`
	Project string `json:"project,omitempty"` // project path
}

// Command is one argv to run. Argv[0] is an absolute path resolved at plan time.
type Command struct {
	Argv []string `json:"argv"`
	Dir  string   `json:"dir"`
	// Env holds extra KEY=VALUE pairs; only keys on the executor allowlist are accepted.
	Env []string `json:"env,omitempty"`
}

// Step is one unit of change with its own risk, preconditions and undo.
type Step struct {
	ID            string            `json:"id"`
	Manager       string            `json:"manager"`
	Summary       string            `json:"summary"` // plain-language, written by us
	Target        StepTarget        `json:"target"`
	Commands      []Command         `json:"commands"`
	ChangesFiles  []string          `json:"changes_files,omitempty"`
	Preconditions []Precondition    `json:"preconditions,omitempty"`
	Risk          RiskClass         `json:"risk"`
	Reversibility Reversibility     `json:"reversibility"`
	Cooldown      *CooldownStatus   `json:"cooldown,omitempty"`
	Provenance    *ProvenanceStatus `json:"provenance,omitempty"`
	NeedsBuild    bool              `json:"needs_build_scripts,omitempty"`
	// VerifyAtLeast: the manager can't install an exact version (brew, apt,
	// dnf, apk), so verification accepts the target version or newer.
	VerifyAtLeast bool     `json:"verify_at_least,omitempty"`
	Undo          UndoSpec `json:"undo"`
	Tests         *Command `json:"tests,omitempty"` // detected test command, run only on approval
	FindingIDs    []string `json:"finding_ids"`
	Warnings      []string `json:"warnings,omitempty"`
	Blocked       string   `json:"blocked,omitempty"` // non-empty: step cannot run, with the reason
	// RestoreFrom is set on undo steps: the journal directory of the change being
	// undone. The executor restores Undo.Files from it before running Commands.
	RestoreFrom string `json:"restore_from,omitempty"`
}

// Plan is a proposed set of steps. Its Hash binds approval to exact content.
type Plan struct {
	Schema     string        `json:"schema"`
	ID         string        `json:"id"`
	Hash       string        `json:"hash"`
	CreatedAt  time.Time     `json:"created_at"`
	FindingIDs []string      `json:"finding_ids"`
	Steps      []Step        `json:"steps"`
	Summary    string        `json:"summary"`
	Risk       RiskClass     `json:"risk"`
	Reversible Reversibility `json:"reversibility"`
	Skipped    []SkippedFix  `json:"skipped,omitempty"` // findings we can't plan, with the reason
}

// SkippedFix explains why a finding has no automated step.
type SkippedFix struct {
	FindingID string   `json:"finding_id"`
	Reason    string   `json:"reason"`
	Manual    []string `json:"manual,omitempty"` // human instructions (never executed)
}

// ComputeHash returns the SHA-256 of the plan with Hash cleared.
func (p *Plan) ComputeHash() string {
	cp := *p
	cp.Hash = ""
	b, _ := json.Marshal(cp)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Seal sets Risk, Reversible and Hash from the steps.
func (p *Plan) Seal() {
	p.Risk = RiskPatch
	p.Reversible = Reversible
	for _, s := range p.Steps {
		if RiskRank(s.Risk) > RiskRank(p.Risk) {
			p.Risk = s.Risk
		}
		if ReversibilityRank(s.Reversibility) > ReversibilityRank(p.Reversible) {
			p.Reversible = s.Reversibility
		}
	}
	p.Hash = p.ComputeHash()
}

// ApprovalChannel is how a human (or, in agent mode, an agent) approved a plan.
type ApprovalChannel string

const (
	ApprovalDialog ApprovalChannel = "dialog"
	ApprovalTTY    ApprovalChannel = "tty"
	ApprovalPolicy ApprovalChannel = "policy"
	ApprovalAgent  ApprovalChannel = "agent" // consent: agent mode; the agent's own prompt is trusted
)

// Approval binds a decision to a plan hash.
type Approval struct {
	Channel  ApprovalChannel `json:"channel"`
	PlanID   string          `json:"plan_id"`
	PlanHash string          `json:"plan_hash"`
	StepIDs  []string        `json:"step_ids"` // approved subset
	At       time.Time       `json:"at"`
	Note     string          `json:"note,omitempty"`
}

// ChangeStatus is the outcome of an apply or undo.
type ChangeStatus string

const (
	ChangeApplied    ChangeStatus = "applied"
	ChangeRolledBack ChangeStatus = "rolled-back" // failed and automatically restored
	ChangePartial    ChangeStatus = "partial"     // some steps applied, some failed and were rolled back
	ChangeUndone     ChangeStatus = "undone"
	ChangeFailed     ChangeStatus = "failed" // failed and could not be fully restored: needs attention
	ChangeDeclined   ChangeStatus = "declined"
)

// CommandResult records one executed command.
type CommandResult struct {
	Argv       []string      `json:"argv"`
	Dir        string        `json:"dir"`
	ExitCode   int           `json:"exit_code"`
	Duration   time.Duration `json:"duration_ns"`
	StdoutTail string        `json:"stdout_tail,omitempty"`
	StderrTail string        `json:"stderr_tail,omitempty"`
}

// StepResult records one executed step.
type StepResult struct {
	StepID     string          `json:"step_id"`
	OK         bool            `json:"ok"`
	Commands   []CommandResult `json:"commands"`
	Verified   bool            `json:"verified"`
	VerifyNote string          `json:"verify_note,omitempty"`
	TestsRun   bool            `json:"tests_run"`
	TestsOK    bool            `json:"tests_ok"`
	Error      string          `json:"error,omitempty"`
	RolledBack bool            `json:"rolled_back"`
}

// Change is the journal record of an apply or undo.
type Change struct {
	ID         string       `json:"id"`
	PlanID     string       `json:"plan_id"`
	UndoOf     string       `json:"undo_of,omitempty"`
	Status     ChangeStatus `json:"status"`
	Approval   Approval     `json:"approval"`
	StartedAt  time.Time    `json:"started_at"`
	FinishedAt time.Time    `json:"finished_at"`
	JournalDir string       `json:"journal_dir"`
	Steps      []StepResult `json:"steps"`
	Summary    string       `json:"summary"`
}
