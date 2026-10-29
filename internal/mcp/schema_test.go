package mcp

// These tests keep data/schemas/*.schema.json honest. The schemas are a
// public contract (report/v1, inventory/v1, plan/v1) written by hand for
// readability, so nothing stops them drifting from the Go structs in
// internal/model except a test. They live here because the MCP server is the
// main consumer of those JSON shapes besides the CLI's --json output.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/amipatched/amipatched/internal/model"
)

var schemaFiles = map[string]reflect.Type{
	"report.v1.schema.json":    reflect.TypeFor[model.Report](),
	"inventory.v1.schema.json": reflect.TypeFor[model.Inventory](),
	"plan.v1.schema.json":      reflect.TypeFor[model.Plan](),
}

func loadSchema(t *testing.T, name string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "data", "schemas", name))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return m
}

// TestSchemasMatchModel walks each Go type and its schema side by side:
// every JSON field must be a schema property and vice versa, and "required"
// must list exactly the fields without omitempty.
func TestSchemasMatchModel(t *testing.T) {
	for name, typ := range schemaFiles {
		t.Run(name, func(t *testing.T) {
			root := loadSchema(t, name)
			if root["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
				t.Errorf("$schema = %v", root["$schema"])
			}
			checkType(t, root, root, typ, typ.Name(), map[reflect.Type]bool{})
		})
	}
}

func checkType(t *testing.T, root, s map[string]any, typ reflect.Type, path string, seen map[reflect.Type]bool) {
	t.Helper()
	if ref, ok := s["$ref"].(string); ok {
		name := strings.TrimPrefix(ref, "#/$defs/")
		def, ok := root["$defs"].(map[string]any)[name].(map[string]any)
		if !ok {
			t.Errorf("%s: dangling $ref %s", path, ref)
			return
		}
		s = def
	}
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if typ == reflect.TypeFor[time.Time]() {
		wantType(t, s, "string", path)
		return
	}
	switch typ.Kind() {
	case reflect.Struct:
		if seen[typ] {
			return
		}
		seen[typ] = true
		defer delete(seen, typ)
		wantType(t, s, "object", path)
		props, _ := s["properties"].(map[string]any)
		if s["additionalProperties"] != false {
			t.Errorf("%s: additionalProperties must be false", path)
		}
		var goNames, goRequired []string
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			if !f.IsExported() {
				continue
			}
			tag := f.Tag.Get("json")
			name, opts, _ := strings.Cut(tag, ",")
			if name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			goNames = append(goNames, name)
			if !strings.Contains(opts, "omitempty") && !strings.Contains(opts, "omitzero") {
				goRequired = append(goRequired, name)
			}
			ps, ok := props[name].(map[string]any)
			if !ok {
				t.Errorf("%s: schema lacks property %q", path, name)
				continue
			}
			checkType(t, root, ps, f.Type, path+"."+name, seen)
		}
		for p := range props {
			if !slices.Contains(goNames, p) {
				t.Errorf("%s: schema property %q has no Go field", path, p)
			}
		}
		var req []string
		if r, ok := s["required"].([]any); ok {
			for _, x := range r {
				req = append(req, x.(string))
			}
		}
		slices.Sort(req)
		slices.Sort(goRequired)
		if !slices.Equal(req, goRequired) {
			t.Errorf("%s: required = %v, Go non-omitempty fields = %v", path, req, goRequired)
		}
	case reflect.Slice, reflect.Array:
		wantType(t, s, "array", path)
		items, ok := s["items"].(map[string]any)
		if !ok {
			t.Errorf("%s: array without items", path)
			return
		}
		checkType(t, root, items, typ.Elem(), path+"[]", seen)
	case reflect.Map:
		wantType(t, s, "object", path)
		ap, ok := s["additionalProperties"].(map[string]any)
		if !ok {
			t.Errorf("%s: map without additionalProperties schema", path)
			return
		}
		checkType(t, root, ap, typ.Elem(), path+"{}", seen)
	case reflect.String:
		if _, isConst := s["const"]; !isConst {
			wantType(t, s, "string", path)
		}
	case reflect.Bool:
		wantType(t, s, "boolean", path)
	case reflect.Int, reflect.Int64, reflect.Int32:
		wantType(t, s, "integer", path)
	case reflect.Float64, reflect.Float32:
		wantType(t, s, "number", path)
	default:
		t.Errorf("%s: unhandled Go kind %s", path, typ.Kind())
	}
}

// wantType checks that schema s allows JSON type want (alone or with null).
func wantType(t *testing.T, s map[string]any, want, path string) {
	t.Helper()
	switch v := s["type"].(type) {
	case string:
		if v != want {
			t.Errorf("%s: type %q, want %q", path, v, want)
		}
	case []any:
		if !slices.Contains(v, any(want)) {
			t.Errorf("%s: type %v lacks %q", path, v, want)
		}
	default:
		t.Errorf("%s: no type (want %q)", path, want)
	}
}

// TestSchemasValidateSamples marshals realistic, fully populated values and
// validates them, so enums and formats are checked too.
func TestSchemasValidateSamples(t *testing.T) {
	now := time.Date(2026, 10, 26, 9, 0, 0, 0, time.UTC)
	ev := []model.Evidence{{Path: "~/code/shop-api/.do/app.yaml", Note: "DigitalOcean App Platform spec"}}
	item := model.Item{
		ID: "it_0123456789", Kind: model.KindRuntime, Name: "php", Version: "8.3.30", Ecosystem: model.RuntimeEcosystem,
		PURL: "pkg:generic/php@8.3.30", Location: "/opt/homebrew/Cellar/php@8.3/8.3.30", Manager: "brew",
		Projects: []string{"pr_1"}, OnPath: true, Evidence: ev, Confidence: model.Confirmed, Meta: map[string]string{"formula": "php@8.3"},
	}
	host := model.HostInfo{OS: "darwin", Arch: "arm64", OSVersion: "26.1", Headless: false, HostHash: "h_1"}
	cmd := model.Command{Argv: []string{"/opt/homebrew/bin/brew", "upgrade", "php@8.3"}, Dir: "~", Env: []string{"HOMEBREW_NO_AUTO_UPDATE=1"}}

	samples := map[string]any{
		"report.v1.schema.json": model.Report{
			Schema: model.ReportSchema, GeneratedAt: now, InventoryID: "inv_1", Host: host,
			Counts: map[model.Bucket]int{model.BucketActNow: 1, model.BucketFYI: 3},
			Findings: []model.Finding{{
				ID: "f_0123456789", Kind: model.FindingVulnerable, Title: "PHP 8.3.30 has 2 critical RCE bugs", Explanation: "…",
				Advice: []string{"Update to 8.3.36"}, Item: &item, OtherItems: []string{"it_2"},
				Advisories:   []model.AdvisoryRef{{ID: "CVE-2026-109618", Aliases: []string{"GHSA-w8hw-w9fx-j79w"}, Source: "php", URL: "https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w", Summary: "RCE via OOM corruption", Severity: "critical", Score: 9.2, Published: now, Fixed: []string{"8.3.36"}, KEV: true, EPSS: 0.4}},
				FixedVersion: "8.3.36", FixAvailable: true, Confidence: model.Confirmed, Exploitation: model.ExploitPoC,
				Exposure: model.ExposureInternet, Impact: model.ImpactHigh, KEV: true, EPSS: 0.4, Reachability: "reachable",
				Bucket: model.BucketActNow, BucketReason: "…", Evidence: ev,
				Projects:  []model.ProjectRef{{ID: "pr_1", Name: "shop-api", Path: "~/code/shop-api", Deployed: true, Deploy: ev, Active: true}},
				Sources:   []model.SourceRef{{Name: "php", URL: "https://www.php.net/", FetchedAt: now}},
				Plannable: true, Code: "x", FirstSeen: now, Suspicious: true,
			}},
			Freshness: []model.SourceStatus{{Name: "osv", LastSuccess: now, LastAttempt: now, LastError: "x", MaxAge: 48 * time.Hour, Stale: false, Records: 10}},
			Warnings:  []string{"w"},
			Diff:      &model.ReportDiff{PreviousAt: now, New: []string{"f_1"}, Resolved: []string{"f_2"}, ResolvedTitles: map[string]string{"f_2": "old"}},
			Consent:   "human", MatchMode: model.MatchOnline, Stats: model.ReportStats{Items: 1, Projects: 1, Runtimes: 1},
		},
		"inventory.v1.schema.json": model.Inventory{
			Schema: model.InventorySchema, ID: "inv_1", ScannedAt: now, Duration: 3 * time.Second, Host: host,
			Roots: []string{"~/code"}, Categories: model.AllCategories, Items: []model.Item{item},
			Projects:     []model.Project{{ID: "pr_1", Name: "shop-api", Path: "~/code/shop-api", Ecosystems: []string{"npm"}, Manifests: []string{"package.json"}, Lockfiles: []string{"package-lock.json"}, Git: true, LastActivity: now, Deploy: ev, RuntimePins: []model.RuntimePin{{Runtime: "node", Constraint: "20", File: ".nvmrc"}}}},
			Observations: []model.Observation{{Kind: model.ObsPosture, Code: "pnpm-no-release-age", Subject: "pnpm 10.12.0", Title: "t", Detail: "d", Advice: []string{"a"}, Impact: model.ImpactMedium, Evidence: ev, Projects: []string{"pr_1"}, Items: []string{"it_1"}, Refs: []model.Reference{{Type: "WEB", URL: "https://pnpm.io/settings"}}, Meta: map[string]string{"k": "v"}}},
			Listening:    []model.ListeningPort{{Proto: "tcp", Address: "0.0.0.0", Port: 8080, Process: "node", Public: true}},
			Delegated: []model.DelegatedAdvisory{{ItemID: "it_1", Tool: "brew vulns", Advisory: model.Advisory{
				ID: "CVE-1", Aliases: []string{"GHSA-1"}, Source: "brew", Summary: "s", Details: "d", Published: now, Modified: now, Withdrawn: &now,
				Severity: []model.Severity{{Type: "CVSS_V4", Vector: "CVSS:4.0/AV:N", Score: 9.2, Label: "critical", Source: "CNA"}},
				Affected: []model.Affected{{Ecosystem: "runtime", Package: "php", Ranges: []model.Range{{Type: model.RangeSemver, Events: []model.Event{{Introduced: "8.3.0"}, {Fixed: "8.3.36"}}}}, Versions: []string{"8.3.30"}, Scheme: "semver", Imports: []string{"x"}}},
				Refs:     []model.Reference{{URL: "https://php.net"}}, CWEs: []string{"CWE-787"}, Malicious: false, Confidence: model.Likely,
			}}},
			Warnings: []string{"w"},
		},
		"plan.v1.schema.json": model.Plan{
			Schema: model.PlanSchema, ID: "p_1", Hash: "abc", CreatedAt: now, FindingIDs: []string{"f_1"}, Summary: "s",
			Risk: model.RiskPatch, Reversible: model.Reversible,
			Steps: []model.Step{{
				ID: "s_1", Manager: "brew", Summary: "s", Target: model.StepTarget{ItemID: "it_1", Name: "php", From: "8.3.30", To: "8.3.36", Project: "~/code/x"},
				Commands: []model.Command{cmd}, ChangesFiles: []string{"package-lock.json"},
				Preconditions: []model.Precondition{{Kind: "file-sha256", Target: "package-lock.json", Expected: "abc"}},
				Risk:          model.RiskPatch, Reversibility: model.Reversible,
				Cooldown:   &model.CooldownStatus{PublishedAt: &now, AgeHours: 100, Required: 72, Bypassed: false, Reason: "r", Unknown: false},
				Provenance: &model.ProvenanceStatus{Checked: true, Previous: true, Current: true, Note: "n"},
				NeedsBuild: true, Undo: model.UndoSpec{Kind: "restore-files", Argv: [][]string{{"/usr/bin/npm", "ci", "--ignore-scripts"}}, Files: []string{"package-lock.json"}, Note: "n"},
				Tests: &cmd, FindingIDs: []string{"f_1"}, Warnings: []string{"w"}, Blocked: "", RestoreFrom: "j",
			}},
			Skipped: []model.SkippedFix{{FindingID: "f_2", Reason: "r", Manual: []string{"m"}}},
		},
	}

	c := jsonschema.NewCompiler()
	for name := range schemaFiles {
		if err := c.AddResource(name, loadSchema(t, name)); err != nil {
			t.Fatal(err)
		}
	}
	for name, v := range samples {
		t.Run(name, func(t *testing.T) {
			sch, err := c.Compile(name)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(v)
			doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
			if err != nil {
				t.Fatal(err)
			}
			if err := sch.Validate(doc); err != nil {
				t.Errorf("sample does not validate: %v", err)
			}
			// A zero value has an empty schema id and empty enums, so it must
			// fail: this proves the schema actually constrains something.
			b, _ = json.Marshal(reflect.New(reflect.TypeOf(v)).Interface())
			doc, _ = jsonschema.UnmarshalJSON(bytes.NewReader(b))
			if err := sch.Validate(doc); err == nil {
				t.Error("zero value validated; schema is too loose")
			}
		})
	}
}
