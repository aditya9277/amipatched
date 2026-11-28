package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDefaultsAreSafe(t *testing.T) {
	c := Default()
	if c.Consent != ConsentHuman || len(c.Policies) != 0 || c.CooldownHours < 24 || c.Elevated() {
		t.Fatalf("unsafe default: %+v", c)
	}
	// Online matching is the default (decision D4, revised): it is a privacy
	// choice, not a safety one, and the user can switch it off.
	if !c.Online {
		t.Fatal("online matching should be the default")
	}
}

func TestLocalModeIsRespected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(p, []byte("online: false\n"), 0o600)
	c, err := Load(p)
	if err != nil || c.Online {
		t.Fatalf("online: false must stick: %+v %v", c, err)
	}
}

func TestLoadMissingAndEmpty(t *testing.T) {
	dir := t.TempDir()
	c, err := Load(filepath.Join(dir, "nope.yaml"))
	if err != nil || c.Consent != ConsentHuman {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty.yaml")
	os.WriteFile(empty, nil, 0o600)
	if _, err := Load(empty); err != nil {
		t.Fatalf("empty file: %v", err)
	}
}

func TestValidateRejectsUnsafe(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"bad consent":       "consent: yolo\n",
		"minor policy":      "policies:\n  - name: x\n    class: minor\n    ecosystems: [npm]\n",
		"policy no ecos":    "policies:\n  - name: x\n    class: patch\n",
		"relative root":     "roots: [code]\n",
		"unknown key":       "auto_approve: true\n",
		"negative cooldown": "cooldown_hours: -1\n",
	}
	for name, body := range cases {
		p := filepath.Join(dir, name+".yaml")
		os.WriteFile(p, []byte(body), 0o600)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestSensitiveHashTracksElevatedSettings(t *testing.T) {
	a := Default()
	b := Default()
	if a.SensitiveHash() != b.SensitiveHash() {
		t.Fatal("hash not deterministic")
	}
	b.Consent = ConsentAgent
	if a.SensitiveHash() == b.SensitiveHash() || !b.Elevated() {
		t.Fatal("consent change must change the hash")
	}
	c := Default()
	c.Policies = []Policy{{Name: "p", Class: "patch", Ecosystems: []string{"npm"}}}
	if c.SensitiveHash() == a.SensitiveHash() {
		t.Fatal("policy change must change the hash")
	}
	// Non-sensitive settings don't invalidate approval.
	d := Default()
	d.CooldownHours = 24
	if d.SensitiveHash() != a.SensitiveHash() {
		t.Fatal("cooldown must not affect the sensitive hash")
	}
}

func TestSaveIsPrivate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "config.yaml")
	c := Default()
	c.Roots = []string{"~/code"}
	if err := c.Save(p); err != nil {
		t.Fatal(err)
	}
	// Windows has no Unix permission bits; the file is private because it
	// lives in the user's profile, which only that user can read.
	if st, _ := os.Stat(p); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("perms %v", st.Mode().Perm())
	}
	got, err := Load(p)
	if err != nil || len(got.Roots) != 1 {
		t.Fatal(err)
	}
}
