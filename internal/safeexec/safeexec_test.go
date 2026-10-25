package safeexec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCleanEnvDropsInjectionVectors(t *testing.T) {
	for _, k := range []string{"NODE_OPTIONS", "PYTHONPATH", "PYTHONSTARTUP", "DYLD_INSERT_LIBRARIES", "LD_PRELOAD", "RUBYOPT", "PERL5OPT", "JAVA_TOOL_OPTIONS", "BASH_ENV", "ENV", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY"} {
		t.Setenv(k, "evil")
	}
	t.Setenv("HOME", "/home/u")
	env := CleanEnv("NODE_OPTIONS=--require /tmp/x.js", "npm_config_ignore_scripts=true")
	joined := strings.Join(env, "\n")
	for _, bad := range []string{"NODE_OPTIONS", "PYTHONPATH", "DYLD_INSERT", "LD_PRELOAD", "RUBYOPT", "BASH_ENV", "GITHUB_TOKEN", "AWS_SECRET"} {
		if strings.Contains(joined, bad) {
			t.Errorf("%s leaked into child env", bad)
		}
	}
	if !strings.Contains(joined, "HOME=/home/u") || !strings.Contains(joined, "npm_config_ignore_scripts=true") {
		t.Errorf("expected HOME and fixed safety setting: %v", env)
	}
}

func TestRunRejectsRelativeAndNUL(t *testing.T) {
	if _, err := Run(context.Background(), []string{"ls"}, Options{}); !errors.Is(err, ErrNotAbsolute) {
		t.Fatalf("want ErrNotAbsolute, got %v", err)
	}
	if _, err := Run(context.Background(), []string{"/bin/echo", "a\x00b"}, Options{}); err == nil {
		t.Fatal("NUL in argv must be rejected")
	}
}

func TestRunNoShellAndTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	echo, err := SystemPath("echo")
	if err != nil {
		t.Skip("no echo")
	}
	// Shell metacharacters must arrive literally: there is no shell.
	res, err := Run(context.Background(), []string{echo, "$(whoami);", "&&", "rm", "-rf", "/"}, Options{})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("run: %v %+v", err, res)
	}
	if got := strings.TrimSpace(string(res.Stdout)); got != "$(whoami); && rm -rf /" {
		t.Fatalf("argv was interpreted: %q", got)
	}
	sleep, err := SystemPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	start := time.Now()
	_, err = Run(context.Background(), []string{sleep, "5"}, Options{Timeout: 200 * time.Millisecond})
	if err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("timeout not enforced: %v after %s", err, time.Since(start))
	}
}

func TestLookPathIgnoresRelativePathEntries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	dir := t.TempDir()
	planted := filepath.Join(dir, "amipatched-test-tool")
	os.WriteFile(planted, []byte("#!/bin/sh\n"), 0o755)
	wd, _ := os.Getwd()
	defer os.Chdir(wd)
	os.Chdir(dir)
	t.Setenv("PATH", ".:"+os.Getenv("PATH"))
	if p, err := LookPath("amipatched-test-tool"); err == nil {
		t.Fatalf("relative PATH entry was used: %s", p)
	}
	if _, err := LookPath("../evil"); err == nil {
		t.Fatal("path separators must be rejected")
	}
}

func TestTailBuffer(t *testing.T) {
	tb := &tailBuffer{max: 4}
	tb.Write([]byte("abcdefghij"))
	if string(tb.Bytes()) != "ghij" {
		t.Fatalf("tail = %q", tb.Bytes())
	}
}
