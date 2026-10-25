// Package safeexec runs external programs the only way amipatched allows:
// absolute argv, no shell, a cleaned environment, a timeout and capped output.
package safeexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// envAllow are variables passed through to child processes. Everything else is
// dropped, which removes injection vectors like NODE_OPTIONS, PYTHONPATH,
// PYTHONSTARTUP, DYLD_INSERT_LIBRARIES, LD_PRELOAD, RUBYOPT, PERL5OPT,
// JAVA_TOOL_OPTIONS, BASH_ENV and ENV.
var envAllow = map[string]bool{
	"PATH": true, "HOME": true, "USER": true, "LOGNAME": true, "SHELL": false,
	"LANG": true, "LC_ALL": true, "LC_CTYPE": true, "TERM": false, "TMPDIR": true, "TZ": true,
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true, "http_proxy": true, "https_proxy": true, "no_proxy": true,
	"SSL_CERT_FILE": true, "SSL_CERT_DIR": true,
	// Manager locations (needed to find installs); values are paths, not code.
	"NVM_DIR": true, "FNM_DIR": true, "VOLTA_HOME": true, "PYENV_ROOT": true, "RBENV_ROOT": true,
	"ASDF_DATA_DIR": true, "ASDF_DIR": true, "MISE_DATA_DIR": true, "MISE_CONFIG_DIR": true,
	"SDKMAN_DIR": true, "RUSTUP_HOME": true, "CARGO_HOME": true, "GOPATH": true, "GOROOT": false,
	"HOMEBREW_PREFIX": true, "HOMEBREW_CELLAR": true, "HOMEBREW_NO_AUTO_UPDATE": true, "HOMEBREW_NO_ENV_HINTS": true,
	"HOMEBREW_NO_INSTALL_CLEANUP": true,
	// Registry configuration (users behind mirrors). Token-bearing config stays in files the tools read themselves.
	"NPM_CONFIG_REGISTRY": true, "npm_config_registry": true, "PIP_INDEX_URL": true, "UV_INDEX_URL": true,
	"COMPOSER_HOME": true, "GOPROXY": true, "GOFLAGS": false, "GONOSUMDB": true, "GOPRIVATE": true,
	// Windows essentials
	"SYSTEMROOT": true, "SystemRoot": true, "WINDIR": true, "COMSPEC": false, "PATHEXT": true,
	"APPDATA": true, "LOCALAPPDATA": true, "USERPROFILE": true, "PROGRAMFILES": true, "ProgramFiles": true,
	"ProgramFiles(x86)": true, "ProgramData": true, "TEMP": true, "TMP": true,
	// Linux desktop session (dialogs/notifications only)
	"DISPLAY": true, "WAYLAND_DISPLAY": true, "XDG_RUNTIME_DIR": true, "DBUS_SESSION_BUS_ADDRESS": true, "XAUTHORITY": true,
}

// EnvAllowed reports whether a variable name may be passed to child processes.
func EnvAllowed(key string) bool { return envAllow[key] }

// CleanEnv returns the filtered current environment plus extra KEY=VALUE pairs.
// Extra pairs must also be on the allowlist, except the fixed safety settings
// amipatched sets itself (prefixed via Fixed).
func CleanEnv(extra ...string) []string {
	var out []string
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if ok && allowed(envAllow, k) {
			out = append(out, kv)
		}
	}
	for _, kv := range extra {
		k, _, ok := strings.Cut(kv, "=")
		if ok && (allowed(envAllow, k) || allowed(fixedEnv, k)) {
			out = append(out, kv)
		}
	}
	return out
}

// allowed looks a variable name up in an allowlist. Windows variable names
// ignore case (the real one is usually "Path", not "PATH").
func allowed(list map[string]bool, k string) bool {
	if list[k] {
		return true
	}
	if runtime.GOOS == "windows" {
		for name, ok := range list {
			if ok && strings.EqualFold(name, k) {
				return true
			}
		}
	}
	return false
}

// fixedEnv are safety settings amipatched itself may set for children.
var fixedEnv = map[string]bool{
	"HOMEBREW_NO_AUTO_UPDATE": true, "HOMEBREW_NO_ENV_HINTS": true, "HOMEBREW_NO_INSTALL_CLEANUP": true, "HOMEBREW_NO_ASK": true,
	"npm_config_ignore_scripts": true, "npm_config_audit": true, "npm_config_fund": true, "npm_config_update_notifier": true,
	"PIP_NO_INPUT": true, "PIP_DISABLE_PIP_VERSION_CHECK": true, "PYTHONNOUSERSITE": true, "PYTHONDONTWRITEBYTECODE": true,
	"COMPOSER_NO_INTERACTION": true, "COMPOSER_ALLOW_SUPERUSER": false, "CI": true, "NO_COLOR": true,
	"GOTOOLCHAIN": true, "GOFLAGS": true, "DEBIAN_FRONTEND": true, "NONINTERACTIVE": true,
}

// FixedEnvAllowed reports whether amipatched may set this safety variable itself.
func FixedEnvAllowed(key string) bool { return fixedEnv[key] }

// Options control a run.
type Options struct {
	Dir     string
	Env     []string // extra KEY=VALUE, filtered by CleanEnv
	Timeout time.Duration
	MaxOut  int // bytes of stdout/stderr kept (tail)
	Stdin   []byte
	// Interactive keeps the child in the terminal's foreground process group so
	// it can prompt there (sudo asking for a password). Without it the child gets
	// its own group, which lets a timeout kill the whole tree but makes any
	// terminal read stop the process.
	Interactive bool
}

// Result of a run.
type Result struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
	Duration time.Duration
}

// ErrNotAbsolute is returned for relative argv[0].
var ErrNotAbsolute = errors.New("argv[0] must be an absolute path")

// Run executes argv. argv[0] must be absolute; there is never a shell.
func Run(ctx context.Context, argv []string, opt Options) (*Result, error) {
	if len(argv) == 0 {
		return nil, errors.New("empty argv")
	}
	if !filepath.IsAbs(argv[0]) {
		return nil, ErrNotAbsolute
	}
	for _, a := range argv {
		if strings.ContainsRune(a, 0) {
			return nil, errors.New("argv contains NUL")
		}
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 2 * time.Minute
	}
	if opt.MaxOut <= 0 {
		opt.MaxOut = 1 << 20
	}
	ctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = opt.Dir
	cmd.Env = CleanEnv(opt.Env...)
	if opt.Stdin != nil {
		cmd.Stdin = bytes.NewReader(opt.Stdin)
	}
	stdout := &tailBuffer{max: opt.MaxOut}
	stderr := &tailBuffer{max: opt.MaxOut}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if !opt.Interactive {
		setProcAttrs(cmd)
	}
	// If a grandchild escapes and keeps our output pipes open, stop waiting for
	// it shortly after the process we started has exited or been killed.
	cmd.WaitDelay = 10 * time.Second
	start := time.Now()
	err := cmd.Run()
	res := &Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes(), Duration: time.Since(start), ExitCode: -1}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	if ctx.Err() == context.DeadlineExceeded {
		return res, fmt.Errorf("%s timed out after %s", filepath.Base(argv[0]), opt.Timeout)
	}
	if ctx.Err() != nil {
		// The caller cancelled: a killed child must not look like a clean exit.
		return res, fmt.Errorf("%s was stopped: %w", filepath.Base(argv[0]), ctx.Err())
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return res, nil // non-zero exit is reported via ExitCode, not as an error
	}
	return res, err
}

// LookPath finds an executable on a fixed list of trusted directories plus
// PATH, returning an absolute path with symlinks resolved. Relative PATH
// entries (like ".") are ignored to avoid planting attacks.
func LookPath(name string, extraDirs ...string) (string, error) {
	if strings.ContainsAny(name, `/\`) {
		return "", errors.New("name must not contain a path separator")
	}
	dirs := append([]string{}, extraDirs...)
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if filepath.IsAbs(d) {
			dirs = append(dirs, d)
		}
	}
	dirs = append(dirs, systemDirs()...)
	exts := []string{""}
	if runtime.GOOS == "windows" {
		exts = []string{".exe", ".cmd", ".bat"}
	}
	for _, d := range dirs {
		for _, ext := range exts {
			p := filepath.Join(d, name+ext)
			st, err := os.Stat(p)
			if err != nil || st.IsDir() {
				continue
			}
			if runtime.GOOS != "windows" && st.Mode()&0o111 == 0 {
				continue
			}
			if r, err := filepath.EvalSymlinks(p); err == nil {
				return r, nil
			}
			return p, nil
		}
	}
	return "", fmt.Errorf("%s not found", name)
}

// SystemPath returns the absolute path of a system tool from fixed locations only
// (never PATH), e.g. osascript, lsof, zenity.
func SystemPath(name string) (string, error) {
	for _, d := range rootOwnedDirs() {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("system tool %s not found", name)
}

// rootOwnedDirs are directories only an administrator can write to. SystemPath
// uses them so a tool planted in a user-writable directory (such as
// /opt/homebrew/bin or /usr/local/bin) can never stand in for osascript, lsof,
// sudo or the dialog programs.
func rootOwnedDirs() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}
	case "windows":
		return systemDirs()
	default:
		return []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}
	}
}

// systemDirs are fallback locations for LookPath (after PATH).
func systemDirs() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin", "/opt/homebrew/bin", "/usr/local/bin"}
	case "windows":
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		return []string{filepath.Join(root, "System32"), filepath.Join(root, "System32", "WindowsPowerShell", "v1.0")}
	default:
		return []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin"}
	}
}

type tailBuffer struct {
	buf bytes.Buffer
	max int
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	n := len(p)
	t.buf.Write(p)
	if t.buf.Len() > 2*t.max {
		b := t.buf.Bytes()
		keep := append([]byte{}, b[len(b)-t.max:]...)
		t.buf.Reset()
		t.buf.Write(keep)
	}
	return n, nil
}

func (t *tailBuffer) Bytes() []byte {
	b := t.buf.Bytes()
	if len(b) > t.max {
		return b[len(b)-t.max:]
	}
	return b
}
