package exposure

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
)

const procNetTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   106        0 1002 1 0000000000000000 100 0 0 10 0
   2: 0501A8C0:0016 0A01A8C0:D431 01 00000000:00000000 02:000A7B6C 00000000     0        0 1005 4 0000000000000000 20 4 30 10 -1
`

const procNetTCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0BB8 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1003 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1004 1 0000000000000000 100 0 0 10 0
`

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeSocketFD creates /proc/<pid>/fd/<fd> pointing at "socket:[inode]".
func fakeSocketFD(t *testing.T, root, pid, fd, inode string) {
	t.Helper()
	dir := filepath.Join(root, "proc", pid, "fd")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:["+inode+"]", filepath.Join(dir, fd)); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxListening(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "proc/net/tcp"), procNetTCP)
	writeFile(t, filepath.Join(root, "proc/net/tcp6"), procNetTCP6)
	fakeSocketFD(t, root, "123", "3", "1001")
	writeFile(t, filepath.Join(root, "proc/123/comm"), "sshd\n")
	fakeSocketFD(t, root, "456", "4", "1003") // no comm file: falls back to pid
	if err := os.MkdirAll(filepath.Join(root, "proc/self"), 0o755); err != nil {
		t.Fatal(err)
	}

	env := invenv.Env{Home: t.TempDir(), Root: root, GOOS: "linux"}
	got, warnings := Listening(context.Background(), env)
	if len(warnings) != 0 {
		t.Fatalf("warnings: %v", warnings)
	}
	want := []model.ListeningPort{
		{Proto: "tcp", Address: "0.0.0.0", Port: 22, Process: "sshd", Public: true},
		{Proto: "tcp6", Address: "::", Port: 80, Public: true},
		{Proto: "tcp6", Address: "::1", Port: 3000, Process: "pid 456", Public: false},
		{Proto: "tcp", Address: "127.0.0.1", Port: 5432, Public: false},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Listening =\n%+v\nwant\n%+v", got, want)
	}
}

func TestLinuxListeningMissingProc(t *testing.T) {
	env := invenv.Env{Home: t.TempDir(), Root: t.TempDir(), GOOS: "linux"}
	got, warnings := Listening(context.Background(), env)
	if len(got) != 0 || len(warnings) != 0 {
		t.Errorf("got %v, warnings %v; want nothing", got, warnings)
	}
}

func TestDecodeProcAddr(t *testing.T) {
	tests := []struct {
		in       string
		wantAddr string
		wantPort int
		ok       bool
	}{
		{"0100007F:1F90", "127.0.0.1", 8080, true},
		{"00000000:0016", "0.0.0.0", 22, true},
		{"0000000000000000FFFF00000100007F:0050", "127.0.0.1", 80, true}, // IPv4-mapped IPv6
		{"zz:0016", "", 0, false},
		{"0100007F", "", 0, false},
		{"0100:0016", "", 0, false},
	}
	for _, tc := range tests {
		addr, port, ok := decodeProcAddr(tc.in)
		if ok != tc.ok || (ok && (addr.String() != tc.wantAddr || port != tc.wantPort)) {
			t.Errorf("decodeProcAddr(%q) = %v %d %v", tc.in, addr, port, ok)
		}
	}
}

const lsofOutput = `p501
cControlCenter
f9
n*:7000
f10
n*:5000
p812
cnode
f21
n127.0.0.1:3000
f22
n[::1]:3000
p900
cpostgres
f7
n[::]:5432
f8
n*:5432
f9
n*:5432
p77
f3
n[fe80::1%lo0]:631
`

const netstatOutput = `
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1048
  TCP    127.0.0.1:5939         0.0.0.0:0              ABHÖREN         4321
  TCP    192.168.1.10:50123     52.1.2.3:443           ESTABLISHED     9876
  TCP    [::]:445               [::]:0                 LISTENING       4
  TCP    [::1]:8080             [::]:0                 LISTENING       2222
  UDP    0.0.0.0:500            *:*                                    3333
`

// fakeTool replaces lookTool and runCmd, recording the first argv that was
// run (on Windows a best-effort tasklist call follows netstat).
func fakeTool(t *testing.T, out string, code int, runErr, lookErr error) *[]string {
	t.Helper()
	var ran []string
	oldLook, oldRun := lookTool, runCmd
	lookTool = func(name string) (string, error) {
		if lookErr != nil {
			return "", lookErr
		}
		return "/usr/sbin/" + name, nil
	}
	runCmd = func(ctx context.Context, argv []string, timeout time.Duration) ([]byte, int, error) {
		if ran == nil {
			ran = argv
		}
		return []byte(out), code, runErr
	}
	t.Cleanup(func() { lookTool, runCmd = oldLook, oldRun })
	return &ran
}

func TestToolListening(t *testing.T) {
	tests := []struct {
		name     string
		goos     string
		out      string
		code     int
		runErr   error
		lookErr  error
		wantArgv []string
		want     []model.ListeningPort
		wantWarn bool
	}{
		{
			name:     "macos lsof",
			goos:     "darwin",
			out:      lsofOutput,
			wantArgv: []string{"/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"},
			want: []model.ListeningPort{
				{Proto: "tcp6", Address: "fe80::1%lo0", Port: 631, Process: "pid 77", Public: true},
				{Proto: "tcp", Address: "127.0.0.1", Port: 3000, Process: "node"},
				{Proto: "tcp6", Address: "::1", Port: 3000, Process: "node"},
				{Proto: "tcp", Address: "0.0.0.0", Port: 5000, Process: "ControlCenter", Public: true},
				{Proto: "tcp", Address: "0.0.0.0", Port: 5432, Process: "postgres", Public: true},
				{Proto: "tcp6", Address: "::", Port: 5432, Process: "postgres", Public: true},
				{Proto: "tcp", Address: "0.0.0.0", Port: 7000, Process: "ControlCenter", Public: true},
			},
		},
		{
			name:     "macos lsof finds nothing (exit 1)",
			goos:     "darwin",
			code:     1,
			wantArgv: []string{"/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"},
		},
		{
			name:     "macos lsof missing",
			goos:     "darwin",
			lookErr:  errors.New("not found"),
			wantWarn: true,
		},
		{
			name:     "macos lsof timeout",
			goos:     "darwin",
			runErr:   errors.New("lsof timed out after 10s"),
			wantArgv: []string{"/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"},
			wantWarn: true,
		},
		{
			name:     "windows netstat",
			goos:     "windows",
			out:      netstatOutput,
			wantArgv: []string{"/usr/sbin/netstat", "-ano"},
			want: []model.ListeningPort{
				{Proto: "tcp", Address: "0.0.0.0", Port: 135, Process: "pid 1048", Public: true},
				{Proto: "tcp6", Address: "::", Port: 445, Process: "pid 4", Public: true},
				{Proto: "tcp", Address: "127.0.0.1", Port: 5939, Process: "pid 4321"},
				{Proto: "tcp6", Address: "::1", Port: 8080, Process: "pid 2222"},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ran := fakeTool(t, tc.out, tc.code, tc.runErr, tc.lookErr)
			env := invenv.Env{Home: t.TempDir(), Root: t.TempDir(), GOOS: tc.goos}
			got, warnings := Listening(context.Background(), env)
			if (len(warnings) > 0) != tc.wantWarn {
				t.Fatalf("warnings = %v, wantWarn %v", warnings, tc.wantWarn)
			}
			if !reflect.DeepEqual(*ran, tc.wantArgv) {
				t.Errorf("argv = %q, want %q", *ran, tc.wantArgv)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Listening =\n%+v\nwant\n%+v", got, tc.want)
			}
		})
	}
}

func TestParseHostPort(t *testing.T) {
	tests := []struct {
		in   string
		want model.ListeningPort
		ok   bool
	}{
		{"*:8080", model.ListeningPort{Proto: "tcp", Address: "0.0.0.0", Port: 8080, Public: true}, true},
		{"[*]:8080", model.ListeningPort{Proto: "tcp6", Address: "::", Port: 8080, Public: true}, true},
		{"10.0.0.2:22", model.ListeningPort{Proto: "tcp", Address: "10.0.0.2", Port: 22, Public: true}, true},
		{"localhost", model.ListeningPort{}, false},
		{"*:http", model.ListeningPort{}, false},
		{"*:70000", model.ListeningPort{}, false},
	}
	for _, tc := range tests {
		got, ok := parseHostPort(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("parseHostPort(%q) = %+v %v", tc.in, got, ok)
		}
	}
}

func TestParseTasklist(t *testing.T) {
	out := "\"System Idle Process\",\"0\",\"Services\",\"0\",\"8 K\"\r\n\"node.exe\",\"4242\",\"Console\",\"1\",\"52,100 K\"\r\n"
	names := parseTasklist(out)
	if names["4242"] != "node" {
		t.Fatalf("got %v", names)
	}
}
