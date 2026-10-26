package exposure

import (
	"context"
	"net/netip"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/safeexec"
)

// toolTimeout bounds lsof and netstat. Both normally answer in well under a second.
const toolTimeout = 10 * time.Second

// lookTool finds a system tool at a fixed system location (never via PATH).
// It is a variable so tests can substitute a fake path.
var lookTool = safeexec.SystemPath

// runCmd runs a trusted system tool with fixed argv through safeexec and
// returns its stdout and exit code. Tests replace it with recorded output.
var runCmd = func(ctx context.Context, argv []string, timeout time.Duration) ([]byte, int, error) {
	res, err := safeexec.Run(ctx, argv, safeexec.Options{Timeout: timeout})
	if res == nil {
		return nil, -1, err
	}
	return res.Stdout, res.ExitCode, err
}

func listening(ctx context.Context, env invenv.Env) ([]model.ListeningPort, []string) {
	var ports []model.ListeningPort
	var warnings []string
	switch goos(env) {
	case "linux":
		ports, warnings = linuxListening(env)
	case "darwin":
		ports, warnings = lsofListening(ctx)
	case "windows":
		ports, warnings = netstatListening(ctx)
	default:
		return nil, []string{"listening ports: not supported on " + goos(env)}
	}
	return dedupeSorted(ports), warnings
}

func goos(env invenv.Env) string {
	if env.GOOS != "" {
		return env.GOOS
	}
	return runtime.GOOS
}

// lsofListening runs `lsof -nP -iTCP -sTCP:LISTEN -F pcn`: numeric hosts and
// ports, TCP sockets in LISTEN state, machine-readable field output with the
// pid (p), command (c) and name (n) fields. See lsof(8), "OUTPUT FOR OTHER
// PROGRAMS".
func lsofListening(ctx context.Context) ([]model.ListeningPort, []string) {
	path, err := lookTool("lsof")
	if err != nil {
		return nil, []string{"listening ports: lsof not found at a system path; skipped"}
	}
	argv := []string{path, "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"}
	out, code, err := runCmd(ctx, argv, toolTimeout)
	if err != nil {
		return nil, []string{"listening ports: lsof failed: " + err.Error()}
	}
	// lsof exits 1 when no socket matched, which is not an error for us.
	if code != 0 && len(strings.TrimSpace(string(out))) == 0 {
		return nil, nil
	}
	return parseLsof(string(out)), nil
}

// parseLsof reads lsof -F output. Each process starts with a 'p' line and a
// 'c' line, followed by 'f' (file descriptor) and 'n' (name) lines per socket.
func parseLsof(out string) []model.ListeningPort {
	var ports []model.ListeningPort
	var command, pid string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		field, value := line[0], line[1:]
		switch field {
		case 'p':
			pid, command = value, ""
		case 'c':
			command = value
		case 'n':
			if strings.Contains(value, "->") { // a connection, not a listener
				continue
			}
			p, ok := parseHostPort(value)
			if !ok {
				continue
			}
			p.Process = processLabel(command, pid)
			ports = append(ports, p)
		}
	}
	return ports
}

// netstatListening runs `netstat -ano` on Windows: all sockets, numeric, with
// the owning process id.
func netstatListening(ctx context.Context) ([]model.ListeningPort, []string) {
	path, err := lookTool("netstat")
	if err != nil {
		return nil, []string{"listening ports: netstat not found in System32; skipped"}
	}
	out, _, err := runCmd(ctx, []string{path, "-ano"}, toolTimeout)
	if err != nil {
		return nil, []string{"listening ports: netstat failed: " + err.Error()}
	}
	ports := parseNetstat(string(out))
	// netstat only gives process ids; tasklist maps them to names (node.exe ->
	// node) so a listening runtime can be recognized. Best effort.
	if tl, err := lookTool("tasklist"); err == nil {
		if out, _, err := runCmd(ctx, []string{tl, "/FO", "CSV", "/NH"}, toolTimeout); err == nil {
			names := parseTasklist(string(out))
			for i := range ports {
				if n, ok := names[strings.TrimPrefix(ports[i].Process, "pid ")]; ok {
					ports[i].Process = n
				}
			}
		}
	}
	return ports, nil
}

// parseTasklist reads `tasklist /FO CSV /NH` lines ("node.exe","4242",...)
// into pid -> lower-case program name without ".exe".
func parseTasklist(out string) map[string]string {
	names := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimSpace(line), "\",\"")
		if len(f) < 2 {
			continue
		}
		name := strings.TrimSuffix(strings.ToLower(strings.Trim(f[0], "\"")), ".exe")
		pid := strings.Trim(f[1], "\"")
		if name != "" && pid != "" {
			names[pid] = name
		}
	}
	return names
}

// parseNetstat reads lines like
//
//	TCP    0.0.0.0:135    0.0.0.0:0    LISTENING    1234
//
// The state word is translated on non-English Windows, so a TCP line whose
// foreign address is the unspecified address with port 0 counts as listening.
func parseNetstat(out string) []model.ListeningPort {
	var ports []model.ListeningPort
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || !strings.EqualFold(f[0], "TCP") {
			continue
		}
		if f[2] != "0.0.0.0:0" && f[2] != "[::]:0" {
			continue
		}
		p, ok := parseHostPort(f[1])
		if !ok {
			continue
		}
		p.Process = "pid " + f[len(f)-1]
		ports = append(ports, p)
	}
	return ports
}

// parseHostPort parses "host:port" as printed by lsof and netstat: "*:8080",
// "127.0.0.1:5432", "[::1]:3000", "[fe80::1%lo0]:22". Bracketed hosts are IPv6.
func parseHostPort(s string) (model.ListeningPort, bool) {
	i := strings.LastIndex(s, ":")
	if i <= 0 {
		return model.ListeningPort{}, false
	}
	host, portStr := s[:i], s[i+1:]
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return model.ListeningPort{}, false
	}
	proto := "tcp"
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		proto = "tcp6"
		host = host[1 : len(host)-1]
	}
	if host == "*" {
		host = "0.0.0.0"
		if proto == "tcp6" {
			host = "::"
		}
	}
	return model.ListeningPort{Proto: proto, Address: host, Port: port, Public: isPublic(host)}, true
}

// isPublic reports whether an address is reachable from other machines, i.e.
// not loopback. Unparseable addresses are treated as public, to err on the
// side of showing them.
func isPublic(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return true
	}
	return !addr.IsLoopback()
}

func processLabel(command, pid string) string {
	switch {
	case command != "":
		return command
	case pid != "":
		return "pid " + pid
	}
	return ""
}

// dedupeSorted removes duplicates (the same socket can appear once per
// process or file descriptor) and sorts by port, then protocol and address.
func dedupeSorted(in []model.ListeningPort) []model.ListeningPort {
	seen := map[model.ListeningPort]bool{}
	var out []model.ListeningPort
	for _, p := range in {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		if a.Address != b.Address {
			return a.Address < b.Address
		}
		return a.Process < b.Process
	})
	return out
}
