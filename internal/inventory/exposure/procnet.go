package exposure

import (
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

// tcpListen is the kernel's TCP_LISTEN state as printed in /proc/net/tcp.
const tcpListen = "0A"

// maxProcScan caps how many processes we inspect when naming sockets.
const maxProcScan = 4096

// maxProcFile caps reads of /proc files.
const maxProcFile = 4 << 20

// procSocket is one listening socket read from /proc/net.
type procSocket struct {
	port  model.ListeningPort
	inode string
}

// linuxListening reads /proc/net/tcp and /proc/net/tcp6 (see proc(5)) without
// running any program, then names the owning processes where permitted.
func linuxListening(env invenv.Env) ([]model.ListeningPort, []string) {
	var sockets []procSocket
	var warnings []string
	for _, f := range []struct{ file, proto string }{{"tcp", "tcp"}, {"tcp6", "tcp6"}} {
		path := env.Sys("/proc/net/" + f.file)
		b, err := fsafe.ReadFile(env.Home, path, maxProcFile)
		if err != nil {
			if !os.IsNotExist(err) {
				warnings = append(warnings, "listening ports: could not read "+path+": "+err.Error())
			}
			continue
		}
		sockets = append(sockets, parseProcNet(string(b), f.proto)...)
	}
	names := socketOwners(env, sockets)
	ports := make([]model.ListeningPort, 0, len(sockets))
	for _, s := range sockets {
		s.port.Process = names[s.inode]
		ports = append(ports, s.port)
	}
	return ports, warnings
}

// parseProcNet parses /proc/net/tcp{,6}. Columns: sl, local_address,
// rem_address, st, tx_queue:rx_queue, tr:tm->when, retrnsmt, uid, timeout, inode.
func parseProcNet(text, proto string) []procSocket {
	var out []procSocket
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || f[3] != tcpListen {
			continue // header, short line, or not listening
		}
		addr, port, ok := decodeProcAddr(f[1])
		if !ok {
			continue
		}
		out = append(out, procSocket{
			port: model.ListeningPort{
				Proto:   proto,
				Address: addr.String(),
				Port:    port,
				Public:  !addr.IsLoopback(),
			},
			inode: f[9],
		})
	}
	return out
}

// decodeProcAddr decodes "0100007F:1F90". The address is hex of the kernel's
// in-memory bytes: 32-bit words in host (little-endian on x86/arm) order, so
// each 4-byte group is reversed. The port is plain big-endian hex.
func decodeProcAddr(s string) (netip.Addr, int, bool) {
	hexAddr, hexPort, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	port, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	raw, err := hex.DecodeString(hexAddr)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.Addr{}, 0, false
	}
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	addr, _ := netip.AddrFromSlice(raw)
	return addr.Unmap(), int(port), true
}

// socketOwners maps socket inodes to process names by reading the
// /proc/<pid>/fd links ("socket:[12345]"). Other users' processes are not
// readable without root; those sockets simply stay unnamed.
func socketOwners(env invenv.Env, sockets []procSocket) map[string]string {
	owners := map[string]string{}
	if len(sockets) == 0 {
		return owners
	}
	wanted := map[string]bool{}
	for _, s := range sockets {
		wanted[s.inode] = true
	}
	procDir := env.Sys("/proc")
	pids, err := fsafe.ReadDirNames(env.Home, procDir)
	if err != nil {
		return owners
	}
	scanned := 0
	for _, pid := range pids {
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}
		if scanned++; scanned > maxProcScan {
			break
		}
		for _, inode := range processSockets(env, filepath.Join(procDir, pid)) {
			if wanted[inode] && owners[inode] == "" {
				owners[inode] = processName(env, filepath.Join(procDir, pid), pid)
			}
		}
	}
	return owners
}

// processSockets returns the socket inodes a process holds open.
func processSockets(env invenv.Env, pidDir string) []string {
	fdDir := filepath.Join(pidDir, "fd")
	fds, err := fsafe.ReadDirNames(env.Home, fdDir)
	if err != nil {
		return nil
	}
	var inodes []string
	for _, fd := range fds {
		// Readlink only reads the link text; it never opens the target.
		target, err := os.Readlink(filepath.Join(fdDir, fd))
		if err != nil {
			continue
		}
		if inode, ok := strings.CutPrefix(target, "socket:["); ok {
			inodes = append(inodes, strings.TrimSuffix(inode, "]"))
		}
	}
	return inodes
}

// processName reads /proc/<pid>/comm, falling back to "pid N".
func processName(env invenv.Env, pidDir, pid string) string {
	b, err := fsafe.ReadFile(env.Home, filepath.Join(pidDir, "comm"), 256)
	if name := strings.TrimSpace(string(b)); err == nil && name != "" {
		return name
	}
	return "pid " + pid
}
