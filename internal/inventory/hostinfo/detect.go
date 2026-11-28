package hostinfo

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"os"
	"runtime"
	"strings"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

// getenv reads environment variables. It is a variable so tests can replace
// it; ideally the shared invenv.Env would carry a Getenv function instead.
var getenv = os.Getenv

// hostname returns the machine's hostname. Replaceable in tests.
var hostname = os.Hostname

// maxMetaFile caps reads of small OS metadata files.
const maxMetaFile = 64 << 10

// System paths that identify the OS version. They are passed through env.Sys
// so tests can point them at a fake tree.
const (
	macVersionPlist = "/System/Library/CoreServices/SystemVersion.plist"
	etcOSRelease    = "/etc/os-release"
	usrOSRelease    = "/usr/lib/os-release"
)

func detect(env invenv.Env) model.HostInfo {
	h := model.HostInfo{OS: goos(env), Arch: runtime.GOARCH}
	switch h.OS {
	case "darwin":
		if v, _ := macVersion(env); v != "" {
			h.Distro, h.DistroVersion, h.OSVersion = "macos", v, v
		} else {
			h.Distro = "macos"
		}
	case "linux":
		if rel, _ := linuxRelease(env); rel != nil {
			h.Distro = strings.ToLower(rel["ID"])
			h.DistroVersion = rel["VERSION_ID"]
			h.OSVersion = rel["VERSION_ID"]
			h.OSVEcosystem = osvEcosystem(h.Distro, h.DistroVersion)
		}
	case "windows":
		// The Windows build number lives in the registry, which we can't read
		// without a non-stdlib dependency, so OSVersion stays empty.
		h.Distro = "windows"
	}
	h.Headless = isHeadless(h.OS)
	h.HostHash = hostHash()
	return h
}

func osItem(env invenv.Env, h model.HostInfo) model.Item {
	name := h.Distro
	if name == "" {
		name = h.OS // e.g. "linux" when os-release was unreadable
	}
	version := h.DistroVersion
	if version == "" {
		version = h.OSVersion
	}
	location := evidencePath(env, h.OS)
	item := model.Item{
		Kind:     model.KindOS,
		Name:     name,
		Version:  version,
		Location: location,
		Manager:  "system",
		Meta:     map[string]string{"os": h.OS, "arch": h.Arch},
	}
	if h.OSVEcosystem != "" {
		item.Meta["osv_ecosystem"] = h.OSVEcosystem
	}
	if location != "" && version != "" {
		item.Confidence = model.Confirmed
		item.Evidence = []model.Evidence{{Path: location, Note: "OS version file"}}
	} else {
		item.Confidence = model.Likely
		item.Evidence = []model.Evidence{{Note: "from the Go runtime; no OS version file was readable"}}
	}
	item.ID = model.NewItemID(model.KindOS, "", name, version, location)
	return item
}

func goos(env invenv.Env) string {
	if env.GOOS != "" {
		return env.GOOS
	}
	return runtime.GOOS
}

// evidencePath returns the version file that proved the OS version, if any.
func evidencePath(env invenv.Env, osName string) string {
	switch osName {
	case "darwin":
		if _, p := macVersion(env); p != "" {
			return p
		}
	case "linux":
		if _, p := linuxRelease(env); p != "" {
			return p
		}
	}
	return ""
}

// macVersion reads ProductVersion from SystemVersion.plist (an XML plist).
// It returns the version and the file it came from.
func macVersion(env invenv.Env) (string, string) {
	path := env.Sys(macVersionPlist)
	b, err := fsafe.ReadFile(env.Home, path, maxMetaFile)
	if err != nil {
		return "", ""
	}
	v := plistString(b, "ProductVersion")
	if v == "" {
		return "", ""
	}
	return v, path
}

// plistString returns the <string> value that follows <key>name</key> in an
// XML plist. Only the flat top-level dictionary used by SystemVersion.plist is
// supported.
func plistString(b []byte, name string) string {
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.Strict = false
	var current string // element being read
	keyMatched := false
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		switch t := tok.(type) {
		case xml.StartElement:
			current = t.Name.Local
		case xml.EndElement:
			current = ""
		case xml.CharData:
			text := strings.TrimSpace(string(t))
			switch current {
			case "key":
				keyMatched = text == name
			case "string":
				if keyMatched {
					return text
				}
			}
		}
	}
}

// linuxRelease parses os-release (see os-release(5)), returning its fields and
// the file it came from.
func linuxRelease(env invenv.Env) (map[string]string, string) {
	for _, p := range []string{etcOSRelease, usrOSRelease} {
		path := env.Sys(p)
		b, err := fsafe.ReadFile(env.Home, path, maxMetaFile)
		if err != nil {
			continue
		}
		return parseOSRelease(b), path
	}
	return nil, ""
}

// parseOSRelease reads KEY=value lines, removing optional single or double quotes.
func parseOSRelease(b []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		out[strings.TrimSpace(k)] = v
	}
	return out
}

// osvEcosystem maps an os-release ID and VERSION_ID to the OSV ecosystem name
// used for distro advisories. Names and suffix formats follow the OSV schema
// (https://ossf.github.io/osv-schema/#affectedpackage-field) and the list at
// https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt (checked
// 2026-10-26). Distros without OSV data (Fedora, Arch, ...) map to "".
func osvEcosystem(id, versionID string) string {
	major, minor := splitVersion(versionID)
	switch id {
	case "ubuntu":
		// "Ubuntu:22.04:LTS" for LTS releases (even year, April), "Ubuntu:24.10" otherwise.
		if versionID == "" {
			return ""
		}
		eco := "Ubuntu:" + versionID
		if isUbuntuLTS(major, minor) {
			eco += ":LTS"
		}
		return eco
	case "debian":
		return withSuffix("Debian", versionID)
	case "alpine":
		// The "v" prefix and major.minor branch are required: "Alpine:v3.20".
		if major == "" || minor == "" {
			return ""
		}
		return "Alpine:v" + major + "." + minor
	case "rocky":
		return withSuffix("Rocky Linux", major)
	case "almalinux":
		return withSuffix("AlmaLinux", major)
	case "rhel":
		// Real Red Hat records are scoped by a CPE product stream
		// ("Red Hat:enterprise_linux:9::appstream") that os-release doesn't
		// give us, so we return the bare ecosystem and let matching prefix-match.
		return "Red Hat"
	case "mageia":
		return withSuffix("Mageia", versionID)
	case "azurelinux":
		return withSuffix("Azure Linux", major)
	case "wolfi":
		return "Wolfi"
	case "chainguard":
		return "Chainguard"
	case "opensuse-leap":
		// Best effort: OSV uses the marketing name ("openSUSE:Leap 15.5").
		return withSuffix("openSUSE", prefixed("Leap ", versionID))
	case "opensuse-tumbleweed":
		return "openSUSE:Tumbleweed"
	}
	return ""
}

func isUbuntuLTS(major, minor string) bool {
	if len(major) != 2 || minor != "04" {
		return false
	}
	return (major[1]-'0')%2 == 0
}

func splitVersion(v string) (major, minor string) {
	parts := strings.Split(v, ".")
	major = parts[0]
	if len(parts) > 1 {
		minor = parts[1]
	}
	return major, minor
}

func withSuffix(eco, suffix string) string {
	if suffix == "" {
		return ""
	}
	return eco + ":" + suffix
}

func prefixed(prefix, v string) string {
	if v == "" {
		return ""
	}
	return prefix + v
}

// isHeadless reports a machine without a usable desktop session: any SSH
// session, or Linux without an X11/Wayland display.
func isHeadless(osName string) bool {
	if getenv("SSH_CONNECTION") != "" || getenv("SSH_TTY") != "" {
		return true
	}
	return osName == "linux" && getenv("DISPLAY") == "" && getenv("WAYLAND_DISPLAY") == ""
}

// hostHash identifies the host without storing its name: the first 12 hex
// characters of the SHA-256 of the hostname.
func hostHash() string {
	name, err := hostname()
	if err != nil || name == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:])[:12]
}
