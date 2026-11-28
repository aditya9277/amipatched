package posture

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

// unattendedRE matches apt's switch for unattended-upgrades, e.g.
// APT::Periodic::Unattended-Upgrade "1"; (the value is an interval in days;
// "0" turns it off). Source: https://wiki.debian.org/UnattendedUpgrades
var unattendedRE = regexp.MustCompile(`^\s*APT::Periodic::Unattended-Upgrade\s+"([^"]*)"\s*;`)

// checkAutoUpdates reports Linux machines that don't install security updates
// on their own. Best effort: Debian/Ubuntu (unattended-upgrades) and the
// Fedora/RHEL family (dnf-automatic).
func checkAutoUpdates(env invenv.Env, inv *model.Inventory) []model.Observation {
	if env.GOOS != "linux" {
		return nil
	}
	distro := strings.ToLower(inv.Host.Distro)
	switch {
	case distro == "debian" || distro == "ubuntu" || fsafe.Exists(env.Sys("/etc/debian_version")):
		return checkAptAutoUpgrades(env, inv.Host)
	case isDnfDistro(distro):
		return checkDnfAutomatic(env, inv.Host)
	}
	return nil
}

func isDnfDistro(distro string) bool {
	switch distro {
	case "fedora", "rhel", "rocky", "almalinux", "centos":
		return true
	}
	return false
}

// checkAptAutoUpgrades reads the Unattended-Upgrade switch from apt config
// files that usually carry it (20auto-upgrades, *periodic). apt reads
// apt.conf.d in lexical order, so the last file that sets it wins. Only that
// one key is extracted (other apt settings can contain proxy passwords).
func checkAptAutoUpgrades(env invenv.Env, host model.HostInfo) []model.Observation {
	dir := env.Sys("/etc/apt/apt.conf.d")
	names, _ := fsafe.ReadDirNames(env.Home, dir)
	sort.Strings(names)
	value, from := "", ""
	for _, name := range names {
		if !strings.Contains(name, "auto-upgrades") && !strings.Contains(name, "periodic") {
			continue
		}
		lines, ok := readLines(env, filepath.Join(dir, name))
		if !ok {
			continue
		}
		for _, line := range lines {
			if m := unattendedRE.FindStringSubmatch(line); m != nil {
				value, from = m[1], filepath.Join(dir, name)
			}
		}
	}
	if from != "" && isPositiveSetting(value) {
		return nil
	}
	ev := model.Evidence{Path: filepath.Join(dir, "20auto-upgrades"), Note: "file not found"}
	if from != "" {
		ev = model.Evidence{Path: from, Note: `APT::Periodic::Unattended-Upgrade is "` + value + `"`}
	}
	o := autoUpdatesObservation(host, "unattended-upgrades")
	o.Advice = []string{"Turn on automatic security updates: `sudo apt install unattended-upgrades` then `sudo dpkg-reconfigure -plow unattended-upgrades`."}
	o.Evidence = []model.Evidence{ev}
	o.Refs = []model.Reference{
		{Type: "WEB", URL: "https://wiki.debian.org/UnattendedUpgrades"},
		{Type: "WEB", URL: "https://documentation.ubuntu.com/server/how-to/software/automatic-updates/"},
	}
	return []model.Observation{o}
}

// checkDnfAutomatic looks for an enabled dnf-automatic (or dnf5-automatic)
// systemd timer. Source: https://dnf.readthedocs.io/en/latest/automatic.html
func checkDnfAutomatic(env invenv.Env, host model.HostInfo) []model.Observation {
	dir := env.Sys("/etc/systemd/system/timers.target.wants")
	names, _ := fsafe.ReadDirNames(env.Home, dir)
	for _, name := range names {
		if (strings.HasPrefix(name, "dnf-automatic") || strings.HasPrefix(name, "dnf5-automatic")) && strings.HasSuffix(name, ".timer") {
			return nil
		}
	}
	o := autoUpdatesObservation(host, "dnf-automatic")
	o.Advice = []string{"Turn on automatic security updates: `sudo dnf install dnf-automatic` then `sudo systemctl enable --now dnf-automatic.timer` (set `upgrade_type = security` in /etc/dnf/automatic.conf if you only want security fixes)."}
	o.Evidence = []model.Evidence{{Path: dir, Note: "no dnf-automatic timer enabled"}}
	o.Refs = []model.Reference{{Type: "WEB", URL: "https://dnf.readthedocs.io/en/latest/automatic.html"}}
	return []model.Observation{o}
}

func autoUpdatesObservation(host model.HostInfo, tool string) model.Observation {
	impact := model.ImpactMedium
	if host.Headless {
		impact = model.ImpactHigh // a server nobody logs into daily needs this most
	}
	subject := host.Distro
	if host.DistroVersion != "" {
		subject += " " + host.DistroVersion
	}
	if subject == "" {
		subject = "this machine"
	}
	o := newObservation(CodeAutoUpdatesOff, subject, impact)
	o.Title = "This machine doesn't install security updates automatically"
	o.Detail = "Security fixes for the operating system (OpenSSL, the kernel, PHP from the " +
		"distro, and so on) only help once they are installed. On a VPS that you don't log " +
		"into every day, " + tool + " is what installs them for you; right now it isn't on, " +
		"so patches wait until you remember to run updates by hand."
	return o
}
