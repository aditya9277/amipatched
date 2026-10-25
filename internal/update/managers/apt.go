package managers

// apt-get (Debian, Ubuntu). See system.go for the rules all system templates follow.
// https://manpages.debian.org/trixie/apt/apt-get.8.en.html
func aptUpgrade(r Request) Spec {
	return systemSpec([]Cmd{cmd(nil, "sudo", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "--only-upgrade", "-y",
		"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", r.Name)},
		"apt doesn't keep the old version. To go back, install it explicitly if your mirror still has it: sudo apt-get install "+r.Name+"="+r.From)
}
