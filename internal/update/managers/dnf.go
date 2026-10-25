package managers

// dnf (Fedora, RHEL, Rocky, Alma). See system.go.
// https://dnf.readthedocs.io/en/latest/command_ref.html
func dnfUpgrade(r Request) Spec {
	return systemSpec([]Cmd{cmd(nil, "sudo", "dnf", "upgrade", "-y", r.Name)},
		"To go back, try: sudo dnf downgrade "+r.Name)
}
