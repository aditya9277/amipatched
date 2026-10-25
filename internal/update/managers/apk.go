package managers

// apk (Alpine). See system.go.
// https://man.archlinux.org/man/extra/apk-tools/apk-upgrade.8.en
func apkUpgrade(r Request) Spec {
	return systemSpec([]Cmd{cmd(nil, "sudo", "apk", "upgrade", r.Name)},
		"apk doesn't keep the old version; going back means reinstalling it from an older repository.")
}
