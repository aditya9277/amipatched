package managers

// nvm: https://github.com/nvm-sh/nvm#readme — "nvm is a sourced shell
// function, not an executable binary". Running it would need a shell, and
// amipatched never runs a shell. So this is always a manual step.
func nvmInstall(r Request) Spec {
	return Spec{
		Skip: "nvm is a shell function, not a program, and amipatched never runs commands through a shell.",
		Manual: []string{
			"In your terminal, run: nvm install " + r.Version,
			"To make it your default: nvm alias default " + r.Version,
		},
	}
}
