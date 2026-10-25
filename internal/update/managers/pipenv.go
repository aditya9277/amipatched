package managers

// pipenv is not automated. "pipenv upgrade <name>" is lock-only
// (https://pipenv.pypa.io/en/latest/cli.html#upgrade), but resolving can build
// source distributions, which runs the package's setup.py, and pipenv can't
// be told an exact version. That is not safe to run on your behalf.

func pipenvProject(r Request) Spec {
	return Spec{
		Skip: "pipenv can't pin an exact version without editing your Pipfile, and resolving may run package build scripts.",
		Manual: []string{
			`In your Pipfile, set ` + r.Name + ` = "==` + r.Version + `"`,
			"Then run: pipenv lock && pipenv sync",
		},
	}
}
