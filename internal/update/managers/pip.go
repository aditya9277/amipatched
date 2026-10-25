package managers

// pip (requirements.txt) is not automated: the fix is an edit to a text
// file, and amipatched only runs package-manager commands, it never edits
// your files. The plan explains the edit instead.

func pipProject(r Request) Spec {
	return Spec{
		Skip: "This project lists its dependencies in requirements.txt, and amipatched doesn't edit files.",
		Manual: []string{
			"In requirements.txt, change the " + r.Name + " line to: " + r.Name + "==" + r.Version,
			"Then reinstall in your virtual environment: python -m pip install --only-binary=:all: -r requirements.txt",
		},
	}
}
