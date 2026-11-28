package managers

import (
	"strings"

	"github.com/aditya9277/amipatched/internal/model"
)

// go: require the fixed module version, then tidy go.mod/go.sum.
//
// Docs (verified 2026-10-26):
//
//	go get <module>@<version>  https://go.dev/ref/mod#go-get
//	go mod tidy                https://go.dev/ref/mod#go-mod-tidy
//	GOTOOLCHAIN=local          https://go.dev/doc/toolchain — never download a
//	  different Go toolchain; if the new version needs a newer Go, the command
//	  fails and the step is rolled back.
//	GOFLAGS=-mod=mod           https://pkg.go.dev/cmd/go#hdr-Environment_variables
//
// Gotcha: go get may also raise the "go" line in go.mod; that's part of the
// journaled go.mod and is restored by undo. Module code is downloaded but
// never run by these commands.
var goEnv = []string{"GOTOOLCHAIN=local", "GOFLAGS=-mod=mod", noColor}

func goProject(r Request) Spec {
	ver := r.Version
	if !strings.HasPrefix(ver, "v") {
		ver = "v" + ver // OSV writes Go versions without the "v"
	}
	return Spec{
		Commands: []Cmd{
			cmd(goEnv, "go", "get", r.Name+"@"+ver),
			cmd(goEnv, "go", "mod", "tidy"),
		},
		ChangesFiles:  []string{"go.mod", "go.sum"},
		Reversibility: model.Reversible,
		UndoNote:      "Undo restores go.mod and go.sum.",
	}
}
