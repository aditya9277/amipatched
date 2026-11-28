package managers

import (
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/version"
)

// poetry: update one package in poetry.lock only.
//
// Docs (verified 2026-10-26): https://python-poetry.org/docs/cli/#update
//   - "poetry update <name> --lock": "Do not perform install (only update the lockfile)".
//   - Poetry picks the newest version the pyproject constraint allows; it
//     can't be told an exact version without editing pyproject.toml. If it
//     picks something other than the planned version, verification fails and
//     the step is rolled back (amipatched only installs versions it checked).
//   - "poetry lock --no-update" no longer exists in Poetry 2.
//
// Poetry's default constraint is a caret (^1.2.3 allows <2.0.0), so a major
// jump never fits it: we don't try, we explain the manual command instead.
var poetryEnv = []string{noColor}

func poetryProject(r Request) Spec {
	if r.Direct && version.Bump(r.From, r.Version) == "major" {
		return Spec{
			Skip: "The fixed version is a major upgrade, which your pyproject.toml constraint most likely doesn't allow.",
			Manual: []string{
				"Run: poetry add " + r.Name + "@^" + r.Version + " --lock",
				"Then review the changes and run your tests.",
			},
		}
	}
	return Spec{
		Commands:      []Cmd{cmd(poetryEnv, "poetry", "update", r.Name, "--lock", "--no-interaction")},
		ChangesFiles:  []string{"pyproject.toml", "poetry.lock"},
		Reversibility: model.Reversible,
		UndoNote:      "Undo restores poetry.lock.",
		Note:          "Poetry picks the newest version your constraints allow; if that isn't " + r.Version + ", amipatched undoes the step.",
	}
}
