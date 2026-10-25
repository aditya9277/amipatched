package managers

// Runtime managers install the fixed version NEXT TO the old one. Nothing is
// removed, so the old version stays available and "undo" usually has nothing
// to do. Version managers that compile from source (pyenv, rbenv) are marked
// NeedsBuild: it's slow and runs the runtime's own build.
//
// Which runtimes each manager handles, and under what name.
var runtimeTools = map[string]map[string]string{
	"fnm":   {"node": "node"},
	"volta": {"node": "node"},
	"pyenv": {"python": "python"},
	"rbenv": {"ruby": "ruby"},
	// mise uses the canonical names (https://mise.jdx.dev/registry.html).
	"mise": {"node": "node", "python": "python", "ruby": "ruby", "go": "go", "deno": "deno", "bun": "bun", "rust": "rust"},
	// asdf plugin names (https://github.com/asdf-vm/asdf-plugins).
	"asdf": {"node": "nodejs", "python": "python", "ruby": "ruby", "go": "golang", "deno": "deno", "bun": "bun", "rust": "rust"},
}

// RuntimeTool returns the manager's name for a runtime, or "" if the manager
// doesn't handle it (for example Java, whose version names differ per vendor).
func RuntimeTool(manager, runtime string) string { return runtimeTools[manager][runtime] }

// unsupportedRuntime is the Spec for a runtime the manager doesn't handle.
func unsupportedRuntime(manager string, r Request) Spec {
	return Spec{
		Skip:   manager + " doesn't manage " + r.Name + " in a way amipatched can automate.",
		Manual: []string{"Install " + r.Name + " " + r.Version + " with " + manager + " yourself."},
	}
}
