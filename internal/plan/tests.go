package plan

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/aditya9277/amipatched/internal/fsafe"
)

// Test detection. Running tests runs project code, so a detected test command
// is shown in the plan and only runs because the human approved the plan
// (threat model B4/B5: "Running project tests executes project code").
//
// The returned argv starts with a bare program name, like the templates.

// npmDefaultTest is what "npm init" writes when there are no tests.
const npmDefaultTest = `echo "Error: no test specified" && exit 1`

// testsEnv: CI=1 stops test runners from entering watch/interactive mode.
var testsEnv = []string{"CI=1", "NO_COLOR=1"}

func detectTests(home, dir, manager string) (argv []string, env []string) {
	read := func(name string) []byte {
		b, err := fsafe.ReadFile(home, filepath.Join(dir, name), 4<<20)
		if err != nil {
			return nil
		}
		return b
	}
	switch manager {
	case "npm", "pnpm", "yarn", "bun":
		var pkg struct {
			Scripts map[string]string `json:"scripts"`
		}
		if json.Unmarshal(read("package.json"), &pkg) != nil {
			return nil, nil
		}
		t := strings.TrimSpace(pkg.Scripts["test"])
		if t == "" || t == npmDefaultTest {
			return nil, nil
		}
		if manager == "bun" {
			return []string{"bun", "run", "test"}, testsEnv // "bun test" is bun's own runner, not scripts.test
		}
		return []string{manager, "test"}, testsEnv
	case "uv", "poetry":
		pyproject := read("pyproject.toml")
		if !bytes.Contains(pyproject, []byte("[tool.pytest")) && !exists(filepath.Join(dir, "pytest.ini")) && !exists(filepath.Join(dir, "tests")) {
			return nil, nil
		}
		if manager == "uv" {
			return []string{"uv", "run", "--frozen", "pytest"}, testsEnv
		}
		return []string{"poetry", "run", "pytest"}, testsEnv
	case "go":
		if exists(filepath.Join(dir, "go.mod")) {
			return []string{"go", "test", "./..."}, append([]string{"GOTOOLCHAIN=local"}, testsEnv...)
		}
	case "cargo":
		if exists(filepath.Join(dir, "Cargo.toml")) {
			return []string{"cargo", "test", "--locked"}, testsEnv
		}
	case "composer":
		var c struct {
			Scripts map[string]json.RawMessage `json:"scripts"`
		}
		if json.Unmarshal(read("composer.json"), &c) == nil && len(c.Scripts["test"]) > 0 {
			return []string{"composer", "test", "--no-interaction"}, append([]string{"COMPOSER_NO_INTERACTION=1"}, testsEnv...)
		}
	}
	return nil, nil
}
