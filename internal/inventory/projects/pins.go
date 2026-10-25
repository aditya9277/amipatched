package projects

import (
	"bufio"
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/amipatched/amipatched/internal/model"
)

// canonicalRuntime maps tool names used by version managers (asdf/mise
// plugin names, Docker image names) to amipatched's canonical runtime names.
// Unknown tools (terraform, kubectl, ...) are not runtimes and are ignored.
var canonicalRuntime = map[string]string{
	"node": model.RuntimeNode, "nodejs": model.RuntimeNode,
	"python": model.RuntimePython,
	"ruby":   model.RuntimeRuby,
	"php":    model.RuntimePHP,
	"go":     model.RuntimeGo, "golang": model.RuntimeGo,
	"java": model.RuntimeJava, "openjdk": model.RuntimeJava, "jdk": model.RuntimeJava,
	"rust":   model.RuntimeRust,
	"dotnet": model.RuntimeDotnet, "dotnet-core": model.RuntimeDotnet, "dotnet-sdk": model.RuntimeDotnet,
	"deno": model.RuntimeDeno,
	"bun":  model.RuntimeBun,
}

// pinsFromFile returns the runtime pins declared by one file. rel is the
// file's path relative to the project and is recorded in RuntimePin.File.
// Parse errors yield no pins: a broken pin file is not worth a warning.
func pinsFromFile(rel string, data []byte) []model.RuntimePin {
	name := path.Base(rel)
	switch name {
	case ".nvmrc", ".node-version":
		return firstLinePin(model.RuntimeNode, rel, data)
	case ".ruby-version":
		pins := firstLinePin(model.RuntimeRuby, rel, data)
		for i := range pins {
			pins[i].Constraint = strings.TrimPrefix(pins[i].Constraint, "ruby-")
		}
		return pins
	case ".java-version":
		return firstLinePin(model.RuntimeJava, rel, data)
	case ".python-version":
		// pyenv allows several versions, one per line; all of them are active.
		return everyLinePin(model.RuntimePython, rel, data)
	case ".tool-versions":
		return toolVersionsPins(rel, data)
	case "mise.toml", ".mise.toml":
		return miseTOMLPins(rel, data)
	case "rust-toolchain", "rust-toolchain.toml":
		return rustToolchainPins(rel, data)
	case "global.json":
		return globalJSONPins(rel, data)
	case "package.json":
		return packageJSONPins(rel, data)
	case "go.mod":
		return goModPins(rel, data)
	case "composer.json":
		return composerJSONPins(rel, data)
	case "pyproject.toml":
		return pyprojectPins(rel, data)
	}
	if isDockerfile(name) {
		return dockerfilePins(rel, data)
	}
	return nil
}

// meaningfulLines returns trimmed, non-empty lines that aren't comments.
func meaningfulLines(data []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}

func firstLinePin(runtime, rel string, data []byte) []model.RuntimePin {
	lines := meaningfulLines(data)
	if len(lines) == 0 {
		return nil
	}
	return []model.RuntimePin{{Runtime: runtime, Constraint: lines[0], File: rel}}
}

func everyLinePin(runtime, rel string, data []byte) []model.RuntimePin {
	var pins []model.RuntimePin
	for _, line := range meaningfulLines(data) {
		pins = append(pins, model.RuntimePin{Runtime: runtime, Constraint: line, File: rel})
	}
	return pins
}

// toolVersionsPins reads asdf's .tool-versions: "<tool> <version> [<fallback>...]"
// per line, '#' starts a comment (https://asdf-vm.com/manage/configuration.html).
// Every listed version is recorded.
func toolVersionsPins(rel string, data []byte) []model.RuntimePin {
	var pins []model.RuntimePin
	for _, line := range meaningfulLines(data) {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		rt, ok := canonicalRuntime[strings.ToLower(fields[0])]
		if !ok {
			continue
		}
		for _, v := range fields[1:] {
			pins = append(pins, model.RuntimePin{Runtime: rt, Constraint: v, File: rel})
		}
	}
	return pins
}

// miseTOMLPins reads the [tools] table of mise.toml. Values may be a string,
// a list of strings, or a table with a "version" key
// (https://mise.jdx.dev/configuration.html#tools-dev-tools).
func miseTOMLPins(rel string, data []byte) []model.RuntimePin {
	var doc struct {
		Tools map[string]any `toml:"tools"`
	}
	if _, err := toml.Decode(string(data), &doc); err != nil {
		return nil
	}
	var pins []model.RuntimePin
	for tool, val := range doc.Tools {
		// mise allows backend prefixes such as "core:node" or "asdf:nodejs".
		if i := strings.LastIndex(tool, ":"); i >= 0 {
			tool = tool[i+1:]
		}
		rt, ok := canonicalRuntime[strings.ToLower(tool)]
		if !ok {
			continue
		}
		for _, v := range miseVersions(val) {
			pins = append(pins, model.RuntimePin{Runtime: rt, Constraint: v, File: rel + "#tools." + tool})
		}
	}
	return pins
}

func miseVersions(val any) []string {
	switch v := val.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, e := range v {
			out = append(out, miseVersions(e)...)
		}
		return out
	case map[string]any:
		if s, ok := v["version"].(string); ok {
			return []string{s}
		}
	}
	return nil
}

// rustToolchainPins reads rust-toolchain(.toml). The TOML form has
// [toolchain] channel = "1.80"; the legacy file is a bare channel name
// (https://rust-lang.github.io/rustup/overrides.html#the-toolchain-file).
func rustToolchainPins(rel string, data []byte) []model.RuntimePin {
	var doc struct {
		Toolchain struct {
			Channel string `toml:"channel"`
		} `toml:"toolchain"`
	}
	if _, err := toml.Decode(string(data), &doc); err == nil && doc.Toolchain.Channel != "" {
		return []model.RuntimePin{{Runtime: model.RuntimeRust, Constraint: doc.Toolchain.Channel, File: rel}}
	}
	if bytes.Contains(data, []byte("[toolchain]")) {
		return nil
	}
	return firstLinePin(model.RuntimeRust, rel, data)
}

// globalJSONPins reads sdk.version from a .NET global.json
// (https://learn.microsoft.com/dotnet/core/tools/global-json).
func globalJSONPins(rel string, data []byte) []model.RuntimePin {
	var doc struct {
		SDK struct {
			Version string `json:"version"`
		} `json:"sdk"`
	}
	if json.Unmarshal(data, &doc) != nil || doc.SDK.Version == "" {
		return nil
	}
	return []model.RuntimePin{{Runtime: model.RuntimeDotnet, Constraint: doc.SDK.Version, File: rel + "#sdk.version"}}
}

// packageJSONPins reads engines.node and volta.node.
func packageJSONPins(rel string, data []byte) []model.RuntimePin {
	var doc struct {
		Engines map[string]any `json:"engines"`
		Volta   map[string]any `json:"volta"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return nil
	}
	var pins []model.RuntimePin
	if s, ok := doc.Engines["node"].(string); ok && s != "" {
		pins = append(pins, model.RuntimePin{Runtime: model.RuntimeNode, Constraint: s, File: rel + "#engines.node"})
	}
	if s, ok := doc.Volta["node"].(string); ok && s != "" {
		pins = append(pins, model.RuntimePin{Runtime: model.RuntimeNode, Constraint: s, File: rel + "#volta.node"})
	}
	return pins
}

// goModPins reads the go and toolchain directives
// (https://go.dev/ref/mod#go-mod-file-go, #go-mod-file-toolchain). Both are
// minimums: any newer Go builds the module, so they are recorded as ">=".
func goModPins(rel string, data []byte) []model.RuntimePin {
	var pins []model.RuntimePin
	for _, line := range meaningfulLines(data) {
		line, _, _ = strings.Cut(line, "//")
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		switch fields[0] {
		case "go":
			pins = append(pins, model.RuntimePin{Runtime: model.RuntimeGo, Constraint: ">=" + fields[1], File: rel + "#go"})
		case "toolchain":
			v, _, _ := strings.Cut(strings.TrimPrefix(fields[1], "go"), "-") // go1.22.3-custom
			pins = append(pins, model.RuntimePin{Runtime: model.RuntimeGo, Constraint: ">=" + v, File: rel + "#toolchain"})
		}
	}
	return pins
}

// composerJSONPins reads require.php.
func composerJSONPins(rel string, data []byte) []model.RuntimePin {
	var doc struct {
		Require map[string]any `json:"require"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return nil
	}
	if s, ok := doc.Require["php"].(string); ok && s != "" {
		return []model.RuntimePin{{Runtime: model.RuntimePHP, Constraint: s, File: rel + "#require.php"}}
	}
	return nil
}

// pyprojectPins reads project.requires-python (PEP 621) and Poetry's
// tool.poetry.dependencies.python.
func pyprojectPins(rel string, data []byte) []model.RuntimePin {
	var doc struct {
		Project struct {
			RequiresPython string `toml:"requires-python"`
		} `toml:"project"`
		Tool struct {
			Poetry struct {
				Dependencies map[string]any `toml:"dependencies"`
			} `toml:"poetry"`
		} `toml:"tool"`
	}
	if _, err := toml.Decode(string(data), &doc); err != nil {
		return nil
	}
	var pins []model.RuntimePin
	if doc.Project.RequiresPython != "" {
		pins = append(pins, model.RuntimePin{Runtime: model.RuntimePython, Constraint: doc.Project.RequiresPython, File: rel + "#project.requires-python"})
	}
	if s, ok := doc.Tool.Poetry.Dependencies["python"].(string); ok && s != "" {
		pins = append(pins, model.RuntimePin{Runtime: model.RuntimePython, Constraint: s, File: rel + "#tool.poetry.dependencies.python"})
	}
	return pins
}

// dockerImageRuntimes maps official image names (last path component) to
// runtimes. .NET images live under mcr.microsoft.com/dotnet/{sdk,aspnet,runtime}.
var dockerImageRuntimes = map[string]string{
	"node": model.RuntimeNode, "php": model.RuntimePHP, "python": model.RuntimePython,
	"golang": model.RuntimeGo, "ruby": model.RuntimeRuby, "rust": model.RuntimeRust,
	"openjdk": model.RuntimeJava, "eclipse-temurin": model.RuntimeJava, "amazoncorretto": model.RuntimeJava,
	"ibm-semeru-runtimes": model.RuntimeJava, "sapmachine": model.RuntimeJava,
	"deno": model.RuntimeDeno, "bun": model.RuntimeBun,
}

var (
	fromLine   = regexp.MustCompile(`(?i)^FROM\s+(?:--\S+\s+)*(\S+)`)
	tagVersion = regexp.MustCompile(`(?:^|-)v?(\d+(?:\.\d+){0,2})(?:$|[-.+_a-z])`)
)

// dockerfilePins turns FROM lines into pins: node:20-alpine -> node 20,
// php:8.3-fpm-alpine -> php 8.3, golang:1.27 -> go 1.27. Images whose tag has
// no version (node:lts, python:latest) or uses build args ($VERSION) are skipped.
func dockerfilePins(rel string, data []byte) []model.RuntimePin {
	var pins []model.RuntimePin
	for _, line := range meaningfulLines(data) {
		m := fromLine.FindStringSubmatch(line)
		if m == nil || strings.Contains(m[1], "$") {
			continue
		}
		rt, ver := runtimeFromImage(m[1])
		if rt == "" {
			continue
		}
		pins = append(pins, model.RuntimePin{Runtime: rt, Constraint: ver, File: rel})
	}
	return pins
}

// runtimeFromImage parses an image reference like "docker.io/library/node:20-alpine".
func runtimeFromImage(ref string) (runtime, ver string) {
	ref, _, _ = strings.Cut(ref, "@") // drop digests
	repo, tag := ref, ""
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		repo, tag = ref[:i], ref[i+1:]
	}
	if tag == "" {
		return "", ""
	}
	name := path.Base(repo)
	rt := dockerImageRuntimes[name]
	if strings.Contains(repo, "dotnet/") && (name == "sdk" || name == "aspnet" || name == "runtime") {
		rt = model.RuntimeDotnet
	}
	if rt == "" {
		return "", ""
	}
	m := tagVersion.FindStringSubmatch(strings.ToLower(tag))
	if m == nil {
		return "", ""
	}
	return rt, m[1]
}
