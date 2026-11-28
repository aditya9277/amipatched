package projects

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sort"

	"github.com/BurntSushi/toml"

	"github.com/aditya9277/amipatched/internal/fsafe"
	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/textsafe"
)

// projectInfo is what we learn from a project's own files before
// extracting packages.
type projectInfo struct {
	project    model.Project
	direct     directNames
	localNames map[string]bool // names of the project and its workspace members
	extract    []found         // files handed to SCALIBR for dependencies
	containers []found         // Dockerfiles, compose files, k8s manifests
}

// buildProject turns a candidate into a model.Project plus its items. A
// candidate without a directory only carries orphan virtualenvs.
func buildProject(ctx context.Context, env invenv.Env, opts Options, c *candidate) (*model.Project, invenv.Result) {
	var res invenv.Result
	if c.dir == "" {
		if opts.Packages {
			for _, v := range c.venvs {
				res.Merge(venvItems(ctx, env, v, "", nil, nil))
			}
		}
		return nil, res
	}
	info := readProject(env, c)
	if opts.Packages {
		res.Merge(packageItems(ctx, env, &info))
		for _, v := range c.venvs {
			res.Merge(venvItems(ctx, env, v, info.project.ID, info.direct, info.localNames))
		}
	}
	if opts.ContainerRefs {
		res.Merge(containerItems(ctx, env, &info))
	}
	return &info.project, res
}

// readProject reads manifests, pin files and deploy hints of one project.
func readProject(env invenv.Env, c *candidate) projectInfo {
	p := model.Project{
		ID:   model.NewProjectID(c.dir),
		Name: filepath.Base(c.dir),
		Path: c.dir,
		Git:  hasGit(c.dir),
	}
	info := projectInfo{direct: directNames{}, localNames: map[string]bool{}}
	ecos := map[string]bool{}
	newest := gitLastActivity(env.Home, c.dir)

	files := append([]found{}, c.files...)
	for _, m := range c.members {
		files = append(files, m.files...)
	}
	for _, f := range files {
		rel := relTo(c.dir, f.path)
		rule, _ := classify(filepath.Base(f.path))
		ecos[rule.ecosystem] = true
		if rule.lockfile {
			p.Lockfiles = append(p.Lockfiles, rel)
		} else {
			p.Manifests = append(p.Manifests, rel)
		}
		if f.info.ModTime().After(newest) {
			newest = f.info.ModTime()
		}
		if rule.extractor != "" && filepath.Dir(f.path) == c.dir {
			info.extract = append(info.extract, f)
		}
		if rule.lockfile {
			continue
		}
		data, err := fsafe.ReadFile(env.Home, f.path, maxManifest)
		if err != nil {
			continue
		}
		p.RuntimePins = append(p.RuntimePins, pinsFromFile(rel, data)...)
		info.direct.addManifest(rel, data)
		if n := declaredName(filepath.Base(f.path), data); n != "" {
			info.localNames[n] = true
			if filepath.Dir(f.path) == c.dir {
				p.Name = n
			}
		}
	}
	info.readExtras(env, c, &p)
	for e := range ecos {
		p.Ecosystems = append(p.Ecosystems, e)
	}
	sort.Strings(p.Ecosystems)
	sort.Strings(p.Manifests)
	sort.Strings(p.Lockfiles)
	p.LastActivity = newest
	info.localNames[p.Name] = true
	info.project = p
	return info
}

// readExtras reads pin files, Dockerfiles, YAML and deploy configs.
func (info *projectInfo) readExtras(env invenv.Env, c *candidate, p *model.Project) {
	sort.Slice(c.extras, func(i, j int) bool { return c.extras[i].path < c.extras[j].path })
	yamlRead := 0
	for _, f := range c.extras {
		name := filepath.Base(f.path)
		rel := relTo(c.dir, f.path)
		if isYAML(name) {
			if yamlRead >= maxYAMLFiles {
				continue
			}
			yamlRead++
		}
		data, err := fsafe.ReadFile(env.Home, f.path, maxSmallFile)
		if err != nil {
			continue
		}
		p.RuntimePins = append(p.RuntimePins, pinsFromFile(rel, data)...)
		p.Deploy = append(p.Deploy, deployEvidence(rel, f.path, data)...)
		if isDockerfile(name) || isComposeFile(name) || (isYAML(name) && !isWorkflow(rel) && isK8sManifest(data)) {
			info.containers = append(info.containers, f)
		}
	}
}

// declaredName returns the project name declared in package.json or
// pyproject.toml, sanitized because it is untrusted text.
func declaredName(file string, data []byte) string {
	var name string
	switch file {
	case "package.json":
		var doc struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(data, &doc) == nil {
			name = doc.Name
		}
	case "pyproject.toml":
		var doc struct {
			Project struct {
				Name string `toml:"name"`
			} `toml:"project"`
			Tool struct {
				Poetry struct {
					Name string `toml:"name"`
				} `toml:"poetry"`
			} `toml:"tool"`
		}
		if _, err := toml.Decode(string(data), &doc); err == nil {
			name = doc.Project.Name
			if name == "" {
				name = doc.Tool.Poetry.Name
			}
		}
	}
	return textsafe.Clean(name, 100)
}

func relTo(base, path string) string {
	rel, err := filepath.Rel(base, path)
	if err != nil {
		return path
	}
	return filepath.ToSlash(rel)
}
