package projects

import (
	"context"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/amipatched/amipatched/internal/fsafe"
	"github.com/amipatched/amipatched/internal/inventory/invenv"
	sa "github.com/amipatched/amipatched/internal/inventory/scalibradapter"
	"github.com/amipatched/amipatched/internal/model"
)

// containerItems returns Kind container-image items for image references in
// the project's Dockerfiles (SCALIBR dockerbaseimage), Kubernetes manifests
// (SCALIBR k8simage) and compose files (parsed here, see composeImages).
func containerItems(ctx context.Context, env invenv.Env, info *projectInfo) invenv.Result {
	var res invenv.Result
	p := &info.project
	var files []sa.File
	for _, f := range info.containers {
		name := filepath.Base(f.path)
		switch {
		case isDockerfile(name):
			files = append(files, sa.File{Path: f.path, Extractor: sa.DockerBase})
		case isComposeFile(name):
			data, err := fsafe.ReadFile(env.Home, f.path, maxSmallFile)
			if err != nil {
				continue
			}
			for _, ref := range composeImages(data) {
				img, ver := splitImageRef(ref)
				res.Items = append(res.Items, imageItem(img, ver, f.path, "compose", p.ID))
			}
		default:
			files = append(files, sa.File{Path: f.path, Extractor: sa.K8sImage})
		}
	}
	if len(files) == 0 {
		return res
	}
	pkgs, warns, err := sa.Run(ctx, sa.Request{Home: env.Home, Root: p.Path, Files: files})
	for _, w := range warns {
		res.Warnf("project %s: %s", p.Name, w)
	}
	if err != nil {
		res.Warnf("project %s: could not read image references: %v", p.Name, err)
		return res
	}
	for _, pkg := range pkgs {
		if pkg.Name == "" || pkg.Name == "scratch" || strings.Contains(pkg.Name, "$") {
			continue
		}
		source := "dockerfile"
		if pkg.Extractor == sa.K8sImage {
			source = "kubernetes"
		}
		res.Items = append(res.Items, imageItem(pkg.Name, pkg.Version, pkg.Location, source, p.ID))
	}
	return res
}

func imageItem(name, version, location, source, projectID string) model.Item {
	return model.Item{
		ID:         model.NewItemID(model.KindContainerImage, "", name, version, location),
		Kind:       model.KindContainerImage,
		Name:       name,
		Version:    version,
		Location:   location,
		Manager:    source,
		Projects:   []string{projectID},
		Evidence:   []model.Evidence{{Path: location, Note: "image referenced in " + filepath.Base(location)}},
		Confidence: model.Confirmed,
		Meta:       map[string]string{"source": source},
	}
}

// composeImages returns the image: values of compose services, sorted.
// Values with ${VAR} interpolation are skipped: resolving them would mean
// reading .env files, which we never do.
func composeImages(data []byte) []string {
	var doc struct {
		Services map[string]struct {
			Image string `yaml:"image"`
		} `yaml:"services"`
	}
	if yaml.Unmarshal(data, &doc) != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range doc.Services {
		if s.Image == "" || strings.Contains(s.Image, "$") || seen[s.Image] {
			continue
		}
		seen[s.Image] = true
		out = append(out, s.Image)
	}
	sort.Strings(out)
	return out
}

// splitImageRef splits "repo:tag" or "repo@sha256:..." (default tag "latest",
// as Docker does). A colon before the last slash is a registry port.
func splitImageRef(ref string) (name, version string) {
	if repo, digest, ok := strings.Cut(ref, "@"); ok {
		return repo, digest
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		return ref[:i], ref[i+1:]
	}
	return ref, "latest"
}
