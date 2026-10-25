// Package containers lists container images stored locally by Docker or
// Podman. Image references inside projects (Dockerfile, compose, Kubernetes)
// are found by package projects.
//
// docker and podman are trusted system tools, not inspected content, so this
// is the one inventory reader that runs a program: only when the binary
// exists, through safeexec (absolute path, fixed argv, clean environment,
// 20s timeout). Scanning image *contents* (OS packages inside layers) is out
// of scope for v1.
package containers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/model"
	"github.com/amipatched/amipatched/internal/safeexec"
)

const timeout = 20 * time.Second

// Runner finds and runs the CLIs. Tests replace it; production uses safeexec.
type Runner struct {
	LookPath func(name string) (string, error)
	Run      func(ctx context.Context, argv []string, opt safeexec.Options) (*safeexec.Result, error)
}

// DefaultRunner uses safeexec.
var DefaultRunner = Runner{
	LookPath: func(name string) (string, error) { return safeexec.LookPath(name) },
	Run:      safeexec.Run,
}

// cli describes one image-listing command and its output parser.
type cli struct {
	tool  string
	args  []string
	parse func([]byte) ([]image, error)
}

var clis = []cli{
	// https://docs.docker.com/reference/cli/docker/image/ls/#format
	{tool: "docker", args: []string{"image", "ls", "--format", "{{json .}}"}, parse: parseDocker},
	// https://docs.podman.io/en/latest/markdown/podman-images.1.html (--format json)
	{tool: "podman", args: []string{"images", "--format", "json"}, parse: parsePodman},
}

type image struct {
	repo, tag, id string
}

// Local returns Kind container-image items for locally stored images.
// A missing CLI is silent; a CLI that fails (daemon not running) is a warning.
func Local(ctx context.Context, env invenv.Env, r Runner) invenv.Result {
	var res invenv.Result
	for _, c := range clis {
		bin, err := r.LookPath(c.tool)
		if err != nil {
			continue
		}
		out, err := r.Run(ctx, append([]string{bin}, c.args...), safeexec.Options{Timeout: timeout, MaxOut: 8 << 20})
		if err != nil {
			res.Warnf("could not list %s images: %v", c.tool, err)
			continue
		}
		if out.ExitCode != 0 {
			res.Warnf("could not list %s images (is it running?): exit code %d", c.tool, out.ExitCode)
			continue
		}
		images, err := c.parse(out.Stdout)
		if err != nil {
			res.Warnf("could not read %s image list: %v", c.tool, err)
			continue
		}
		for _, img := range images {
			res.Items = append(res.Items, imageItem(c.tool, img))
		}
	}
	return res
}

func imageItem(tool string, img image) model.Item {
	return model.Item{
		ID:         model.NewItemID(model.KindContainerImage, "", img.repo, img.tag, tool+":"+img.id),
		Kind:       model.KindContainerImage,
		Name:       img.repo,
		Version:    img.tag,
		Manager:    tool,
		Evidence:   []model.Evidence{{Note: fmt.Sprintf("stored locally by %s (image %s)", tool, shortID(img.id))}},
		Confidence: model.Confirmed,
		Meta:       map[string]string{"local": "true", "image_id": img.id},
	}
}

func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// parseDocker reads one JSON object per line with ID, Repository and Tag.
// Untagged images (<none>) are skipped: they have no name to match.
func parseDocker(out []byte) ([]image, error) {
	var images []image
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var row struct {
			ID, Repository, Tag string
		}
		if err := json.Unmarshal(line, &row); err != nil {
			return nil, err
		}
		if row.Repository == "" || row.Repository == "<none>" || row.Tag == "<none>" {
			continue
		}
		images = append(images, image{repo: row.Repository, tag: row.Tag, id: row.ID})
	}
	return images, sc.Err()
}

// parsePodman reads a JSON array; each image lists its "repo:tag" names.
func parsePodman(out []byte) ([]image, error) {
	var rows []struct {
		ID       string   `json:"Id"`
		Names    []string `json:"Names"`
		RepoTags []string `json:"RepoTags"`
	}
	if err := json.Unmarshal(out, &rows); err != nil {
		return nil, err
	}
	var images []image
	for _, row := range rows {
		names := row.Names
		if len(names) == 0 {
			names = row.RepoTags
		}
		for _, n := range names {
			i := strings.LastIndex(n, ":")
			if i <= strings.LastIndex(n, "/") {
				continue
			}
			images = append(images, image{repo: n[:i], tag: n[i+1:], id: row.ID})
		}
	}
	return images, nil
}
