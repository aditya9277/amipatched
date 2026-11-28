package projects

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/aditya9277/amipatched/internal/model"
)

// deployConfigs are platform config files whose presence alone is deploy
// evidence (SPEC 3.5), by file name (they count in subdirectories too: a
// monorepo app may have its own fly.toml).
var deployConfigs = map[string]string{
	"fly.toml":        "Fly.io app config (fly.toml)",
	"vercel.json":     "Vercel project config (vercel.json)",
	"netlify.toml":    "Netlify site config (netlify.toml)",
	"render.yaml":     "Render blueprint (render.yaml)",
	"railway.json":    "Railway config (railway.json)",
	"railway.toml":    "Railway config (railway.toml)",
	"serverless.yml":  "Serverless Framework config (serverless.yml)",
	"serverless.yaml": "Serverless Framework config (serverless.yaml)",
	"Caddyfile":       "Caddy web server config (Caddyfile)",
	"nginx.conf":      "nginx web server config (nginx.conf)",
}

// deployEvidence returns deploy/internet-facing signals found in one file.
// rel is the path relative to the project; data is the (size-capped) content,
// or nil when the file's presence is enough.
func deployEvidence(rel, abs string, data []byte) []model.Evidence {
	name := path.Base(rel)
	if note, ok := deployConfigs[name]; ok {
		return []model.Evidence{{Path: abs, Note: note}}
	}
	switch {
	case name == "app.yaml" && path.Base(path.Dir(rel)) == ".do":
		return []model.Evidence{{Path: abs, Note: "DigitalOcean App Platform spec (" + rel + ")"}}
	case name == "Procfile":
		note := "Procfile (Heroku-style process list)"
		if bytes.Contains(data, []byte("web:")) {
			note = "Procfile declares a web process"
		}
		return []model.Evidence{{Path: abs, Note: note}}
	case (name == "app.yaml" || name == "app.yml") && bytes.Contains(data, []byte("runtime:")):
		// Google App Engine's app.yaml always sets runtime:.
		return []model.Evidence{{Path: abs, Note: "Google App Engine config (" + name + ")"}}
	case path.Base(path.Dir(rel)) == "nginx" && strings.HasSuffix(name, ".conf"):
		return []model.Evidence{{Path: abs, Note: "nginx web server config (" + rel + ")"}}
	case isDockerfile(name):
		return dockerfileExpose(rel, abs, data)
	case isComposeFile(name):
		return composePorts(rel, abs, data)
	case isWorkflow(rel):
		return workflowDeploy(rel, abs, data)
	case isYAML(name):
		return k8sExposure(rel, abs, data)
	}
	return nil
}

var exposeLine = regexp.MustCompile(`(?i)^EXPOSE\s+(.+)$`)

// dockerfileExpose reports EXPOSE instructions.
func dockerfileExpose(rel, abs string, data []byte) []model.Evidence {
	var ports []string
	for _, line := range meaningfulLines(data) {
		if m := exposeLine.FindStringSubmatch(line); m != nil {
			ports = append(ports, strings.Fields(m[1])...)
		}
	}
	if len(ports) == 0 {
		return nil
	}
	return []model.Evidence{{Path: abs, Note: fmt.Sprintf("%s exposes port %s", rel, strings.Join(ports, ", "))}}
}

// composePorts reports services that publish a port on a non-loopback host
// address. Short syntax: "8080:80", "0.0.0.0:8080:80", "127.0.0.1:8080:80";
// long syntax: {published: 8080, target: 80, host_ip: ...}
// (https://docs.docker.com/reference/compose-file/services/#ports).
// We parse the YAML ourselves: SCALIBR's compose extractor loads .env files.
func composePorts(rel, abs string, data []byte) []model.Evidence {
	var doc struct {
		Services map[string]struct {
			Ports []any `yaml:"ports"`
		} `yaml:"services"`
	}
	if yaml.Unmarshal(data, &doc) != nil {
		return nil
	}
	var published []string
	for svc, s := range doc.Services {
		for _, p := range s.Ports {
			if host, ok := publishedPort(p); ok {
				published = append(published, svc+" "+host)
			}
		}
	}
	if len(published) == 0 {
		return nil
	}
	sort.Strings(published)
	return []model.Evidence{{Path: abs, Note: fmt.Sprintf("%s publishes ports: %s", rel, strings.Join(published, ", "))}}
}

// publishedPort returns "host->container" for a port mapping bound to a
// non-loopback address, or ok=false.
func publishedPort(p any) (string, bool) {
	switch v := p.(type) {
	case string:
		parts := strings.Split(v, ":")
		if len(parts) < 2 {
			return "", false // container port only
		}
		hostIP := ""
		if len(parts) == 3 {
			hostIP = parts[0]
		}
		if isLoopback(hostIP) {
			return "", false
		}
		return parts[len(parts)-2] + "->" + parts[len(parts)-1], true
	case map[string]any:
		pub := fmt.Sprint(v["published"])
		if v["published"] == nil || isLoopback(fmt.Sprint(v["host_ip"])) {
			return "", false
		}
		return pub + "->" + fmt.Sprint(v["target"]), true
	}
	return "", false
}

func isLoopback(ip string) bool {
	return strings.HasPrefix(ip, "127.") || ip == "localhost" || ip == "::1" || ip == "[::1]"
}

func isWorkflow(rel string) bool {
	return strings.HasPrefix(rel, ".github/workflows/") && isYAML(rel)
}

// deployKeywords are textual hints of a deploy step in a GitHub Actions
// workflow. Order matters: the first match is named in the note.
var deployKeywords = []string{
	"flyctl", "superfly/", "vercel", "netlify", "ssh-action", "aws-actions/", "google-github-actions/",
	"gcloud ", "doctl", "digitalocean/", "render.com", "renderinc", "railway", "heroku",
	"webapps-deploy", "wrangler", "kubectl apply", "helm upgrade", "docker push",
}

var deployWord = regexp.MustCompile(`\bdeploy`)

// workflowDeploy reports a workflow that looks like it deploys somewhere.
func workflowDeploy(rel, abs string, data []byte) []model.Evidence {
	text := strings.ToLower(string(data))
	hit := ""
	for _, k := range deployKeywords {
		if strings.Contains(text, k) {
			hit = strings.TrimSpace(strings.TrimSuffix(k, "/"))
			break
		}
	}
	if hit == "" && deployWord.MatchString(text) {
		hit = "deploy"
	}
	if hit == "" {
		return nil
	}
	return []model.Evidence{{Path: abs, Note: fmt.Sprintf("GitHub Actions workflow %s has a deploy step (%s)", path.Base(rel), hit)}}
}

// k8sExposure reports Kubernetes Services and Ingresses. Files can hold
// several YAML documents; documents without apiVersion and kind are ignored.
func k8sExposure(rel, abs string, data []byte) []model.Evidence {
	if !bytes.Contains(data, []byte("apiVersion")) || !bytes.Contains(data, []byte("kind")) {
		return nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var kinds []string
	for range 100 { // cap documents per file
		var doc struct {
			APIVersion string `yaml:"apiVersion"`
			Kind       string `yaml:"kind"`
			Spec       struct {
				Type string `yaml:"type"`
			} `yaml:"spec"`
		}
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil // not valid YAML (e.g. a Helm template)
		}
		switch {
		case doc.APIVersion == "":
		case doc.Kind == "Ingress", doc.Kind == "Gateway", doc.Kind == "HTTPRoute":
			kinds = append(kinds, doc.Kind)
		case doc.Kind == "Service" && (doc.Spec.Type == "LoadBalancer" || doc.Spec.Type == "NodePort"):
			kinds = append(kinds, "Service ("+doc.Spec.Type+")")
			// A plain Service (ClusterIP, the default) is reachable only inside
			// the cluster, so it isn't evidence of internet exposure.
		}
	}
	if len(kinds) == 0 {
		return nil
	}
	return []model.Evidence{{Path: abs, Note: fmt.Sprintf("Kubernetes %s in %s", strings.Join(dedupeStrings(kinds), ", "), rel)}}
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// isK8sManifest reports whether YAML content looks like a Kubernetes object
// with containers (worth handing to SCALIBR's k8simage extractor).
func isK8sManifest(data []byte) bool {
	return bytes.Contains(data, []byte("apiVersion")) && bytes.Contains(data, []byte("kind")) &&
		bytes.Contains(data, []byte("image:"))
}
