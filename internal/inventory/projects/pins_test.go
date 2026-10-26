package projects

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/amipatched/amipatched/internal/model"
)

func pin(runtime, constraint, file string) model.RuntimePin {
	return model.RuntimePin{Runtime: runtime, Constraint: constraint, File: file}
}

func TestPinsFromFile(t *testing.T) {
	tests := []struct {
		rel  string
		data string
		want []model.RuntimePin
	}{
		{".nvmrc", "# comment\nv20.11.1\n", []model.RuntimePin{pin("node", "v20.11.1", ".nvmrc")}},
		{".node-version", "lts/iron", []model.RuntimePin{pin("node", "lts/iron", ".node-version")}},
		{".ruby-version", "ruby-3.3.0\n", []model.RuntimePin{pin("ruby", "3.3.0", ".ruby-version")}},
		{".python-version", "3.12.4\n3.11.9\n", []model.RuntimePin{pin("python", "3.12.4", ".python-version"), pin("python", "3.11.9", ".python-version")}},
		{".tool-versions", "nodejs 20.11.1 18.19.0\nterraform 1.6.0\ngolang 1.27.3 # pinned\n", []model.RuntimePin{
			pin("node", "20.11.1", ".tool-versions"), pin("node", "18.19.0", ".tool-versions"), pin("go", "1.27.3", ".tool-versions")}},
		{"mise.toml", "[tools]\npython = [\"3.12\"]\n", []model.RuntimePin{pin("python", "3.12", "mise.toml#tools.python")}},
		{".config/mise.toml", "[tools]\n\"core:node\" = { version = \"22\" }\n", []model.RuntimePin{pin("node", "22", ".config/mise.toml#tools.node")}},
		{"rust-toolchain.toml", "[toolchain]\nchannel = \"1.80.0\"\n", []model.RuntimePin{pin("rust", "1.80.0", "rust-toolchain.toml")}},
		{"rust-toolchain", "stable\n", []model.RuntimePin{pin("rust", "stable", "rust-toolchain")}},
		{"global.json", `{"sdk": {"version": "8.0.100", "rollForward": "latestFeature"}}`, []model.RuntimePin{pin("dotnet", "8.0.100", "global.json#sdk.version")}},
		{"package.json", `{"volta": {"node": "20.11.1"}}`, []model.RuntimePin{pin("node", "20.11.1", "package.json#volta.node")}},
		{"pyproject.toml", "[tool.poetry.dependencies]\npython = \"^3.10\"\n", []model.RuntimePin{pin("python", "^3.10", "pyproject.toml#tool.poetry.dependencies.python")}},
		{"api/Dockerfile.prod", "ARG V=20\nFROM node:${V}\nFROM --platform=linux/amd64 golang:1.27-alpine AS build\nFROM python:3.12-slim\nFROM node:lts-alpine\nFROM mcr.microsoft.com/dotnet/aspnet:8.0\n", []model.RuntimePin{
			pin("go", "1.27", "api/Dockerfile.prod"), pin("python", "3.12", "api/Dockerfile.prod"), pin("dotnet", "8.0", "api/Dockerfile.prod")}},
		{"package.json", `not json`, nil},
	}
	for _, tc := range tests {
		t.Run(tc.rel, func(t *testing.T) {
			got := pinsFromFile(tc.rel, []byte(tc.data))
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestRuntimeFromImage(t *testing.T) {
	tests := []struct{ ref, rt, ver string }{
		{"node:20-alpine", "node", "20"},
		{"php:8.3-fpm-alpine", "php", "8.3"},
		{"docker.io/library/python:3.12.4-slim", "python", "3.12.4"},
		{"golang:1.27", "go", "1.27"},
		{"eclipse-temurin:21-jre-jammy", "java", "21"},
		{"denoland/deno:alpine-1.40.0", "deno", "1.40.0"},
		{"localhost:5000/node", "", ""},
		{"node:latest", "", ""},
		{"nginx:1.27", "", ""},
	}
	for _, tc := range tests {
		rt, ver := runtimeFromImage(tc.ref)
		if rt != tc.rt || ver != tc.ver {
			t.Errorf("%s: got %q %q, want %q %q", tc.ref, rt, ver, tc.rt, tc.ver)
		}
	}
}

func TestLastReflogTime(t *testing.T) {
	tests := []struct {
		name string
		data string
		want time.Time
	}{
		{"two entries", "a b Ada <a@x> 100 +0000\tone\na b Ada Love Lace <a@x> 200 -0500\ttwo\n", time.Unix(200, 0).UTC()},
		{"trailing garbage line", "a b Ada <a@x> 300 +0000\tok\nnot a reflog line\n", time.Unix(300, 0).UTC()},
		{"empty", "", time.Time{}},
	}
	for _, tc := range tests {
		if got := lastReflogTime([]byte(tc.data)); !got.Equal(tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestPublishedPort(t *testing.T) {
	tests := []struct {
		in   any
		want string
		ok   bool
	}{
		{"8080:80", "8080->80", true},
		{"0.0.0.0:443:443", "443->443", true},
		{"127.0.0.1:5432:5432", "", false},
		{"3000", "", false},
		{map[string]any{"published": 8080, "target": 80}, "8080->80", true},
		{map[string]any{"target": 80}, "", false},
		{map[string]any{"published": "9000", "target": 9000, "host_ip": "127.0.0.1"}, "", false},
	}
	for _, tc := range tests {
		got, ok := publishedPort(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%v: got %q %v, want %q %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		name      string
		ok        bool
		lockfile  bool
		ecosystem string
	}{
		{"package-lock.json", true, true, "npm"},
		{"requirements-dev.txt", true, false, "PyPI"},
		{"pylock.prod.toml", true, true, "PyPI"},
		{"App.csproj", true, false, "NuGet"},
		{"README.md", false, false, ""},
		{"requirements.in", false, false, ""},
	}
	for _, tc := range tests {
		r, ok := classify(tc.name)
		if ok != tc.ok || r.lockfile != tc.lockfile || r.ecosystem != tc.ecosystem {
			t.Errorf("%s: got %+v %v", tc.name, r, ok)
		}
	}
}

func TestDeployEvidence(t *testing.T) {
	tests := []struct {
		rel, data, wantNote string // wantNote "" means no evidence
	}{
		{".do/app.yaml", "name: shop\n", "DigitalOcean App Platform spec"},
		{"apps/api/fly.toml", "app = 'api'\n", "Fly.io app config"},
		{"Procfile", "web: gunicorn app:app\n", "declares a web process"},
		{"app.yaml", "runtime: python312\n", "Google App Engine"},
		{"app.yaml", "name: something-else\n", ""},
		{"k8s/ingress.yaml", "apiVersion: networking.k8s.io/v1\nkind: Ingress\n---\napiVersion: v1\nkind: Service\nspec:\n  type: LoadBalancer\n", "Kubernetes Ingress, Service (LoadBalancer)"},
		{"k8s/config.yaml", "apiVersion: v1\nkind: ConfigMap\n", ""},
		{"charts/x/templates/svc.yaml", "apiVersion: v1\nkind: {{ .Values.kind }}\n  bad: [", ""},
		{".github/workflows/ci.yml", "jobs:\n  test:\n    steps:\n      - run: go test ./...\n", ""},
		{".github/workflows/release.yml", "jobs:\n  deploy:\n    steps:\n      - run: echo hi\n", "deploy step (deploy)"},
		{"nginx/site.conf", "server { listen 80; }\n", "nginx web server config"},
	}
	for _, tc := range tests {
		ev := deployEvidence(tc.rel, "/p/"+tc.rel, []byte(tc.data))
		switch {
		case tc.wantNote == "" && len(ev) != 0:
			t.Errorf("%s: unexpected evidence %+v", tc.rel, ev)
		case tc.wantNote != "" && (len(ev) != 1 || !strings.Contains(ev[0].Note, tc.wantNote)):
			t.Errorf("%s: evidence %+v, want note containing %q", tc.rel, ev, tc.wantNote)
		}
	}
}

// An internal ClusterIP Service is not internet exposure; LoadBalancer is.
func TestK8sClusterIPIsNotExposure(t *testing.T) {
	if ev := k8sExposure("k8s/svc.yaml", "/p/k8s/svc.yaml", []byte("apiVersion: v1\nkind: Service\nmetadata:\n  name: db\n")); len(ev) != 0 {
		t.Fatalf("ClusterIP service counted as deployed: %+v", ev)
	}
	if ev := k8sExposure("k8s/svc.yaml", "/p/k8s/svc.yaml", []byte("apiVersion: v1\nkind: Service\nspec:\n  type: NodePort\n")); len(ev) != 1 {
		t.Fatal("NodePort service should count")
	}
}
