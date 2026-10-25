package containers

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/amipatched/amipatched/internal/inventory/invenv"
	"github.com/amipatched/amipatched/internal/safeexec"
)

// fakeRunner never touches the real machine.
func fakeRunner(outputs map[string]string, exit int) Runner {
	return Runner{
		LookPath: func(name string) (string, error) {
			if _, ok := outputs[name]; ok {
				return "/fake/bin/" + name, nil
			}
			return "", errors.New("not found")
		},
		Run: func(_ context.Context, argv []string, opt safeexec.Options) (*safeexec.Result, error) {
			if opt.Timeout != timeout {
				return nil, errors.New("timeout not set")
			}
			return &safeexec.Result{ExitCode: exit, Stdout: []byte(outputs[argv[0][len("/fake/bin/"):]])}, nil
		},
	}
}

func TestLocal(t *testing.T) {
	docker := `{"Containers":"N/A","ID":"0a1b2c3d4e5f6789","Repository":"node","Tag":"20-alpine","Size":"130MB"}
{"ID":"ffff","Repository":"<none>","Tag":"<none>"}
{"ID":"abcd","Repository":"berriai/litellm","Tag":"v1.107.0"}
`
	podman := `[{"Id":"9999","Names":["docker.io/library/postgres:16"]},{"Id":"8888","RepoTags":["localhost:5000/app:dev"]}]`
	tests := []struct {
		name     string
		outputs  map[string]string
		exit     int
		want     []string
		warnings int
	}{
		{"both tools", map[string]string{"docker": docker, "podman": podman}, 0,
			[]string{"berriai/litellm@v1.107.0", "docker.io/library/postgres@16", "localhost:5000/app@dev", "node@20-alpine"}, 0},
		{"no tools installed", map[string]string{}, 0, nil, 0},
		{"daemon down", map[string]string{"docker": ""}, 1, nil, 1},
		{"garbage output", map[string]string{"docker": "not json"}, 0, nil, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := Local(context.Background(), invenv.Env{}, fakeRunner(tc.outputs, tc.exit))
			var got []string
			for _, it := range res.Items {
				got = append(got, it.Name+"@"+it.Version)
				if it.Meta["local"] != "true" || it.Meta["image_id"] == "" || it.ID == "" {
					t.Errorf("item = %+v", it)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("items = %v, want %v", got, tc.want)
			}
			if len(res.Warnings) != tc.warnings {
				t.Errorf("warnings = %v", res.Warnings)
			}
		})
	}
}
