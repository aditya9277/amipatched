package match

import "testing"

// A malicious package in a shared Python must never produce "delete /usr/local".
func TestSitePackagesEnv(t *testing.T) {
	cases := []struct {
		path string
		want string
		venv bool
	}{
		{"/home/u/code/app/.venv/lib/python3.12/site-packages/litellm", "/home/u/code/app/.venv", true},
		{"/var/lib/app/.venv/lib/python3.12/site-packages/cook.pth", "/var/lib/app/.venv", true},
		{"/usr/local/lib/python3.12/site-packages/litellm", "/usr/local/lib/python3.12/site-packages", false},
		{"/opt/homebrew/lib/python3.12/site-packages/cook.pth", "/opt/homebrew/lib/python3.12/site-packages", false},
		{"/home/u/.local/pipx/venvs/litellm/lib/python3.12/site-packages/litellm", "/home/u/.local/pipx/venvs/litellm", true},
		{"C:/proj/.venv/Lib/site-packages/litellm", "C:/proj/.venv", true},
	}
	for _, c := range cases {
		got, venv := sitePackagesEnv(c.path)
		if got != c.want || venv != c.venv {
			t.Errorf("%s: got %q venv=%v, want %q venv=%v", c.path, got, venv, c.want, c.venv)
		}
	}
}
