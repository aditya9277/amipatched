package advisory

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/amipatched/amipatched/internal/fetch"
)

// Several runtime advisory databases live in GitHub repositories (PSF,
// rubysec, RustSec) or in GitHub's repository advisories (php-src). We list
// them through the REST API: 60 requests/hour without a token is plenty for
// a daily sync, and 304 answers to conditional requests don't count.

const githubAPI = "https://api.github.com"

// githubTokenEnv optionally raises the GitHub rate limit. It is read from
// the environment only, sent only to the GitHub API, and never logged.
const githubTokenEnv = "AMIPATCHED_GITHUB_TOKEN"

// githubRequest builds a GitHub API request. The token is attached only
// when the URL is under apiBase (api.github.com in production), so it can
// never leak to raw.githubusercontent.com or any other host.
func githubRequest(apiBase, url string) fetch.Request {
	req := fetch.Request{
		URL:     url,
		Accept:  "application/vnd.github+json",
		Headers: map[string]string{"X-GitHub-Api-Version": "2022-11-28"},
		MaxBody: 16 << 20,
	}
	if tok := strings.TrimSpace(os.Getenv(githubTokenEnv)); tok != "" && strings.HasPrefix(url, apiBase+"/") {
		req.Headers["Authorization"] = "Bearer " + tok
	}
	return req
}

// gitTree is the response of GET /repos/{owner}/{repo}/git/trees/{branch}?recursive=1
// (https://docs.github.com/en/rest/git/trees).
type gitTree struct {
	SHA       string `json:"sha"`
	Truncated bool   `json:"truncated"`
	Tree      []struct {
		Path string `json:"path"`
		Type string `json:"type"` // "blob" or "tree"
		SHA  string `json:"sha"`
	} `json:"tree"`
}

// treeCursor is saved between syncs for git-tree based sources: the tree
// listing's validators and the blob SHA of every file we stored, so only
// new or changed files are fetched.
type treeCursor struct {
	Tree  validator         `json:"tree"`
	Files map[string]string `json:"files"` // path -> blob sha
	Extra httpCache         `json:"extra,omitempty"`
}

// listTree fetches a repository tree and returns path -> blob sha for files
// accepted by keep. notModified means the tree is unchanged since v.
func listTree(ctx context.Context, d *deps, apiBase, repo, branch string, v validator, keep func(path string) bool) (files map[string]string, next validator, notModified bool, err error) {
	url := fmt.Sprintf("%s/repos/%s/git/trees/%s?recursive=1", apiBase, repo, branch)
	resp, nm, err := d.get(ctx, githubRequest(apiBase, url), v)
	if err != nil || nm {
		return nil, v, nm, err
	}
	var tree gitTree
	if err := json.Unmarshal(resp.Body, &tree); err != nil {
		return nil, v, false, fmt.Errorf("decoding %s tree: %w", repo, err)
	}
	if tree.Truncated {
		// The listing would be incomplete and we'd delete advisories that
		// still exist. Better to fail visibly.
		return nil, v, false, fmt.Errorf("%s tree listing truncated by GitHub", repo)
	}
	files = map[string]string{}
	for _, e := range tree.Tree {
		if e.Type == "blob" && keep(e.Path) {
			files[e.Path] = e.SHA
		}
	}
	return files, validator{ETag: resp.ETag, LastModified: resp.LastModified}, false, nil
}

// diffFiles compares the current listing with the stored one.
func diffFiles(current, stored map[string]string) (changed, removed []string) {
	for p, sha := range current {
		if stored[p] != sha {
			changed = append(changed, p)
		}
	}
	for p := range stored {
		if _, ok := current[p]; !ok {
			removed = append(removed, p)
		}
	}
	return dedupeSorted(changed), dedupeSorted(removed)
}
