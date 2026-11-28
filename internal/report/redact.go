package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"github.com/aditya9277/amipatched/internal/model"
	"github.com/aditya9277/amipatched/internal/textsafe"
)

// redactor prepares data for display. It always shows $HOME as ~ and, in
// Share mode, replaces project names and paths with stable short hashes
// ("project-3f2a9c") so a report can be pasted publicly. Every renderer works
// on a redacted copy, so privacy rules live in this one place.
type redactor struct {
	home  string
	share bool
	paths []pathSwap // longest first
	names []nameSwap
}

type pathSwap struct{ from, to string }

type nameSwap struct {
	re *regexp.Regexp
	to string
}

func newRedactor(opt Options, findings []model.Finding) *redactor {
	rd := &redactor{home: opt.Home, share: opt.Share}
	if !opt.Share {
		return rd
	}
	seen := map[string]bool{}
	for _, f := range findings {
		for _, p := range f.Projects {
			if seen[p.ID] {
				continue
			}
			seen[p.ID] = true
			alias := projectAlias(p)
			if p.Path != "" {
				rd.paths = append(rd.paths, pathSwap{p.Path, alias})
				if r := textsafe.RedactHome(opt.Home, p.Path); r != p.Path {
					rd.paths = append(rd.paths, pathSwap{r, alias})
				}
			}
			if p.Name != "" {
				// Whole-word match only, so "api" doesn't eat "rapid".
				// A trailing "." counts as a boundary only at the end of a sentence.
				re := regexp.MustCompile(`(^|[^\w.\-])` + regexp.QuoteMeta(p.Name) + `($|[^\w.\-]|\.\s|\.$)`)
				rd.names = append(rd.names, nameSwap{re, alias})
			}
		}
	}
	sort.SliceStable(rd.paths, func(i, j int) bool { return len(rd.paths[i].from) > len(rd.paths[j].from) })
	return rd
}

// projectAlias is a stable short name for a project in shared reports.
func projectAlias(p model.ProjectRef) string {
	key := p.ID
	if key == "" {
		key = p.Path
	}
	h := sha256.Sum256([]byte(key))
	return "project-" + hex.EncodeToString(h[:])[:6]
}

// text redacts one string.
func (rd *redactor) text(s string) string {
	for _, p := range rd.paths {
		s = strings.ReplaceAll(s, p.from, p.to)
	}
	s = textsafe.RedactHome(rd.home, s)
	for _, n := range rd.names {
		// Run twice: adjacent matches share a separator character.
		for i := 0; i < 2; i++ {
			s = n.re.ReplaceAllString(s, "${1}"+n.to+"${2}")
		}
	}
	return s
}

func (rd *redactor) list(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = rd.text(s)
	}
	return out
}

func (rd *redactor) evidence(in []model.Evidence) []model.Evidence {
	if in == nil {
		return nil
	}
	out := make([]model.Evidence, len(in))
	for i, e := range in {
		out[i] = model.Evidence{Path: rd.text(e.Path), Note: rd.text(e.Note)}
	}
	return out
}

// report returns a redacted deep copy of r.
func (rd *redactor) report(r *model.Report) *model.Report {
	cp := deepCopy(r)
	for i := range cp.Findings {
		rd.finding(&cp.Findings[i])
	}
	cp.Warnings = rd.list(cp.Warnings)
	cp.Excluded = rd.list(cp.Excluded)
	for i := range cp.Freshness {
		cp.Freshness[i].LastError = rd.text(textsafe.Clean(cp.Freshness[i].LastError, 300))
	}
	if cp.Diff != nil {
		for id, t := range cp.Diff.ResolvedTitles {
			cp.Diff.ResolvedTitles[id] = rd.text(t)
		}
	}
	if rd.share {
		cp.Host = model.HostInfo{OS: cp.Host.OS, Arch: cp.Host.Arch} // no host-identifying details
	}
	return cp
}

// finding redacts a finding in place (callers pass a copy).
func (rd *redactor) finding(f *model.Finding) {
	f.Title = rd.text(f.Title)
	f.Explanation = rd.text(f.Explanation)
	f.Advice = rd.list(f.Advice)
	f.BucketReason = rd.text(f.BucketReason)
	f.Evidence = rd.evidence(f.Evidence)
	for i := range f.Advisories {
		f.Advisories[i].Summary = rd.text(f.Advisories[i].Summary)
	}
	if f.Item != nil {
		it := *f.Item
		it.Location = rd.text(it.Location)
		it.Evidence = rd.evidence(it.Evidence)
		if it.Meta != nil {
			meta := map[string]string{}
			for k, v := range it.Meta {
				meta[k] = rd.text(v)
			}
			it.Meta = meta
		}
		f.Item = &it
	}
	for i := range f.Projects {
		p := &f.Projects[i]
		p.Deploy = rd.evidence(p.Deploy)
		if rd.share {
			alias := projectAlias(*p)
			p.Name, p.Path = alias, alias
		} else {
			p.Path = rd.text(p.Path)
		}
	}
}

// deepCopy copies a report through JSON (simple and obviously complete).
func deepCopy(r *model.Report) *model.Report {
	b, err := json.Marshal(r)
	if err != nil {
		return &model.Report{}
	}
	var cp model.Report
	if err := json.Unmarshal(b, &cp); err != nil {
		return &model.Report{}
	}
	return &cp
}

// displayFinding returns a redacted copy of one finding.
func displayFinding(f *model.Finding, opt Options) *model.Finding {
	r := deepCopy(&model.Report{Findings: []model.Finding{*f}})
	cp := &r.Findings[0]
	newRedactor(opt, r.Findings).finding(cp)
	return cp
}
