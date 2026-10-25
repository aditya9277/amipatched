package prioritize

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/amipatched/amipatched/internal/model"
)

// assign runs the decision tree on every finding, then sorts.
func assign(findings []model.Finding) {
	for i := range findings {
		f := &findings[i]
		f.Bucket, f.BucketReason = decide(f)
	}
	sort.SliceStable(findings, func(i, j int) bool { return less(&findings[i], &findings[j]) })
}

// decide is the decision tree from SPEC §3.4. The order of the checks is the
// priority order: the first rule that matches wins. Each rule returns the
// bucket and a one-sentence reason built from the finding's own evidence.
func decide(f *model.Finding) (model.Bucket, string) {
	exp, active, poc := f.Exposure, f.Exploitation == model.ExploitActive, f.Exploitation == model.ExploitPoC
	internet, dormant := exp == model.ExposureInternet, exp == model.ExposureDormant
	high := f.Impact == model.ImpactHigh

	switch {
	// Act now
	case f.Kind == model.FindingCompromised:
		return model.BucketActNow, actNow(compromisedReason(f))
	case f.Reachability == "not-called":
		return model.BucketFYI, fyi("Go's call-graph analysis shows your code never calls the vulnerable function")
	case active && !dormant:
		return model.BucketActNow, actNow(exploitedReason(f) + " and " + exposureReason(f))
	case poc && internet && high:
		return model.BucketActNow, actNow("public exploit code exists for a high-impact bug and " + exposureReason(f))

	// This week
	case active && dormant:
		return model.BucketThisWeek, thisWeek(exploitedReason(f) + ", but " + exposureReason(f))
	case poc && !dormant:
		return model.BucketThisWeek, thisWeek("public exploit code exists and " + exposureReason(f))
	case high && internet && f.Kind != model.FindingPosture:
		return model.BucketThisWeek, thisWeek(impactNoun(f) + " and " + exposureReason(f))
	case f.Kind == model.FindingEOL && internet:
		return model.BucketThisWeek, thisWeek("it no longer gets security fixes and " + exposureReason(f))
	case f.Kind == model.FindingTrust && high:
		return model.BucketThisWeek, thisWeek("an outdated trust list lets attackers impersonate websites, and " + exposureReason(f))

	// When convenient / FYI for the special kinds
	case f.Kind == model.FindingHeadsUp:
		return model.BucketWhenConv, whenConv("a security release was announced for a runtime you have installed")
	case f.Kind == model.FindingPosture && f.Impact == model.ImpactLow:
		return model.BucketFYI, fyi("a low-impact safety setting worth knowing about")
	case f.Kind == model.FindingPosture && !dormant:
		return model.BucketWhenConv, whenConv("a safety setting that makes a future attack more likely")

	// FYI
	case dormant && poc:
		return model.BucketFYI, fyi("public exploit code exists, but " + exposureReason(f))
	case dormant:
		return model.BucketFYI, fyi(exposureReason(f) + ", and it's not known to be exploited")

	// When convenient
	case f.Kind == model.FindingEOL:
		return model.BucketWhenConv, whenConv("it no longer gets security fixes and " + exposureReason(f) + ", but nothing shows it's exposed to the internet")
	case exp == model.ExposureInUse || internet:
		return model.BucketWhenConv, whenConv(exposureReason(f) + ", but it's not known to be exploited")
	}
	return model.BucketFYI, fyi("nothing suggests it's exposed or exploited")
}

func actNow(r string) string   { return "Act now: " + r + "." }
func thisWeek(r string) string { return "This week: " + r + "." }
func whenConv(r string) string { return "When convenient: " + r + "." }
func fyi(r string) string      { return "FYI: " + r + "." }

// compromisedReason names the incident and any indicators found.
func compromisedReason(f *model.Finding) string {
	r := "this is a known malicious release"
	if f.Item == nil {
		r = "files left by known malware were found on this machine"
	}
	if f.Code != "" {
		r += " (" + f.Code + ")"
	}
	return r + "; updating isn't enough, follow the incident steps"
}

// exploitedReason names the evidence of active exploitation.
func exploitedReason(f *model.Finding) string {
	for _, a := range f.Advisories {
		if a.KEV {
			id := a.ID
			for _, al := range a.Aliases {
				if strings.HasPrefix(al, "CVE-") {
					id = al
					break
				}
			}
			if strings.HasPrefix(a.ID, "CVE-") {
				id = a.ID
			}
			return "CISA lists " + id + " as actively exploited"
		}
	}
	return "it is being actively exploited"
}

// impactNoun describes a high-impact finding.
func impactNoun(f *model.Finding) string {
	if f.Kind == model.FindingEOL {
		return "it no longer gets security fixes"
	}
	return "high-impact bug"
}

// exposureReason describes where the finding matters, with evidence:
// "shop-api looks deployed (fly.toml)", "it's the default node on your PATH",
// "only used by old-blog, which hasn't been touched in months".
func exposureReason(f *model.Finding) string {
	switch f.Exposure {
	case model.ExposureInternet:
		for _, p := range f.Projects {
			if p.Deployed {
				return fmt.Sprintf("%s looks deployed (%s)", p.Name, deployFile(p))
			}
		}
		for _, e := range f.Evidence {
			if strings.Contains(e.Note, "public port") {
				return "it is " + e.Note
			}
		}
		return "it looks internet-facing"
	case model.ExposureInUse:
		var active []string
		for _, p := range f.Projects {
			if p.Active {
				active = append(active, p.Name)
			}
		}
		switch {
		case len(active) == 1:
			return "it's used by " + active[0] + ", which you've worked on recently"
		case len(active) > 1:
			return fmt.Sprintf("it's used by %d projects you've worked on recently", len(active))
		}
		return inUseByKind(f)
	}
	var names []string
	for _, p := range f.Projects {
		names = append(names, p.Name)
	}
	if len(names) > 0 {
		return "only used by " + joinMax(names, 2) + ", untouched for months"
	}
	return "nothing on this machine seems to use it"
}

// inUseByKind explains "in use" for things that aren't tied to a project.
func inUseByKind(f *model.Finding) string {
	if f.Item == nil {
		return "it's on this machine"
	}
	switch f.Item.Kind {
	case model.KindRuntime:
		if f.Item.OnPath {
			return "it's the default " + f.Item.Name + " on your PATH"
		}
		return "a project uses it"
	case model.KindGlobalPackage:
		return "it's installed globally"
	case model.KindBinary:
		return "it's a program installed on this machine"
	case model.KindOSPackage:
		return "it's a system package on this machine"
	case model.KindBrewFormula, model.KindBrewCask:
		return "it's installed with Homebrew"
	case model.KindExtension:
		return "it's installed in your editor"
	case model.KindContainerImage:
		return "the image is stored on this machine"
	}
	return "it's in use on this machine"
}

// deployFile names the deploy evidence relative to the project.
func deployFile(p model.ProjectRef) string {
	if len(p.Deploy) == 0 {
		return "deploy config"
	}
	e := p.Deploy[0]
	if e.Path == "" {
		return e.Note
	}
	if p.Path != "" && strings.HasPrefix(e.Path, p.Path) {
		if rel := strings.TrimLeft(strings.TrimPrefix(e.Path, p.Path), `/\`); rel != "" {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.Base(e.Path)
}

func joinMax(names []string, max int) string {
	if len(names) <= max {
		return strings.Join(names, " and ")
	}
	return strings.Join(names[:max], ", ") + fmt.Sprintf(" and %d more", len(names)-max)
}

// less orders findings: bucket, then malware before everything else (it is
// already running on the machine, unlike a bug that still needs an attacker),
// then exploitation, impact, EPSS (desc), title, ID.
func less(a, b *model.Finding) bool {
	if ra, rb := model.BucketRank(a.Bucket), model.BucketRank(b.Bucket); ra != rb {
		return ra < rb
	}
	if ca, cb := a.Kind == model.FindingCompromised, b.Kind == model.FindingCompromised; ca != cb {
		return ca
	}
	if ea, eb := exploitRank(a.Exploitation), exploitRank(b.Exploitation); ea != eb {
		return ea > eb
	}
	if ia, ib := impactRank(a.Impact), impactRank(b.Impact); ia != ib {
		return ia > ib
	}
	if a.EPSS != b.EPSS {
		return a.EPSS > b.EPSS
	}
	if a.Title != b.Title {
		return a.Title < b.Title
	}
	return a.ID < b.ID
}

func exploitRank(e model.Exploitation) int {
	switch e {
	case model.ExploitActive:
		return 2
	case model.ExploitPoC:
		return 1
	}
	return 0
}

func impactRank(i model.Impact) int {
	switch i {
	case model.ImpactHigh:
		return 2
	case model.ImpactMedium:
		return 1
	}
	return 0
}
