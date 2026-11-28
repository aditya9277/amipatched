// Package scalibradapter is the only place amipatched runs OSV-SCALIBR
// (github.com/google/osv-scalibr v0.5.3) extractors.
//
// How it stays safe:
//   - Only a fixed allowlist of extractors that parse files is available (see
//     registry). No detectors, enrichers, annotators, secret scanners (veles)
//     or anything that needs the network is ever constructed. Each extractor's
//     Requirements() is still checked against an offline capability set, so a
//     future SCALIBR upgrade that adds a network requirement fails closed.
//   - We call SCALIBR's extraction engine (filesystem.Run) directly instead of
//     scalibr.Scan, so the detector/enricher stages don't exist in our process
//     path at all.
//   - SCALIBR never chooses what to read: the caller passes the exact files
//     (found earlier with fsafe), and ExtractorOverride pins each file to the
//     one extractor the caller chose.
//   - All reads go through guardedFS: confined with os.Root, denylist applied,
//     symlinks refused in untrusted trees, size capped.
package scalibradapter

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/containers/dockerbaseimage"
	"github.com/google/osv-scalibr/extractor/filesystem/containers/k8simage"
	"github.com/google/osv-scalibr/extractor/filesystem/language/cpp/conanlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/dart/pubspec"
	"github.com/google/osv-scalibr/extractor/filesystem/language/dotnet/csproj"
	"github.com/google/osv-scalibr/extractor/filesystem/language/dotnet/packageslockjson"
	"github.com/google/osv-scalibr/extractor/filesystem/language/elixir/mixlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gomod"
	"github.com/google/osv-scalibr/extractor/filesystem/language/java/gradlelockfile"
	"github.com/google/osv-scalibr/extractor/filesystem/language/java/pomxml"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/bunlock"
	jsmeta "github.com/google/osv-scalibr/extractor/filesystem/language/javascript/metadata"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagelockjson"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/pnpmlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/yarnlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/php/composerlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pdmlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pipfilelock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/poetrylock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pylock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/requirements"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/uvlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/wheelegg"
	"github.com/google/osv-scalibr/extractor/filesystem/language/r/renvlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/ruby/gemfilelock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/rust/cargolock"
	"github.com/google/osv-scalibr/extractor/filesystem/misc/vscodeextensions"
	"github.com/google/osv-scalibr/extractor/filesystem/os/apk"
	apkmeta "github.com/google/osv-scalibr/extractor/filesystem/os/apk/metadata"
	"github.com/google/osv-scalibr/extractor/filesystem/os/dpkg"
	dpkgmeta "github.com/google/osv-scalibr/extractor/filesystem/os/dpkg/metadata"
	"github.com/google/osv-scalibr/extractor/filesystem/os/pacman"
	"github.com/google/osv-scalibr/extractor/filesystem/os/rpm"
	rpmmeta "github.com/google/osv-scalibr/extractor/filesystem/os/rpm/metadata"
	"github.com/google/osv-scalibr/extractor/standalone"
	winospackages "github.com/google/osv-scalibr/extractor/standalone/windows/ospackages"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/log"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/stats"

	"github.com/aditya9277/amipatched/internal/fsafe"
)

// Extractor names. These are SCALIBR's own plugin names, re-exported so
// callers never import SCALIBR.
const (
	NPMLock      = packagelockjson.Name
	PNPMLock     = pnpmlock.Name
	YarnLock     = yarnlock.Name
	BunLock      = bunlock.Name
	UVLock       = uvlock.Name
	PoetryLock   = poetrylock.Name
	PipfileLock  = pipfilelock.Name
	PDMLock      = pdmlock.Name
	PyLock       = pylock.Name
	Requirements = requirements.Name
	WheelEgg     = wheelegg.Name
	ComposerLock = composerlock.Name
	GoMod        = gomod.Name
	CargoLock    = cargolock.Name
	GemfileLock  = gemfilelock.Name
	PomXML       = pomxml.Name
	GradleLock   = gradlelockfile.Name
	NuGetLock    = packageslockjson.Name
	CSProj       = csproj.Name
	PubspecLock  = pubspec.Name
	MixLock      = mixlock.Name
	RenvLock     = renvlock.Name
	ConanLock    = conanlock.Name
	DockerBase   = dockerbaseimage.Name
	K8sImage     = k8simage.Name
	VSCodeExt    = vscodeextensions.Name
	DpkgStatus   = dpkg.Name
	RPMDB        = rpm.Name
	APKInstalled = apk.Name
	PacmanDesc   = pacman.Name
)

type newFunc func(*cpb.PluginConfig) (filesystem.Extractor, error)

// registry is the complete allowlist. Every entry was checked in the v0.5.3
// source: it parses the file it is given (plus, for a few, sibling files read
// through input.FS) and has empty Requirements() (no network, no direct FS).
//
// Deliberately absent:
//   - containers/dockercomposeimage: it loads the compose file with compose-go
//     straight from disk (bypassing our FS) and reads a sibling .env file and
//     env_file entries. We parse compose files ourselves instead.
//   - misc/chrome/extensions: it opens _locales/<l>/message.json (Chrome uses
//     messages.json), so localized extensions fail; we read manifests ourselves.
//   - language/javascript/packagejson, python/pyprojecttoml, rust/cargotoml:
//     they report the project itself or version *requirements*, not resolved
//     versions.
//   - every secrets/veles extractor, detector and enricher.
var registry = map[string]newFunc{
	NPMLock: packagelockjson.New, PNPMLock: pnpmlock.New, YarnLock: yarnlock.New, BunLock: bunlock.New,
	UVLock: uvlock.New, PoetryLock: poetrylock.New, PipfileLock: pipfilelock.New, PDMLock: pdmlock.New,
	PyLock: pylock.New, Requirements: requirements.New, WheelEgg: wheelegg.New,
	ComposerLock: composerlock.New, GoMod: gomod.New, CargoLock: cargolock.New, GemfileLock: gemfilelock.New,
	PomXML: pomxml.New, GradleLock: gradlelockfile.New, NuGetLock: packageslockjson.New, CSProj: csproj.New,
	PubspecLock: pubspec.New, MixLock: mixlock.New, RenvLock: renvlock.New, ConanLock: conanlock.New,
	DockerBase: dockerbaseimage.New, K8sImage: k8simage.New,
	VSCodeExt:  vscodeextensions.New,
	DpkgStatus: dpkg.New, RPMDB: rpm.New, APKInstalled: apk.New, PacmanDesc: pacman.New,
}

// File is one file to extract and the extractor that must handle it.
type File struct {
	Path      string // absolute path, inside Request.Root
	Extractor string // one of the extractor name constants
}

// Request describes one extraction run.
type Request struct {
	Home  string // user's home, for the denylist
	Root  string // absolute directory confining every read
	Files []File
	// MaxFileSize caps every file read (0 means fsafe.DefaultLimits.MaxFile).
	MaxFileSize int64
	// SystemRoot allows following symlinks that stay inside Root. Use it only
	// for root-owned system locations (OS package databases, where
	// /etc/os-release is commonly a link). Project trees never set it.
	SystemRoot bool
}

// Package is one extracted package, free of SCALIBR types.
type Package struct {
	Name      string
	Version   string
	Ecosystem string // OSV ecosystem from SCALIBR ("npm", "PyPI", "Ubuntu:22.04", ...); may be empty
	PURL      string
	Location  string // absolute path of the file (or install dir) it came from
	Extractor string
	Meta      map[string]string // selected metadata, see metaFor
}

// capabilities describes the environment we offer extractors: offline, real
// running system, current OS. Unsafe plugins are never allowed.
func capabilities() *plugin.Capabilities {
	osType := plugin.OSLinux
	switch runtime.GOOS {
	case "darwin":
		osType = plugin.OSMac
	case "windows":
		osType = plugin.OSWindows
	}
	return &plugin.Capabilities{OS: osType, Network: plugin.NetworkOffline, DirectFS: true, RunningSystem: true}
}

// Run extracts packages from req.Files. File-level failures come back as
// warnings; an error means nothing could be extracted at all.
func Run(ctx context.Context, req Request) ([]Package, []string, error) {
	quietLogs()
	if len(req.Files) == 0 {
		return nil, nil, nil
	}
	if !filepath.IsAbs(req.Root) {
		return nil, nil, fmt.Errorf("scan root %q is not absolute", req.Root)
	}
	maxFile := req.MaxFileSize
	if maxFile <= 0 {
		maxFile = fsafe.DefaultLimits.MaxFile
	}
	override, paths, err := buildOverride(req)
	if err != nil {
		return nil, nil, err
	}
	gfs, err := newGuardedFS(req.Home, req.Root, maxFile, req.SystemRoot)
	if err != nil {
		return nil, nil, err
	}
	defer gfs.close()

	cfg := &filesystem.Config{
		Extractors:     uniqueExtractors(override),
		ScanRoots:      []*scalibrfs.ScanRoot{{FS: gfs, Path: req.Root}},
		PathsToExtract: paths,
		IgnoreSubDirs:  true,
		Stats:          stats.NoopCollector{}, // the engine requires a collector
		ReadSymlinks:   false,
		MaxFileSize:    int(maxFile),
		MaxInodes:      len(paths) + 16,
		ExtractorOverride: func(api filesystem.FileAPI) []filesystem.Extractor {
			return override[api.Path()]
		},
	}
	inv, statuses, err := filesystem.Run(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	warnings := statusWarnings(statuses)
	pkgs := make([]Package, 0, len(inv.Packages))
	for _, p := range inv.Packages {
		pkgs = append(pkgs, convert(req.Root, p))
	}
	return pkgs, warnings, nil
}

// buildOverride constructs one extractor instance per name and maps each
// file (as a slash path relative to Root, which is what SCALIBR passes to
// ExtractorOverride) to its extractor.
func buildOverride(req Request) (map[string][]filesystem.Extractor, []string, error) {
	caps := capabilities()
	instances := map[string]filesystem.Extractor{}
	override := map[string][]filesystem.Extractor{}
	var paths []string
	for _, f := range req.Files {
		ex, ok := instances[f.Extractor]
		if !ok {
			newEx, known := registry[f.Extractor]
			if !known {
				return nil, nil, fmt.Errorf("%w: %q", ErrNotAllowed, f.Extractor)
			}
			var err error
			if ex, err = newEx(&cpb.PluginConfig{}); err != nil {
				return nil, nil, err
			}
			if err := plugin.ValidateRequirements(ex, caps); err != nil {
				return nil, nil, fmt.Errorf("extractor %s refused: %w", f.Extractor, err)
			}
			instances[f.Extractor] = ex
		}
		rel, err := filepath.Rel(req.Root, f.Path)
		if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			return nil, nil, fmt.Errorf("%s is not inside %s", f.Path, req.Root)
		}
		key := filepath.ToSlash(rel)
		if _, dup := override[key]; !dup {
			paths = append(paths, f.Path)
		}
		override[key] = append(override[key], ex)
	}
	return override, paths, nil
}

func uniqueExtractors(override map[string][]filesystem.Extractor) []filesystem.Extractor {
	var out []filesystem.Extractor
	for _, exs := range override {
		for _, ex := range exs {
			if !slices.Contains(out, ex) {
				out = append(out, ex)
			}
		}
	}
	return out
}

// statusWarnings turns per-file extractor failures into short warnings.
func statusWarnings(statuses []*plugin.Status) []string {
	var out []string
	for _, st := range statuses {
		if st == nil || st.Status == nil || st.Status.Status != plugin.ScanStatusFailed {
			continue
		}
		if len(st.Status.FileErrors) == 0 {
			out = append(out, fmt.Sprintf("%s: %s", st.Name, st.Status.FailureReason))
			continue
		}
		for _, fe := range st.Status.FileErrors {
			out = append(out, fmt.Sprintf("%s could not read %s: %s", st.Name, fe.FilePath, fe.ErrorMessage))
		}
	}
	return out
}

// convert maps a SCALIBR package to our Package. SCALIBR reports locations
// relative to the scan root; extensions report their absolute install dir.
func convert(root string, p *extractor.Package) Package {
	loc := p.Location.PathOrEmpty()
	if loc != "" && !filepath.IsAbs(loc) {
		loc = filepath.Join(root, filepath.FromSlash(loc))
	}
	out := Package{
		Name:      p.Name,
		Version:   p.Version,
		Ecosystem: p.Ecosystem().String(),
		Location:  loc,
		Meta:      metaFor(p),
	}
	if len(p.Plugins) > 0 {
		out.Extractor = p.Plugins[0]
	}
	if u := p.PURL(); u != nil {
		out.PURL = u.String()
	}
	return out
}

// metaFor copies the few metadata fields amipatched needs.
func metaFor(p *extractor.Package) map[string]string {
	m := map[string]string{}
	switch md := p.Metadata.(type) {
	case *requirements.Metadata:
		m["version_comparator"] = md.VersionComparator
	case *jsmeta.JavascriptPackageMetadata:
		m["npm_source"] = string(md.Source)
	case *dpkgmeta.Metadata:
		// OSV distro advisories are keyed by source package (Debian security FAQ).
		m["source_name"] = md.SourceName
		m["source_version"] = md.SourceVersion
		m["status"] = md.Status
	case *rpmmeta.Metadata:
		name, ver := splitSourceRPM(md.SourceRPM)
		m["source_name"], m["source_version"] = name, ver
		if md.Epoch > 0 {
			m["epoch"] = fmt.Sprint(md.Epoch)
		}
	case *apkmeta.Metadata:
		m["source_name"] = md.OriginName
	case *vscodeextensions.Metadata:
		m["publisher"] = md.PublisherDisplayName
	}
	for k, v := range m {
		if v == "" {
			delete(m, k)
		}
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

// splitSourceRPM turns "openssl-3.0.7-27.el9.src.rpm" into ("openssl",
// "3.0.7-27.el9"). RPM file names are name-version-release.arch.rpm, and
// names may contain dashes, so we split from the right.
func splitSourceRPM(s string) (name, version string) {
	s = strings.TrimSuffix(s, ".rpm")
	s = strings.TrimSuffix(s, ".src")
	s = strings.TrimSuffix(s, ".nosrc")
	rel := strings.LastIndex(s, "-")
	if rel <= 0 {
		return "", ""
	}
	ver := strings.LastIndex(s[:rel], "-")
	if ver <= 0 {
		return "", ""
	}
	return s[:ver], s[ver+1:]
}

var quietOnce sync.Once

// quietLogs stops SCALIBR's default logger from printing progress lines to
// stderr. Failures still reach us through plugin statuses.
func quietLogs() {
	quietOnce.Do(func() { log.SetLogger(quietLogger{}) })
}

// quietLogger implements SCALIBR's log.Logger by dropping everything.
type quietLogger struct{}

func (quietLogger) Errorf(string, ...any) {}
func (quietLogger) Warnf(string, ...any)  {}
func (quietLogger) Infof(string, ...any)  {}
func (quietLogger) Debugf(string, ...any) {}
func (quietLogger) Error(...any)          {}
func (quietLogger) Warn(...any)           {}
func (quietLogger) Info(...any)           {}
func (quietLogger) Debug(...any)          {}

// ErrNotAllowed is returned for extractor names outside the allowlist.
var ErrNotAllowed = errors.New("extractor not on the allowlist")

// WindowsPrograms lists installed programs from the Windows registry with
// SCALIBR's windows/ospackages extractor (it only reads registry keys). On
// other platforms SCALIBR builds a stub that returns an error.
func WindowsPrograms(ctx context.Context) ([]Package, error) {
	quietLogs()
	ex, err := winospackages.New(&cpb.PluginConfig{})
	if err != nil {
		return nil, err
	}
	if err := plugin.ValidateRequirements(ex, capabilities()); err != nil {
		return nil, err
	}
	inv, err := ex.Extract(ctx, &standalone.ScanInput{})
	if err != nil {
		return nil, err
	}
	pkgs := make([]Package, 0, len(inv.Packages))
	for _, p := range inv.Packages {
		pkgs = append(pkgs, Package{Name: p.Name, Version: p.Version, Extractor: winospackages.Name})
	}
	return pkgs, nil
}
