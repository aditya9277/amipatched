// Package model holds the data types shared by every amipatched component.
//
// These types are the contract between inventory, advisory sync, matching,
// prioritization, reporting, planning and updating. JSON field names are part
// of the public report/v1, inventory/v1 and plan/v1 schemas: change them only
// with a schema version bump.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

// Schema identifiers.
const (
	InventorySchema = "amipatched.inventory/v1"
	ReportSchema    = "amipatched.report/v1"
	PlanSchema      = "amipatched.plan/v1"
)

// StableID returns a short, deterministic identifier built from parts.
// IDs must be stable across runs so findings, plans and changes can be
// referenced from the CLI, agents and history.
func StableID(prefix string, parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return prefix + hex.EncodeToString(h[:])[:10]
}

// Confidence says how sure we are about an item or a finding.
type Confidence string

const (
	Confirmed Confidence = "confirmed" // direct evidence, authoritative data
	Likely    Confidence = "likely"    // strong evidence, secondary data
	Possible  Confidence = "possible"  // weak evidence or lagging data (e.g. Bitnami)
)

// ItemKind is the category of an inventoried thing.
type ItemKind string

const (
	KindRuntime        ItemKind = "runtime"         // an installed language runtime/toolchain (node, php, python, go, ...)
	KindPackage        ItemKind = "package"         // a dependency in a project lockfile/manifest
	KindGlobalPackage  ItemKind = "global-package"  // npm -g, pipx, cargo install, gem, uv tool, go install
	KindBrewFormula    ItemKind = "brew-formula"    // Homebrew formula
	KindBrewCask       ItemKind = "brew-cask"       // Homebrew cask
	KindExtension      ItemKind = "extension"       // editor or browser extension
	KindContainerImage ItemKind = "container-image" // local image or image reference
	KindOSPackage      ItemKind = "os-package"      // dpkg/rpm/apk/pacman/... package
	KindOS             ItemKind = "os"              // the operating system itself
	KindBinary         ItemKind = "binary"          // a compiled binary with embedded build info (Go, Rust)
	KindCABundle       ItemKind = "ca-bundle"       // a CA certificate bundle (certifi, system store, ...)
)

// Runtime ecosystem: advisories about runtimes themselves use this ecosystem
// with Package set to the canonical runtime name (see RuntimeNames).
const RuntimeEcosystem = "runtime"

// HomebrewEcosystem is the ecosystem of Homebrew items. It is not an OSV
// ecosystem: matching is delegated to `brew vulns`.
const HomebrewEcosystem = "Homebrew"

// IsOSVEcosystem reports whether OSV.dev knows an item ecosystem, so it is
// worth a dump download (local mode) or a query (online mode). Runtimes are
// matched from vendor feeds and Homebrew is delegated to `brew vulns`.
func IsOSVEcosystem(eco string) bool {
	return eco != "" && eco != RuntimeEcosystem && eco != HomebrewEcosystem
}

// MetaPrivateSource marks an item that didn't come from its ecosystem's
// public registry (an npm package from a private registry or git). It is
// still matched, but never sent to api.osv.dev: its name can be private.
const MetaPrivateSource = "private_source"

// Advisory sources for OSV package data, one per match mode.
const (
	SourceOSVDump   = "osv"        // OSV dumps synced in local mode
	SourceOSVOnline = "osv-online" // records fetched from api.osv.dev in online mode
)

// Match modes: how package advisories were looked up for a report.
const (
	MatchOnline  = "online"  // package names and versions sent to api.osv.dev (default)
	MatchLocal   = "local"   // OSV dumps downloaded and matched on this machine
	MatchOffline = "offline" // no network at all: whatever data was already stored
)

// Canonical runtime names. Inventory and runtime advisory sources must agree on these.
const (
	RuntimeNode   = "node"
	RuntimePHP    = "php"
	RuntimePython = "python"
	RuntimeGo     = "go"
	RuntimeRuby   = "ruby"
	RuntimeJava   = "java"
	RuntimeRust   = "rust"
	RuntimeDotnet = "dotnet" // .NET runtime; SDKs carry Meta["dotnet_kind"]="sdk"
	RuntimeDeno   = "deno"
	RuntimeBun    = "bun"
)

// RuntimeNames lists every runtime amipatched knows how to discover and match.
var RuntimeNames = []string{RuntimeNode, RuntimePHP, RuntimePython, RuntimeGo, RuntimeRuby, RuntimeJava, RuntimeRust, RuntimeDotnet, RuntimeDeno, RuntimeBun}

// Evidence points at the file or fact that proves something.
type Evidence struct {
	Path string `json:"path,omitempty"`
	Note string `json:"note"`
}

// Item is one inventoried thing.
type Item struct {
	ID         string            `json:"id"`
	Kind       ItemKind          `json:"kind"`
	Name       string            `json:"name"`
	Version    string            `json:"version"`
	Ecosystem  string            `json:"ecosystem,omitempty"` // OSV ecosystem ("npm", "PyPI", "Debian:12", ...) or RuntimeEcosystem
	PURL       string            `json:"purl,omitempty"`
	Location   string            `json:"location,omitempty"` // file or install directory
	Manager    string            `json:"manager,omitempty"`  // nvm, brew, pyenv, mise, npm, pip, uv, apt, ...
	Projects   []string          `json:"projects,omitempty"` // IDs of projects that use or pin this item
	Direct     bool              `json:"direct,omitempty"`   // for packages: declared directly in a manifest
	OnPath     bool              `json:"on_path,omitempty"`  // for runtimes: the default one found on PATH
	Evidence   []Evidence        `json:"evidence,omitempty"`
	Confidence Confidence        `json:"confidence"`
	Meta       map[string]string `json:"meta,omitempty"` // kind-specific facts, e.g. "source_name", "go_toolchain", "lts"
}

// NewItemID builds the stable ID for an item.
func NewItemID(kind ItemKind, ecosystem, name, version, location string) string {
	return StableID("it_", string(kind), ecosystem, name, version, location)
}

// RuntimePin is a declared runtime version requirement in a project.
type RuntimePin struct {
	Runtime    string `json:"runtime"`    // canonical runtime name
	Constraint string `json:"constraint"` // as written: "20", ">=18", "3.12.1", "lts/iron"
	File       string `json:"file"`       // .nvmrc, .tool-versions, package.json#engines, ...
}

// Project is a directory with at least one manifest or lockfile.
type Project struct {
	ID           string       `json:"id"`
	Name         string       `json:"name"`
	Path         string       `json:"path"`
	Ecosystems   []string     `json:"ecosystems,omitempty"`
	Manifests    []string     `json:"manifests,omitempty"` // paths relative to Path
	Lockfiles    []string     `json:"lockfiles,omitempty"` // paths relative to Path
	Git          bool         `json:"git"`
	LastActivity time.Time    `json:"last_activity,omitempty"` // last commit or newest manifest mtime
	Deploy       []Evidence   `json:"deploy,omitempty"`        // deploy/internet-facing signals
	RuntimePins  []RuntimePin `json:"runtime_pins,omitempty"`
}

// NewProjectID builds the stable ID for a project path.
func NewProjectID(path string) string { return StableID("pr_", path) }

// ListeningPort is a socket listening on this machine.
type ListeningPort struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
	Public  bool   `json:"public"` // bound to a non-loopback address
}

// ObservationKind distinguishes posture and trust observations.
type ObservationKind string

const (
	ObsPosture ObservationKind = "posture"
	ObsTrust   ObservationKind = "trust"
	ObsIoC     ObservationKind = "ioc" // indicator of compromise found on disk
)

// Observation is a non-version fact found during inventory that may become a finding,
// such as "pnpm cooldown disabled" or "certifi bundle predates eMudhra distrust".
type Observation struct {
	Kind     ObservationKind   `json:"kind"`
	Code     string            `json:"code"`    // stable machine code, e.g. "pnpm-no-release-age"
	Subject  string            `json:"subject"` // what it is about, e.g. "pnpm 10.12.0" or a project name
	Title    string            `json:"title"`   // plain-language, written by us
	Detail   string            `json:"detail"`  // plain-language explanation, written by us
	Advice   []string          `json:"advice,omitempty"`
	Impact   Impact            `json:"impact"`
	Evidence []Evidence        `json:"evidence,omitempty"`
	Projects []string          `json:"projects,omitempty"`
	Items    []string          `json:"items,omitempty"`
	Refs     []Reference       `json:"refs,omitempty"`
	Meta     map[string]string `json:"meta,omitempty"`
}

// HostInfo describes the scanned machine. Hostname is never stored in clear.
type HostInfo struct {
	OS            string `json:"os"`   // darwin, linux, windows
	Arch          string `json:"arch"` // arm64, amd64
	OSVersion     string `json:"os_version,omitempty"`
	Distro        string `json:"distro,omitempty"`         // ubuntu, debian, alpine, fedora, ...
	DistroVersion string `json:"distro_version,omitempty"` // 22.04, 12, 3.20
	OSVEcosystem  string `json:"osv_ecosystem,omitempty"`  // e.g. "Ubuntu:22.04:LTS", "Debian:12"
	Headless      bool   `json:"headless"`
	HostHash      string `json:"host_hash,omitempty"`
}

// Inventory is the full result of a scan.
type Inventory struct {
	Schema       string          `json:"schema"`
	ID           string          `json:"id"`
	ScannedAt    time.Time       `json:"scanned_at"`
	Duration     time.Duration   `json:"duration_ns"`
	Host         HostInfo        `json:"host"`
	Roots        []string        `json:"roots"`
	Excluded     []string        `json:"excluded,omitempty"` // directories the user asked us to skip
	Categories   []string        `json:"categories"`
	Items        []Item          `json:"items"`
	Projects     []Project       `json:"projects"`
	Observations []Observation   `json:"observations,omitempty"`
	Listening    []ListeningPort `json:"listening,omitempty"`
	// Delegated holds advisories reported by trusted delegate tools for specific
	// items (e.g. `brew vulns --json` for Homebrew formulae).
	Delegated []DelegatedAdvisory `json:"delegated,omitempty"`
	Warnings  []string            `json:"warnings,omitempty"`
}

// DelegatedAdvisory links an advisory reported by a delegate tool to an item.
type DelegatedAdvisory struct {
	ItemID   string   `json:"item_id"`
	Tool     string   `json:"tool"` // "brew vulns"
	Advisory Advisory `json:"advisory"`
}

// ItemByID returns the item with the given ID, or nil.
func (inv *Inventory) ItemByID(id string) *Item {
	for i := range inv.Items {
		if inv.Items[i].ID == id {
			return &inv.Items[i]
		}
	}
	return nil
}

// ProjectByID returns the project with the given ID, or nil.
func (inv *Inventory) ProjectByID(id string) *Project {
	for i := range inv.Projects {
		if inv.Projects[i].ID == id {
			return &inv.Projects[i]
		}
	}
	return nil
}

// Inventory categories accepted by --only.
const (
	CatRuntimes   = "runtimes"
	CatProjects   = "projects"
	CatGlobal     = "global"
	CatBrew       = "brew"
	CatContainers = "containers"
	CatExtensions = "extensions"
	CatOS         = "os"
	CatTrust      = "trust"
	CatPosture    = "posture"
)

// AllCategories is the default scan scope.
var AllCategories = []string{CatRuntimes, CatProjects, CatGlobal, CatBrew, CatContainers, CatExtensions, CatOS, CatTrust, CatPosture}
