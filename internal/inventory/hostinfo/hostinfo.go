// Package hostinfo detects the operating system, distribution and the OSV
// ecosystem for distro packages (e.g. "Ubuntu:22.04:LTS").
package hostinfo

import (
	"github.com/aditya9277/amipatched/internal/inventory/invenv"
	"github.com/aditya9277/amipatched/internal/model"
)

// Detect returns host information. Hostname is only stored as a hash.
func Detect(env invenv.Env) model.HostInfo { return detect(env) }

// OSItem returns the Kind os item for this host.
func OSItem(env invenv.Env, h model.HostInfo) model.Item { return osItem(env, h) }
