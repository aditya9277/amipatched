//go:build !darwin && !linux && !windows

package schedule

import "errors"

var errUnsupported = errors.New("background checks can't be scheduled automatically on this operating system yet; run `amipatched watch --tick` from your own scheduler")

func install(j Job) (*Status, error) { return nil, errUnsupported }
func uninstall(j Job) error          { return errUnsupported }
func query(j Job) (*Status, error)   { return &Status{}, nil }
