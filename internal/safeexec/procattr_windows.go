//go:build windows

package safeexec

import "os/exec"

func setProcAttrs(cmd *exec.Cmd) {}
