//go:build windows

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"os"
	"os/exec"
)

func setHILTunnelProcAttr(_ *exec.Cmd) {}

func hilTunnelProcessAlive(pid int) bool {
	proc, err := os.FindProcess(pid)
	return err == nil && proc != nil
}

func terminateHILTunnelProcess(pid int) {
	if proc, err := os.FindProcess(pid); err == nil && proc != nil {
		_ = proc.Kill()
	}
}

func killHILTunnelProcess(pid int) {
	terminateHILTunnelProcess(pid)
}
