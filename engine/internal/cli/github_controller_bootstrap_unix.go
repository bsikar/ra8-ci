//go:build !windows

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"os/exec"
	"syscall"
)

func setHILTunnelProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func hilTunnelProcessAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}

func terminateHILTunnelProcess(pid int) {
	_ = syscall.Kill(pid, syscall.SIGTERM)
}

func killHILTunnelProcess(pid int) {
	_ = syscall.Kill(pid, syscall.SIGKILL)
}
