// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func checkLabRecipeBridge(ctx context.Context, repositoryRoot, runID string, vmid int) (bool, error) {
	policyPath := filepath.Join(repositoryRoot, "infra", "terraform", "lab-guest-policy.py")
	cmd := exec.CommandContext(ctx, "python3", policyPath, "--profile", "linux",
		"--vm-id", strconv.Itoa(vmid), "check-network", runID)
	output, err := cmd.CombinedOutput()
	if err == nil {
		return true, nil
	}
	message := strings.TrimSpace(string(output))
	if strings.Contains(message, "vmbr19 is not the active bridge owned by this recipe run") {
		return false, nil
	}
	return false, fmt.Errorf("verify temporary bridge vmbr19: %w: %s", err, message)
}

func runLabGuestNetworkAction(ctx context.Context, repositoryRoot, action, runID string, vmid int) (string, error) {
	script := filepath.Join(repositoryRoot, "infra", "terraform", "lab-guest.sh")
	cmd := exec.CommandContext(ctx, script, "network", action, runID)
	env := make([]string, 0, len(os.Environ())+5)
	for _, item := range os.Environ() {
		key, _, _ := strings.Cut(item, "=")
		switch key {
		case "RA8_TOFU_GUEST_PROFILE", "RA8_TOFU_GUEST_VM_ID", "RA8_LAB_NODE",
			"RA8_LAB_NETWORK_APPROVED", "RA8_LAB_EGRESS_APPROVED":
			continue
		}
		env = append(env, item)
	}
	env = append(env,
		"RA8_TOFU_GUEST_PROFILE=linux",
		"RA8_TOFU_GUEST_VM_ID="+strconv.Itoa(vmid),
		"RA8_LAB_NODE=pve1",
		"RA8_LAB_NETWORK_APPROVED=1",
		"RA8_LAB_EGRESS_APPROVED=1",
	)
	cmd.Env = env
	output, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(output)), err
}

func ensureLabNetworkUp(ctx context.Context, repositoryRoot, runID string, vmid int) error {
	present, err := checkLabRecipeBridge(ctx, repositoryRoot, runID, vmid)
	if err != nil {
		return err
	}
	if present {
		return nil
	}
	out, err := runLabGuestNetworkAction(ctx, repositoryRoot, "up", runID, vmid)
	if err != nil {
		return fmt.Errorf("bring up temporary lab network for run %s: %w: %s", runID, err, out)
	}
	return nil
}

func ensureLabNetworkDown(ctx context.Context, repositoryRoot, runID string, vmid int) error {
	downCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	present, err := checkLabRecipeBridge(downCtx, repositoryRoot, runID, vmid)
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	out, err := runLabGuestNetworkAction(downCtx, repositoryRoot, "down", runID, vmid)
	if err != nil {
		return fmt.Errorf("tear down temporary lab network for run %s: %w: %s", runID, err, out)
	}
	return nil
}
