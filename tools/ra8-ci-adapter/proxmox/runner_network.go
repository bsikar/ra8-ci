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

func normalizeGuestOS(guestOS string) string {
	if guestOS == "" {
		return "linux"
	}
	return guestOS
}

func checkLabRecipeBridge(ctx context.Context, repositoryRoot, guestOS, bridge, runID, instanceID string) (bool, error) {
	vmid, err := parseVMID(instanceID)
	if err != nil {
		return false, err
	}
	policyPath := filepath.Join(repositoryRoot, "infra", "terraform", "lab-guest-policy.py")
	cmd := exec.CommandContext(ctx, "python3", policyPath, "--profile", normalizeGuestOS(guestOS),
		"--vm-id", strconv.Itoa(vmid), "check-network", runID)
	output, err := cmd.CombinedOutput()
	if err == nil {
		return true, nil
	}
	message := strings.TrimSpace(string(output))
	if strings.Contains(message, bridge+" is not the active bridge owned by this recipe run") {
		return false, nil
	}
	return false, fmt.Errorf("verify temporary bridge %s: %w: %s", bridge, err, message)
}

func runLabGuestNetworkAction(ctx context.Context, repositoryRoot, guestOS, node, action, runID, instanceID string) (string, error) {
	vmid, err := parseVMID(instanceID)
	if err != nil {
		return "", err
	}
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
		"RA8_TOFU_GUEST_PROFILE="+normalizeGuestOS(guestOS),
		"RA8_TOFU_GUEST_VM_ID="+strconv.Itoa(vmid),
		"RA8_LAB_NODE="+node,
		"RA8_LAB_NETWORK_APPROVED=1",
		"RA8_LAB_EGRESS_APPROVED=1",
	)
	cmd.Env = env
	output, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(output)), err
}

func ensureLabNetworkUp(ctx context.Context, repositoryRoot, guestOS, node, bridge, runID, instanceID string) error {
	present, err := checkLabRecipeBridge(ctx, repositoryRoot, guestOS, bridge, runID, instanceID)
	if err != nil {
		return err
	}
	if present {
		return nil
	}
	out, err := runLabGuestNetworkAction(ctx, repositoryRoot, guestOS, node, "up", runID, instanceID)
	if err != nil {
		return fmt.Errorf("bring up temporary lab network for run %s: %w: %s", runID, err, out)
	}
	return nil
}

func ensureLabNetworkDown(ctx context.Context, repositoryRoot, guestOS, node, bridge, runID, instanceID string) error {
	downCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	present, err := checkLabRecipeBridge(downCtx, repositoryRoot, guestOS, bridge, runID, instanceID)
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	out, err := runLabGuestNetworkAction(downCtx, repositoryRoot, guestOS, node, "down", runID, instanceID)
	if err != nil {
		return fmt.Errorf("tear down temporary lab network for run %s: %w: %s", runID, err, out)
	}
	return nil
}
