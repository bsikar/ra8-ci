// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"fmt"
	"net/netip"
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

func labNetworkEnv(subnet, gateway string) []string {
	subnet = strings.TrimSpace(subnet)
	gateway = strings.TrimSpace(gateway)
	var extra []string
	if subnet != "" {
		extra = append(extra, "RA8_LAB_CI_SUBNET="+subnet)
		if pfx, err := netip.ParsePrefix(subnet); err == nil && pfx.Addr().Is4() && pfx.Bits() == 24 {
			oct := pfx.Addr().As4()
			addrPrefix := fmt.Sprintf("%d.%d.%d.", oct[0], oct[1], oct[2])
			extra = append(extra,
				"RA8_LAB_CI_ADDRESS_PREFIX="+addrPrefix,
				"RA8_LAB_CI_WINDOWS_HOST="+addrPrefix+"31",
			)
		}
	}
	if gateway != "" {
		extra = append(extra, "RA8_LAB_CI_GATEWAY="+gateway)
	}
	return extra
}

func mergeEnvOverrides(base, overrides []string) []string {
	if len(overrides) == 0 {
		return base
	}
	overrideKeys := make(map[string]struct{}, len(overrides))
	for _, item := range overrides {
		key, _, _ := strings.Cut(item, "=")
		overrideKeys[key] = struct{}{}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, item := range base {
		key, _, _ := strings.Cut(item, "=")
		if _, drop := overrideKeys[key]; drop {
			continue
		}
		out = append(out, item)
	}
	return append(out, overrides...)
}

func checkLabRecipeBridge(ctx context.Context, repositoryRoot, guestOS, bridge, runID, instanceID string) (bool, error) {
	return checkLabRecipeBridgeWithNetwork(ctx, repositoryRoot, guestOS, bridge, "", "", runID, instanceID)
}

func checkLabRecipeBridgeWithNetwork(ctx context.Context, repositoryRoot, guestOS, bridge, subnet, gateway, runID, instanceID string) (bool, error) {
	vmid, err := parseVMID(instanceID)
	if err != nil {
		return false, err
	}
	policyPath := filepath.Join(repositoryRoot, "infra", "terraform", "lab-guest-policy.py")
	cmd := exec.CommandContext(ctx, "python3", policyPath, "--profile", normalizeGuestOS(guestOS),
		"--vm-id", strconv.Itoa(vmid), "check-network", runID)
	if netEnv := labNetworkEnv(subnet, gateway); len(netEnv) > 0 {
		cmd.Env = mergeEnvOverrides(os.Environ(), netEnv)
	}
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

func runLabGuestNetworkAction(ctx context.Context, repositoryRoot, guestOS, node, subnet, gateway, action, runID, instanceID string) (string, error) {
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
	cmd.Env = mergeEnvOverrides(env, labNetworkEnv(subnet, gateway))
	output, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(output)), err
}

func ensureLabNetworkUp(ctx context.Context, repositoryRoot, guestOS, node, bridge, runID, instanceID string) error {
	return ensureLabNetworkUpWithNetwork(ctx, repositoryRoot, guestOS, node, bridge, "", "", runID, instanceID)
}

func ensureLabNetworkUpWithNetwork(ctx context.Context, repositoryRoot, guestOS, node, bridge, subnet, gateway, runID, instanceID string) error {
	present, err := checkLabRecipeBridgeWithNetwork(ctx, repositoryRoot, guestOS, bridge, subnet, gateway, runID, instanceID)
	if err != nil {
		return err
	}
	if present {
		return nil
	}
	out, err := runLabGuestNetworkAction(ctx, repositoryRoot, guestOS, node, subnet, gateway, "up", runID, instanceID)
	if err != nil {
		return fmt.Errorf("bring up temporary lab network for run %s: %w: %s", runID, err, out)
	}
	return nil
}

func ensureLabNetworkDown(ctx context.Context, repositoryRoot, guestOS, node, bridge, runID, instanceID string) error {
	return ensureLabNetworkDownWithNetwork(ctx, repositoryRoot, guestOS, node, bridge, "", "", runID, instanceID)
}

func ensureLabNetworkDownWithNetwork(ctx context.Context, repositoryRoot, guestOS, node, bridge, subnet, gateway, runID, instanceID string) error {
	downCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	present, err := checkLabRecipeBridgeWithNetwork(downCtx, repositoryRoot, guestOS, bridge, subnet, gateway, runID, instanceID)
	if err != nil {
		return err
	}
	if !present {
		return nil
	}
	out, err := runLabGuestNetworkAction(downCtx, repositoryRoot, guestOS, node, subnet, gateway, "down", runID, instanceID)
	if err != nil {
		return fmt.Errorf("tear down temporary lab network for run %s: %w: %s", runID, err, out)
	}
	return nil
}
