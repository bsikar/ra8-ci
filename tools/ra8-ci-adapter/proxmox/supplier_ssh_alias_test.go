// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
)

func TestProxmoxGuestSSHProxyPassesSSHAliasEnv(t *testing.T) {
	_, envWithHost, err := buildProxmoxGuestSSHProxyCommandWithHost(
		"/repo/scripts/dev/ssh_loopback_proxy.py",
		"pve-alt",
		"172.31.19.0/24",
		"172.31.19.1",
		41010,
		9022,
		labsupply.RunnerProfile{GuestOS: "linux", UserName: "ra8ci"},
	)
	if err != nil {
		t.Fatalf("buildProxmoxGuestSSHProxyCommandWithHost: %v", err)
	}
	if got, ok := envValue(envWithHost, "RA8_PROXMOX_SSH_ALIAS"); !ok || got != "pve-alt" {
		t.Fatalf("RA8_PROXMOX_SSH_ALIAS = (%q, %v), want pve-alt", got, ok)
	}

	_, envWithoutHost, err := buildProxmoxGuestSSHProxyCommandWithHost(
		"/repo/scripts/dev/ssh_loopback_proxy.py",
		"",
		"172.31.19.0/24",
		"172.31.19.1",
		41011,
		9022,
		labsupply.RunnerProfile{GuestOS: "linux", UserName: "ra8ci"},
	)
	if err != nil {
		t.Fatalf("buildProxmoxGuestSSHProxyCommandWithHost(empty): %v", err)
	}
	if _, ok := envValue(envWithoutHost, "RA8_PROXMOX_SSH_ALIAS"); ok {
		t.Fatalf("unexpected RA8_PROXMOX_SSH_ALIAS when sshHost is empty: %v", envWithoutHost)
	}

	// Verify spawned subprocess actually inherits os.Environ() plus RA8_PROXMOX_SSH_ALIAS.
	repo := t.TempDir()
	scriptDir := filepath.Join(repo, "scripts", "dev")
	if err := os.MkdirAll(scriptDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dumpFile := filepath.Join(repo, "proxy_env.txt")
	stub := "import os, time\nwith open(" + `"` + dumpFile + `"` + ", 'w', encoding='utf-8') as f:\n" +
		"    f.write('ALIAS=' + os.environ.get('RA8_PROXMOX_SSH_ALIAS', '') + '\\n')\n" +
		"    f.write('KEEP=' + os.environ.get('RA8_TEST_KEEP_ENV', '') + '\\n')\n" +
		"time.sleep(10)\n"
	if err := os.WriteFile(filepath.Join(scriptDir, "ssh_loopback_proxy.py"), []byte(stub), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RA8_TEST_KEEP_ENV", "preserved-value")

	prep := prepareProxmoxGuestSSHWithHostAndNetwork(repo, "pve-custom", "172.31.19.0/24", "172.31.19.1")
	target, err := prep(context.Background(), "9022", labsupply.RunnerProfile{GuestOS: "linux", UserName: "ra8ci"})
	if err != nil {
		t.Fatalf("prepareProxmoxGuestSSHWithHostAndNetwork: %v", err)
	}
	defer target.Close()

	deadline := time.Now().Add(5 * time.Second)
	var content string
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(dumpFile); err == nil && strings.Contains(string(b), "KEEP=") {
			content = string(b)
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !strings.Contains(content, "ALIAS=pve-custom") || !strings.Contains(content, "KEEP=preserved-value") {
		t.Fatalf("spawned proxy env dump = %q, want ALIAS=pve-custom and KEEP=preserved-value", content)
	}
}
