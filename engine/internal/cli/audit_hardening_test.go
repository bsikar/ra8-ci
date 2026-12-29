// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
)

func TestRunControllerWithFailoverAdvancesPastTier1(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gcpPath := "/etc/ra8-ci/gcp.json"
	pvePath := "/etc/ra8-ci/pve.json"
	primary := controllerConfig{
		Provider: "azure",
		OverflowTiers: []controllerOverflowTierCfg{
			{ConfigFile: gcpPath, Priority: 5, MaxConcurrentVMs: 4},
			{ConfigFile: pvePath, Priority: 10, MaxConcurrentVMs: 4},
		},
	}
	configs := map[string]controllerConfig{
		"/etc/ra8-ci/azure.json": primary,
		gcpPath:                  {Provider: "gcp", MaxConcurrentVMs: 4},
		pvePath:                  {Provider: "proxmox", MaxConcurrentVMs: 4},
	}

	var ranProviders []string
	var out bytes.Buffer
	deps := failoverDeps{
		loadConfig: func(path string) (controllerConfig, error) {
			cfg, ok := configs[path]
			if !ok {
				return controllerConfig{}, errors.New("missing config " + path)
			}
			return cfg, nil
		},
		checkBudget: func(_ context.Context, cfg controllerConfig) (labsupply.BudgetSnapshot, error) {
			if cfg.Provider == "azure" {
				return labsupply.BudgetSnapshot{LimitReached: true, LimitReason: "azure budget reached"}, nil
			}
			return labsupply.BudgetSnapshot{LimitReached: false}, nil
		},
		runSession: func(_ context.Context, cfg controllerConfig, _ *controllerMonitor, _ func(any)) error {
			ranProviders = append(ranProviders, cfg.Provider)
			if cfg.Provider == "gcp" {
				// Tier 1 (gcp) hits quota exhaustion -> must advance to Tier 2 (proxmox) without crashing!
				return labsupply.ErrQuotaExhausted
			}
			cancel()
			return context.Canceled
		},
		now: time.Now,
	}

	if err := runControllerWithFailover(ctx, "/etc/ra8-ci/azure.json", primary, 5, &out, deps); err != nil {
		t.Fatalf("runControllerWithFailover() error = %v", err)
	}
	if len(ranProviders) != 2 || ranProviders[0] != "gcp" || ranProviders[1] != "proxmox" {
		t.Fatalf("ranProviders = %v, want [gcp proxmox]", ranProviders)
	}
}

func TestCleanupStaleCacheTunnelsRemovesOldDirsAndKeys(t *testing.T) {
	runtimeDir := t.TempDir()
	staleDir := filepath.Join(runtimeDir, "cache-tunnels", "res-old-1")
	keepDir := filepath.Join(runtimeDir, "cache-tunnels", "res-other-2")
	for _, d := range []string{staleDir, keepDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(staleDir, "instance_id"), []byte("az-stu-01\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleDir, "id_ed25519"), []byte("dummy-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keepDir, "instance_id"), []byte("az-stu-02\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Fake dead PID in staleDir -> cleanupStaleCacheTunnels must remove it.
	if err := os.WriteFile(filepath.Join(staleDir, "tunnel.pid"), []byte("999999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cleanupStaleCacheTunnels(runtimeDir, "az-stu-01", "res-new-3")

	if _, err := os.Stat(staleDir); !os.IsNotExist(err) {
		t.Fatalf("expected stale cache tunnel dir removed, stat err = %v", err)
	}
}

func TestWindowsSetupScriptVerifiesPortableGitSHA256AndHILCAEnvName(t *testing.T) {
	script := windowsSetupScript("2.338.2", "ra8ci", "")
	const wantDigest = "ab00566336b5472120f9a52d34f2e79c5406535792acb0548001ffd0bd090e5d"
	if !strings.Contains(script, wantDigest) {
		t.Fatalf("windowsSetupScript missing pinned PortableGit SHA-256 %s", wantDigest)
	}
	if !strings.Contains(script, "Unexpected PortableGit SHA256") {
		t.Fatal("windowsSetupScript missing PortableGit SHA-256 failure check")
	}

	env := linuxHILCredentialsEnv("https://ra8ci-plane.lab.internal:8445/", "bsikar/ra8-firmware")
	if !strings.Contains(env, "RA8_CI_HIL_ARTIFACTS_CA_FILE=/etc/ra8-ci/hil-upload-ca.crt") {
		t.Fatalf("linuxHILCredentialsEnv missing RA8_CI_HIL_ARTIFACTS_CA_FILE: %q", env)
	}
	if strings.Contains(env, "RA8_CI_HIL_ARTIFACTS_CACERT=") {
		t.Fatalf("linuxHILCredentialsEnv must not emit mismatched RA8_CI_HIL_ARTIFACTS_CACERT: %q", env)
	}
}

func TestLoadHILArtifactServerConfigFailsClosedWithoutAllowedRefs(t *testing.T) {
	keyPath, _ := writeTempHILKey(t, 0o600)
	dir := filepath.Join(t.TempDir(), "hil-artifacts")
	for _, k := range []string{
		"HIL_ARTIFACT_DIR", "HIL_UPLOAD_LISTEN_ADDR", "HIL_UPLOAD_KEY_FILE",
		"HIL_UPLOAD_ALLOWED_WORKFLOW_REFS", "HIL_ARTIFACT_MAX_BYTES", "HIL_ARTIFACT_TTL",
	} {
		t.Setenv("RA8_CI_"+k, "")
	}
	t.Setenv("RA8_CI_HIL_ARTIFACT_DIR", dir)
	t.Setenv("RA8_CI_HIL_UPLOAD_LISTEN_ADDR", "127.0.0.1:8445")
	t.Setenv("RA8_CI_HIL_UPLOAD_KEY_FILE", keyPath)

	if _, _, _, _, err := loadHILArtifactServerConfig(); err == nil {
		t.Fatal("expected loadHILArtifactServerConfig to fail closed when HIL_UPLOAD_ALLOWED_WORKFLOW_REFS is unset")
	}
}
