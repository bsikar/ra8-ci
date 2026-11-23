// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/github"
)

func TestGuestCatalogVerification(t *testing.T) {
	manifest := []byte("catalog fixture")
	pin := strings.Repeat("a", 64)
	path := "RA8CI_CATALOG_FILE=/etc/ra8ci/tasks.json"
	digest := "RA8CI_CATALOG_SHA256=" + pin
	checksum := fmt.Sprintf("%x  /etc/ra8ci/tasks.json\n", sha256.Sum256(manifest))
	for _, tc := range []struct {
		name, output string
		external, ok bool
	}{
		{"embedded", "\n", false, true},
		{"configured", path + " " + digest + "\n" + checksum, true, true},
		{"stale environment", "\n" + checksum, true, false},
		{"duplicate digest", path + " " + digest + " " + digest + "\n" + checksum, true, false},
		{"wrong bytes", path + " " + digest + "\n" + pin + "  /etc/ra8ci/tasks.json\n", true, false},
		{"leftover catalog", path + " " + digest + "\n", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var raw []byte
			if tc.external {
				raw = manifest
			}
			if err := checkGuestCatalog(tc.output, pin, raw); (err == nil) != tc.ok {
				t.Fatalf("catalog verification error = %v, want success = %t", err, tc.ok)
			}
		})
	}
}

func setMinimalGitHubSessionEnv(t *testing.T) {
	t.Helper()
	t.Setenv(github.EnvConfigURL, "https://github.com/fixture-owner/ra8ci")
	t.Setenv(github.EnvAppClientID, "Iv23li00000000000000")
	t.Setenv(github.EnvInstallationID, "1")
	t.Setenv(github.EnvPrivateKeyFile, "/nonexistent/key.pem")
	t.Setenv(github.EnvOwner, "fixture-owner")
	t.Setenv(github.EnvScaleSetID, "1")
	t.Setenv(github.EnvMaxRunners, "1")
}

func validControllerConfigForTest(t *testing.T, dir string) controllerConfig {
	t.Helper()
	keyPath := filepath.Join(dir, "client.key")
	if err := os.WriteFile(keyPath, []byte("test-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	return controllerConfig{
		Actor:                 "ra8ci-controller",
		RepositoryRoot:        filepath.Join(dir, "repo"),
		RuntimeDirectory:      filepath.Join(dir, "runtime"),
		Node:                  "pve1",
		Pool:                  "ra8-tf-lab",
		Storage:               "ra8-tf-lab",
		Bridge:                "vmbr19",
		TemplateVMID:          9001,
		TemplateName:          "ra8-lab-debian-template",
		VMIDs:                 []int{9020},
		CleanupApprovalID:     "0192f3a4-b5c6-7d8e-9f01-1234567890b2",
		OpenBaoAddress:        "http://127.0.0.1:8200",
		OpenBaoKVMount:        "secret",
		OpenBaoSecretPath:     "terraform/proxmox-lab",
		TerraformBinaryPath:   filepath.Join(dir, "tofu"),
		TerraformVersion:      "1.13.0",
		WrapperHome:           filepath.Join(dir, "home"),
		UnclaimedLeaseSeconds: 60,
		StateBackend: controllerStateBackendCfg{
			ServerURL:             "https://192.0.2.22:8443",
			ClientCertificateFile: filepath.Join(dir, "client.crt"),
			ClientPrivateKeyFile:  keyPath,
			ServerCABundleFile:    filepath.Join(dir, "ca.crt"),
		},
		Policy: controllerPolicyCfg{
			Repository:   "ra8ci",
			WorkflowRefs: []string{"fixture-owner/ra8ci/.github/workflows/acceptance.yml@refs/heads/main"},
			Events:       []string{"workflow_dispatch"},
			JobNames:     []string{"Linux Acceptance"},
			Labels:       []string{"ra8ci-linux-amd64"},
		},
		RunnerPackage: controllerRunnerPackageCfg{
			ArchivePath:     filepath.Join(dir, "actions-runner.tar.gz"),
			ArchiveSHA256:   strings.Repeat("a", 64),
			AgentBinaryPath: filepath.Join(dir, "ra8ci"),
			AgentBinarySHA:  strings.Repeat("b", 64),
			ListenerVersion: "2.336.0",
		},
	}
}

func TestScaleSetAndListenSubcommandsRefuseUnconfiguredEnv(t *testing.T) {
	withoutTheGitHubEnvironment(t)
	var out bytes.Buffer
	if err := githubEnsureScaleSet(context.Background(), &out); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("ensure-scale-set unconfigured = %v", err)
	}
	if err := githubDeleteScaleSet(context.Background(), &out); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("delete-scale-set unconfigured = %v", err)
	}
	if err := githubListenController(context.Background(), &out); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("listen unconfigured = %v", err)
	}
}

func TestListenRefusesMissingControllerConfigAndExcessCapacity(t *testing.T) {
	withoutTheGitHubEnvironment(t)
	setMinimalGitHubSessionEnv(t)
	var out bytes.Buffer
	if err := githubListenController(context.Background(), &out); err == nil || !strings.Contains(err.Error(), envControllerConfigFile) {
		t.Fatalf("listen missing controller config = %v", err)
	}
	t.Setenv(github.EnvMaxRunners, "2")
	if err := githubListenController(context.Background(), &out); err == nil || !strings.Contains(err.Error(), github.EnvMaxRunners) {
		t.Fatalf("listen multi-runner without override = %v", err)
	}
}

func TestLoadControllerConfigValidation(t *testing.T) {
	dir := t.TempDir()
	cfg := validControllerConfigForTest(t, dir)
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "controller.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadControllerConfig(cfgPath)
	if err != nil {
		t.Fatalf("valid controller config refused: %v", err)
	}
	if len(loaded.VMIDs) != 1 || loaded.VMIDs[0] != 9020 {
		t.Fatalf("unexpected loaded controller config: %+v", loaded)
	}

	t.Run("unknown field rejected", func(t *testing.T) {
		badPath := filepath.Join(dir, "unknown.json")
		if err := os.WriteFile(badPath, []byte(`{"extra_field":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadControllerConfig(badPath); err == nil {
			t.Fatal("unknown JSON field accepted")
		}
	})

	t.Run("reserved windows VMID rejected", func(t *testing.T) {
		badCfg := validControllerConfigForTest(t, dir)
		badCfg.VMIDs = []int{windowsReservedID}
		badRaw, _ := json.Marshal(badCfg)
		badPath := filepath.Join(dir, "bad-vmid.json")
		if err := os.WriteFile(badPath, badRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadControllerConfig(badPath); err == nil {
			t.Fatal("reserved VMID accepted")
		}
	})

	t.Run("group-readable config rejected on unix", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX permissions checked on Unix")
		}
		permPath := filepath.Join(dir, "world.json")
		if err := os.WriteFile(permPath, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := loadControllerConfig(permPath); err == nil {
			t.Fatal("0644 controller config accepted")
		}
	})
}

func TestLoadTerraformStateKeyValidation(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "state.key")
	rawKey := bytes.Repeat([]byte{0x42}, 32)
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(rawKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	decoded, err := loadTerraformStateKey(keyPath)
	if err != nil || !bytes.Equal(decoded, rawKey) {
		t.Fatalf("loadTerraformStateKey valid failed: len=%d err=%v", len(decoded), err)
	}
	shortPath := filepath.Join(dir, "short.key")
	if err := os.WriteFile(shortPath, []byte(base64.StdEncoding.EncodeToString([]byte("short"))), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTerraformStateKey(shortPath); err == nil {
		t.Fatal("short Terraform state key accepted")
	}
}
