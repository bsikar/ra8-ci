// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"encoding/json"
	"github.com/bsikar/ra8-ci/engine/internal/cache"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/provision"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func TestBuildCacheTunnelProbeCmdLinuxAndWindows(t *testing.T) {
	linuxCmd := buildCacheTunnelProbeCmd("127.0.0.1", "8082", false)
	for _, want := range []string{"ss -Htnl", "grep -qF", "'127.0.0.1:8082'", "sport = :8082"} {
		if !strings.Contains(linuxCmd, want) {
			t.Fatalf("linux probe missing %q in %q", want, linuxCmd)
		}
	}

	linuxIPv6 := buildCacheTunnelProbeCmd("::1", "8082", false)
	if !strings.Contains(linuxIPv6, "'[::1]:8082'") {
		t.Fatalf("linux IPv6 probe missing bracketed host:port in %q", linuxIPv6)
	}

	winCmd := buildCacheTunnelProbeCmd("127.0.0.1", "8082", true)
	for _, want := range []string{"Get-NetTCPConnection -State Listen -LocalPort $port", "$target = '127.0.0.1'", "$port = 8082"} {
		if !strings.Contains(winCmd, want) {
			t.Fatalf("windows probe missing %q in %q", want, winCmd)
		}
	}
	for _, forbid := range []string{"ss -Htnl", "seq ", "grep "} {
		if strings.Contains(winCmd, forbid) {
			t.Fatalf("windows probe must not contain POSIX tool %q: %q", forbid, winCmd)
		}
	}

	winEsc := buildCacheTunnelProbeCmd("host'$(id)", "8082", true)
	if !strings.Contains(winEsc, "$target = 'host''$(id)'") {
		t.Fatalf("windows probe did not single-quote escape host: %q", winEsc)
	}
}

func TestSetupCacheTunnelDirWindowsUsesPowerShellProbe(t *testing.T) {
	runtimeDir := t.TempDir()
	keys, err := provision.NewSSHAccessStore(filepath.Join(t.TempDir(), "ssh-keys"))
	if err != nil {
		t.Fatal(err)
	}
	resWin := "0195a3f1-7b4d-7000-8000-000000000701"
	resLin := "0195a3f1-7b4d-7000-8000-000000000702"
	for _, id := range []string{resWin, resLin} {
		if _, err := keys.Ensure(id); err != nil {
			t.Fatal(err)
		}
	}
	knownHostsSrc := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(knownHostsSrc, []byte("203.0.113.20 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeSSH := filepath.Join(writeFakeSSHScript(t, `trap 'kill $! 2>/dev/null || true; exit 0' TERM
sleep 60 &
wait $!
`), "ssh")
	t.Cleanup(func() {
		stopHILTunnelDir(filepath.Join(runtimeDir, "cache-tunnels", resWin))
		stopHILTunnelDir(filepath.Join(runtimeDir, "cache-tunnels", resLin))
	})

	var winProbes []string
	vmWin := store.RunnerVM{ID: resWin, RunnerVMInput: store.RunnerVMInput{InstanceID: "az-win-01"}}
	if err := setupCacheTunnelDir(context.Background(), runtimeDir, keys, vmWin, "ra8ci@203.0.113.20", 22, knownHostsSrc, "127.0.0.1", "8082", fakeSSH, true, func(_ context.Context, cmd string) (string, error) {
		winProbes = append(winProbes, cmd)
		return "", nil
	}); err != nil {
		t.Fatalf("setupCacheTunnelDir(windows) error = %v", err)
	}
	if len(winProbes) != 1 || !strings.Contains(winProbes[0], "Get-NetTCPConnection") {
		t.Fatalf("expected Windows Get-NetTCPConnection probe, got %v", winProbes)
	}
	if strings.Contains(winProbes[0], "ss -Htnl") || strings.Contains(winProbes[0], "grep -qF") {
		t.Fatalf("Windows probe unexpectedly used Linux commands: %q", winProbes[0])
	}

	var linProbes []string
	vmLin := store.RunnerVM{ID: resLin, RunnerVMInput: store.RunnerVMInput{InstanceID: "az-lin-01"}}
	if err := setupCacheTunnelDir(context.Background(), runtimeDir, keys, vmLin, "ra8ci@203.0.113.21", 22, knownHostsSrc, "127.0.0.1", "8082", fakeSSH, false, func(_ context.Context, cmd string) (string, error) {
		linProbes = append(linProbes, cmd)
		return "", nil
	}); err != nil {
		t.Fatalf("setupCacheTunnelDir(linux) error = %v", err)
	}
	if len(linProbes) != 1 || !strings.Contains(linProbes[0], "ss -Htnl") {
		t.Fatalf("expected Linux ss probe, got %v", linProbes)
	}
}

func TestCacheBootstrapQuotingHelpers(t *testing.T) {
	if got := posixSingleQuote("a'b $(id) `x`"); got != "'a'\\''b $(id) `x`'" {
		t.Fatalf("posixSingleQuote unexpected: %s", got)
	}
	if got := psSingleQuote("a'b\n'@\n$(id)"); got != "'a''b\n''@\n$(id)'" {
		t.Fatalf("psSingleQuote unexpected: %s", got)
	}
}

func TestBuildCacheSpecForVMHandlesNilAndEmptyConfig(t *testing.T) {
	now := time.Date(2026, 12, 25, 5, 0, 0, 0, time.UTC)
	vm := store.RunnerVM{
		ID:         "res-nil-1",
		InstanceID: "vm-nil-1",
		Repository: "bsikar/ra8-firmware",
	}

	// Regression test for P0 production SIGSEGV when live controller JSON has no cache block.
	if spec, ok, err := buildCacheSpecForVM(nil, "azure", vm, now); err != nil || ok || spec.serverURL != "" {
		t.Fatalf("buildCacheSpecForVM(nil) = (%+v, %v, %v), want empty/false/nil", spec, ok, err)
	}

	if spec, ok, err := buildCacheSpecForVM(&controllerCacheCfg{}, "proxmox", vm, now); err != nil || ok || spec.serverURL != "" {
		t.Fatalf("buildCacheSpecForVM(empty) = (%+v, %v, %v), want empty/false/nil", spec, ok, err)
	}

	if spec, ok, err := buildCacheSpecForVM(&controllerCacheCfg{ServerURL: "   ", SeedDir: "/opt/ra8/custom"}, "azure", vm, now); err != nil || ok || spec.serverURL != "" {
		t.Fatalf("buildCacheSpecForVM(blank url) = (%+v, %v, %v), want empty/false/nil", spec, ok, err)
	}
}

func TestConfigureCacheHooksNoPanicWhenCacheUnconfigured(t *testing.T) {
	vm := store.RunnerVM{
		ID:         "res-hook-1",
		InstanceID: "vm-hook-1",
		Repository: "bsikar/ra8-emulator",
	}

	for _, tc := range []struct {
		name string
		cfg  *controllerCacheCfg
	}{
		{name: "nil_cache_config", cfg: nil},
		{name: "empty_cache_config", cfg: &controllerCacheCfg{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &sshGuestBootstrapper{
				cfg: controllerConfig{
					Provider: "azure",
					Cache:    tc.cfg,
				},
			}
			if got := b.configureLinuxCacheHook(context.Background(), vm, "runner", "runner@127.0.0.1", 22, "/nonexistent", "/nonexistent"); got != "" {
				t.Fatalf("configureLinuxCacheHook = %q, want empty", got)
			}
			b.configureWindowsCacheHook(context.Background(), vm, "runner", "runner@127.0.0.1", 22, "/nonexistent", "/nonexistent")
		})
	}
}

func TestBuildCacheSpecForVMDefaultAndCustomSeedDir(t *testing.T) {
	now := time.Date(2026, 12, 25, 5, 0, 0, 0, time.UTC)
	vm := store.RunnerVM{
		ID:          "res-valid-1",
		InstanceID:  "vm-valid-1",
		Repository:  "bsikar/ra8-firmware",
		WorkflowRef: "refs/heads/dev",
	}

	key := make([]byte, cache.MinKeyBytes)
	for i := range key {
		key[i] = byte(i + 1)
	}

	specDef, ok, err := buildCacheSpecForVM(&controllerCacheCfg{
		ServerURL: "http://127.0.0.1:8082/",
		authKey:   key,
	}, "proxmox", vm, now)
	if err != nil || !ok {
		t.Fatalf("buildCacheSpecForVM(default seed) = (%+v, %v, %v)", specDef, ok, err)
	}
	if specDef.seedDir != cache.DefaultZigSeedDir {
		t.Fatalf("seedDir = %q, want %q", specDef.seedDir, cache.DefaultZigSeedDir)
	}

	specCustom, ok, err := buildCacheSpecForVM(&controllerCacheCfg{
		ServerURL: "http://127.0.0.1:8082",
		SeedDir:   "/opt/ra8/custom-seed",
		authKey:   key,
	}, "azure", vm, now)
	if err != nil || !ok {
		t.Fatalf("buildCacheSpecForVM(custom seed) = (%+v, %v, %v)", specCustom, ok, err)
	}
	if specCustom.seedDir != "/opt/ra8/custom-seed" || !specCustom.reverseTunnel {
		t.Fatalf("unexpected custom spec: %+v", specCustom)
	}
}

func TestExampleControllerConfigsCacheSpecNoPanic(t *testing.T) {
	matches, err := filepath.Glob(filepath.Join("..", "..", "..", "infra", "azure", "configs", "controller-*.example.json"))
	if err != nil {
		t.Fatalf("glob example configs: %v", err)
	}
	if len(matches) == 0 {
		t.Fatal("expected at least one infra/azure/configs/controller-*.example.json file")
	}
	now := time.Date(2026, 12, 25, 5, 0, 0, 0, time.UTC)
	vm := store.RunnerVM{
		ID:         "res-example-1",
		InstanceID: "vm-example-1",
		Repository: "bsikar/ra8-firmware",
	}
	for _, path := range matches {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		var cfg controllerConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("unmarshal %s: %v", path, err)
		}
		if _, _, err := buildCacheSpecForVM(cfg.Cache, cfg.Provider, vm, now); err != nil {
			t.Fatalf("buildCacheSpecForVM(%s) returned error: %v", path, err)
		}
	}
}

func TestBuildCacheSpecForVMDowngradesBranchRefPullRequests(t *testing.T) {
	key := make([]byte, cache.MinKeyBytes)
	for i := range key {
		key[i] = byte(i + 7)
	}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	cfg := &controllerCacheCfg{
		ServerURL:   "https://cache.example.invalid",
		ReadOnlyPRs: true,
		authKey:     key,
	}

	cases := []struct {
		name      string
		ref       string
		eventName string
		wantScope string
	}{
		{"branch_ref_pull_request", "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/feature-x", "pull_request", cache.ScopeRead},
		{"branch_ref_pull_request_target", "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main", "pull_request_target", cache.ScopeRead},
		{"merge_ref_pull_request", "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/42/merge", "", cache.ScopeRead},
		{"trusted_push_main", "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main", "push", cache.ScopeReadWrite},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vm := store.RunnerVM{
				ID: "01950000-0000-7000-8000-000000000099",
				RunnerVMInput: store.RunnerVMInput{
					Repository:  "bsikar/ra8-firmware",
					WorkflowRef: tc.ref,
					EventName:   tc.eventName,
				},
			}
			spec, enabled, err := buildCacheSpecForVM(cfg, "gcp", vm, now)
			if err != nil || !enabled {
				t.Fatalf("buildCacheSpecForVM = (%+v, %v, %v)", spec, enabled, err)
			}
			claims, err := cache.VerifyToken(key, spec.token, now)
			if err != nil {
				t.Fatalf("VerifyToken: %v", err)
			}
			if claims.Scope != tc.wantScope {
				t.Fatalf("token scope = %q, want %q", claims.Scope, tc.wantScope)
			}
		})
	}
}
