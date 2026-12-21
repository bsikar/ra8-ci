// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
