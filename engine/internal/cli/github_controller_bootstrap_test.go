// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/bsikar/ra8-ci/engine/internal/provision"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestWindowsSetupScriptAndCatalogVerification(t *testing.T) {
	manifest := []byte(`{"tasks":[]}`)
	sum := sha256.Sum256(manifest)
	digest := hex.EncodeToString(sum[:])

	script := windowsSetupScript("2.323.0", "Administrator", digest)
	for _, want := range []string{
		`C:\ProgramData\ra8-ci\tasks.json`,
		digest,
		"2.323.0",
		"RA8CIJITRunner",
		"Administrator",
		"PortableGit-2.55.0.3-64-bit.7z.exe",
		"https://ziglang.org/download/0.17.0/zig-x86_64-windows-0.17.0.zip",
		"b5663f69581dcf391293fbf16c06cb80d81d806545ce618b4d0bab7f0eb8c428",
		"ra8\\mingit\\cmd",
		"ra8\\mingit\\bin",
		"ra8\\mingit\\usr\\bin",
		"AllowDevelopmentWithoutDevLicense",
		"SeCreateSymbolicLinkPrivilege",
		"ra8\\zig",
		"[IO.Compression.ZipFile]::ExtractToDirectory",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("windowsSetupScript missing %q", want)
		}
	}

	okOut := fmt.Sprintf("has_path=True;sha=%s;has_digest=True\r\n", digest)
	if err := checkWindowsCatalog(okOut, digest, manifest); err != nil {
		t.Fatalf("valid Windows catalog check failed: %v", err)
	}
	if err := checkWindowsCatalog("has_path=True;sha=0000;has_digest=True", digest, manifest); err == nil {
		t.Fatal("mismatched Windows catalog hash was accepted")
	}
	if err := checkWindowsCatalog("has_path=False;sha=;has_digest=False", "", nil); err != nil {
		t.Fatalf("empty Windows catalog check failed: %v", err)
	}

	a := strings.Repeat("a", 64)
	b := strings.Repeat("b", 64)
	c := strings.Repeat("c", 64)
	g1, g2, g3, err := parseSHA256Lines(a + "\r\n" + b + "\n" + c + "\r\n")
	if err != nil || g1 != a || g2 != b || g3 != c {
		t.Fatalf("parseSHA256Lines = (%q, %q, %q), %v", g1, g2, g3, err)
	}
	if _, _, _, err := parseSHA256Lines(a + "\n" + b); err == nil {
		t.Fatal("short sha256 line count accepted")
	}
}

func TestGuestSetupScriptInstallsBinaryAndAllowsSudo(t *testing.T) {
	script := guestSetupScript("2.338.2", "ra8ci", "")
	if !strings.Contains(script, "install -o root -g root -m 0755 /var/tmp/ra8-ci.bin /usr/local/bin/ra8-ci") {
		t.Fatalf("guestSetupScript missing /usr/local/bin/ra8-ci install:\n%s", script)
	}
	if strings.Contains(script, "NoNewPrivileges=true") {
		t.Fatalf("guestSetupScript must not set NoNewPrivileges=true (blocks sudo unshare in workflows):\n%s", script)
	}
	for _, forbidden := range []string{
		"sh.rustup.rs",
		"rustup target add",
		"cargo --version",
		"rustdoc",
		"thumbv8m.main-none-eabihf",
	} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("guestSetupScript must not require or install obsolete Rust toolchain (%q):\n%s", forbidden, script)
		}
	}
	for _, want := range []string{
		"dpkg -s ca-certificates git curl jq libfribidi0 libharfbuzz0b",
		"fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock /var/cache/apt/archives/lock",
		"apt-get -o DPkg::Lock::Timeout=120 update",
		"apt-get -o DPkg::Lock::Timeout=120 install -y --no-install-recommends",
		"libfribidi0 libharfbuzz0b",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("guestSetupScript missing expected setup command %q:\n%s", want, script)
		}
	}
}

func TestWindowsClockSyncScriptSetsUTCAndRealTimeIsUniversal(t *testing.T) {
	now := time.Date(2026, 12, 4, 5, 3, 38, 0, time.UTC)
	script := windowsClockSyncScript(now)
	for _, want := range []string{
		"RealTimeIsUniversal",
		"tzutil.exe /s 'UTC'",
		"2026-12-04T05:03:38Z",
		"Set-Date -Date",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("windowsClockSyncScript missing %q:\n%s", want, script)
		}
	}
}

func TestWriteTempCatalogFileStagesLargeManifestPrivately(t *testing.T) {
	manifest := bytes.Repeat([]byte(`{"task":"x"}`), 3000)
	path, err := writeTempCatalogFile(manifest)
	if err != nil {
		t.Fatalf("writeTempCatalogFile() error = %v", err)
	}
	defer func() { _ = os.Remove(path) }()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%q) error = %v", path, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("staged catalog permissions = %o, want 0600", perm)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%q) error = %v", path, err)
	}
	if !bytes.Equal(got, manifest) {
		t.Fatalf("staged catalog bytes mismatch: got %d, want %d", len(got), len(manifest))
	}
}

func TestBuildPowerShellRemoteCommandSilencesProgress(t *testing.T) {
	cmd := buildPowerShellRemoteCommand("Write-Output 'ok'")
	const prefix = "powershell -NoProfile -NonInteractive -EncodedCommand "
	if !strings.HasPrefix(cmd, prefix) {
		t.Fatalf("unexpected remote command prefix: %q", cmd)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(cmd, prefix))
	if err != nil {
		t.Fatalf("decode EncodedCommand: %v", err)
	}
	if len(raw)%2 != 0 {
		t.Fatalf("UTF-16LE payload has odd length %d", len(raw))
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	decoded := string(utf16.Decode(units))
	if !strings.HasPrefix(decoded, "$ProgressPreference = 'SilentlyContinue'\n") {
		t.Fatalf("missing $ProgressPreference prefix in %q", decoded)
	}
	if !strings.Contains(decoded, "Write-Output 'ok'") {
		t.Fatalf("missing script body in %q", decoded)
	}
}

func TestBuildHILUploadSpecIsolatesMainFromDevAndPR(t *testing.T) {
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, []byte("TEST-CA"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	mainRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	cfg := &controllerHILArtifactUploadCfg{
		ServerURL:           "https://hil.example.test:8445",
		ServerCABundleFile:  caFile,
		AllowedWorkflowRefs: []string{mainRef},
		uploadKey:           key,
	}
	baseVM := store.RunnerVM{
		ID: "0195a3f1-7b4d-7000-8000-000000000501",
		RunnerVMInput: store.RunnerVMInput{
			Repository:    "bsikar/ra8-firmware",
			WorkflowRunID: 48226704809,
			CommitSHA:     strings.Repeat("a", 40),
			WorkflowRef:   mainRef,
		},
	}
	now := time.Now().UTC()
	tok, ca, enabled, err := buildHILUploadSpecForVM(cfg, baseVM, now)
	if err != nil || !enabled || tok == "" || string(ca) != "TEST-CA" {
		t.Fatalf("main ref HIL spec = (tok=%t, ca=%q, enabled=%t, err=%v), want enabled", tok != "", string(ca), enabled, err)
	}

	for _, unprivilegedRef := range []string{
		"bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
		"bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4322/merge",
		"bsikar/ra8-emulator/.github/workflows/ci.yml@refs/heads/main",
	} {
		vm := baseVM
		vm.WorkflowRef = unprivilegedRef
		tok, ca, enabled, err := buildHILUploadSpecForVM(cfg, vm, now)
		if err != nil || enabled || tok != "" || ca != nil {
			t.Fatalf("ref %q got HIL spec (tok=%t, ca=%t, enabled=%t, err=%v), want disabled", unprivilegedRef, tok != "", ca != nil, enabled, err)
		}
	}

	if cmd := linuxHILScrubCommand(); !strings.Contains(cmd, "/run/ra8-ci-hil") || !strings.Contains(cmd, "/etc/ra8-ci/hil-upload-ca.crt") {
		t.Fatalf("linuxHILScrubCommand() = %q, must scrub token dir and CA cert", cmd)
	}
	env := linuxHILCredentialsEnv("https://hil.example.test:8445/", "bsikar/ra8-firmware")
	for _, want := range []string{
		"RA8_CI_HIL_ARTIFACTS_URL=https://hil.example.test:8445",
		"RA8_CI_HIL_ARTIFACTS_CA_FILE=/etc/ra8-ci/hil-upload-ca.crt",
		"RA8_CI_HIL_ARTIFACTS_TOKEN_FILE=/run/ra8-ci-hil/upload.token",
		"RA8_CI_HIL_ARTIFACTS_REPO=bsikar/ra8-firmware",
	} {
		if !strings.Contains(env, want) {
			t.Fatalf("linuxHILCredentialsEnv() missing %q in %q", want, env)
		}
	}
}

func writeFakeSSHScript(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "ssh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestHILReverseTunnelHelpersAndArgs(t *testing.T) {
	for _, tc := range []struct {
		provider string
		want     bool
	}{
		{"azure", false},
		{"gcp", false},
		{"aws", false},
		{"hyperv", true},
		{"proxmox", false},
		{"container", false},
		{"", false},
	} {
		if got := hilUploadNeedsTunnel(tc.provider); got != tc.want {
			t.Fatalf("hilUploadNeedsTunnel(%q) = %v, want %v", tc.provider, got, tc.want)
		}
	}

	host, port, err := parseHILServerHostPort("https://192.0.2.10:8445")
	if err != nil || host != "192.0.2.10" || port != "8445" {
		t.Fatalf("parseHILServerHostPort(8445) = (%q, %q, %v)", host, port, err)
	}
	host, port, err = parseHILServerHostPort("https://192.0.2.10")
	if err != nil || host != "192.0.2.10" || port != "443" {
		t.Fatalf("parseHILServerHostPort(default) = (%q, %q, %v)", host, port, err)
	}
	for _, bad := range []string{"http://192.0.2.10:8445", "https://:8445", "https://192.0.2.10:70000", "not-a-url"} {
		if _, _, err := parseHILServerHostPort(bad); err == nil {
			t.Fatalf("parseHILServerHostPort(%q) unexpectedly succeeded", bad)
		}
	}

	cmdIP := linuxHILTunnelGuestCmd("192.0.2.10")
	for _, want := range []string{
		"ip addr add 192.0.2.10/32 dev lo",
		"GatewayPorts clientspecified",
		"/etc/ssh/sshd_config.d/60-ra8-hil-tunnel.conf",
		"/usr/sbin/sshd -t",
		"systemctl reload ssh",
	} {
		if !strings.Contains(cmdIP, want) {
			t.Fatalf("linuxHILTunnelGuestCmd(192.0.2.10) missing %q in %q", want, cmdIP)
		}
	}
	for _, skipAddr := range []string{"127.0.0.1", "hil.example.test"} {
		if got := linuxHILTunnelGuestCmd(skipAddr); strings.Contains(got, "ip addr add") {
			t.Fatalf("linuxHILTunnelGuestCmd(%q) should not add lo addr: %q", skipAddr, got)
		}
	}

	args := buildHILTunnelSSHArgs("ra8ci@203.0.113.10", 2222, "/rt/id_ed25519", "/rt/known_hosts", "192.0.2.10", "8445")
	for _, want := range []string{
		"-N", "-i", "/rt/id_ed25519", "-p", "2222",
		"BatchMode=yes", "ExitOnForwardFailure=yes",
		"ServerAliveInterval=30", "ServerAliveCountMax=3",
		"UserKnownHostsFile=/rt/known_hosts", "StrictHostKeyChecking=accept-new",
		"-R", "192.0.2.10:8445:192.0.2.10:8445", "ra8ci@203.0.113.10",
	} {
		if !slices.Contains(args, want) {
			t.Fatalf("buildHILTunnelSSHArgs missing %q in %v", want, args)
		}
	}
}

func TestSetupHILTunnelPersistenceReplacementAndCleanup(t *testing.T) {
	runtimeDir := t.TempDir()
	keys, err := provision.NewSSHAccessStore(filepath.Join(t.TempDir(), "ssh-keys"))
	if err != nil {
		t.Fatal(err)
	}
	res1 := "0195a3f1-7b4d-7000-8000-000000000601"
	res2 := "0195a3f1-7b4d-7000-8000-000000000602"
	res3 := "0195a3f1-7b4d-7000-8000-000000000603"
	for _, id := range []string{res1, res2, res3} {
		if _, err := keys.Ensure(id); err != nil {
			t.Fatal(err)
		}
	}
	knownHostsSrc := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(knownHostsSrc, []byte("203.0.113.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeSSH := filepath.Join(writeFakeSSHScript(t, `trap 'kill $! 2>/dev/null || true; exit 0' TERM
sleep 60 &
wait $!
`), "ssh")
	t.Cleanup(func() {
		cleanupStaleHILTunnels(runtimeDir, "az-us-01", "")
		cleanupStaleHILTunnels(runtimeDir, "az-us-02", "")
	})

	var probeCmds []string
	probeOK := func(_ context.Context, cmd string) (string, error) {
		probeCmds = append(probeCmds, cmd)
		return "", nil
	}
	vm1 := store.RunnerVM{ID: res1, RunnerVMInput: store.RunnerVMInput{InstanceID: "az-us-01"}}
	if err := setupHILTunnel(context.Background(), runtimeDir, keys, vm1, "ra8ci@203.0.113.10", 22, knownHostsSrc, "192.0.2.10", "8445", fakeSSH, probeOK); err != nil {
		t.Fatalf("setupHILTunnel(vm1) error = %v", err)
	}
	dir1 := filepath.Join(runtimeDir, "tunnels", res1)
	for _, name := range []string{"id_ed25519", "known_hosts", "tunnel.pid", "instance_id"} {
		info, err := os.Stat(filepath.Join(dir1, name))
		if err != nil {
			t.Fatalf("missing tunnel runtime file %s: %v", name, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("%s perm = %o, want 0600", name, perm)
		}
	}
	if !hilTunnelPIDAlive(dir1) {
		t.Fatal("expected tunnel1 process to be alive")
	}
	if len(probeCmds) == 0 || !strings.Contains(probeCmds[0], "192.0.2.10:8445") {
		t.Fatalf("expected guest listener probe for 192.0.2.10:8445, got %v", probeCmds)
	}

	vm2 := store.RunnerVM{ID: res2, RunnerVMInput: store.RunnerVMInput{InstanceID: "az-us-02"}}
	if err := setupHILTunnel(context.Background(), runtimeDir, keys, vm2, "ra8ci@203.0.113.11", 22, knownHostsSrc, "192.0.2.10", "8445", fakeSSH, probeOK); err != nil {
		t.Fatalf("setupHILTunnel(vm2) error = %v", err)
	}
	dir2 := filepath.Join(runtimeDir, "tunnels", res2)
	if !hilTunnelPIDAlive(dir2) {
		t.Fatal("expected tunnel2 process to be alive")
	}

	// Replacing az-us-01 with res3 must stop res1 without touching az-us-02.
	vm3 := store.RunnerVM{ID: res3, RunnerVMInput: store.RunnerVMInput{InstanceID: "az-us-01"}}
	if err := setupHILTunnel(context.Background(), runtimeDir, keys, vm3, "ra8ci@203.0.113.12", 22, knownHostsSrc, "192.0.2.10", "8445", fakeSSH, probeOK); err != nil {
		t.Fatalf("setupHILTunnel(vm3) error = %v", err)
	}
	if _, err := os.Stat(dir1); !os.IsNotExist(err) {
		t.Fatalf("old az-us-01 tunnel dir %s still exists: err=%v", dir1, err)
	}
	if !hilTunnelPIDAlive(dir2) {
		t.Fatal("az-us-02 tunnel must remain alive when az-us-01 is replaced")
	}
	dir3 := filepath.Join(runtimeDir, "tunnels", res3)
	if !hilTunnelPIDAlive(dir3) {
		t.Fatal("expected replacement tunnel3 process to be alive")
	}

	// Cleanup on az-us-01 (as done for dev/PR reuse) terminates dir3 while keeping dir2.
	cleanupStaleHILTunnels(runtimeDir, "az-us-01", "")
	if _, err := os.Stat(dir3); !os.IsNotExist(err) {
		t.Fatalf("cleaned az-us-01 tunnel dir %s still exists: err=%v", dir3, err)
	}
	if !hilTunnelPIDAlive(dir2) {
		t.Fatal("az-us-02 tunnel must remain alive after cleaning az-us-01")
	}

	// Dead PID directories are also reaped automatically by cleanupStaleHILTunnels.
	staleDir := filepath.Join(runtimeDir, "tunnels", "0195a3f1-7b4d-7000-8000-000000000699")
	if err := os.MkdirAll(staleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleDir, "tunnel.pid"), []byte("999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanupStaleHILTunnels(runtimeDir, "az-us-99", "")
	if _, err := os.Stat(staleDir); !os.IsNotExist(err) {
		t.Fatalf("stale dead-PID tunnel dir %s was not reaped: err=%v", staleDir, err)
	}
	if !hilTunnelPIDAlive(dir2) {
		t.Fatal("az-us-02 tunnel must remain alive after reaping stale dir")
	}
}

func TestSetupHILTunnelEarlyExitFailureCleansUp(t *testing.T) {
	runtimeDir := t.TempDir()
	keys, err := provision.NewSSHAccessStore(filepath.Join(t.TempDir(), "ssh-keys"))
	if err != nil {
		t.Fatal(err)
	}
	res := "0195a3f1-7b4d-7000-8000-000000000604"
	if _, err := keys.Ensure(res); err != nil {
		t.Fatal(err)
	}
	kh := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(kh, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	failSSH := filepath.Join(writeFakeSSHScript(t, "echo 'Error: remote port forwarding failed' >&2; exit 255\n"), "ssh")
	vm := store.RunnerVM{ID: res, RunnerVMInput: store.RunnerVMInput{InstanceID: "az-us-01"}}
	err = setupHILTunnel(context.Background(), runtimeDir, keys, vm, "ra8ci@203.0.113.10", 22, kh, "192.0.2.10", "8445", failSSH,
		func(ctx context.Context, _ string) (string, error) {
			<-ctx.Done()
			return "", ctx.Err()
		})
	if err == nil || !strings.Contains(err.Error(), "remote port forwarding failed") {
		t.Fatalf("setupHILTunnel early exit err = %v, want forwarding failure message", err)
	}
	if _, statErr := os.Stat(filepath.Join(runtimeDir, "tunnels", res)); !os.IsNotExist(statErr) {
		t.Fatalf("failed tunnel dir was not cleaned up: err=%v", statErr)
	}
}

func TestConfigureLinuxHILUploadAzureMainVsDevPRAndProxmox(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "ssh-calls.log")
	binDir := writeFakeSSHScript(t, fmt.Sprintf(`printf '%%s\n' "$*" >> %q
for arg in "$@"; do
  if [ "$arg" = "-N" ]; then
    trap "kill \$! 2>/dev/null || true; exit 0" TERM
    sleep 60 &
    wait $!
  fi
done
cat >/dev/null
exit 0
`, logFile))
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	runtimeDir := t.TempDir()
	keys, err := provision.NewSSHAccessStore(filepath.Join(t.TempDir(), "ssh-keys"))
	if err != nil {
		t.Fatal(err)
	}
	mainRes := "0195a3f1-7b4d-7000-8000-000000000605"
	devRes := "0195a3f1-7b4d-7000-8000-000000000606"
	for _, id := range []string{mainRes, devRes} {
		if _, err := keys.Ensure(id); err != nil {
			t.Fatal(err)
		}
	}
	idFile := filepath.Join(t.TempDir(), "id")
	khFile := filepath.Join(t.TempDir(), "kh")
	if err := os.WriteFile(idFile, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(khFile, []byte("203.0.113.20 ssh-ed25519 AAAATest\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupStaleHILTunnels(runtimeDir, "az-us-01", "") })

	// Remote cloud providers (Azure/GCP/AWS) must reject HIL upload fail-closed
	// and never open a reverse tunnel or install HIL tokens.
	for _, cloudProv := range []string{"azure", "gcp", "aws"} {
		cloudBoot := &sshGuestBootstrapper{
			cfg: controllerConfig{
				Provider:         cloudProv,
				RuntimeDirectory: runtimeDir,
				HILArtifactUpload: &controllerHILArtifactUploadCfg{
					ServerURL: "https://192.0.2.10:8445",
				},
			},
			keys: keys,
		}
		cloudVM := store.RunnerVM{
			ID: mainRes,
			RunnerVMInput: store.RunnerVMInput{
				InstanceID: "az-us-01",
				Repository: "bsikar/ra8-firmware",
			},
		}
		if env, err := cloudBoot.configureLinuxHILUpload(context.Background(), cloudVM, "ra8ci", "ra8ci@203.0.113.20", 22, idFile, khFile, true, "tok-main", []byte("CA")); err == nil || env != "" {
			t.Fatalf("configureLinuxHILUpload(%s main) = (%q, %v), want error", cloudProv, env, err)
		}
	}

	// On-prem NAT hardware (hyperv) uses the reverse tunnel when HIL is explicitly configured.
	boot := &sshGuestBootstrapper{
		cfg: controllerConfig{
			Provider:         "hyperv",
			RuntimeDirectory: runtimeDir,
			HILArtifactUpload: &controllerHILArtifactUploadCfg{
				ServerURL: "https://192.0.2.10:8445",
			},
		},
		keys: keys,
	}
	mainVM := store.RunnerVM{
		ID: mainRes,
		RunnerVMInput: store.RunnerVMInput{
			InstanceID: "az-us-01",
			Repository: "bsikar/ra8-firmware",
		},
	}
	env, err := boot.configureLinuxHILUpload(context.Background(), mainVM, "ra8ci", "ra8ci@203.0.113.20", 22, idFile, khFile, true, "tok-main", []byte("CA"))
	if err != nil {
		t.Fatalf("configureLinuxHILUpload(hyperv main) error = %v", err)
	}
	if !strings.Contains(env, "RA8_CI_HIL_ARTIFACTS_URL=https://192.0.2.10:8445") {
		t.Fatalf("missing HIL URL env: %q", env)
	}
	if !hilTunnelPIDAlive(filepath.Join(runtimeDir, "tunnels", mainRes)) {
		t.Fatal("expected Hyper-V main HIL reverse tunnel to be running")
	}
	callsRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	calls := string(callsRaw)
	for _, want := range []string{
		"ip addr add 192.0.2.10/32 dev lo",
		"GatewayPorts clientspecified",
		"-R 192.0.2.10:8445:192.0.2.10:8445",
		"/run/ra8-ci-hil/upload.token",
	} {
		if !strings.Contains(calls, want) {
			t.Fatalf("Hyper-V main SSH calls missing %q:\n%s", want, calls)
		}
	}

	// dev/PR run on the same slot must stop the prior tunnel, skip lo/tunnel, and scrub /run/ra8-ci-hil.
	if err := os.WriteFile(logFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	devVM := store.RunnerVM{
		ID:            devRes,
		RunnerVMInput: store.RunnerVMInput{InstanceID: "az-us-01", Repository: "bsikar/ra8-firmware"},
	}
	env, err = boot.configureLinuxHILUpload(context.Background(), devVM, "ra8ci", "ra8ci@203.0.113.20", 22, idFile, khFile, false, "", nil)
	if err != nil || env != "" {
		t.Fatalf("configureLinuxHILUpload(hyperv dev) = (%q, %v), want empty/nil", env, err)
	}
	if _, err := os.Stat(filepath.Join(runtimeDir, "tunnels", mainRes)); !os.IsNotExist(err) {
		t.Fatalf("prior tunnel dir still present after dev/PR scrub: err=%v", err)
	}
	devCallsRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	devCalls := string(devCallsRaw)
	if !strings.Contains(devCalls, "/bin/rm -rf /run/ra8-ci-hil") {
		t.Fatalf("dev/PR missing /run/ra8-ci-hil scrub:\n%s", devCalls)
	}
	for _, forbidden := range []string{"ip addr add", "GatewayPorts", "-R 192.0.2.10:8445"} {
		if strings.Contains(devCalls, forbidden) {
			t.Fatalf("dev/PR unexpectedly ran %q:\n%s", forbidden, devCalls)
		}
	}

	// Proxmox main must NOT set up lo or SSH reverse tunnel.
	if err := os.WriteFile(logFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	boot.cfg.Provider = "proxmox"
	if _, err := boot.configureLinuxHILUpload(context.Background(), mainVM, "ra8ci", "ra8ci@198.51.100.20", 22, idFile, khFile, true, "tok-pve", []byte("CA")); err != nil {
		t.Fatalf("configureLinuxHILUpload(proxmox main) error = %v", err)
	}
	pveCallsRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	pveCalls := string(pveCallsRaw)
	for _, forbidden := range []string{"ip addr add", "GatewayPorts", "-R 192.0.2.10:8445"} {
		if strings.Contains(pveCalls, forbidden) {
			t.Fatalf("Proxmox main unexpectedly ran %q:\n%s", forbidden, pveCalls)
		}
	}
}

func TestRunConcurrentStepsRunsInParallelAndCancelsOnError(t *testing.T) {
	// Verify steps overlap concurrently using a two-party barrier.
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	err := runConcurrentSteps(context.Background(),
		func(context.Context) error {
			started <- struct{}{}
			<-release
			return nil
		},
		func(context.Context) error {
			started <- struct{}{}
			<-started
			close(release)
			return nil
		},
	)
	if err != nil {
		t.Fatalf("runConcurrentSteps parallel success failed: %v", err)
	}

	// Verify a failing step cancels sibling contexts and propagates the error.
	wantErr := errors.New("upload failed")
	canceled := make(chan struct{})
	err = runConcurrentSteps(context.Background(),
		func(ctx context.Context) error {
			<-ctx.Done()
			close(canceled)
			return ctx.Err()
		},
		func(context.Context) error {
			return wantErr
		},
	)
	if !errors.Is(err, wantErr) {
		t.Fatalf("runConcurrentSteps error = %v, want %v", err, wantErr)
	}
	<-canceled
}

func writeFakeToolScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestGuestSCPFileLegacySCPAndFallbacks(t *testing.T) {
	origDelay := windowsUploadRetryDelay
	windowsUploadRetryDelay = 0
	defer func() { windowsUploadRetryDelay = origDelay }()

	payload := []byte("MZ\x00\x01windows-binary-payload\r\n")
	srcFile := filepath.Join(t.TempDir(), "ra8-ci.exe")
	if err := os.WriteFile(srcFile, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	idFile := filepath.Join(t.TempDir(), "id")
	khFile := filepath.Join(t.TempDir(), "kh")
	if err := os.WriteFile(idFile, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Case 1: scp -O succeeds immediately.
	bin1 := t.TempDir()
	log1 := filepath.Join(bin1, "calls.log")
	writeFakeToolScript(t, bin1, "scp", fmt.Sprintf(`printf 'scp %%s
' "$*" >> %q
exit 0
`, log1))
	t.Setenv("PATH", bin1+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := guestSCPFile(context.Background(), "ra8ci@203.0.113.10", 22, idFile, khFile, srcFile, "C:/Windows/Temp/ra8-ci.exe"); err != nil {
		t.Fatalf("guestSCPFile(-O ok) error = %v", err)
	}
	got1, _ := os.ReadFile(log1)
	if !strings.Contains(string(got1), " -O ") {
		t.Fatalf("expected -O flag on first scp attempt, got: %s", string(got1))
	}

	// Case 2: scp -O fails, SFTP scp succeeds.
	bin2 := t.TempDir()
	log2 := filepath.Join(bin2, "calls.log")
	writeFakeToolScript(t, bin2, "scp", fmt.Sprintf(`printf 'scp %%s\n' "$*" >> %q
for a in "$@"; do
  if [ "$a" = "-O" ]; then
    echo "unknown option -- O" >&2
    exit 1
  fi
done
exit 0
`, log2))
	t.Setenv("PATH", bin2+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := guestSCPFile(context.Background(), "ra8ci@203.0.113.10", 22, idFile, khFile, srcFile, "C:/Windows/Temp/ra8-ci.exe"); err != nil {
		t.Fatalf("guestSCPFile(sftp fallback) error = %v", err)
	}
	got2, _ := os.ReadFile(log2)
	if strings.Count(string(got2), "\n") != 2 {
		t.Fatalf("expected 2 scp calls (-O then SFTP), got: %s", string(got2))
	}

	// Case 3: both scp -O and SFTP scp fail (subsystem request failed); ssh PowerShell stream succeeds with exact bytes.
	bin3 := t.TempDir()
	sshOut := filepath.Join(bin3, "stdin.bin")
	sshCmdLog := filepath.Join(bin3, "ssh.cmd")
	writeFakeToolScript(t, bin3, "scp", "echo 'subsystem request failed on channel 0' >&2\nexit 255\n")
	writeFakeToolScript(t, bin3, "ssh", fmt.Sprintf(`printf '%%s
' "$*" > %q
cat > %q
exit 0
`, sshCmdLog, sshOut))
	t.Setenv("PATH", bin3+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := guestSCPFile(context.Background(), "ra8ci@203.0.113.10", 22, idFile, khFile, srcFile, "C:/Windows/Temp/ra8-ci.exe"); err != nil {
		t.Fatalf("guestSCPFile(ssh stream fallback) error = %v", err)
	}
	streamed, err := os.ReadFile(sshOut)
	if err != nil || !bytes.Equal(streamed, payload) {
		t.Fatalf("streamed bytes mismatch: err=%v got=%q want=%q", err, streamed, payload)
	}
	cmdRaw, err := os.ReadFile(sshCmdLog)
	if err != nil {
		t.Fatal(err)
	}
	const encFlag = "-EncodedCommand "
	idx := strings.Index(string(cmdRaw), encFlag)
	if idx < 0 {
		t.Fatalf("ssh fallback missing -EncodedCommand: %s", string(cmdRaw))
	}
	encoded := strings.TrimSpace(string(cmdRaw)[idx+len(encFlag):])
	rawUTF16, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(rawUTF16)%2 != 0 {
		t.Fatalf("decode ssh fallback script: err=%v len=%d", err, len(rawUTF16))
	}
	units := make([]uint16, len(rawUTF16)/2)
	for i := range units {
		units[i] = uint16(rawUTF16[2*i]) | uint16(rawUTF16[2*i+1])<<8
	}
	ps := string(utf16.Decode(units))
	for _, want := range []string{
		"[Console]::OpenStandardInput()",
		"C:\\Windows\\Temp\\ra8-ci.exe.part",
		fmt.Sprintf("$actual -ne %d", len(payload)),
		"Move-Item -Force -LiteralPath $tmp -Destination $dst",
	} {
		if !strings.Contains(ps, want) {
			t.Fatalf("ssh stream PowerShell script missing %q:\n%s", want, ps)
		}
	}

	// Case 4: invalid remotePath with quote is rejected cleanly.
	if err := guestStreamWindowsFile(context.Background(), "ra8ci@203.0.113.10", 22, idFile, khFile, srcFile, "C:/bad'path.exe"); err == nil {
		t.Fatal("expected invalid remotePath error")
	}

	// Case 5: all 3 transfer mechanisms fail -> combined error reported.
	bin4 := t.TempDir()
	writeFakeToolScript(t, bin4, "scp", "echo 'scp boom' >&2\nexit 1\n")
	writeFakeToolScript(t, bin4, "ssh", "echo 'ssh boom' >&2\nexit 255\n")
	t.Setenv("PATH", bin4+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := guestSCPFile(context.Background(), "ra8ci@203.0.113.10", 22, idFile, khFile, srcFile, "C:/Windows/Temp/ra8-ci.exe"); err == nil || !strings.Contains(err.Error(), "ssh stream") {
		t.Fatalf("expected combined upload error, got %v", err)
	}
}
