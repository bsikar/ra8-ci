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
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/cache"
	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/provision"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func w34InstallFakeSSHBinaries(t *testing.T, sshScript, scpScript string) string {
	t.Helper()
	binDir := t.TempDir()
	sshPath := filepath.Join(binDir, "ssh")
	if err := os.WriteFile(sshPath, []byte(sshScript), 0o755); err != nil {
		t.Fatalf("write fake ssh: %v", err)
	}
	scpPath := filepath.Join(binDir, "scp")
	if err := os.WriteFile(scpPath, []byte(scpScript), 0o755); err != nil {
		t.Fatalf("write fake scp: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return binDir
}

func TestW34LinuxGuestBootstrapEndToEndFakeSSH(t *testing.T) {
	dir := t.TempDir()
	archivePath := filepath.Join(dir, "runner.tar.gz")
	agentPath := filepath.Join(dir, "ra8-ci")
	archiveBytes := []byte("fake-runner-archive-bytes")
	agentBytes := []byte("fake-ra8-ci-binary-bytes")
	if err := os.WriteFile(archivePath, archiveBytes, 0o600); err != nil {
		t.Fatalf("write archive: %v", err)
	}
	if err := os.WriteFile(agentPath, agentBytes, 0o600); err != nil {
		t.Fatalf("write agent: %v", err)
	}
	aSum := sha256.Sum256(archiveBytes)
	bSum := sha256.Sum256(agentBytes)
	archiveSHA := hex.EncodeToString(aSum[:])
	agentSHA := hex.EncodeToString(bSum[:])

	manifest := []byte(`{"schema_version":1,"tasks":[]}`)
	mSum := sha256.Sum256(manifest)
	manifestSHA := hex.EncodeToString(mSum[:])
	runnerSHA := strings.Repeat("1", 64)
	unitSHA := strings.Repeat("2", 64)
	jitSHA := strings.Repeat("3", 64)

	keyDir := filepath.Join(dir, "keys")
	keys, err := provision.NewSSHAccessStore(keyDir)
	if err != nil {
		t.Fatalf("NewSSHAccessStore: %v", err)
	}
	resID := "01955555-5555-7555-8555-555555555571"
	if _, err := keys.Ensure(resID); err != nil {
		t.Fatalf("keys.Ensure: %v", err)
	}

	// Fake ssh script answering readiness, sha256sum, catalog verify, and JIT SHA queries.
	sshScript := fmt.Sprintf(`#!/bin/sh
cmd=""
for a in "$@"; do cmd="$a"; done
case "$cmd" in
  *sha256sum*Runner.Listener*)
    printf '%s  /opt/ra8-ci-runner/bin/Runner.Listener\n%s  /usr/local/bin/ra8-ci\n%s  /etc/systemd/system/ra8-ci-jit-runner.service\n'
    exit 0
    ;;
  *ra8-ci-jit-runner.service*tasks.json*|*RA8_CI_CATALOG_*)
    printf 'RA8_CI_CATALOG_FILE=/etc/ra8-ci/tasks.json RA8_CI_CATALOG_SHA256=%s\n%s  /etc/ra8-ci/tasks.json\n'
    exit 0
    ;;
  *jit.sha256*)
    printf '%s\n'
    exit 0
    ;;
  *sha256sum*jit-config*|*jit.config*)
    printf '%s  /run/ra8-ci-jit-runner.cfg\n'
    exit 0
    ;;
  *cat\ \>*)
    cat >/dev/null
    exit 0
    ;;
  *)
    printf 'ok\n'
    exit 0
    ;;
esac
`, runnerSHA, agentSHA, unitSHA, manifestSHA, manifestSHA, jitSHA, jitSHA)
	w34InstallFakeSSHBinaries(t, sshScript, "#!/bin/sh\nexit 0\n")

	// Cache auth key + CA bundle
	authKeyFile := filepath.Join(dir, "cache.key")
	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	if err := os.WriteFile(authKeyFile, []byte(base64.StdEncoding.EncodeToString(rawKey)), 0o600); err != nil {
		t.Fatalf("write cache key: %v", err)
	}
	caFile := filepath.Join(dir, "cache-ca.crt")
	if err := os.WriteFile(caFile, []byte("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatalf("write cache CA: %v", err)
	}
	cacheCfg := &controllerCacheCfg{
		ServerURL:          "https://cache.example.test:8443",
		AuthKeyFile:        authKeyFile,
		ServerCABundleFile: caFile,
		SyncOnExit:         true,
		ReadOnlyPRs:        true,
	}
	if err := validateControllerCacheCfg(cacheCfg); err != nil {
		t.Fatalf("validateControllerCacheCfg: %v", err)
	}

	b := &sshGuestBootstrapper{
		cfg: controllerConfig{
			Actor:            "w34-actor",
			Provider:         "proxmox",
			RuntimeDirectory: filepath.Join(dir, "runtime"),
			RunnerPackage: controllerRunnerPackageCfg{
				ListenerVersion: "2.338.2",
				ArchivePath:     archivePath,
				ArchiveSHA256:   archiveSHA,
				AgentBinaryPath: agentPath,
				AgentBinarySHA:  agentSHA,
			},
			Cache: cacheCfg,
		},
		keys:            keys,
		catalogManifest: manifest,
		catalogDigest:   manifestSHA,
	}

	// 1. verifyPackages happy & mismatch paths
	if gotA, gotB, err := b.verifyPackages(); err != nil || gotA != archiveSHA || gotB != agentSHA {
		t.Fatalf("verifyPackages = (%q,%q,%v)", gotA, gotB, err)
	}
	bBad := *b
	bBad.cfg.RunnerPackage.ArchiveSHA256 = strings.Repeat("0", 64)
	if _, _, err := bBad.verifyPackages(); err == nil {
		t.Fatal("expected archive sha mismatch error")
	}
	bBad2 := *b
	bBad2.cfg.RunnerPackage.AgentBinarySHA = strings.Repeat("0", 64)
	if _, _, err := bBad2.verifyPackages(); err == nil {
		t.Fatal("expected agent sha mismatch error")
	}

	// 2. prepareSSHKeyFiles
	khDir, khFile, idFile, err := b.prepareSSHKeyFiles(resID)
	if err != nil {
		t.Fatalf("prepareSSHKeyFiles: %v", err)
	}
	defer func() { _ = os.RemoveAll(khDir) }()

	// 3. waitGuestSSHReady, guestUploadFile, readGuestBootstrapDigests, verifyGuestCatalog, checkGuestCatalog
	if err := waitGuestSSHReady(context.Background(), "ra8ci@127.0.0.1", 2222, idFile, khFile); err != nil {
		t.Fatalf("waitGuestSSHReady: %v", err)
	}
	if err := guestUploadFile(context.Background(), "ra8ci@127.0.0.1", 2222, idFile, khFile, agentPath, "/var/tmp/ra8-ci.bin"); err != nil {
		t.Fatalf("guestUploadFile: %v", err)
	}
	rSHA, a2SHA, uSHA, err := readGuestBootstrapDigests(context.Background(), "ra8ci@127.0.0.1", 2222, idFile, khFile)
	if err != nil || rSHA != runnerSHA || a2SHA != agentSHA || uSHA != unitSHA {
		t.Fatalf("readGuestBootstrapDigests = (%q,%q,%q,%v)", rSHA, a2SHA, uSHA, err)
	}
	if err := verifyGuestCatalog(context.Background(), "ra8ci@127.0.0.1", 2222, idFile, khFile, manifestSHA, manifest, false); err != nil {
		t.Fatalf("verifyGuestCatalog inactive: %v", err)
	}
	if err := verifyGuestCatalog(context.Background(), "ra8ci@127.0.0.1", 2222, idFile, khFile, manifestSHA, manifest, true); err != nil {
		t.Fatalf("verifyGuestCatalog active: %v", err)
	}
	if err := checkGuestCatalog("RA8_CI_CATALOG_FILE=/a RA8_CI_CATALOG_FILE=/b\n", manifestSHA, manifest); err == nil {
		t.Fatal("expected duplicate catalog path error")
	}
	if err := checkGuestCatalog("RA8_CI_CATALOG_SHA256=a RA8_CI_CATALOG_SHA256=b\n", manifestSHA, manifest); err == nil {
		t.Fatal("expected duplicate catalog digest error")
	}
	if err := checkGuestCatalog("\n", "", nil); err != nil {
		t.Fatalf("checkGuestCatalog empty nil manifest: %v", err)
	}

	// 4. provisionLinuxGuest, readLinuxJITSHA, configureLinuxCacheHook
	vm := store.RunnerVM{
		ID:                resID,
		InstanceID:        "vm-w34-linux",
		Repository:        "bsikar/ra8-ci",
		WorkflowRef:       "refs/heads/main",
		UnclaimedDeadline: time.Now().UTC().Add(5 * time.Minute),
	}
	if err := b.provisionLinuxGuest(context.Background(), vm.InstanceID, "ra8ci", "ra8ci@127.0.0.1", 2222, idFile, khFile); err != nil {
		t.Fatalf("provisionLinuxGuest: %v", err)
	}
	gotJitSHA := readLinuxJITSHA(context.Background(), "ra8ci@127.0.0.1", 2222, idFile, khFile, "active")
	if gotJitSHA != jitSHA {
		t.Fatalf("readLinuxJITSHA = %q, want %q", gotJitSHA, jitSHA)
	}
	if emptySHA := readLinuxJITSHA(context.Background(), "ra8ci@127.0.0.1", 2222, idFile, khFile, "inactive"); emptySHA != "" {
		t.Fatalf("expected empty sha for inactive service, got %q", emptySHA)
	}
	envSnippet := b.configureLinuxCacheHook(context.Background(), vm, "ra8ci", "ra8ci@127.0.0.1", 2222, idFile, khFile)
	if envSnippet == "" {
		t.Fatal("expected non-empty Linux cache hook env snippet")
	}

	// Prepare nil guard
	if _, err := (*sshGuestBootstrapper)(nil).Prepare(context.Background(), vm); err == nil {
		t.Fatal("expected nil bootstrapper error")
	}
}

func TestW34WindowsGuestBootstrapAndCacheTunnelFakeSSH(t *testing.T) {
	dir := t.TempDir()
	archivePath := filepath.Join(dir, "runner.zip")
	agentPath := filepath.Join(dir, "ra8-ci.exe")
	archiveBytes := []byte("fake-win-runner-zip")
	agentBytes := []byte("fake-win-ra8-ci-exe")
	_ = os.WriteFile(archivePath, archiveBytes, 0o600)
	_ = os.WriteFile(agentPath, agentBytes, 0o600)
	aSum := sha256.Sum256(archiveBytes)
	bSum := sha256.Sum256(agentBytes)
	archiveSHA := hex.EncodeToString(aSum[:])
	agentSHA := hex.EncodeToString(bSum[:])

	manifest := []byte(`{"schema_version":1,"tasks":[]}`)
	mSum := sha256.Sum256(manifest)
	manifestSHA := hex.EncodeToString(mSum[:])
	runnerSHA := strings.Repeat("a", 64)
	unitSHA := strings.Repeat("b", 64)
	jitSHA := strings.Repeat("c", 64)

	keyDir := filepath.Join(dir, "keys")
	keys, err := provision.NewSSHAccessStore(keyDir)
	if err != nil {
		t.Fatalf("NewSSHAccessStore: %v", err)
	}
	resID := "01955555-5555-7555-8555-555555555572"
	_, _ = keys.Ensure(resID)

	// Fake ssh answers PowerShell -EncodedCommand calls based on a counter file so
	// readiness, clock sync, provision, digests, catalog verify, and JIT SHA all pass.
	stateFile := filepath.Join(dir, "win_mode.txt")
	sshScript := fmt.Sprintf(`#!/bin/sh
mode=$(cat %q 2>/dev/null || echo ready)
case "$mode" in
  digests)
    printf '%s\r\n%s\r\n%s\r\n'
    ;;
  catalog)
    printf 'has_path=True;sha=%s;has_digest=True\r\n'
    ;;
  jitsha)
    printf '%s\r\n'
    ;;
  tunnel)
    sleep 0.2
    ;;
  *)
    printf 'ok\r\n'
    ;;
esac
exit 0
`, stateFile, runnerSHA, agentSHA, unitSHA, manifestSHA, jitSHA)
	w34InstallFakeSSHBinaries(t, sshScript, "#!/bin/sh\nexit 0\n")

	authKeyFile := filepath.Join(dir, "cache.key")
	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	_ = os.WriteFile(authKeyFile, []byte(base64.StdEncoding.EncodeToString(rawKey)), 0o600)
	cacheCfg := &controllerCacheCfg{
		ServerURL:   "https://cache.example.test:8443",
		AuthKeyFile: authKeyFile,
		SyncOnExit:  true,
	}
	if err := validateControllerCacheCfg(cacheCfg); err != nil {
		t.Fatalf("validateControllerCacheCfg: %v", err)
	}

	b := &sshGuestBootstrapper{
		cfg: controllerConfig{
			Actor:            "w34-actor",
			Provider:         "proxmox",
			RuntimeDirectory: filepath.Join(dir, "runtime"),
			RunnerPackage: controllerRunnerPackageCfg{
				ListenerVersion: "2.338.2",
				ArchivePath:     archivePath,
				ArchiveSHA256:   archiveSHA,
				AgentBinaryPath: agentPath,
				AgentBinarySHA:  agentSHA,
			},
			Cache: cacheCfg,
		},
		keys:            keys,
		catalogManifest: manifest,
		catalogDigest:   manifestSHA,
	}
	khDir, khFile, idFile, err := b.prepareSSHKeyFiles(resID)
	if err != nil {
		t.Fatalf("prepareSSHKeyFiles: %v", err)
	}
	defer func() { _ = os.RemoveAll(khDir) }()

	vm := store.RunnerVM{
		ID:         resID,
		InstanceID: "vm-w34-win",
		Repository: "bsikar/ra8-ci",
	}

	if err := waitWindowsSSHReady(context.Background(), "Administrator@127.0.0.1", 2222, idFile, khFile); err != nil {
		t.Fatalf("waitWindowsSSHReady: %v", err)
	}
	if err := syncWindowsGuestClock(context.Background(), "Administrator@127.0.0.1", 2222, idFile, khFile, time.Now().UTC()); err != nil {
		t.Fatalf("syncWindowsGuestClock: %v", err)
	}
	if err := b.provisionWindowsGuest(context.Background(), vm.InstanceID, "Administrator", "Administrator@127.0.0.1", 2222, idFile, khFile); err != nil {
		t.Fatalf("provisionWindowsGuest: %v", err)
	}
	b.configureWindowsCacheHook(context.Background(), vm, "Administrator", "Administrator@127.0.0.1", 2222, idFile, khFile)

	_ = os.WriteFile(stateFile, []byte("digests"), 0o600)
	d1, d2, d3, err := readWindowsBootstrapDigests(context.Background(), "Administrator@127.0.0.1", 2222, idFile, khFile)
	if err != nil || d1 != runnerSHA || d2 != agentSHA || d3 != unitSHA {
		t.Fatalf("readWindowsBootstrapDigests = (%q,%q,%q,%v)", d1, d2, d3, err)
	}

	_ = os.WriteFile(stateFile, []byte("catalog"), 0o600)
	if err := verifyWindowsCatalog(context.Background(), "Administrator@127.0.0.1", 2222, idFile, khFile, manifestSHA, manifest); err != nil {
		t.Fatalf("verifyWindowsCatalog: %v", err)
	}

	_ = os.WriteFile(stateFile, []byte("jitsha"), 0o600)
	gotJit, err := readWindowsJITSHA(context.Background(), "Administrator@127.0.0.1", 2222, idFile, khFile)
	if err != nil || gotJit != jitSHA {
		t.Fatalf("readWindowsJITSHA = (%q, %v)", gotJit, err)
	}

	// validateControllerCacheCfg error branches
	for _, bad := range []*controllerCacheCfg{
		{ServerURL: "ftp://bad"},
		{ServerURL: "https://cache.example.test", PrefetchTimeoutSeconds: 999},
		{ServerURL: "https://cache.example.test", SyncTimeoutSeconds: 999},
		{ServerURL: "https://cache.example.test", ServerCABundleFile: "relative.crt"},
		{ServerURL: "https://cache.example.test", ServerCABundleFile: filepath.Join(dir, "missing.crt")},
		{ServerURL: "https://cache.example.test"},
		{ServerURL: "https://cache.example.test", AuthKeyFile: "rel.key"},
		{ServerURL: "https://cache.example.test", TokenFile: "rel.tok"},
	} {
		if err := validateControllerCacheCfg(bad); err == nil {
			t.Fatalf("validateControllerCacheCfg(%+v) expected error", bad)
		}
	}

	// Cache tunnel probe command & error branches
	if cmd := buildCacheTunnelProbeCmd("127.0.0.1", "8443", false); !strings.Contains(cmd, "127.0.0.1:8443") {
		t.Fatalf("unexpected linux probe cmd: %q", cmd)
	}
	if cmd := buildCacheTunnelProbeCmd("127.0.0.1", "8443", true); !strings.Contains(cmd, "8443") {
		t.Fatalf("unexpected windows probe cmd: %q", cmd)
	}
	if err := b.ensureCacheReverseTunnel(context.Background(), vm, "ra8ci@127.0.0.1", 2222, idFile, khFile, "://bad", false); err == nil {
		t.Fatal("expected invalid cache URL error")
	}
	if err := setupCacheTunnelDir(context.Background(), "", nil, vm, "ra8ci@127.0.0.1", 2222, khFile, "127.0.0.1", "8443", "ssh", false, nil); err == nil {
		t.Fatal("expected missing runtime dir error")
	}

	// setupCacheTunnelDir happy path with a sleeper fake ssh process and instant runGuest probe
	sleeper := filepath.Join(dir, "sleep-ssh")
	_ = os.WriteFile(sleeper, []byte("#!/bin/sh\nsleep 10\n"), 0o755)
	if err := setupCacheTunnelDir(context.Background(), b.cfg.RuntimeDirectory, keys, vm, "ra8ci@127.0.0.1", 2222, khFile, "127.0.0.1", "8443", sleeper, false, func(context.Context, string) (string, error) {
		return "ok", nil
	}); err != nil {
		t.Fatalf("setupCacheTunnelDir happy path: %v", err)
	}
	stopHILTunnelDir(filepath.Join(b.cfg.RuntimeDirectory, "cache-tunnels", vm.ID))
}

type w34FakeScalesetController struct {
	netPresent bool
	err        error
}

func (f *w34FakeScalesetController) Get(_ context.Context, id scaleset.Identity) (scaleset.VM, error) {
	return scaleset.VM{Identity: id, Status: "running"}, f.err
}
func (f *w34FakeScalesetController) ClearInheritedProtection(context.Context, scaleset.Identity) error {
	return f.err
}
func (f *w34FakeScalesetController) GetTemplate(context.Context, string) (scaleset.Template, error) {
	return scaleset.Template{ID: "t-1"}, f.err
}
func (f *w34FakeScalesetController) NetworkPresent(context.Context, string) (bool, error) {
	return f.netPresent, f.err
}
func (f *w34FakeScalesetController) Clone(context.Context, scaleset.Action, scaleset.CloneSpec) (scaleset.Result, error) {
	return scaleset.Result{ProviderTaskID: "clone-1"}, f.err
}
func (f *w34FakeScalesetController) Start(context.Context, scaleset.Action, scaleset.Identity) (scaleset.Result, error) {
	return scaleset.Result{ProviderTaskID: "start-1"}, f.err
}
func (f *w34FakeScalesetController) Stop(context.Context, scaleset.Action, scaleset.Identity, scaleset.IdleProof) (scaleset.Result, error) {
	return scaleset.Result{ProviderTaskID: "stop-1"}, f.err
}
func (f *w34FakeScalesetController) Destroy(context.Context, scaleset.Action, scaleset.Identity, scaleset.DestroyProof) (scaleset.Result, error) {
	return scaleset.Result{ProviderTaskID: "destroy-1"}, f.err
}
func (f *w34FakeScalesetController) Reconcile(context.Context, string, scaleset.Identity, string, string) (scaleset.Result, error) {
	return scaleset.Result{ProviderTaskID: "reconcile-1"}, f.err
}
func (f *w34FakeScalesetController) OccupiedInstances(context.Context) ([]string, error) {
	return nil, f.err
}

func TestW34ControllerStackRuntimeAndServeGuards(t *testing.T) {
	dir := t.TempDir()
	keys, err := provision.NewSSHAccessStore(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatalf("NewSSHAccessStore: %v", err)
	}

	fake := &w34FakeScalesetController{}
	downCalled := false
	obs := &labRunnerObserver{
		inner:       fake,
		networkName: "vmbr-w34",
		network: labsupply.NetworkLifecycle{
			Present: func(context.Context, string, string) (bool, error) { return true, nil },
			Up:      func(context.Context, string, string) error { return nil },
			Down:    func(context.Context, string, string) error { downCalled = true; return nil },
		},
		active: map[string]string{},
	}
	id := scaleset.Identity{
		ReservationID: "01955555-5555-7555-8555-555555555579",
		InstanceID:    "i-1",
		RunID:         "run-1",
	}

	// Observer delegation + NetworkPresent fallback
	obs.setActive("i-1", "run-1")
	if _, err := obs.Get(context.Background(), id); err != nil {
		t.Fatalf("obs.Get: %v", err)
	}
	if err := obs.ClearInheritedProtection(context.Background(), id); err != nil {
		t.Fatalf("obs.ClearInheritedProtection: %v", err)
	}
	if _, err := obs.GetTemplate(context.Background(), "t-1"); err != nil {
		t.Fatalf("obs.GetTemplate: %v", err)
	}
	if present, err := obs.NetworkPresent(context.Background(), "vmbr-w34"); err != nil || !present {
		t.Fatalf("obs.NetworkPresent = (%v, %v), want (true, nil)", present, err)
	}

	// labNetworkProvisioner direct path: Get, Clone, Start, Stop, Destroy, Reconcile
	prov := &labNetworkProvisioner{
		direct:          fake,
		observer:        obs,
		keys:            keys,
		instanceAllowed: func(inst string) bool { return inst == "i-1" },
		setSSHPublicKey: func(_, _ string) error { return nil },
	}
	if _, err := prov.Get(context.Background(), id); err != nil {
		t.Fatalf("prov.Get: %v", err)
	}
	if _, err := prov.Clone(context.Background(), scaleset.Action{}, scaleset.CloneSpec{Target: id}); err != nil {
		t.Fatalf("prov.Clone: %v", err)
	}
	if _, err := prov.Start(context.Background(), scaleset.Action{}, id); err != nil {
		t.Fatalf("prov.Start: %v", err)
	}
	if _, err := prov.Stop(context.Background(), scaleset.Action{}, id, scaleset.IdleProof{}); err != nil {
		t.Fatalf("prov.Stop: %v", err)
	}
	if _, err := prov.Destroy(context.Background(), scaleset.Action{}, id, scaleset.DestroyProof{}); err != nil {
		t.Fatalf("prov.Destroy: %v", err)
	}
	if !downCalled {
		t.Fatal("expected network.Down on Destroy")
	}
	if _, err := prov.Reconcile(context.Background(), "op-1", id, "destroy", "task-1"); err != nil {
		t.Fatalf("prov.Reconcile: %v", err)
	}
	// Disallowed instance rejected
	badID := scaleset.Identity{InstanceID: "i-forbidden", RunID: "run-2"}
	if _, err := prov.Get(context.Background(), badID); !errors.Is(err, scaleset.ErrInvalid) {
		t.Fatalf("expected ErrInvalid for disallowed instance, got %v", err)
	}

	// resolveOpenBaoAddress & ensurePrivateDirectory
	if err := ensurePrivateDirectory(filepath.Join(dir, "priv")); err != nil {
		t.Fatalf("ensurePrivateDirectory: %v", err)
	}
	if addr, err := resolveOpenBaoAddress(controllerConfig{OpenBaoAddress: "https://bao.example.test"}); err != nil || addr != "https://bao.example.test" {
		t.Fatalf("resolveOpenBaoAddress explicit = (%q, %v)", addr, err)
	}
	envFile := filepath.Join(dir, "bao.env")
	_ = os.WriteFile(envFile, []byte("BAO_ADDR=https://bao-file.example.test\n"), 0o600)
	t.Setenv("RA8_TERRAFORM_CREDENTIALS", envFile)
	if addr, err := resolveOpenBaoAddress(controllerConfig{}); err != nil || addr != "https://bao-file.example.test" {
		t.Fatalf("resolveOpenBaoAddress from env file = (%q, %v)", addr, err)
	}

	// Runtime helper checks
	if got := nonCloudMaxConcurrentVMs("azure", 4); got != 0 {
		t.Fatalf("nonCloudMaxConcurrentVMs(azure) = %d, want 0", got)
	}
	if got := nonCloudMaxConcurrentVMs("proxmox", 4); got != 4 {
		t.Fatalf("nonCloudMaxConcurrentVMs(proxmox) = %d, want 4", got)
	}
	sc, deps, err := applyControllerLimits(github.SessionConfig{MaxRunners: 1}, listenRuntimeDeps{}, controllerConfig{MaxRunners: 1, MaxConcurrentVMs: 3}, func(string) string { return "" })
	if err != nil || sc.MaxRunners != 1 || deps.maxConcurrentVMs != 3 {
		t.Fatalf("applyControllerLimits = (%+v, %+v, %v)", sc, deps, err)
	}
	if _, _, err := applyControllerLimits(github.SessionConfig{}, listenRuntimeDeps{}, controllerConfig{MaxRunners: 4}, func(string) string { return "" }); err == nil {
		t.Fatal("expected multi-runner refusal in applyControllerLimits")
	}

	// githubListenController guards
	var out bytes.Buffer
	if err := githubListenController(nil, &out); err == nil {
		t.Fatal("expected nil ctx error")
	}
	if err := githubListenController(context.Background(), nil); err == nil {
		t.Fatal("expected nil out error")
	}
	t.Setenv("RA8_CI_GITHUB_OWNER", "")
	t.Setenv("RA8_CI_GITHUB_SCALE_SET_ID", "")
	t.Setenv("RA8_CI_GITHUB_APP_CLIENT_ID", "")
	t.Setenv("RA8_CI_GITHUB_INSTALLATION_ID", "")
	t.Setenv("RA8_CI_GITHUB_PRIVATE_KEY_FILE", "")
	t.Setenv("RA8_CI_GITHUB_CONFIG_URL", "")
	t.Setenv(github.EnvMaxRunners, "")
	if err := githubListenController(context.Background(), &out); err == nil {
		t.Fatal("expected disabled listen error")
	}

	// serve_cli guards & loadTerraformStateKeyFile / loadHILArtifactServerConfig error paths
	t.Setenv("RA8_CI_DATABASE_URL", "")
	if err := serve(context.Background()); err == nil {
		t.Fatal("expected serve missing env error")
	}
	if _, err := loadTerraformStateKeyFile(filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("expected missing tf key error")
	}
	badTFKey := filepath.Join(dir, "bad-tf.key")
	_ = os.WriteFile(badTFKey, []byte("not-base64!!!"), 0o600)
	if _, err := loadTerraformStateKeyFile(badTFKey); err == nil {
		t.Fatal("expected invalid base64 tf key error")
	}
	t.Setenv("RA8_CI_HIL_ARTIFACT_DIR", "")
	t.Setenv("RA8_CI_HIL_UPLOAD_LISTEN_ADDR", "127.0.0.1:0")
	t.Setenv("RA8_CI_HIL_UPLOAD_KEY_FILE", "")
	if _, _, _, _, err := loadHILArtifactServerConfig(); err == nil {
		t.Fatal("expected HIL upload listener missing dir/key error")
	}
}

func TestW34ConcurrentBootstrapScriptAndCacheSpecRace(t *testing.T) {
	key := make([]byte, cache.MinKeyBytes)
	_, _ = rand.Read(key)
	cfg := &controllerCacheCfg{
		ServerURL:   "https://cache.example.test:8443",
		authKey:     key,
		ReadOnlyPRs: true,
		SyncOnExit:  true,
	}
	vm := store.RunnerVM{
		ID:          "01955555-5555-7555-8555-555555555580",
		Repository:  "bsikar/ra8-ci",
		WorkflowRef: "refs/pull/42/merge",
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				spec, ok, err := buildCacheSpecForVM(cfg, "proxmox", vm, time.Now().UTC())
				if err != nil || !ok || spec.token == "" {
					t.Errorf("buildCacheSpecForVM = (%+v, %v, %v)", spec, ok, err)
				}
				_ = guestSetupScript("2.338.2", "ra8ci", "")
				_ = buildCacheTunnelProbeCmd("127.0.0.1", "8443", i%2 == 0)
				_ = posixSingleQuote("a'b")
				_ = psSingleQuote("a'b")
			}
		}()
	}
	wg.Wait()
}

func FuzzW34ParseSHA256LinesAndQuote(f *testing.F) {
	a := strings.Repeat("a", 64)
	f.Add(a + "\n" + a + "\n" + a + "\n")
	f.Add("short")
	f.Add("single'quote'text")
	f.Fuzz(func(t *testing.T, raw string) {
		_, _, _, _ = parseSHA256Lines(raw)
		_ = posixSingleQuote(raw)
		_ = psSingleQuote(raw)
	})
}
