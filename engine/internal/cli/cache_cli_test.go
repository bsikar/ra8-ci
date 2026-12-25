// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/cache"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func TestCachePrefetchCLIFailOpenWhenOfflineOrCorrupt(t *testing.T) {
	ctx := context.Background()
	tokPath := filepath.Join(t.TempDir(), "cache.token")
	_ = os.WriteFile(tokPath, []byte("dummy-token\n"), 0o600)
	cacheDir := filepath.Join(t.TempDir(), "zig-cache")
	_ = os.MkdirAll(cacheDir, 0o755)
	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(ws, "build.zig"), []byte("// zig\n"), 0o644)

	// Offline server: fail-open returns nil, --strict returns error.
	offline := httptest.NewServer(http.NotFoundHandler())
	offURL := offline.URL
	offline.Close()

	if err := cacheCommand(ctx, []string{
		"prefetch", "--url", offURL, "--token-file", tokPath, "--repo", "bsikar/ra8-firmware",
		"--cache-dir", cacheDir, "--workspace", ws, "--timeout", "2s",
	}); err != nil {
		t.Fatalf("expected fail-open prefetch to succeed on offline cache, got %v", err)
	}
	if err := cacheCommand(ctx, []string{
		"prefetch", "--url", offURL, "--token-file", tokPath, "--repo", "bsikar/ra8-firmware",
		"--cache-dir", cacheDir, "--workspace", ws, "--timeout", "2s", "--strict",
	}); err == nil {
		t.Fatal("expected --strict prefetch to fail on offline cache")
	}

	// Corrupt object server: fail-open returns nil, --strict returns error.
	rogue := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/manifests/") {
			_ = json.NewEncoder(w).Encode(cache.Manifest{
				SchemaVersion: 1,
				Key:           "k1",
				Repository:    "bsikar/ra8-firmware",
				BlobSHA256:    strings.Repeat("b", 64),
			})
			return
		}
		_, _ = w.Write([]byte("tampered-data"))
	}))
	defer rogue.Close()

	if err := cacheCommand(ctx, []string{
		"prefetch", "--url", rogue.URL, "--token-file", tokPath, "--repo", "bsikar/ra8-firmware",
		"--cache-dir", cacheDir, "--workspace", ws, "--key", "k1", "--timeout", "2s",
	}); err != nil {
		t.Fatalf("expected fail-open prefetch to succeed on corrupt object, got %v", err)
	}
	if err := cacheCommand(ctx, []string{
		"prefetch", "--url", rogue.URL, "--token-file", tokPath, "--repo", "bsikar/ra8-firmware",
		"--cache-dir", cacheDir, "--workspace", ws, "--key", "k1", "--timeout", "2s", "--strict",
	}); err == nil {
		t.Fatal("expected --strict prefetch to fail on corrupt object")
	}
}

func TestBuildCacheSpecForVMScopesAndTunnelDetection(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "cache.key")
	_ = os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600)

	cfg := &controllerCacheCfg{
		ServerURL:   "http://127.0.0.1:8082",
		AuthKeyFile: keyPath,
		SyncOnExit:  true,
		ReadOnlyPRs: true,
	}
	if err := validateControllerCacheCfg(cfg); err != nil {
		t.Fatalf("validateControllerCacheCfg: %v", err)
	}
	now := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)

	prVM := store.RunnerVM{
		ID:          "vm-pr-1",
		Repository:  "bsikar/ra8-firmware",
		WorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/42/merge",
	}
	specPR, ok, err := buildCacheSpecForVM(cfg, "azure", prVM, now)
	if err != nil || !ok {
		t.Fatalf("buildCacheSpecForVM(PR): ok=%v err=%v", ok, err)
	}
	if !specPR.reverseTunnel || specPR.syncOnExit {
		t.Fatalf("expected reverseTunnel=true and syncOnExit=false for read-only PR, got %+v", specPR)
	}
	claimsPR, err := cache.VerifyToken(key, specPR.token, now)
	if err != nil || claimsPR.Scope != cache.ScopeRead || claimsPR.Repository != "bsikar/ra8-firmware" {
		t.Fatalf("unexpected PR token claims: %+v err=%v", claimsPR, err)
	}

	devVM := store.RunnerVM{
		ID:          "vm-dev-1",
		Repository:  "bsikar/ra8-emulator",
		WorkflowRef: "bsikar/ra8-emulator/.github/workflows/ci.yml@refs/heads/dev",
	}
	specDev, ok, err := buildCacheSpecForVM(cfg, "proxmox", devVM, now)
	if err != nil || !ok {
		t.Fatalf("buildCacheSpecForVM(dev): ok=%v err=%v", ok, err)
	}
	if specDev.reverseTunnel || !specDev.syncOnExit {
		t.Fatalf("expected reverseTunnel=false and syncOnExit=true for proxmox dev, got %+v", specDev)
	}
	claimsDev, err := cache.VerifyToken(key, specDev.token, now)
	if err != nil || claimsDev.Scope != cache.ScopeReadWrite || claimsDev.Repository != "bsikar/ra8-emulator" {
		t.Fatalf("unexpected dev token claims: %+v err=%v", claimsDev, err)
	}
}

func TestCacheLayersCLISeedPkgArtifactAndTier1NoTunnel(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	st, err := cache.NewStore(ctx, cache.Config{Backend: "local", RootDir: t.TempDir(), MaxTotalBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	h, err := cache.NewHandler(cache.ServerConfig{Store: st, AuthKey: key, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()

	rwTok, err := cache.SignToken(key, cache.TokenClaims{
		Version: 1, Repository: "bsikar/ra8-firmware", Scope: cache.ScopeReadWrite, ExpiresAt: now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	roTok, err := cache.SignToken(key, cache.TokenClaims{
		Version: 1, Repository: "bsikar/ra8-firmware", Scope: cache.ScopeRead, ExpiresAt: now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	rwTokFile := filepath.Join(t.TempDir(), "rw.token")
	roTokFile := filepath.Join(t.TempDir(), "ro.token")
	_ = os.WriteFile(rwTokFile, []byte(rwTok+"\n"), 0o600)
	_ = os.WriteFile(roTokFile, []byte(roTok+"\n"), 0o600)

	// Layer 0 CLI seed.
	seedDir := filepath.Join(t.TempDir(), "seed")
	dstCache := filepath.Join(t.TempDir(), "zig-cache")
	_ = os.MkdirAll(filepath.Join(seedDir, "o", "crt"), 0o755)
	_ = os.WriteFile(filepath.Join(seedDir, "o", "crt", "std.o"), []byte("SEED-OBJ"), 0o644)
	if err := cacheCommand(ctx, []string{"seed", "--seed-dir", seedDir, "--cache-dir", dstCache}); err != nil {
		t.Fatalf("cache seed: %v", err)
	}
	gotSeed, err := os.ReadFile(filepath.Join(dstCache, "o", "crt", "std.o"))
	if err != nil || string(gotSeed) != "SEED-OBJ" {
		t.Fatalf("cache seed output mismatch: %q err=%v", gotSeed, err)
	}

	// Layer 1 CLI pkg-put / pkg-get.
	pkgFile := filepath.Join(t.TempDir(), "pkg.tar.zst")
	_ = os.WriteFile(pkgFile, []byte("zstd-pkg-payload"), 0o600)
	if err := cacheCommand(ctx, []string{
		"pkg-put", "--url", ts.URL, "--token-file", rwTokFile, "--pkg", "ra8_target_model-0.1.0-xyz", "--file", pkgFile,
	}); err != nil {
		t.Fatalf("cache pkg-put: %v", err)
	}
	pkgOut := filepath.Join(t.TempDir(), "pkg-out.tar.zst")
	if err := cacheCommand(ctx, []string{
		"pkg-get", "--url", ts.URL, "--token-file", roTokFile, "--pkg", "ra8_target_model-0.1.0-xyz", "--out", pkgOut,
	}); err != nil {
		t.Fatalf("cache pkg-get: %v", err)
	}

	// Layer 2 CLI artifact-put --compress / artifact-get --decompress.
	rawHarness := filepath.Join(t.TempDir(), "ra8_eil")
	_ = os.WriteFile(rawHarness, []byte("ELF-HARNESS-BINARY-DATA"), 0o755)
	if err := cacheCommand(ctx, []string{
		"artifact-put", "--url", ts.URL, "--token-file", rwTokFile,
		"--repo", "bsikar/ra8-firmware", "--name", "ra8_eil", "--key", "v1-abc.zst",
		"--file", rawHarness, "--compress",
	}); err != nil {
		t.Fatalf("cache artifact-put: %v", err)
	}
	// Read-only PR token cannot overwrite artifact.
	if err := cacheCommand(ctx, []string{
		"artifact-put", "--url", ts.URL, "--token-file", roTokFile,
		"--repo", "bsikar/ra8-firmware", "--name", "ra8_eil", "--key", "v1-abc.zst",
		"--file", rawHarness, "--compress",
	}); err == nil {
		t.Fatal("expected read-only PR artifact-put to fail")
	}
	restoredHarness := filepath.Join(t.TempDir(), "ra8_eil_restored")
	if err := cacheCommand(ctx, []string{
		"artifact-get", "--url", ts.URL, "--token-file", roTokFile,
		"--repo", "bsikar/ra8-firmware", "--name", "ra8_eil", "--key", "v1-abc.zst",
		"--out", restoredHarness, "--decompress", "--executable",
	}); err != nil {
		t.Fatalf("cache artifact-get: %v", err)
	}
	gotHarness, _ := os.ReadFile(restoredHarness)
	if string(gotHarness) != "ELF-HARNESS-BINARY-DATA" {
		t.Fatalf("restored harness mismatch: %q", gotHarness)
	}

	// Tier-1 Azure HTTPS endpoint: zero reverse tunnel, default seedDir wired.
	keyPath := filepath.Join(t.TempDir(), "cache.key")
	_ = os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600)
	tier1Cfg := &controllerCacheCfg{
		ServerURL:   "https://cache-tier1.example.invalid",
		AuthKeyFile: keyPath,
		SyncOnExit:  true,
		ReadOnlyPRs: true,
	}
	if err := validateControllerCacheCfg(tier1Cfg); err != nil {
		t.Fatalf("validateControllerCacheCfg(tier1): %v", err)
	}
	specTier1, ok, err := buildCacheSpecForVM(tier1Cfg, "azure", store.RunnerVM{
		ID:          "vm-az-dev",
		Repository:  "bsikar/ra8-firmware",
		WorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
	}, now)
	if err != nil || !ok {
		t.Fatalf("buildCacheSpecForVM(tier1): ok=%v err=%v", ok, err)
	}
	if specTier1.reverseTunnel || !specTier1.syncOnExit || specTier1.seedDir != cache.DefaultZigSeedDir {
		t.Fatalf("expected tier-1 direct HTTPS (no tunnel), syncOnExit=true, default seedDir, got %+v", specTier1)
	}
}
