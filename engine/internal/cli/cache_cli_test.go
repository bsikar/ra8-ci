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
