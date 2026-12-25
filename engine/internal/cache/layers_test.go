// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLayer0SeedHardlinkAndPreservation(t *testing.T) {
	seedDir := filepath.Join(t.TempDir(), "zig-seed-cache")
	cacheDir := filepath.Join(t.TempDir(), "zig-global")

	if err := os.MkdirAll(filepath.Join(seedDir, "o", "std1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(seedDir, "h"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(seedDir, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, "o", "std1", "compiler_rt.o"), []byte("ARM-M85-CRT"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, "h", "std.txt"), []byte("std-manifest"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, "tmp", "scratch.tmp"), []byte("skip"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, "o", "std1", "busy.lock"), []byte("lock"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Pre-populate one file in cacheDir that must not be overwritten.
	if err := os.MkdirAll(filepath.Join(cacheDir, "o", "std1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "o", "std1", "compiler_rt.o"), []byte("EXISTING"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := SeedZigCache(seedDir, cacheDir)
	if err != nil {
		t.Fatalf("SeedZigCache: %v", err)
	}
	if res.MissingSeed || res.Skipped != 1 || (res.Hardlinked+res.Copied) != 1 {
		t.Fatalf("unexpected seed result: %+v", res)
	}
	existing, _ := os.ReadFile(filepath.Join(cacheDir, "o", "std1", "compiler_rt.o"))
	if string(existing) != "EXISTING" {
		t.Fatalf("existing file overwritten: %q", existing)
	}
	seedInfo, err := os.Stat(filepath.Join(seedDir, "h", "std.txt"))
	if err != nil {
		t.Fatal(err)
	}
	dstInfo, err := os.Stat(filepath.Join(cacheDir, "h", "std.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Hardlinked == 1 && !os.SameFile(seedInfo, dstInfo) {
		t.Fatal("expected Layer-0 seeded file to share inode via hardlink")
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "tmp", "scratch.tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expected tmp/ to be excluded from Layer-0 seed")
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "o", "std1", "busy.lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expected *.lock to be excluded from Layer-0 seed")
	}

	// Missing seed directory is fail-open.
	missRes, err := SeedZigCache(filepath.Join(t.TempDir(), "missing"), cacheDir)
	if err != nil || !missRes.MissingSeed {
		t.Fatalf("expected MissingSeed=true nil err, got (%+v, %v)", missRes, err)
	}
}

func TestLayer1SharedZigPkgCrossRepoReadAndImmutability(t *testing.T) {
	ctx := context.Background()
	key := testAuthKey(t)
	now := time.Now().UTC()
	root := t.TempDir()

	st, err := NewStore(ctx, Config{Backend: "local", RootDir: root, MaxTotalBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(ServerConfig{Store: st, AuthKey: key, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()

	fwRWTok, _ := SignToken(key, TokenClaims{Version: 1, Repository: "bsikar/ra8-firmware", Scope: ScopeReadWrite, ExpiresAt: now.Add(time.Hour).Unix()})
	emuROTok, _ := SignToken(key, TokenClaims{Version: 1, Repository: "bsikar/ra8-emulator", Scope: ScopeRead, ExpiresAt: now.Add(time.Hour).Unix()})
	emuRWTok, _ := SignToken(key, TokenClaims{Version: 1, Repository: "bsikar/ra8-emulator", Scope: ScopeReadWrite, ExpiresAt: now.Add(time.Hour).Unix()})
	expTok, _ := SignToken(key, TokenClaims{Version: 1, Repository: "bsikar/ra8-firmware", Scope: ScopeReadWrite, ExpiresAt: now.Add(-time.Minute).Unix()})
	metricsTok, _ := SignToken(key, TokenClaims{Version: 1, Repository: "*", Scope: scopeMetrics, ExpiresAt: now.Add(time.Hour).Unix()})

	fwRW, _ := NewClient(ClientConfig{BaseURL: ts.URL, Token: fwRWTok})
	emuRO, _ := NewClient(ClientConfig{BaseURL: ts.URL, Token: emuROTok})
	emuRW, _ := NewClient(ClientConfig{BaseURL: ts.URL, Token: emuRWTok})
	expClient, _ := NewClient(ClientConfig{BaseURL: ts.URL, Token: expTok})
	metricsClient, _ := NewClient(ClientConfig{BaseURL: ts.URL, Token: metricsTok})

	// Pack a real zstd package tarball.
	pkgSrc := filepath.Join(t.TempDir(), "fw_rpc")
	_ = os.MkdirAll(pkgSrc, 0o755)
	_ = os.WriteFile(filepath.Join(pkgSrc, "rpc.zig"), []byte("pub const version = 1;\n"), 0o644)
	pkgArc := filepath.Join(t.TempDir(), "fw_rpc.tar.zst")
	pkgSHA, _, _, err := packDirectoryZstd(pkgSrc, pkgArc)
	if err != nil {
		t.Fatalf("packDirectoryZstd: %v", err)
	}
	pkgHash := "fw_rpc-0.1.0-1234567890abcdef"

	// Read-only PR token cannot publish Layer-1 packages.
	if _, err := emuRO.PutSharedPkgFile(ctx, pkgHash, pkgSHA, pkgArc); !errors.Is(err, errForbidden) {
		t.Fatalf("expected errForbidden for read-only PR Layer-1 PUT, got %v", err)
	}
	// Expired token gets 401.
	if _, err := expClient.PutSharedPkgFile(ctx, pkgHash, pkgSHA, pkgArc); !errors.Is(err, errInvalidToken) {
		t.Fatalf("expected errInvalidToken for expired Layer-1 PUT, got %v", err)
	}
	// Metrics token cannot read Layer-1 packages.
	if _, _, err := metricsClient.HeadSharedPkg(ctx, pkgHash); !errors.Is(err, errForbidden) {
		t.Fatalf("expected errForbidden for metrics token Layer-1 HEAD, got %v", err)
	}

	// Firmware readwrite publishes package.
	putRes, err := fwRW.PutSharedPkgFile(ctx, pkgHash, pkgSHA, pkgArc)
	if err != nil || putRes.AlreadyExists || putRes.SHA256 != pkgSHA {
		t.Fatalf("PutSharedPkgFile: res=%+v err=%v", putRes, err)
	}
	// Idempotent re-upload of identical bytes returns AlreadyExists.
	putRes2, err := fwRW.PutSharedPkgFile(ctx, pkgHash, pkgSHA, pkgArc)
	if err != nil || !putRes2.AlreadyExists {
		t.Fatalf("expected AlreadyExists on identical re-upload, got res=%+v err=%v", putRes2, err)
	}

	// Immutability: different bytes for same package hash must return 409 Conflict.
	poisonArc := filepath.Join(t.TempDir(), "poison.tar.zst")
	_ = os.WriteFile(poisonArc, []byte("poisoned-pkg-bytes"), 0o600)
	if _, err := emuRW.PutSharedPkgFile(ctx, pkgHash, sha256Of([]byte("poisoned-pkg-bytes")), poisonArc); !errors.Is(err, errImmutableConflict) {
		t.Fatalf("expected errImmutableConflict on package overwrite, got %v", err)
	}

	// Cross-repo read-only token (bsikar/ra8-emulator PR) CAN read Layer-1 package.
	found, headSHA, err := emuRO.HeadSharedPkg(ctx, pkgHash)
	if err != nil || !found || headSHA != pkgSHA {
		t.Fatalf("HeadSharedPkg(cross-repo): found=%v sha=%s err=%v", found, headSHA, err)
	}
	dlPath := filepath.Join(t.TempDir(), "dl.tar.zst")
	if _, gotSHA, err := emuRO.GetSharedPkgToFile(ctx, pkgHash, pkgSHA, dlPath); err != nil || gotSHA != pkgSHA {
		t.Fatalf("GetSharedPkgToFile(cross-repo): sha=%s err=%v", gotSHA, err)
	}
	outDir := filepath.Join(t.TempDir(), "unpacked")
	if n, err := unpackArchiveVerified(dlPath, pkgSHA, outDir); err != nil || n != 1 {
		t.Fatalf("unpackArchiveVerified(Layer 1): n=%d err=%v", n, err)
	}

	// Store reload preserves Layer-1 shared package in LRU index.
	stReload, err := NewStore(ctx, Config{Backend: "local", RootDir: root, MaxTotalBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if snap := stReload.Metrics(); snap.ObjectCount != 1 {
		t.Fatalf("expected 1 indexed Layer-1 package after reload, got %+v", snap)
	}

	// Corrupt stored package on disk -> server quarantines & returns 404.
	diskPath := filepath.Join(root, filepath.FromSlash(sharedPkgBackendKey(pkgHash)))
	_ = os.WriteFile(diskPath, []byte("TAMPERED"), 0o640)
	if _, _, err := emuRO.GetSharedPkgToFile(ctx, pkgHash, pkgSHA, filepath.Join(t.TempDir(), "x")); !errors.Is(err, errNotFound) {
		t.Fatalf("expected errNotFound after server quarantines corrupt Layer-1 pkg, got %v", err)
	}
	if snap := st.Metrics(); snap.CorruptObjects != 1 {
		t.Fatalf("expected CorruptObjects=1, got %+v", snap)
	}
}

func TestLayer2ArtifactsRepoIsolationAndReadOnlyPRs(t *testing.T) {
	ctx := context.Background()
	key := testAuthKey(t)
	now := time.Now().UTC()
	root := t.TempDir()

	st, err := NewStore(ctx, Config{Backend: "local", RootDir: root, MaxTotalBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(ServerConfig{Store: st, AuthKey: key, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()

	fwRWTok, _ := SignToken(key, TokenClaims{Version: 1, Repository: "bsikar/ra8-firmware", Scope: ScopeReadWrite, ExpiresAt: now.Add(time.Hour).Unix()})
	fwROTok, _ := SignToken(key, TokenClaims{Version: 1, Repository: "bsikar/ra8-firmware", Scope: ScopeRead, ExpiresAt: now.Add(time.Hour).Unix()})
	emuRWTok, _ := SignToken(key, TokenClaims{Version: 1, Repository: "bsikar/ra8-emulator", Scope: ScopeReadWrite, ExpiresAt: now.Add(time.Hour).Unix()})

	fwRW, _ := NewClient(ClientConfig{BaseURL: ts.URL, Token: fwRWTok})
	fwRO, _ := NewClient(ClientConfig{BaseURL: ts.URL, Token: fwROTok})
	emuRW, _ := NewClient(ClientConfig{BaseURL: ts.URL, Token: emuRWTok})

	rawBin := filepath.Join(t.TempDir(), "ra8_eil")
	rawPayload := bytes.Repeat([]byte("RA8-EIL-HARNESS-BINARY-"), 2048)
	_ = os.WriteFile(rawBin, rawPayload, 0o755)
	zstBin := filepath.Join(t.TempDir(), "ra8_eil.zst")
	compSHA, compSize, rawSHA, rawSize, err := CompressFileZstd(rawBin, zstBin)
	if err != nil {
		t.Fatalf("CompressFileZstd: %v", err)
	}
	if compSize >= rawSize {
		t.Fatalf("expected zstd compression savings: comp=%d raw=%d", compSize, rawSize)
	}

	artKey := "v0170-releasefast-abcdef012345.zst"
	// PR read-only token denied PUT.
	if _, err := fwRO.PutArtifactFile(ctx, "bsikar", "ra8-firmware", "ra8_eil", artKey, compSHA, zstBin); !errors.Is(err, errForbidden) {
		t.Fatalf("expected errForbidden for PR read-only artifact PUT, got %v", err)
	}
	// Cross-repo token denied PUT.
	if _, err := emuRW.PutArtifactFile(ctx, "bsikar", "ra8-firmware", "ra8_eil", artKey, compSHA, zstBin); !errors.Is(err, errForbidden) {
		t.Fatalf("expected errForbidden for cross-repo artifact PUT, got %v", err)
	}

	// Authorized PUT succeeds.
	putRes, err := fwRW.PutArtifactFile(ctx, "bsikar", "ra8-firmware", "ra8_eil", artKey, compSHA, zstBin)
	if err != nil || putRes.SHA256 != compSHA || putRes.AlreadyExists {
		t.Fatalf("PutArtifactFile: res=%+v err=%v", putRes, err)
	}

	// Cross-repo GET denied.
	if _, _, err := emuRW.GetArtifactToFile(ctx, "bsikar", "ra8-firmware", "ra8_eil", artKey, compSHA, filepath.Join(t.TempDir(), "x")); !errors.Is(err, errForbidden) {
		t.Fatalf("expected errForbidden for cross-repo artifact GET, got %v", err)
	}

	// Same-repo read-only PR token can HEAD, GET, and decompress artifact.
	found, headSHA, err := fwRO.HeadArtifact(ctx, "bsikar", "ra8-firmware", "ra8_eil", artKey)
	if err != nil || !found || headSHA != compSHA {
		t.Fatalf("HeadArtifact: found=%v sha=%s err=%v", found, headSHA, err)
	}
	dlZst := filepath.Join(t.TempDir(), "dl_ra8_eil.zst")
	if _, gotSHA, err := fwRO.GetArtifactToFile(ctx, "bsikar", "ra8-firmware", "ra8_eil", artKey, compSHA, dlZst); err != nil || gotSHA != compSHA {
		t.Fatalf("GetArtifactToFile: sha=%s err=%v", gotSHA, err)
	}
	restoredBin := filepath.Join(t.TempDir(), "restored_ra8_eil")
	if _, err := DecompressFileZstd(dlZst, restoredBin, rawSHA, 0o755); err != nil {
		t.Fatalf("DecompressFileZstd: %v", err)
	}
	restoredBytes, _ := os.ReadFile(restoredBin)
	if !bytes.Equal(restoredBytes, rawPayload) {
		t.Fatal("restored ra8_eil binary bytes mismatch")
	}

	// Store reload preserves Layer-2 artifact in LRU accounting.
	stReload, err := NewStore(ctx, Config{Backend: "local", RootDir: root, MaxTotalBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if snap := stReload.Metrics(); snap.ObjectCount != 1 {
		t.Fatalf("expected 1 indexed Layer-2 artifact after reload, got %+v", snap)
	}
}

func TestLayer3DeltaSyncBatchMissingAndJobFamilies(t *testing.T) {
	ctx := context.Background()
	key := testAuthKey(t)
	now := time.Now().UTC()

	st, err := NewStore(ctx, Config{Backend: "local", RootDir: t.TempDir(), MaxTotalBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(ServerConfig{Store: st, AuthKey: key, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()

	rwTok, _ := SignToken(key, TokenClaims{Version: 1, Repository: "bsikar/ra8-firmware", Scope: ScopeReadWrite, ExpiresAt: now.Add(time.Hour).Unix()})
	roTok, _ := SignToken(key, TokenClaims{Version: 1, Repository: "bsikar/ra8-firmware", Scope: ScopeRead, ExpiresAt: now.Add(time.Hour).Unix()})
	rwClient, _ := NewClient(ClientConfig{BaseURL: ts.URL, Token: rwTok})
	roClient, _ := NewClient(ClientConfig{BaseURL: ts.URL, Token: roTok})

	// Layer 0 baked seed.
	seedDir := filepath.Join(t.TempDir(), "zig-seed")
	_ = os.MkdirAll(filepath.Join(seedDir, "o", "std-crt"), 0o755)
	_ = os.WriteFile(filepath.Join(seedDir, "o", "std-crt", "compiler_rt.o"), []byte("BAKED-STDLIB-CRT"), 0o644)

	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(ws, "build.zig"), []byte("// build\n"), 0o644)

	warmCache := filepath.Join(t.TempDir(), "warm-m85")
	if _, err := SeedZigCache(seedDir, warmCache); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(warmCache, "p", "fw_rpc-0.1.0-abc"), 0o755)
	_ = os.MkdirAll(filepath.Join(warmCache, "o", "m85-obj1"), 0o755)
	_ = os.MkdirAll(filepath.Join(warmCache, "h"), 0o755)
	_ = os.WriteFile(filepath.Join(warmCache, "p", "fw_rpc-0.1.0-abc", "lib.zig"), []byte("pub const ok = true;\n"), 0o644)
	_ = os.WriteFile(filepath.Join(warmCache, "o", "m85-obj1", "app.o"), bytes.Repeat([]byte("M85-ELF-OBJ"), 128), 0o644)
	_ = os.WriteFile(filepath.Join(warmCache, "h", "hash1.txt"), []byte("manifest-v1\n"), 0o644)

	optsM85 := ZigSyncOptions{
		Repository: "bsikar/ra8-firmware",
		Workspace:  ws,
		CacheDir:   warmCache,
		SeedDir:    seedDir,
		JobFamily:  "arm-m85",
		OS:         "linux",
		Arch:       "amd64",
		ZigVersion: "0.17.0",
	}

	// 1. Initial sync uploads 1 Layer-1 pkg + 2 Layer-3 delta objects, skipping baked Layer-0 seed.
	sync1 := SyncZigCache(ctx, rwClient, optsM85)
	if !sync1.Uploaded || sync1.FailOpen {
		t.Fatalf("sync1 failed: %+v", sync1)
	}
	if sync1.PackagesUploaded != 1 || sync1.DeltaObjectsUploaded != 2 || sync1.DeltaObjectsSkipped != 1 {
		t.Fatalf("unexpected sync1 counts (want pkg=1 delta=2 seedSkip=1): %+v", sync1)
	}
	if sync1.JobFamily != "arm-m85" || !strings.Contains(sync1.Key, "zig-arm-m85-") {
		t.Fatalf("expected arm-m85 scoped key, got %+v", sync1)
	}

	// Verify manifest is SchemaVersion 2 with {obj_hash: size} Objects map.
	m, err := rwClient.GetManifest(ctx, "bsikar", "ra8-firmware", sync1.Key)
	if err != nil {
		t.Fatalf("GetManifest: %v", err)
	}
	if m.SchemaVersion != ManifestSchemaDelta || m.Format != DeltaFormatZstdV1 || len(m.Objects) != 2 || len(m.Entries) != 2 || len(m.Packages) != 1 {
		t.Fatalf("unexpected delta manifest: %+v", m)
	}

	// 2. Incremental edit: add 1 new object -> POST /blobs/missing uploads ONLY the 1 new object!
	_ = os.MkdirAll(filepath.Join(warmCache, "o", "m85-obj2"), 0o755)
	_ = os.WriteFile(filepath.Join(warmCache, "o", "m85-obj2", "delta.o"), []byte("NEW-DELTA-OBJECT"), 0o644)
	sync2 := SyncZigCache(ctx, rwClient, optsM85)
	if !sync2.Uploaded || sync2.PackagesUploaded != 0 || sync2.DeltaObjectsUploaded != 1 {
		t.Fatalf("expected incremental delta upload of 1 object and 0 pkgs, got %+v", sync2)
	}

	// 3. Cold runner VM prefetch (read-only PR token!) restores Layer 0 + Layer 1 + Layer 3.
	coldCache := filepath.Join(t.TempDir(), "cold-pr-vm")
	pfOpts := optsM85
	pfOpts.CacheDir = coldCache
	pf1 := PrefetchZigCache(ctx, roClient, pfOpts)
	if !pf1.Hit || pf1.FailOpen {
		t.Fatalf("cold PR prefetch failed: %+v", pf1)
	}
	if pf1.SeededFiles != 1 || pf1.PackagesFetched != 1 || pf1.DeltaObjectsFetched != 3 {
		t.Fatalf("unexpected cold prefetch counts: %+v", pf1)
	}
	gotDelta, err := os.ReadFile(filepath.Join(coldCache, "o", "m85-obj2", "delta.o"))
	if err != nil || string(gotDelta) != "NEW-DELTA-OBJECT" {
		t.Fatalf("restored delta.o mismatch: %q err=%v", gotDelta, err)
	}
	gotPkg, err := os.ReadFile(filepath.Join(coldCache, "p", "fw_rpc-0.1.0-abc", "lib.zig"))
	if err != nil || string(gotPkg) != "pub const ok = true;\n" {
		t.Fatalf("restored Layer-1 pkg mismatch: %q err=%v", gotPkg, err)
	}

	// 4. Warm re-prefetch into same dir transfers 0 bytes (all objects match locally).
	pf2 := PrefetchZigCache(ctx, roClient, pfOpts)
	if !pf2.Hit || pf2.BytesTransferred != 0 || pf2.DeltaObjectsFetched != 0 || pf2.PackagesFetched != 0 {
		t.Fatalf("expected zero-byte warm re-prefetch, got %+v", pf2)
	}

	// 5. Read-only PR sync with new objects is forbidden by server and fails open cleanly.
	_ = os.MkdirAll(filepath.Join(coldCache, "o", "pr-untrusted"), 0o755)
	_ = os.WriteFile(filepath.Join(coldCache, "o", "pr-untrusted", "pr.o"), []byte("PR-OBJECT"), 0o644)
	roSync := SyncZigCache(ctx, roClient, pfOpts)
	if !roSync.FailOpen || roSync.Uploaded {
		t.Fatalf("expected read-only PR sync to fail open, got %+v", roSync)
	}
}

func TestThreeLayerOverS3AndAzureBlobBackends(t *testing.T) {
	ctx := context.Background()
	key := testAuthKey(t)
	now := time.Now().UTC()

	// Mock S3 (Proxmox MinIO/SeaweedFS) backend.
	var s3Mu sync.Mutex
	s3Objects := map[string][]byte{}
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s3Mu.Lock()
		defer s3Mu.Unlock()
		if r.URL.Query().Get("list-type") == "2" {
			prefix := r.URL.Query().Get("prefix")
			_, _ = io.WriteString(w, `<ListBucketResult><IsTruncated>false</IsTruncated>`)
			for k, v := range s3Objects {
				if strings.HasPrefix(k, prefix) {
					_, _ = fmt.Fprintf(w, `<Contents><Key>%s</Key><Size>%d</Size><LastModified>2026-12-24T04:00:00Z</LastModified></Contents>`, k, len(v))
				}
			}
			_, _ = io.WriteString(w, `</ListBucketResult>`)
			return
		}
		objKey := strings.TrimPrefix(r.URL.Path, "/ra8ci-cache/")
		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			s3Objects[objKey] = b
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			b, ok := s3Objects[objKey]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(b)))
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			b, ok := s3Objects[objKey]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(b)
		case http.MethodDelete:
			delete(s3Objects, objKey)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer s3Srv.Close()

	// Mock Azure Blob LRS (Tier 1) backend.
	var azMu sync.Mutex
	azObjects := map[string][]byte{}
	azSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		azMu.Lock()
		defer azMu.Unlock()
		if r.URL.Query().Get("comp") == "list" {
			prefix := r.URL.Query().Get("prefix")
			_, _ = io.WriteString(w, `<EnumerationResults><Blobs>`)
			for k, v := range azObjects {
				if strings.HasPrefix(k, prefix) {
					_, _ = fmt.Fprintf(w, `<Blob><Name>%s</Name><Properties><Content-Length>%d</Content-Length><LastModified>Thu, 24 Dec 2026 04:00:00 GMT</LastModified></Properties></Blob>`, k, len(v))
				}
			}
			_, _ = io.WriteString(w, `</Blobs></EnumerationResults>`)
			return
		}
		objKey := strings.TrimPrefix(r.URL.Path, "/ra8ci-cache/")
		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			azObjects[objKey] = b
			w.WriteHeader(http.StatusCreated)
		case http.MethodHead:
			b, ok := azObjects[objKey]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(b)))
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			b, ok := azObjects[objKey]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(b)
		case http.MethodDelete:
			delete(azObjects, objKey)
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	defer azSrv.Close()

	configs := []struct {
		name string
		cfg  Config
	}{
		{
			name: "s3-minio",
			cfg: Config{
				Backend:       "s3",
				MaxTotalBytes: 64 << 20,
				S3: S3Config{
					Endpoint:     s3Srv.URL,
					Bucket:       "ra8ci-cache",
					Prefix:       "tier2",
					AccessKey:    "minio",
					SecretKey:    "secret",
					UsePathStyle: true,
				},
			},
		},
		{
			name: "azure-blob-lrs",
			cfg: Config{
				Backend:       "azure-blob",
				MaxTotalBytes: 64 << 20,
				AzureBlob: AzureBlobConfig{
					Endpoint:    azSrv.URL,
					Container:   "ra8ci-cache",
					Prefix:      "tier1",
					AccountName: "ra8cicache",
					AccountKey:  base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")),
				},
			},
		},
	}

	for _, tc := range configs {
		t.Run(tc.name, func(t *testing.T) {
			st, err := NewStore(ctx, tc.cfg)
			if err != nil {
				t.Fatalf("NewStore(%s): %v", tc.name, err)
			}
			h, err := NewHandler(ServerConfig{Store: st, AuthKey: key, Now: func() time.Time { return now }})
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(h)
			defer srv.Close()

			tok, _ := SignToken(key, TokenClaims{Version: 1, Repository: "bsikar/ra8-firmware", Scope: ScopeReadWrite, ExpiresAt: now.Add(time.Hour).Unix()})
			client, _ := NewClient(ClientConfig{BaseURL: srv.URL, Token: tok})

			// Layer 2 artifact round-trip.
			artPath := filepath.Join(t.TempDir(), "ra8_eil.zst")
			artData := []byte("compiled-harness-zstd-payload")
			_ = os.WriteFile(artPath, artData, 0o600)
			if _, err := client.PutArtifactFile(ctx, "bsikar", "ra8-firmware", "ra8_eil", "key1.zst", sha256Of(artData), artPath); err != nil {
				t.Fatalf("PutArtifactFile: %v", err)
			}
			dlArt := filepath.Join(t.TempDir(), "dl-art.zst")
			if _, _, err := client.GetArtifactToFile(ctx, "bsikar", "ra8-firmware", "ra8_eil", "key1.zst", sha256Of(artData), dlArt); err != nil {
				t.Fatalf("GetArtifactToFile: %v", err)
			}

			// Layer 1 + Layer 3 delta sync & prefetch round-trip.
			srcCache := filepath.Join(t.TempDir(), "src")
			_ = os.MkdirAll(filepath.Join(srcCache, "p", "pkg-tier"), 0o755)
			_ = os.MkdirAll(filepath.Join(srcCache, "o", "obj-tier"), 0o755)
			_ = os.WriteFile(filepath.Join(srcCache, "p", "pkg-tier", "mod.zig"), []byte("pub const x = 1;\n"), 0o644)
			_ = os.WriteFile(filepath.Join(srcCache, "o", "obj-tier", "unit.o"), []byte("UNIT-OBJ"), 0o644)

			opts := ZigSyncOptions{
				Repository: "bsikar/ra8-firmware",
				CacheDir:   srcCache,
				JobFamily:  "eil-harness",
				OS:         "linux",
				Arch:       "amd64",
				ZigVersion: "0.17.0",
			}
			sr := SyncZigCache(ctx, client, opts)
			if !sr.Uploaded || sr.FailOpen || sr.PackagesUploaded != 1 || sr.DeltaObjectsUploaded != 1 {
				t.Fatalf("SyncZigCache(%s): %+v", tc.name, sr)
			}

			dstCache := filepath.Join(t.TempDir(), "dst")
			opts.CacheDir = dstCache
			pr := PrefetchZigCache(ctx, client, opts)
			if !pr.Hit || pr.FailOpen || pr.PackagesFetched != 1 || pr.DeltaObjectsFetched != 1 {
				t.Fatalf("PrefetchZigCache(%s): %+v", tc.name, pr)
			}
		})
	}
}

func TestConcurrentDeltaSyncRaceFree(t *testing.T) {
	ctx := context.Background()
	key := testAuthKey(t)
	now := time.Now().UTC()

	st, err := NewStore(ctx, Config{Backend: "local", RootDir: t.TempDir(), MaxTotalBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(ServerConfig{Store: st, AuthKey: key, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()

	tok, _ := SignToken(key, TokenClaims{Version: 1, Repository: "bsikar/ra8-firmware", Scope: ScopeReadWrite, ExpiresAt: now.Add(time.Hour).Unix()})
	client, _ := NewClient(ClientConfig{BaseURL: ts.URL, Token: tok})

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			cacheDir := filepath.Join(t.TempDir(), fmt.Sprintf("worker-%d", idx))
			_ = os.MkdirAll(filepath.Join(cacheDir, "p", "shared-pkg-1"), 0o755)
			_ = os.MkdirAll(filepath.Join(cacheDir, "o", fmt.Sprintf("w-%d", idx)), 0o755)
			_ = os.WriteFile(filepath.Join(cacheDir, "p", "shared-pkg-1", "a.zig"), []byte("pub const a = 1;\n"), 0o644)
			_ = os.WriteFile(filepath.Join(cacheDir, "o", fmt.Sprintf("w-%d", idx), "x.o"), []byte(fmt.Sprintf("worker-%d-bytes", idx)), 0o644)

			opts := ZigSyncOptions{
				Repository: "bsikar/ra8-firmware",
				CacheDir:   cacheDir,
				JobFamily:  fmt.Sprintf("host-tests-%d", idx%2),
				OS:         "linux",
				Arch:       "amd64",
				ZigVersion: "0.17.0",
			}
			_ = SyncZigCache(ctx, client, opts)
			_ = PrefetchZigCache(ctx, client, opts)
		}()
	}
	wg.Wait()
}
