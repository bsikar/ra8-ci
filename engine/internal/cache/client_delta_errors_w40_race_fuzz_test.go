// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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

func TestCacheClientErrorMatrixW40(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	sampleFile := filepath.Join(tmp, "sample.bin")
	sampleBytes := []byte("cache-client-error-matrix-payload")
	if err := os.WriteFile(sampleFile, sampleBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(sampleBytes)
	sumHex := hex.EncodeToString(sum[:])

	var statusMu sync.Mutex
	respStatus := http.StatusInternalServerError
	respBody := `{"error":"boom"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		statusMu.Lock()
		st, body := respStatus, respBody
		statusMu.Unlock()
		w.WriteHeader(st)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: "tok-dummy"})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	for _, stCode := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError} {
		statusMu.Lock()
		respStatus = stCode
		respBody = `{"error":"status"}`
		statusMu.Unlock()

		_, _ = cli.GetManifest(ctx, "bsikar", "ra8-ci", "k1")
		_, _ = cli.PutManifest(ctx, "bsikar", "ra8-ci", "k1", Manifest{SchemaVersion: 1, Key: "k1"})
		_, _ = cli.MissingBlobs(ctx, "bsikar", "ra8-ci", []string{sumHex})
		_, _ = cli.HeadBlob(ctx, "bsikar", "ra8-ci", sumHex)
		_, _ = cli.GetBlobToFile(ctx, "bsikar", "ra8-ci", sumHex, filepath.Join(tmp, "out-blob"))
		_, _ = cli.PutBlobFile(ctx, "bsikar", "ra8-ci", sumHex, sampleFile)
		_, _ = cli.PutBlobBytes(ctx, "bsikar", "ra8-ci", sumHex, sampleBytes)
		_, _, _ = cli.HeadSharedPkg(ctx, "pkg-0.1.0-1234567890abcdef")
		_, _, _ = cli.GetSharedPkgToFile(ctx, "pkg-0.1.0-1234567890abcdef", sumHex, filepath.Join(tmp, "out-pkg"))
		_, _ = cli.PutSharedPkgFile(ctx, "pkg-0.1.0-1234567890abcdef", sumHex, sampleFile)
		_, _, _ = cli.HeadArtifact(ctx, "bsikar", "ra8-ci", "fw", "k1")
		_, _, _ = cli.GetArtifactToFile(ctx, "bsikar", "ra8-ci", "fw", "k1", sumHex, filepath.Join(tmp, "out-art"))
		_, _ = cli.PutArtifactFile(ctx, "bsikar", "ra8-ci", "fw", "k1", sumHex, sampleFile)
		_, _ = cli.GetMetrics(ctx)
	}

	// Malformed JSON on 200 OK exercises decode errors in client methods.
	statusMu.Lock()
	respStatus = http.StatusOK
	respBody = "{not-valid-json"
	statusMu.Unlock()
	if _, err := cli.GetManifest(ctx, "bsikar", "ra8-ci", "k1"); err == nil {
		t.Fatal("expected GetManifest JSON error")
	}
	if _, err := cli.PutManifest(ctx, "bsikar", "ra8-ci", "k1", Manifest{SchemaVersion: 1, Key: "k1"}); err == nil {
		t.Fatal("expected PutManifest JSON error")
	}
	if _, err := cli.MissingBlobs(ctx, "bsikar", "ra8-ci", []string{sumHex}); err == nil {
		t.Fatal("expected MissingBlobs JSON error")
	}
	if _, err := cli.GetMetrics(ctx); err == nil {
		t.Fatal("expected GetMetrics JSON error")
	}
	// Missing upload file fails before HTTP call.
	if _, err := cli.PutBlobFile(ctx, "bsikar", "ra8-ci", sumHex, filepath.Join(tmp, "no-such-file")); err == nil {
		t.Fatal("expected missing PutBlobFile error")
	}
	// Empty MissingBlobs short-circuits cleanly.
	if resp, err := cli.MissingBlobs(ctx, "bsikar", "ra8-ci", nil); err != nil || len(resp.Missing) != 0 {
		t.Fatalf("empty MissingBlobs unexpected: %+v err=%v", resp, err)
	}
}

func TestCacheServerRoutesCorruptionReindexAndDeltaEdgesW40(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	storeRoot := filepath.Join(tmp, "store")
	now := time.Date(2026, 8, 2, 12, 0, 0, 0, time.UTC)
	st, err := NewStore(context.Background(), Config{
		Backend:        "local",
		RootDir:        storeRoot,
		MaxObjectBytes: 4096,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x88}, MinKeyBytes)
	h, err := NewHandler(ServerConfig{Store: st, AuthKey: key, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	rwTok, err := SignToken(key, TokenClaims{Version: 1, Repository: "bsikar/ra8-ci", Scope: ScopeReadWrite, ExpiresAt: now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	metricsTok, err := SignToken(key, TokenClaims{Version: 1, Repository: "bsikar/ra8-ci", Scope: scopeMetrics, ExpiresAt: now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(method, path, tok, body string) *http.Response {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, srv.URL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Health ready, metrics auth matrix, bad paths, 404 misses, 413 oversized, 405 methods.
	for _, tc := range []struct {
		method, path, tok, body string
		want                    int
	}{
		{http.MethodGet, "/health/live", "", "", http.StatusOK},
		{http.MethodGet, "/health/ready", "", "", http.StatusNotFound},
		{http.MethodGet, "/v1/cache/metrics", "", "", http.StatusUnauthorized},
		{http.MethodGet, "/v1/cache/metrics", rwTok, "", http.StatusForbidden},
		{http.MethodGet, "/v1/cache/metrics", metricsTok, "", http.StatusOK},
		{http.MethodGet, "/v1/cache/onlyone", rwTok, "", http.StatusNotFound},
		{http.MethodGet, "/v1/cache/bsikar/ra8-ci/unknown/x", rwTok, "", http.StatusNotFound},
		{http.MethodHead, "/v1/cache/bsikar/ra8-ci/blobs/" + strings.Repeat("a", 64), rwTok, "", http.StatusNotFound},
		{http.MethodGet, "/v1/cache/bsikar/ra8-ci/blobs/" + strings.Repeat("a", 64), rwTok, "", http.StatusNotFound},
		{http.MethodPut, "/v1/cache/bsikar/ra8-ci/blobs/" + strings.Repeat("a", 64), rwTok, strings.Repeat("x", 5000), http.StatusRequestEntityTooLarge},
		{http.MethodGet, "/v1/cache/shared/zig-pkg/missing-pkg-0.1.0-1234567890", rwTok, "", http.StatusNotFound},
		{http.MethodHead, "/v1/cache/shared/zig-pkg/missing-pkg-0.1.0-1234567890", rwTok, "", http.StatusNotFound},
		{http.MethodGet, "/v1/cache/bsikar/ra8-ci/artifacts/fw/missing-k", rwTok, "", http.StatusNotFound},
		{http.MethodHead, "/v1/cache/bsikar/ra8-ci/artifacts/fw/missing-k", rwTok, "", http.StatusNotFound},
		{http.MethodGet, "/v1/cache/bsikar/ra8-ci/manifests/missing-m", rwTok, "", http.StatusNotFound},
		{http.MethodPost, "/v1/cache/bsikar/ra8-ci/blobs/missing", rwTok, `{"digests":["not-a-sha"]}`, http.StatusBadRequest},
		{http.MethodPatch, "/v1/cache/bsikar/ra8-ci/manifests/m1", rwTok, "", http.StatusMethodNotAllowed},
	} {
		r := doReq(tc.method, tc.path, tc.tok, tc.body)
		_ = r.Body.Close()
		if r.StatusCode != tc.want {
			t.Fatalf("%s %s: got %d, want %d", tc.method, tc.path, r.StatusCode, tc.want)
		}
	}

	// Put blob + shared pkg + artifact, then re-open a brand-new Store on storeRoot to exercise startup re-indexing!
	payload := []byte("reindex-and-corrupt-payload-w40")
	sum := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sum[:])
	pkgHash := "reidx_pkg-0.1.0-1234567890abcdef"
	if _, err := st.PutBlob(context.Background(), "bsikar", "ra8-ci", sumHex, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutSharedPkg(context.Background(), pkgHash, sumHex, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutArtifact(context.Background(), "bsikar", "ra8-ci", "fw-bin", "k-reidx", sumHex, bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}

	st2, err := NewStore(context.Background(), Config{Backend: "local", RootDir: storeRoot})
	if err != nil {
		t.Fatalf("second NewStore reindex failed: %v", err)
	}
	if _, _, ok, err := st2.HeadSharedPkg(context.Background(), pkgHash); err != nil || !ok {
		t.Fatalf("reindexed HeadSharedPkg failed: ok=%v err=%v", ok, err)
	}
	if _, _, ok, err := st2.HeadArtifact(context.Background(), "bsikar", "ra8-ci", "fw-bin", "k-reidx"); err != nil || !ok {
		t.Fatalf("reindexed HeadArtifact failed: ok=%v err=%v", ok, err)
	}

	// Tamper stored blob + shared-pkg file on disk to exercise corrupt object detection!
	blobOnDisk := filepath.Join(storeRoot, filepath.FromSlash(blobBackendKey("bsikar", "ra8-ci", sumHex)))
	if err := os.WriteFile(blobOnDisk, []byte("corrupted-bytes!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st2.GetBlob(context.Background(), "bsikar", "ra8-ci", sumHex); err == nil {
		t.Fatal("expected corrupt blob detection error")
	}

	pkgOnDisk := filepath.Join(storeRoot, filepath.FromSlash(sharedPkgBackendKey(pkgHash)))
	if err := os.WriteFile(pkgOnDisk, []byte("corrupted-pkg-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st2.GetSharedPkg(context.Background(), pkgHash); err == nil {
		t.Fatal("expected corrupt shared pkg detection error")
	}

	// Tamper artifact meta JSON so readObjectMeta returns false gracefully.
	artMetaOnDisk := filepath.Join(storeRoot, filepath.FromSlash(artifactMetaKey("bsikar", "ra8-ci", "fw-bin", "k-reidx")))
	if err := os.WriteFile(artMetaOnDisk, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := st2.readObjectMeta(context.Background(), artifactMetaKey("bsikar", "ra8-ci", "fw-bin", "k-reidx")); ok {
		t.Fatal("expected corrupt meta JSON to return ok=false")
	}

	// validateDeltaManifestEntries negative branches.
	for i, badMan := range []Manifest{
		{SchemaVersion: ManifestSchemaDelta, Entries: []DeltaObjectEntry{{Path: "", BlobSHA256: sumHex, RawSHA256: sumHex}}},
		{SchemaVersion: ManifestSchemaDelta, Entries: []DeltaObjectEntry{{Path: "../escape", BlobSHA256: sumHex, RawSHA256: sumHex}}},
		{SchemaVersion: ManifestSchemaDelta, Entries: []DeltaObjectEntry{{Path: "o/a/x.o", BlobSHA256: "bad", RawSHA256: sumHex}}},
		{SchemaVersion: ManifestSchemaDelta, Entries: []DeltaObjectEntry{{Path: "o/a/x.o", BlobSHA256: sumHex, RawSHA256: "bad"}}},
		{SchemaVersion: ManifestSchemaDelta, Entries: []DeltaObjectEntry{{Path: "o/a/x.o", BlobSHA256: sumHex, RawSHA256: sumHex, CompressedBytes: -1}}},
	} {
		if _, _, err := validateDeltaManifestEntries(&badMan); err == nil {
			t.Fatalf("badMan[%d] unexpectedly validated", i)
		}
	}

	// SyncZigCache / PrefetchZigCache fail-open & seed-dir skip & fallback key branches.
	cli, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: rwTok})
	if err != nil {
		t.Fatal(err)
	}
	// Fail-open when repo is invalid.
	badSync := SyncZigCache(context.Background(), cli, ZigSyncOptions{Repository: "no-slash", CacheDir: tmp})
	if !badSync.FailOpen {
		t.Fatalf("expected FailOpen on invalid repo SyncZigCache: %+v", badSync)
	}
	badPre := PrefetchZigCache(context.Background(), cli, ZigSyncOptions{Repository: "no-slash", CacheDir: tmp})
	if !badPre.FailOpen {
		t.Fatalf("expected FailOpen on invalid repo PrefetchZigCache: %+v", badPre)
	}
	// Empty cache dir skips sync cleanly.
	emptyCache := filepath.Join(tmp, "empty-zig-cache")
	_ = os.MkdirAll(emptyCache, 0o755)
	skipRes := SyncZigCache(context.Background(), cli, ZigSyncOptions{
		Repository: "bsikar/ra8-ci",
		CacheDir:   emptyCache,
		Key:        "k-empty",
	})
	if !skipRes.Skipped {
		t.Fatalf("expected Skipped on empty cache dir: %+v", skipRes)
	}
	// SeedDir skip + FallbackKey hit!
	seedDir := filepath.Join(tmp, "seed-zig")
	workCache := filepath.Join(tmp, "work-zig")
	_ = os.MkdirAll(filepath.Join(seedDir, "o", "h1"), 0o755)
	_ = os.MkdirAll(filepath.Join(workCache, "o", "h1"), 0o755)
	_ = os.WriteFile(filepath.Join(seedDir, "o", "h1", "unchanged.o"), []byte("same-bytes"), 0o644)
	_ = os.WriteFile(filepath.Join(workCache, "o", "h1", "unchanged.o"), []byte("same-bytes"), 0o644)
	_ = os.WriteFile(filepath.Join(workCache, "o", "h1", "fresh.o"), []byte("fresh-delta-bytes"), 0o644)

	fbSync := SyncZigCache(context.Background(), cli, ZigSyncOptions{
		Repository:  "bsikar/ra8-ci",
		CacheDir:    workCache,
		SeedDir:     seedDir,
		Key:         "fb-manifest-key",
		Concurrency: 2,
	})
	if !fbSync.Uploaded || fbSync.DeltaObjectsSkipped < 1 {
		t.Fatalf("expected upload with seed-skipped delta object: %+v", fbSync)
	}
	fbPrefetchDir := filepath.Join(tmp, "fb-prefetch")
	fbPre := PrefetchZigCache(context.Background(), cli, ZigSyncOptions{
		Repository:  "bsikar/ra8-ci",
		CacheDir:    fbPrefetchDir,
		Key:         "primary-miss-key",
		FallbackKey: "fb-manifest-key",
		Concurrency: 2,
	})
	if !fbPre.Hit || !fbPre.FallbackUsed {
		t.Fatalf("expected fallback key hit: %+v", fbPre)
	}
}
