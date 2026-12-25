// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestW19ZstdRoundTripPackAndDecompressBoundaries(t *testing.T) {
	raw := bytes.Repeat([]byte("ra8-ci-zstd-payload-block-"), 128)
	comp, err := compressBytesZstd(raw)
	if err != nil {
		t.Fatalf("compressBytesZstd: %v", err)
	}
	if !isZstdCompressed(comp) || isGzipCompressed(comp) {
		t.Fatal("zstd magic detection mismatch")
	}

	got, err := decompressBytesZstd(comp, 1<<20)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("decompressBytesZstd roundtrip: err=%v len=%d", err, len(got))
	}
	if _, err := decompressBytesZstd(comp, 16); !errors.Is(err, errTooLarge) && !errors.Is(err, errCorruptObject) {
		t.Fatalf("small maxBytes expected errTooLarge, got %v", err)
	}
	if _, err := decompressBytesZstd([]byte("not-zstd-data"), 1024); !errors.Is(err, errCorruptObject) {
		t.Fatalf("corrupt zstd bytes expected errCorruptObject, got %v", err)
	}

	// File-level zstd compress/decompress + SHA verification
	dir := t.TempDir()
	srcFile := filepath.Join(dir, "input.bin")
	compFile := filepath.Join(dir, "input.bin.zst")
	outFile := filepath.Join(dir, "restored.bin")
	if err := os.WriteFile(srcFile, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	compSHA, compSz, rawSHA, rawSz, err := CompressFileZstd(srcFile, compFile)
	if err != nil || len(compSHA) != 64 || compSz <= 0 || rawSz != int64(len(raw)) {
		t.Fatalf("CompressFileZstd: sha=%q compSz=%d rawSz=%d err=%v", compSHA, compSz, rawSz, err)
	}
	if _, err := DecompressFileZstd(compFile, outFile, strings.Repeat("0", 64), 0); !errors.Is(err, errCorruptObject) {
		t.Fatalf("wrong expectedRawSHA expected errCorruptObject, got %v", err)
	}
	n, err := DecompressFileZstd(compFile, outFile, rawSHA, 0)
	if err != nil || n != int64(len(raw)) {
		t.Fatalf("DecompressFileZstd valid: n=%d err=%v", n, err)
	}
	restored, err := os.ReadFile(outFile)
	if err != nil || !bytes.Equal(restored, raw) {
		t.Fatalf("restored bytes mismatch: %v", err)
	}

	// packDirectoryZstd determinism and skip rules (tmp, .tmp, .lock, symlink)
	pkgDir := filepath.Join(dir, "pkg")
	if err := os.MkdirAll(filepath.Join(pkgDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pkgDir, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "sub", "a.zig"), []byte("pub const x = 1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "tmp", "ignored.o"), []byte("skip"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "build.lock"), []byte("skip"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(filepath.Join(pkgDir, "sub", "a.zig"), filepath.Join(pkgDir, "link.zig"))

	arc1 := filepath.Join(dir, "pkg1.tar.zst")
	arc2 := filepath.Join(dir, "pkg2.tar.zst")
	d1, sz1, cnt1, err := packDirectoryZstd(pkgDir, arc1)
	if err != nil || cnt1 != 1 || sz1 <= 0 {
		t.Fatalf("packDirectoryZstd 1: d=%q sz=%d cnt=%d err=%v", d1, sz1, cnt1, err)
	}
	d2, _, cnt2, err := packDirectoryZstd(pkgDir, arc2)
	if err != nil || d1 != d2 || cnt1 != cnt2 {
		t.Fatalf("packDirectoryZstd non-deterministic: %q vs %q", d1, d2)
	}
	if _, _, _, err := packDirectoryZstd(srcFile, filepath.Join(dir, "fail.tar.zst")); !errors.Is(err, errInvalid) {
		t.Fatalf("non-dir packDirectoryZstd expected errInvalid, got %v", err)
	}

	// openArchiveDecompressor: zstd, gzip, invalid
	zr, zClose, err := openArchiveDecompressor(bytes.NewReader(comp))
	if err != nil {
		t.Fatalf("openArchiveDecompressor zstd: %v", err)
	}
	zOut, err := io.ReadAll(zr)
	_ = zClose()
	if err != nil || !bytes.Equal(zOut, raw) {
		t.Fatalf("zstd stream read mismatch: %v", err)
	}

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte("gzip-hello"))
	_ = gw.Close()
	if !isGzipCompressed(gzBuf.Bytes()) {
		t.Fatal("gzip magic not detected")
	}
	gr, gClose, err := openArchiveDecompressor(bytes.NewReader(gzBuf.Bytes()))
	if err != nil {
		t.Fatalf("openArchiveDecompressor gzip: %v", err)
	}
	gOut, err := io.ReadAll(gr)
	_ = gClose()
	if err != nil || string(gOut) != "gzip-hello" {
		t.Fatalf("gzip stream read = %q, %v", string(gOut), err)
	}
	if _, _, err := openArchiveDecompressor(bytes.NewReader([]byte("unknown-header-bytes"))); !errors.Is(err, errCorruptObject) {
		t.Fatalf("unrecognized archive expected errCorruptObject, got %v", err)
	}
}

func TestW19StorePruneDeleteHeadMetricsAndConcurrentHTTP(t *testing.T) {
	ctx := context.Background()
	var clockMu sync.Mutex
	curTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	rootDir := filepath.Join(t.TempDir(), "cache-store")
	st, err := NewStore(ctx, Config{
		Backend:       "local",
		RootDir:       rootDir,
		MaxTotalBytes: 1 << 20,
		TTL:           time.Hour,
		Now:           nowFn,
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	authKey := bytes.Repeat([]byte("k"), MinKeyBytes)
	metricsPath := filepath.Join(t.TempDir(), "metrics", "cache.json")
	h, err := NewHandler(ServerConfig{
		Store:       st,
		AuthKey:     authKey,
		MetricsFile: metricsPath,
		Now:         nowFn,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	tok, err := SignToken(authKey, TokenClaims{
		Version:    1,
		Repository: "bsikar/ra8-ci",
		Scope:      ScopeReadWrite,
		ExpiresAt:  nowFn().Add(24 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}
	cli, err := NewClient(ClientConfig{
		BaseURL: srv.URL,
		Token:   tok,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// Put blob + HeadBlob (missing vs present)
	blob1 := []byte("blob-one-content-for-prune")
	s1 := sha256.Sum256(blob1)
	sha1 := hex.EncodeToString(s1[:])
	if exists, err := cli.HeadBlob(ctx, "bsikar", "ra8-ci", sha1); err != nil || exists {
		t.Fatalf("HeadBlob missing: exists=%v err=%v", exists, err)
	}
	if _, err := cli.PutBlobBytes(ctx, "bsikar", "ra8-ci", sha1, blob1); err != nil {
		t.Fatalf("PutBlobBytes: %v", err)
	}
	if exists, err := cli.HeadBlob(ctx, "bsikar", "ra8-ci", sha1); err != nil || !exists {
		t.Fatalf("HeadBlob present: exists=%v err=%v", exists, err)
	}

	// Put both a legacy manifest and a delta manifest referencing sha1
	mLegacy := Manifest{
		SchemaVersion: ManifestSchemaV1,
		Key:           "legacy-key-1",
		Repository:    "bsikar/ra8-ci",
		BlobSHA256:    sha1,
		SizeBytes:     int64(len(blob1)),
	}
	if _, err := cli.PutManifest(ctx, "bsikar", "ra8-ci", "legacy-key-1", mLegacy); err != nil {
		t.Fatalf("PutManifest legacy: %v", err)
	}
	mDelta := Manifest{
		SchemaVersion: ManifestSchemaDelta,
		Format:        DeltaFormatZstdV1,
		Key:           "delta-key-1",
		Repository:    "bsikar/ra8-ci",
		Objects:       map[string]int64{sha1: int64(len(blob1))},
		Entries:       []DeltaObjectEntry{{Path: "o/a/b.o", BlobSHA256: sha1, RawSHA256: sha1, SizeBytes: int64(len(blob1)), CompressedBytes: int64(len(blob1))}},
		SizeBytes:     int64(len(blob1)),
	}
	if _, err := cli.PutManifest(ctx, "bsikar", "ra8-ci", "delta-key-1", mDelta); err != nil {
		t.Fatalf("PutManifest delta: %v", err)
	}

	// HTTP DELETE manifest exercises handleDeleteManifest & Store.DeleteManifest
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, srv.URL+"/v1/cache/bsikar/ra8-ci/manifests/legacy-key-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("DELETE manifest: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE manifest status = %d", resp.StatusCode)
	}
	if _, err := cli.GetManifest(ctx, "bsikar", "ra8-ci", "legacy-key-1"); err == nil {
		t.Fatal("deleted manifest should not be found")
	}

	// Advance clock past TTL and call Prune -> evicts sha1 and prunes dangling delta-key-1 manifest!
	clockMu.Lock()
	curTime = curTime.Add(2 * time.Hour)
	clockMu.Unlock()
	stats, err := st.Prune(ctx, nowFn())
	if err != nil || stats.RemovedObjects != 1 || stats.RemovedBytes != int64(len(blob1)) {
		t.Fatalf("Prune TTL stats = %+v, %v", stats, err)
	}
	if _, err := st.GetManifest(ctx, "bsikar", "ra8-ci", "delta-key-1"); !errors.Is(err, errNotFound) {
		t.Fatalf("dangling delta manifest should have been pruned, got %v", err)
	}
	// Missing blob Get exercises recordMiss
	if _, _, err := st.GetBlob(ctx, "bsikar", "ra8-ci", sha1); !errors.Is(err, errNotFound) {
		t.Fatalf("GetBlob evicted expected errNotFound, got %v", err)
	}
	// WriteMetricsFile empty path no-op + real write
	if err := st.WriteMetricsFile(""); err != nil {
		t.Fatalf("WriteMetricsFile empty: %v", err)
	}
	if err := st.WriteMetricsFile(metricsPath); err != nil {
		t.Fatalf("WriteMetricsFile: %v", err)
	}
	if rawMetrics, err := os.ReadFile(metricsPath); err != nil || !strings.Contains(string(rawMetrics), `"backend": "local"`) {
		t.Fatalf("metrics file invalid: %v", err)
	}

	// Concurrent -race HTTP PutBlob / HeadBlob / GetBlobToFile / Metrics
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := []byte("concurrent-blob-" + string(rune('a'+idx)))
			sum := sha256.Sum256(payload)
			digest := hex.EncodeToString(sum[:])
			if _, pErr := cli.PutBlobBytes(ctx, "bsikar", "ra8-ci", digest, payload); pErr != nil {
				t.Errorf("PutBlobBytes[%d]: %v", idx, pErr)
				return
			}
			if ok, hErr := cli.HeadBlob(ctx, "bsikar", "ra8-ci", digest); hErr != nil || !ok {
				t.Errorf("HeadBlob[%d]: ok=%v err=%v", idx, ok, hErr)
				return
			}
			dst := filepath.Join(t.TempDir(), "got.bin")
			if _, gErr := cli.GetBlobToFile(ctx, "bsikar", "ra8-ci", digest, dst); gErr != nil {
				t.Errorf("GetBlobToFile[%d]: %v", idx, gErr)
				return
			}
			_ = st.Metrics()
		}(i)
	}
	wg.Wait()
}

func TestW19AzureAndS3BackendDeleteNameAndHTTPClient(t *testing.T) {
	// buildBackendHTTPClient edge cases
	if client, err := buildBackendHTTPClient(""); err != nil || client == nil {
		t.Fatalf("buildBackendHTTPClient empty CA: %v", err)
	}
	if _, err := buildBackendHTTPClient(filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Fatal("missing CA file should fail")
	}
	badCA := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(badCA, []byte("not-a-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := buildBackendHTTPClient(badCA); err == nil {
		t.Fatal("invalid CA PEM should fail")
	}

	var status atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()

	az, err := newAzureBlobBackend(AzureBlobConfig{
		Endpoint:    srv.URL,
		Container:   "ci-cache",
		Prefix:      "p",
		AccountName: "testacct",
		AccountKey:  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("a"), 32)),
	})
	if err != nil {
		t.Fatalf("newAzureBlobBackend: %v", err)
	}
	az.httpClient = srv.Client()
	if az.Name() != "azure-blob" {
		t.Fatalf("az.Name() = %q", az.Name())
	}
	status.Store(http.StatusAccepted)
	if err := az.Delete(context.Background(), "repos/a/b/o/k"); err != nil {
		t.Fatalf("az.Delete 202: %v", err)
	}
	status.Store(http.StatusNotFound)
	if err := az.Delete(context.Background(), "repos/a/b/o/k"); err != nil {
		t.Fatalf("az.Delete 404 should succeed: %v", err)
	}
	status.Store(http.StatusInternalServerError)
	if err := az.Delete(context.Background(), "repos/a/b/o/k"); err == nil {
		t.Fatal("az.Delete 500 should fail")
	}

	s3b, err := newS3Backend(S3Config{
		Endpoint:          srv.URL,
		Region:            "us-east-1",
		Bucket:            "ci-cache",
		Prefix:            "p",
		AccessKey:         "AKIAIOSFODNN7EXAMPLE",
		SecretKey:         "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		UsePathStyle:      true,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("newS3Backend: %v", err)
	}
	s3b.httpClient = srv.Client()
	if s3b.Name() != "s3" {
		t.Fatalf("s3b.Name() = %q", s3b.Name())
	}
	status.Store(http.StatusNoContent)
	if err := s3b.Delete(context.Background(), "repos/a/b/o/k"); err != nil {
		t.Fatalf("s3b.Delete 204: %v", err)
	}
	status.Store(http.StatusNotFound)
	if err := s3b.Delete(context.Background(), "repos/a/b/o/k"); err != nil {
		t.Fatalf("s3b.Delete 404 should succeed: %v", err)
	}
	status.Store(http.StatusInternalServerError)
	if err := s3b.Delete(context.Background(), "repos/a/b/o/k"); err == nil {
		t.Fatal("s3b.Delete 500 should fail")
	}
}

func FuzzCacheZstdAndKeysW19(f *testing.F) {
	f.Add([]byte("hello zstd cache"), "bsikar", "ra8-ci", strings.Repeat("a", 64), "zig-linux-amd64", "o/ab/obj.o")
	f.Add([]byte{0x28, 0xb5, 0x2f, 0xfd, 0x00}, "../bad", "repo", "short", "../bad", "../../escape")
	f.Add([]byte{0x1f, 0x8b, 0x08}, "owner", "repo", strings.Repeat("f", 64), "valid_key.1", "h/abc.txt")

	root := f.TempDir()
	f.Fuzz(func(t *testing.T, payload []byte, owner, repo, digest, key, entryPath string) {
		_ = isZstdCompressed(payload)
		_ = isGzipCompressed(payload)
		if len(payload) <= 64<<10 {
			comp, err := compressBytesZstd(payload)
			if err != nil {
				t.Fatalf("compressBytesZstd failed: %v", err)
			}
			back, err := decompressBytesZstd(comp, 1<<20)
			if err != nil || !bytes.Equal(back, payload) {
				t.Fatalf("zstd roundtrip mismatch: err=%v", err)
			}
		}
		_, _ = decompressBytesZstd(payload, 1024)
		_, _ = validateRepo(owner, repo)
		_, _ = validateDigest(digest)
		_, _ = validateManifestKey(key)
		_, _, _ = parseBlobBackendKey(entryPath)
		_, _ = safeArchiveTarget(root, entryPath)
		if pct := calcUtilization(int64(len(payload)), 100); pct < 0 || pct > 100 {
			t.Fatalf("calcUtilization out of [0,100]: %v", pct)
		}
		if hr := calcHitRate(uint64(len(payload)), uint64(len(key))); hr < 0 || hr > 100 {
			t.Fatalf("calcHitRate out of [0,100]: %v", hr)
		}
	})
}
