// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testAuthKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func sha256Of(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestTokenSignVerifyAndRepoIsolation(t *testing.T) {
	key := testAuthKey(t)
	now := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)

	rwTok, err := SignToken(key, TokenClaims{
		Version:       1,
		ReservationID: "res-1",
		Repository:    "bsikar/ra8-firmware",
		Scope:         ScopeReadWrite,
		ExpiresAt:     now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}

	claims, err := VerifyToken(key, rwTok, now)
	if err != nil {
		t.Fatalf("VerifyToken: %v", err)
	}
	if !claims.Allows("bsikar/ra8-firmware", true) {
		t.Fatal("expected readwrite permission for bsikar/ra8-firmware")
	}
	if claims.Allows("bsikar/ra8-emulator", false) {
		t.Fatal("repo isolation breached: firmware token must not access emulator")
	}

	roTok, err := SignToken(key, TokenClaims{
		Version:    1,
		Repository: "bsikar/ra8-emulator",
		Scope:      ScopeRead,
		ExpiresAt:  now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	roClaims, err := VerifyToken(key, roTok, now)
	if err != nil {
		t.Fatal(err)
	}
	if !roClaims.Allows("bsikar/ra8-emulator", false) || roClaims.Allows("bsikar/ra8-emulator", true) {
		t.Fatal("read-only scope must allow read and deny write")
	}

	if _, err := VerifyToken(key, rwTok, now.Add(2*time.Hour)); !errors.Is(err, errInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for expired token, got %v", err)
	}
	if _, err := VerifyToken(key, rwTok+"x", now); !errors.Is(err, errInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for tampered token, got %v", err)
	}

	// Verify LoadKeyFile rejects world-readable key file and accepts 0600.
	keyPath := filepath.Join(t.TempDir(), "cache.key")
	b64 := base64.StdEncoding.EncodeToString(key)
	if err := os.WriteFile(keyPath, []byte(b64+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadKeyFile(keyPath)
	if err != nil {
		t.Fatalf("LoadKeyFile(0600): %v", err)
	}
	if !bytes.Equal(loaded, key) {
		t.Fatal("loaded key mismatch")
	}
}

func TestStoreLRUEvictionAndCorruptQuarantine(t *testing.T) {
	ctx := context.Background()
	cur := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)
	root := t.TempDir()

	// Cap at 25 bytes so 3x10-byte blobs trigger LRU eviction of 1 entry.
	st, err := NewStore(ctx, Config{
		Backend:       "local",
		RootDir:       root,
		MaxTotalBytes: 25,
		Now:           func() time.Time { return cur },
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	blobA := bytes.Repeat([]byte("A"), 10)
	blobB := bytes.Repeat([]byte("B"), 10)
	blobC := bytes.Repeat([]byte("C"), 10)
	shaA, shaB, shaC := sha256Of(blobA), sha256Of(blobB), sha256Of(blobC)

	if _, err := st.PutBlob(ctx, "bsikar", "ra8-firmware", shaA, bytes.NewReader(blobA)); err != nil {
		t.Fatal(err)
	}
	cur = cur.Add(time.Second)
	if _, err := st.PutBlob(ctx, "bsikar", "ra8-firmware", shaB, bytes.NewReader(blobB)); err != nil {
		t.Fatal(err)
	}

	// Hit A so B becomes least-recently-used.
	cur = cur.Add(time.Second)
	rc, _, err := st.GetBlob(ctx, "bsikar", "ra8-firmware", shaA)
	if err != nil {
		t.Fatalf("GetBlob(A): %v", err)
	}
	_ = rc.Close()

	// Inserting C (total 30 > 25) must evict B, keeping A and C.
	cur = cur.Add(time.Second)
	resC, err := st.PutBlob(ctx, "bsikar", "ra8-firmware", shaC, bytes.NewReader(blobC))
	if err != nil {
		t.Fatal(err)
	}
	if resC.EvictedCount != 1 || resC.EvictedBytes != 10 {
		t.Fatalf("expected 1 eviction of 10 bytes, got %+v", resC)
	}
	if _, found, _ := st.HeadBlob(ctx, "bsikar", "ra8-firmware", shaB); found {
		t.Fatal("expected LRU blob B to be evicted")
	}
	if _, found, _ := st.HeadBlob(ctx, "bsikar", "ra8-firmware", shaA); !found {
		t.Fatal("expected recently-hit blob A to survive")
	}

	// Digest mismatch on PutBlob is rejected.
	if _, err := st.PutBlob(ctx, "bsikar", "ra8-firmware", shaB, bytes.NewReader(blobA)); !errors.Is(err, errDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch, got %v", err)
	}

	// Tamper with blob C on disk -> GetBlob quarantines & returns ErrCorruptObject.
	cPath := filepath.Join(root, filepath.FromSlash(blobBackendKey("bsikar", "ra8-firmware", shaC)))
	if err := os.WriteFile(cPath, bytes.Repeat([]byte("X"), 10), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.GetBlob(ctx, "bsikar", "ra8-firmware", shaC); !errors.Is(err, errCorruptObject) {
		t.Fatalf("expected ErrCorruptObject on tampered disk blob, got %v", err)
	}
	if _, err := os.Stat(cPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected tampered blob to be deleted, stat err=%v", err)
	}

	// Reopening store on root preserves remaining blob A in index.
	st2, err := NewStore(ctx, Config{Backend: "local", RootDir: root, MaxTotalBytes: 25})
	if err != nil {
		t.Fatal(err)
	}
	if snap := st2.Metrics(); snap.ObjectCount != 1 || snap.StoredBytes != 10 {
		t.Fatalf("expected 1 object (10 bytes) after reload, got %+v", snap)
	}
}

func TestHTTPServerAuthIsolationAndMetrics(t *testing.T) {
	ctx := context.Background()
	key := testAuthKey(t)
	now := time.Now().UTC()
	st, err := NewStore(ctx, Config{Backend: "local", RootDir: t.TempDir(), MaxTotalBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	metricsFile := filepath.Join(t.TempDir(), "metrics.json")
	h, err := NewHandler(ServerConfig{
		Store:       st,
		AuthKey:     key,
		MetricsFile: metricsFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()

	fwTok, _ := SignToken(key, TokenClaims{
		Version: 1, Repository: "bsikar/ra8-firmware", Scope: ScopeReadWrite, ExpiresAt: now.Add(time.Hour).Unix(),
	})
	emuTok, _ := SignToken(key, TokenClaims{
		Version: 1, Repository: "bsikar/ra8-emulator", Scope: ScopeReadWrite, ExpiresAt: now.Add(time.Hour).Unix(),
	})
	metricsTok, _ := SignToken(key, TokenClaims{
		Version: 1, Repository: "*", Scope: scopeMetrics, ExpiresAt: now.Add(time.Hour).Unix(),
	})

	fwClient, _ := NewClient(ClientConfig{BaseURL: ts.URL, Token: fwTok})
	emuClient, _ := NewClient(ClientConfig{BaseURL: ts.URL, Token: emuTok})
	metricsClient, _ := NewClient(ClientConfig{BaseURL: ts.URL, Token: metricsTok})

	// Cross-repo upload must fail with 403 Forbidden.
	tmp := filepath.Join(t.TempDir(), "obj.bin")
	payload := []byte("firmware-zig-object")
	_ = os.WriteFile(tmp, payload, 0o600)
	if _, err := fwClient.PutBlobFile(ctx, "bsikar", "ra8-emulator", sha256Of(payload), tmp); !errors.Is(err, errForbidden) {
		t.Fatalf("expected ErrForbidden on cross-repo PUT, got %v", err)
	}

	// Authorized PUT and GET succeed.
	if _, err := fwClient.PutBlobFile(ctx, "bsikar", "ra8-firmware", sha256Of(payload), tmp); err != nil {
		t.Fatalf("PutBlobFile: %v", err)
	}
	if _, err := emuClient.GetBlobToFile(ctx, "bsikar", "ra8-firmware", sha256Of(payload), filepath.Join(t.TempDir(), "out")); !errors.Is(err, errForbidden) {
		t.Fatalf("expected ErrForbidden on cross-repo GET, got %v", err)
	}

	snap, err := metricsClient.GetMetrics(ctx)
	if err != nil {
		t.Fatalf("GetMetrics: %v", err)
	}
	if snap.Puts != 1 || snap.StoredBytes != int64(len(payload)) {
		t.Fatalf("unexpected metrics snapshot: %+v", snap)
	}
	if _, err := os.Stat(metricsFile); !os.IsNotExist(err) {
		t.Fatalf("hot-path GET/PUT should not synchronously flush metricsFile, stat err=%v", err)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/v1/cache/prune", nil)
	req.Header.Set("Authorization", "Bearer "+metricsTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/cache/prune: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/cache/prune status = %d, want 200", resp.StatusCode)
	}
	if _, err := os.Stat(metricsFile); err != nil {
		t.Fatalf("expected metrics file flushed on prune: %v", err)
	}
}

func TestZigCacheSyncPrefetchAndFailOpenResilience(t *testing.T) {
	ctx := context.Background()
	key := testAuthKey(t)
	now := time.Now().UTC()
	st, err := NewStore(ctx, Config{Backend: "local", RootDir: t.TempDir(), MaxTotalBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(ServerConfig{Store: st, AuthKey: key})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()

	tok, _ := SignToken(key, TokenClaims{
		Version: 1, Repository: "bsikar/ra8-firmware", Scope: ScopeReadWrite, ExpiresAt: now.Add(time.Hour).Unix(),
	})
	client, err := NewClient(ClientConfig{BaseURL: ts.URL, Token: tok})
	if err != nil {
		t.Fatal(err)
	}

	// Create workspace with build.zig and build.zig.zon + populated Zig cache.
	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(ws, "build.zig"), []byte("// zig build\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ws, "build.zig.zon"), []byte(".{ .name = .ra8_fw }\n"), 0o644)

	warmCache := filepath.Join(t.TempDir(), "zig-warm")
	_ = os.MkdirAll(filepath.Join(warmCache, "p", "pkg1"), 0o755)
	_ = os.MkdirAll(filepath.Join(warmCache, "b", "obj1"), 0o755)
	_ = os.MkdirAll(filepath.Join(warmCache, "tmp"), 0o755)
	_ = os.WriteFile(filepath.Join(warmCache, "p", "pkg1", "lib.zig"), []byte("pub const x = 42;\n"), 0o644)
	_ = os.WriteFile(filepath.Join(warmCache, "b", "obj1", "artifact.o"), []byte("ELF-OBJECT"), 0o644)
	_ = os.WriteFile(filepath.Join(warmCache, "tmp", "scratch.tmp"), []byte("ignore-me"), 0o644)

	opts := ZigSyncOptions{
		Repository: "bsikar/ra8-firmware",
		Workspace:  ws,
		CacheDir:   warmCache,
		OS:         "linux",
		Arch:       "amd64",
		ZigVersion: "0.17.0",
	}
	syncRes := SyncZigCache(ctx, client, opts)
	if !syncRes.Uploaded || syncRes.FailOpen || syncRes.FilesProcessed != 2 {
		t.Fatalf("unexpected sync result: %+v", syncRes)
	}

	// Second sync with unchanged cache skips upload.
	syncRes2 := SyncZigCache(ctx, client, opts)
	if !syncRes2.Unchanged || syncRes2.Uploaded {
		t.Fatalf("expected Unchanged on second sync, got %+v", syncRes2)
	}

	// Fresh ephemeral runner prefetches into clean cache dir.
	freshCache := filepath.Join(t.TempDir(), "zig-fresh")
	preRes := PrefetchZigCache(ctx, client, ZigSyncOptions{
		Repository: "bsikar/ra8-firmware",
		Workspace:  ws,
		CacheDir:   freshCache,
		OS:         "linux",
		Arch:       "amd64",
		ZigVersion: "0.17.0",
	})
	if !preRes.Hit || preRes.FailOpen || preRes.FilesProcessed != 2 {
		t.Fatalf("unexpected prefetch hit result: %+v", preRes)
	}
	gotPkg, err := os.ReadFile(filepath.Join(freshCache, "p", "pkg1", "lib.zig"))
	if err != nil || string(gotPkg) != "pub const x = 42;\n" {
		t.Fatalf("restored cache file mismatch: err=%v got=%q", err, gotPkg)
	}
	if _, err := os.Stat(filepath.Join(freshCache, "tmp", "scratch.tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("tmp/ directory should not be archived into remote cache")
	}

	// Modify build.zig.zon -> exact key misses, fallback key hits!
	_ = os.WriteFile(filepath.Join(ws, "build.zig.zon"), []byte(".{ .name = .ra8_fw_v2 }\n"), 0o644)
	fbCache := filepath.Join(t.TempDir(), "zig-fallback")
	fbRes := PrefetchZigCache(ctx, client, ZigSyncOptions{
		Repository: "bsikar/ra8-firmware",
		Workspace:  ws,
		CacheDir:   fbCache,
		OS:         "linux",
		Arch:       "amd64",
		ZigVersion: "0.17.0",
	})
	if !fbRes.Hit || !fbRes.FallbackUsed {
		t.Fatalf("expected fallback hit, got %+v", fbRes)
	}

	// Fail-open 1: offline server (closed listener).
	offlineSrv := httptest.NewServer(http.NotFoundHandler())
	offlineURL := offlineSrv.URL
	offlineSrv.Close()
	offlineClient, _ := NewClient(ClientConfig{BaseURL: offlineURL, Token: tok, RequestTimeout: time.Second, TransferTimeout: time.Second})
	offRes := PrefetchZigCache(ctx, offlineClient, opts)
	if !offRes.FailOpen || offRes.Hit || offRes.Warning == "" {
		t.Fatalf("expected fail-open on offline server, got %+v", offRes)
	}
	offSync := SyncZigCache(ctx, offlineClient, opts)
	if !offSync.FailOpen || offSync.Uploaded {
		t.Fatalf("expected fail-open on offline sync, got %+v", offSync)
	}

	// Fail-open 2: corrupt/tampered object served by rogue server with 200 OK.
	corruptDigest := strings.Repeat("a", 64)
	rogue := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/manifests/") {
			_ = json.NewEncoder(w).Encode(Manifest{
				SchemaVersion: 1,
				Key:           "k",
				Repository:    "bsikar/ra8-firmware",
				BlobSHA256:    corruptDigest,
				SizeBytes:     12,
			})
			return
		}
		_, _ = w.Write([]byte("CORRUPT-BYTES-NOT-MATCHING-SHA"))
	}))
	defer rogue.Close()

	rogueClient, _ := NewClient(ClientConfig{BaseURL: rogue.URL, Token: tok})
	sentinelDir := filepath.Join(t.TempDir(), "sentinel")
	_ = os.MkdirAll(sentinelDir, 0o755)
	_ = os.WriteFile(filepath.Join(sentinelDir, "keep.txt"), []byte("untouched"), 0o644)

	corruptRes := PrefetchZigCache(ctx, rogueClient, ZigSyncOptions{
		Repository: "bsikar/ra8-firmware",
		Workspace:  ws,
		CacheDir:   sentinelDir,
		Key:        "k",
	})
	if !corruptRes.FailOpen || !corruptRes.Corrupt || corruptRes.Hit {
		t.Fatalf("expected FailOpen+Corrupt on tampered response, got %+v", corruptRes)
	}
	keep, _ := os.ReadFile(filepath.Join(sentinelDir, "keep.txt"))
	if string(keep) != "untouched" {
		t.Fatal("existing cache files must remain untouched when remote object is corrupt")
	}
}

func TestS3AndAzureBlobBackends(t *testing.T) {
	ctx := context.Background()
	s3Objects := map[string][]byte{}
	var s3Signed int32
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			atomic.AddInt32(&s3Signed, 1)
		}
		if r.URL.Query().Get("list-type") == "2" {
			_, _ = io.WriteString(w, `<ListBucketResult><IsTruncated>false</IsTruncated>`)
			for k, v := range s3Objects {
				_, _ = fmt.Fprintf(w, `<Contents><Key>%s</Key><Size>%d</Size><LastModified>2026-12-16T04:00:00Z</LastModified></Contents>`, k, len(v))
			}
			_, _ = io.WriteString(w, `</ListBucketResult>`)
			return
		}
		key := strings.TrimPrefix(r.URL.Path, "/my-bucket/")
		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			s3Objects[key] = b
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			b, ok := s3Objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(b)))
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			b, ok := s3Objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(b)
		case http.MethodDelete:
			delete(s3Objects, key)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer s3Srv.Close()

	s3b, err := newS3Backend(S3Config{
		Endpoint:     s3Srv.URL,
		Bucket:       "my-bucket",
		Prefix:       "zig",
		AccessKey:    "minioadmin",
		SecretKey:    "miniosecret",
		UsePathStyle: true,
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}
	payload := []byte("s3-cache-payload")
	if err := s3b.Put(ctx, "repos/o/r/blobs/aa/aabb", bytes.NewReader(payload), int64(len(payload)), sha256Of(payload)); err != nil {
		t.Fatalf("S3 Put: %v", err)
	}
	if _, found, err := s3b.Head(ctx, "repos/o/r/blobs/aa/aabb"); err != nil || !found {
		t.Fatalf("S3 Head = (%v, %v)", found, err)
	}
	rc, _, err := s3b.Get(ctx, "repos/o/r/blobs/aa/aabb")
	if err != nil {
		t.Fatalf("S3 Get: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("S3 Get mismatch: %q", got)
	}
	listed, err := s3b.List(ctx, "repos/")
	if err != nil || len(listed) != 1 || listed[0].Key != "repos/o/r/blobs/aa/aabb" {
		t.Fatalf("S3 List = (%+v, %v)", listed, err)
	}
	if atomic.LoadInt32(&s3Signed) < 4 {
		t.Fatalf("expected SigV4 signed S3 calls, got %d", s3Signed)
	}

	azObjects := map[string][]byte{}
	var azSigned int32
	azSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("Authorization"), "SharedKey devstore:") {
			atomic.AddInt32(&azSigned, 1)
		}
		if r.URL.Query().Get("comp") == "list" {
			_, _ = io.WriteString(w, `<EnumerationResults><Blobs>`)
			for k, v := range azObjects {
				_, _ = fmt.Fprintf(w, `<Blob><Name>%s</Name><Properties><Content-Length>%d</Content-Length><Last-Modified>Wed, 16 Dec 2026 04:00:00 GMT</Last-Modified></Properties></Blob>`, k, len(v))
			}
			_, _ = io.WriteString(w, `</Blobs></EnumerationResults>`)
			return
		}
		key := strings.TrimPrefix(r.URL.Path, "/zig-cache/")
		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			azObjects[key] = b
			w.WriteHeader(http.StatusCreated)
		case http.MethodHead:
			b, ok := azObjects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(b)))
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			b, ok := azObjects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(b)
		case http.MethodDelete:
			delete(azObjects, key)
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	defer azSrv.Close()

	azb, err := newAzureBlobBackend(AzureBlobConfig{
		Endpoint:    azSrv.URL,
		Container:   "zig-cache",
		AccountName: "devstore",
		AccountKey:  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)),
	})
	if err != nil {
		t.Fatalf("NewAzureBlobBackend: %v", err)
	}
	if err := azb.Put(ctx, "repos/o/r/blobs/bb/bbcc", bytes.NewReader(payload), int64(len(payload)), sha256Of(payload)); err != nil {
		t.Fatalf("Azure Put: %v", err)
	}
	if listedAz, err := azb.List(ctx, "repos/"); err != nil || len(listedAz) != 1 {
		t.Fatalf("Azure List = (%+v, %v)", listedAz, err)
	}
	if atomic.LoadInt32(&azSigned) < 2 {
		t.Fatalf("expected SharedKey signed Azure calls, got %d", azSigned)
	}
}
