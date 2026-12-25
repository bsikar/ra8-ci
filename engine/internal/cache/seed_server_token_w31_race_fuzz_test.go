// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCacheSeedAndSyncHelpersW31(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	seedDir := filepath.Join(tmp, "seed")
	cacheDir := filepath.Join(tmp, "cache")

	// Missing seed dir reports MissingSeed=true cleanly.
	missRes, err := SeedZigCache(seedDir, cacheDir)
	if err != nil || !missRes.MissingSeed {
		t.Fatalf("expected MissingSeed, got %+v err=%v", missRes, err)
	}

	// Populate seed files and test copyRegularFileAtomic, SeedZigCache, isUnchangedFromSeed.
	if err := os.MkdirAll(filepath.Join(seedDir, "z"), 0o755); err != nil {
		t.Fatal(err)
	}
	seedFile := filepath.Join(seedDir, "z", "obj.o")
	if err := os.WriteFile(seedFile, []byte("compiled-object-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	res1, err := SeedZigCache(seedDir, cacheDir)
	if err != nil || res1.Hardlinked+res1.Copied != 1 {
		t.Fatalf("unexpected first SeedZigCache: %+v err=%v", res1, err)
	}
	res2, err := SeedZigCache(seedDir, cacheDir)
	if err != nil || res2.Skipped != 1 {
		t.Fatalf("unexpected second SeedZigCache: %+v err=%v", res2, err)
	}

	atomicDst := filepath.Join(tmp, "atomic-copy.o")
	if err := copyRegularFileAtomic(seedFile, atomicDst); err != nil {
		t.Fatalf("copyRegularFileAtomic failed: %v", err)
	}
	if err := copyRegularFileAtomic(filepath.Join(tmp, "missing.o"), atomicDst); err == nil {
		t.Fatal("expected error copying missing source file")
	}

	info, err := os.Stat(atomicDst)
	if err != nil {
		t.Fatal(err)
	}
	if !isUnchangedFromSeed(seedDir, "z/obj.o", atomicDst, info) {
		t.Fatal("expected byte-identical copy to match seed")
	}
	if isUnchangedFromSeed("", "z/obj.o", atomicDst, info) {
		t.Fatal("empty seedDir must return false")
	}
	if isUnchangedFromSeed(seedDir, "../escape", atomicDst, info) {
		t.Fatal("traversal path must return false")
	}
	if err := os.WriteFile(atomicDst, []byte("different"), 0o644); err != nil {
		t.Fatal(err)
	}
	diffInfo, _ := os.Stat(atomicDst)
	if isUnchangedFromSeed(seedDir, "z/obj.o", atomicDst, diffInfo) {
		t.Fatal("size mismatch must return false")
	}
	if _, err := fileSHA256Hex(filepath.Join(tmp, "missing")); err == nil {
		t.Fatal("expected missing fileSHA256Hex error")
	}

	// packDirectory + unpackArchiveVerified + writeExtractedFile + helpers.
	arcPath := filepath.Join(tmp, "packed.tar.zst")
	digest, sz, count, err := packDirectory(seedDir, arcPath)
	if err != nil || count != 1 || sz <= 0 || len(digest) != 64 {
		t.Fatalf("packDirectory failed: digest=%q sz=%d count=%d err=%v", digest, sz, count, err)
	}
	unpackDir := filepath.Join(tmp, "unpacked")
	unpackedCount, err := unpackArchiveVerified(arcPath, digest, unpackDir)
	if err != nil || unpackedCount != 1 {
		t.Fatalf("unpackArchiveVerified failed: n=%d err=%v", unpackedCount, err)
	}
	if err := writeExtractedFile(filepath.Join(tmp, "trunc.bin"), strings.NewReader("ab"), 10, 0); err == nil {
		t.Fatal("expected truncated writeExtractedFile error")
	}
	if effectiveConcurrency(0) != defaultDeltaConcurrency || effectiveConcurrency(64) != 32 || effectiveConcurrency(4) != 4 {
		t.Fatal("unexpected effectiveConcurrency values")
	}
	if _, _, err := ParseRepoSlug("no-slash"); err == nil {
		t.Fatal("expected ParseRepoSlug error without slash")
	}
	if owner, repo, err := ParseRepoSlug("bsikar/ra8-ci"); err != nil || owner != "bsikar" || repo != "ra8-ci" {
		t.Fatalf("unexpected ParseRepoSlug: %q/%q err=%v", owner, repo, err)
	}
	if !isAuthError(errInvalidToken) || !isAuthError(errForbidden) || isAuthError(errors.New("other")) {
		t.Fatal("unexpected isAuthError results")
	}
}

func TestCacheTokenAndClientTokenFileW31(t *testing.T) {
	t.Parallel()

	if _, err := decodeKey([]byte("   ")); err == nil {
		t.Fatal("expected empty key error")
	}
	if _, err := decodeKey([]byte("not-base64!!!")); err == nil {
		t.Fatal("expected invalid base64 key error")
	}
	if _, err := decodeKey([]byte(base64.StdEncoding.EncodeToString([]byte("short")))); err == nil {
		t.Fatal("expected short key error")
	}

	key := bytes.Repeat([]byte{0x42}, MinKeyBytes)
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "cache.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadKeyFile(keyPath)
	if err != nil || !bytes.Equal(loaded, key) {
		t.Fatalf("LoadKeyFile failed: err=%v", err)
	}
	if _, err := LoadKeyFile(" "); err == nil {
		t.Fatal("expected empty path error")
	}

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	tok, err := SignToken(key, TokenClaims{
		Version:    1,
		Repository: "bsikar/ra8-ci",
		Scope:      ScopeReadWrite,
		ExpiresAt:  now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("SignToken failed: %v", err)
	}
	claims, err := VerifyToken(key, tok, now)
	if err != nil || !claims.Allows("bsikar/ra8-ci", true) || claims.Allows("bsikar/other", false) {
		t.Fatalf("VerifyToken/Allows failed: claims=%+v err=%v", claims, err)
	}
	if _, err := VerifyToken(key, tok, now.Add(2*time.Hour)); err == nil {
		t.Fatal("expected expired token error")
	}
	if _, err := VerifyToken(key, "bad.token.parts", now); err == nil {
		t.Fatal("expected malformed token error")
	}

	// validateClaims negative branches.
	badClaims := []TokenClaims{
		{Version: 2, Repository: "bsikar/ra8-ci", Scope: ScopeRead, ExpiresAt: now.Add(time.Hour).Unix()},
		{Version: 1, Repository: "bad-repo", Scope: ScopeRead, ExpiresAt: now.Add(time.Hour).Unix()},
		{Version: 1, Repository: "bsikar/ra8-ci", Scope: "admin", ExpiresAt: now.Add(time.Hour).Unix()},
		{Version: 1, Repository: "bsikar/ra8-ci", Scope: ScopeRead, ExpiresAt: 0},
	}
	for i, bc := range badClaims {
		if _, err := SignToken(key, bc); err == nil {
			t.Fatalf("badClaims[%d] unexpectedly signed", i)
		}
	}

	// Client.resolveToken via TokenFile (valid, missing, empty, neither).
	tokFile := filepath.Join(tmp, "token.txt")
	if err := os.WriteFile(tokFile, []byte("  "+tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cli, err := NewClient(ClientConfig{BaseURL: "http://127.0.0.1:8080", TokenFile: tokFile})
	if err != nil {
		t.Fatalf("NewClient with TokenFile failed: %v", err)
	}
	gotTok, err := cli.resolveToken()
	if err != nil || gotTok != tok {
		t.Fatalf("resolveToken got %q err=%v", gotTok, err)
	}
	emptyTokFile := filepath.Join(tmp, "empty.txt")
	if err := os.WriteFile(emptyTokFile, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cliEmpty, _ := NewClient(ClientConfig{BaseURL: "http://127.0.0.1:8080", TokenFile: emptyTokFile})
	if _, err := cliEmpty.resolveToken(); !errors.Is(err, errInvalidToken) {
		t.Fatalf("expected errInvalidToken for empty token file, got %v", err)
	}
	cliMissing, _ := NewClient(ClientConfig{BaseURL: "http://127.0.0.1:8080", TokenFile: filepath.Join(tmp, "missing.txt")})
	if _, err := cliMissing.resolveToken(); err == nil {
		t.Fatal("expected error for missing token file")
	}
	cliNone, _ := NewClient(ClientConfig{BaseURL: "http://127.0.0.1:8080"})
	if _, err := cliNone.resolveToken(); !errors.Is(err, errInvalidToken) {
		t.Fatalf("expected errInvalidToken when neither token nor file set, got %v", err)
	}
	if _, err := NewClient(ClientConfig{}); err == nil {
		t.Fatal("expected error for empty BaseURL")
	}
}

func TestCacheServerLivePruneAndErrorsW31(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	st, err := NewStore(context.Background(), Config{Backend: "local", RootDir: filepath.Join(tmp, "store")})
	if err != nil {
		t.Fatal(err)
	}

	key := bytes.Repeat([]byte{0x55}, MinKeyBytes)
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	metricsPath := filepath.Join(tmp, "metrics.json")
	h, err := NewHandler(ServerConfig{
		Store:       st,
		AuthKey:     key,
		MetricsFile: metricsPath,
		Now:         func() time.Time { return now },
	})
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

	// GET /health/live
	resp, err := srv.Client().Get(srv.URL + "/health/live")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /health/live failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// POST /v1/cache/prune: 401 unauth, 403 wrong scope, 200 metrics scope.
	req401, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/cache/prune", nil)
	r401, err := srv.Client().Do(req401)
	if err != nil || r401.StatusCode != http.StatusUnauthorized {
		t.Fatalf("prune unauth expected 401, got %v err=%v", r401, err)
	}
	_ = r401.Body.Close()

	req403, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/cache/prune", nil)
	req403.Header.Set("Authorization", "Bearer "+rwTok)
	r403, err := srv.Client().Do(req403)
	if err != nil || r403.StatusCode != http.StatusForbidden {
		t.Fatalf("prune readwrite expected 403, got %v err=%v", r403, err)
	}
	_ = r403.Body.Close()

	req200, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/cache/prune", nil)
	req200.Header.Set("Authorization", "Bearer "+metricsTok)
	r200, err := srv.Client().Do(req200)
	if err != nil || r200.StatusCode != http.StatusOK {
		t.Fatalf("prune metrics expected 200, got %v err=%v", r200, err)
	}
	_ = r200.Body.Close()

	// Blob PUT/GET/HEAD + Manifest PUT/GET/DELETE + Store.WriteMetricsFile.
	blob := []byte("blob-payload-w31")
	sum := sha256.Sum256(blob)
	sumHex := hex.EncodeToString(sum[:])

	putBlobReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/cache/bsikar/ra8-ci/blobs/"+sumHex, bytes.NewReader(blob))
	putBlobReq.Header.Set("Authorization", "Bearer "+rwTok)
	rBlob, err := srv.Client().Do(putBlobReq)
	if err != nil || rBlob.StatusCode != http.StatusCreated && rBlob.StatusCode != http.StatusOK {
		t.Fatalf("PUT blob failed: status=%d err=%v", rBlob.StatusCode, err)
	}
	_ = rBlob.Body.Close()

	// Invalid missing-blobs JSON returns 400.
	badMissReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/cache/bsikar/ra8-ci/blobs/missing", strings.NewReader("{bad"))
	badMissReq.Header.Set("Authorization", "Bearer "+rwTok)
	rBadMiss, err := srv.Client().Do(badMissReq)
	if err != nil || rBadMiss.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad missing-blobs expected 400, got %v err=%v", rBadMiss, err)
	}
	_ = rBadMiss.Body.Close()

	// Invalid manifest JSON returns 400; delete nonexistent manifest returns 404.
	badManReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/cache/bsikar/ra8-ci/manifests/key1", strings.NewReader("{bad"))
	badManReq.Header.Set("Authorization", "Bearer "+rwTok)
	rBadMan, err := srv.Client().Do(badManReq)
	if err != nil || rBadMan.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad manifest expected 400, got %v err=%v", rBadMan, err)
	}
	_ = rBadMan.Body.Close()

	delManReq, _ := http.NewRequest(http.MethodDelete, srv.URL+"/v1/cache/bsikar/ra8-ci/manifests/missing-key", nil)
	delManReq.Header.Set("Authorization", "Bearer "+rwTok)
	rDelMan, err := srv.Client().Do(delManReq)
	if err != nil || (rDelMan.StatusCode != http.StatusOK && rDelMan.StatusCode != http.StatusNotFound) {
		t.Fatalf("delete missing manifest unexpected status: %v err=%v", rDelMan, err)
	}
	_ = rDelMan.Body.Close()

	// Auth errors: read-only token trying PUT blob -> 403; wrong-repo token -> 403.
	roTok, err := SignToken(key, TokenClaims{Version: 1, Repository: "bsikar/ra8-ci", Scope: ScopeRead, ExpiresAt: now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	otherTok, err := SignToken(key, TokenClaims{Version: 1, Repository: "bsikar/other-repo", Scope: ScopeReadWrite, ExpiresAt: now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	roPut, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/cache/bsikar/ra8-ci/blobs/"+sumHex, bytes.NewReader(blob))
	roPut.Header.Set("Authorization", "Bearer "+roTok)
	if r, err := srv.Client().Do(roPut); err != nil || r.StatusCode != http.StatusForbidden {
		t.Fatalf("read-only PUT expected 403, got %v err=%v", r, err)
	} else {
		_ = r.Body.Close()
	}
	otherPut, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/cache/bsikar/ra8-ci/blobs/"+sumHex, bytes.NewReader(blob))
	otherPut.Header.Set("Authorization", "Bearer "+otherTok)
	if r, err := srv.Client().Do(otherPut); err != nil || r.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-repo PUT expected 403, got %v err=%v", r, err)
	} else {
		_ = r.Body.Close()
	}

	// Digest mismatch on PUT blob -> 400 (exercises writePutError).
	badSum := strings.Repeat("0", 64)
	badPut, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/cache/bsikar/ra8-ci/blobs/"+badSum, bytes.NewReader(blob))
	badPut.Header.Set("Authorization", "Bearer "+rwTok)
	if r, err := srv.Client().Do(badPut); err != nil || r.StatusCode != http.StatusBadRequest {
		t.Fatalf("digest mismatch PUT expected 400, got %v err=%v", r, err)
	} else {
		_ = r.Body.Close()
	}

	// Client round-trip: PutBlobFile, HeadBlob, GetBlobToFile, MissingBlobs, PutManifest, GetManifest, PutArtifactFile, HeadArtifact, GetArtifactToFile, GetMetrics.
	cli, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: rwTok})
	if err != nil {
		t.Fatal(err)
	}
	blobFile := filepath.Join(tmp, "upload.bin")
	if err := os.WriteFile(blobFile, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.PutBlobFile(context.Background(), "bsikar", "ra8-ci", sumHex, blobFile); err != nil {
		t.Fatalf("PutBlobFile failed: %v", err)
	}
	if ok, err := cli.HeadBlob(context.Background(), "bsikar", "ra8-ci", sumHex); err != nil || !ok {
		t.Fatalf("HeadBlob failed: ok=%v err=%v", ok, err)
	}
	dlBlob := filepath.Join(tmp, "dl-blob.bin")
	if n, err := cli.GetBlobToFile(context.Background(), "bsikar", "ra8-ci", sumHex, dlBlob); err != nil || n != int64(len(blob)) {
		t.Fatalf("GetBlobToFile failed: n=%d err=%v", n, err)
	}
	missResp, err := cli.MissingBlobs(context.Background(), "bsikar", "ra8-ci", []string{sumHex, badSum})
	if err != nil || len(missResp.Missing) != 1 || missResp.Missing[0] != badSum {
		t.Fatalf("MissingBlobs unexpected: %+v err=%v", missResp, err)
	}
	man := Manifest{
		SchemaVersion: 1,
		Key:           "w31-key",
		Repository:    "bsikar/ra8-ci",
		BlobSHA256:    sumHex,
		SizeBytes:     int64(len(blob)),
	}
	if _, err := cli.PutManifest(context.Background(), "bsikar", "ra8-ci", "w31-key", man); err != nil {
		t.Fatalf("PutManifest failed: %v", err)
	}
	gotMan, err := cli.GetManifest(context.Background(), "bsikar", "ra8-ci", "w31-key")
	if err != nil || gotMan.BlobSHA256 != sumHex {
		t.Fatalf("GetManifest failed: %+v err=%v", gotMan, err)
	}
	if _, err := cli.PutArtifactFile(context.Background(), "bsikar", "ra8-ci", "fw-elf", "k1", sumHex, blobFile); err != nil {
		t.Fatalf("PutArtifactFile failed: %v", err)
	}
	if ok, gotSHA, err := cli.HeadArtifact(context.Background(), "bsikar", "ra8-ci", "fw-elf", "k1"); err != nil || !ok || gotSHA != sumHex {
		t.Fatalf("HeadArtifact failed: ok=%v sha=%q err=%v", ok, gotSHA, err)
	}
	dlArt := filepath.Join(tmp, "dl-art.bin")
	if _, gotSHA, err := cli.GetArtifactToFile(context.Background(), "bsikar", "ra8-ci", "fw-elf", "k1", sumHex, dlArt); err != nil || gotSHA != sumHex {
		t.Fatalf("GetArtifactToFile failed: sha=%q err=%v", gotSHA, err)
	}
	metricsCli, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: metricsTok})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := metricsCli.GetMetrics(context.Background()); err != nil {
		t.Fatalf("GetMetrics failed: %v", err)
	}

	// Small-cap store eviction + manifestReferencesEvicted + oversized Put error.
	smallSt, err := NewStore(context.Background(), Config{
		Backend:        "local",
		RootDir:        filepath.Join(tmp, "small-store"),
		MaxTotalBytes:  40,
		MaxRepoBytes:   40,
		MaxObjectBytes: 32,
	})
	if err != nil {
		t.Fatal(err)
	}
	p1 := bytes.Repeat([]byte("a"), 24)
	h1 := sha256.Sum256(p1)
	h1Hex := hex.EncodeToString(h1[:])
	if _, err := smallSt.PutBlob(context.Background(), "bsikar", "ra8-ci", h1Hex, bytes.NewReader(p1)); err != nil {
		t.Fatalf("smallSt PutBlob 1 failed: %v", err)
	}
	if _, err := smallSt.PutManifest(context.Background(), "bsikar", "ra8-ci", "evict-key", Manifest{
		SchemaVersion: 1,
		Key:           "evict-key",
		Repository:    "bsikar/ra8-ci",
		BlobSHA256:    h1Hex,
		SizeBytes:     int64(len(p1)),
	}); err != nil {
		t.Fatalf("smallSt PutManifest failed: %v", err)
	}
	p2 := bytes.Repeat([]byte("b"), 24)
	h2 := sha256.Sum256(p2)
	h2Hex := hex.EncodeToString(h2[:])
	if _, err := smallSt.PutBlob(context.Background(), "bsikar", "ra8-ci", h2Hex, bytes.NewReader(p2)); err != nil {
		t.Fatalf("smallSt PutBlob 2 (eviction) failed: %v", err)
	}
	tooBig := bytes.Repeat([]byte("c"), 64)
	hb := sha256.Sum256(tooBig)
	if _, err := smallSt.PutBlob(context.Background(), "bsikar", "ra8-ci", hex.EncodeToString(hb[:]), bytes.NewReader(tooBig)); err == nil {
		t.Fatal("expected oversized blob error")
	}

	if err := st.WriteMetricsFile(metricsPath); err != nil {
		t.Fatalf("WriteMetricsFile failed: %v", err)
	}
	if _, err := os.Stat(metricsPath); err != nil {
		t.Fatalf("expected metrics file at %s: %v", metricsPath, err)
	}
}

func TestCacheConcurrentRaceW31(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	st, err := NewStore(context.Background(), Config{Backend: "local", RootDir: filepath.Join(tmp, "store")})
	if err != nil {
		t.Fatal(err)
	}

	key := bytes.Repeat([]byte{0x77}, MinKeyBytes)
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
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

	const workers = 8
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload := []byte(strings.Repeat("p", id+8))
			sum := sha256.Sum256(payload)
			sumHex := hex.EncodeToString(sum[:])
			for j := 0; j < 10; j++ {
				if r, err := srv.Client().Get(srv.URL + "/health/live"); err == nil {
					_ = r.Body.Close()
				}
				req, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/cache/bsikar/ra8-ci/blobs/"+sumHex, bytes.NewReader(payload))
				req.Header.Set("Authorization", "Bearer "+rwTok)
				if r, err := srv.Client().Do(req); err == nil {
					_ = r.Body.Close()
				}
				pReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/cache/prune", nil)
				pReq.Header.Set("Authorization", "Bearer "+metricsTok)
				if r, err := srv.Client().Do(pReq); err == nil {
					_ = r.Body.Close()
				}
				_, _ = VerifyToken(key, rwTok, now)
			}
		}(i)
	}
	wg.Wait()
}

func FuzzCacheTokenAndKeysW31(f *testing.F) {
	f.Add("bsikar/ra8-ci", "zig-pkg-123", "art_name", "key-01", "a/b/c.o")
	f.Add("bad", "../escape", "bad/name", "..", "\x00bad")

	key := bytes.Repeat([]byte{0x33}, MinKeyBytes)
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	f.Fuzz(func(t *testing.T, slug, pkgParam, artName, artKey, entryPath string) {
		_, _, _ = ParseRepoSlug(slug)
		_ = sanitizeKeyToken(artKey)
		_, _ = safeArchiveTarget("/tmp/dest", entryPath)
		_, _ = validateSharedPkgParam(pkgParam)
		_, _ = validateArtifactName(artName)
		_, _ = validateArtifactKey(artKey)
		_, _ = VerifyToken(key, pkgParam, now)
	})
}
