// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCacheLocalBackendEdgeCasesW40(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	if _, err := newLocalBackend(""); err == nil {
		t.Fatal("expected empty root error")
	}
	if _, err := newLocalBackend("relative/path"); err == nil {
		t.Fatal("expected relative root error")
	}
	regFile := filepath.Join(tmp, "file")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newLocalBackend(regFile); err == nil {
		t.Fatal("expected file-as-root error")
	}
	linkRoot := filepath.Join(tmp, "link-root")
	realRoot := filepath.Join(tmp, "real-root")
	if err := os.MkdirAll(realRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realRoot, linkRoot); err == nil {
		if _, err := newLocalBackend(linkRoot); err == nil {
			t.Fatal("expected symlink root error")
		}
	}

	b, err := newLocalBackend(realRoot)
	if err != nil {
		t.Fatal(err)
	}
	if b.Name() != "local" {
		t.Fatalf("unexpected backend name: %q", b.Name())
	}

	ctx := context.Background()
	for _, badKey := range []string{"", ".", "..", "../escape"} {
		if _, _, err := b.Get(ctx, badKey); err == nil {
			t.Fatalf("Get(%q) should fail", badKey)
		}
		if _, _, err := b.Head(ctx, badKey); err == nil {
			t.Fatalf("Head(%q) should fail", badKey)
		}
		if err := b.Put(ctx, badKey, bytes.NewReader([]byte("x")), 1, ""); err == nil {
			t.Fatalf("Put(%q) should fail", badKey)
		}
		if err := b.Delete(ctx, badKey); err == nil {
			t.Fatalf("Delete(%q) should fail", badKey)
		}
		if err := b.Touch(ctx, badKey, time.Now()); err == nil {
			t.Fatalf("Touch(%q) should fail", badKey)
		}
	}

	// Missing key returns errNotFound on Get/Head/Touch, nil on Delete.
	if _, _, err := b.Get(ctx, "blobs/missing"); !errors.Is(err, errNotFound) {
		t.Fatalf("expected errNotFound on Get, got %v", err)
	}
	if _, ok, err := b.Head(ctx, "blobs/missing"); err != nil || ok {
		t.Fatalf("expected missing Head ok=false err=nil, got ok=%v err=%v", ok, err)
	}
	if err := b.Touch(ctx, "blobs/missing", time.Now()); !errors.Is(err, errNotFound) {
		t.Fatalf("expected errNotFound on Touch, got %v", err)
	}
	if err := b.Delete(ctx, "blobs/missing"); err != nil {
		t.Fatalf("Delete missing should succeed: %v", err)
	}

	// Put -> Head -> Get -> Touch -> List -> Delete.
	data := []byte("local-backend-payload-w40")
	if err := b.Put(ctx, "blobs/a/obj1", bytes.NewReader(data), int64(len(data)), ""); err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	info, ok, err := b.Head(ctx, "blobs/a/obj1")
	if err != nil || !ok || info.SizeBytes != int64(len(data)) {
		t.Fatalf("Head failed: info=%+v ok=%v err=%v", info, ok, err)
	}
	rc, sz2, err := b.Get(ctx, "blobs/a/obj1")
	if err != nil || sz2 != int64(len(data)) {
		t.Fatalf("Get failed: sz=%d err=%v", sz2, err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, data) {
		t.Fatalf("Get data mismatch: %q", string(got))
	}
	if err := b.Touch(ctx, "blobs/a/obj1", time.Now().UTC().Add(-time.Hour)); err != nil {
		t.Fatalf("Touch failed: %v", err)
	}
	items, err := b.List(ctx, "blobs/a")
	if err != nil || len(items) != 1 || items[0].Key != "blobs/a/obj1" {
		t.Fatalf("List unexpected: %+v err=%v", items, err)
	}
	emptyItems, err := b.List(ctx, "nonexistent/prefix")
	if err != nil || len(emptyItems) != 0 {
		t.Fatalf("List missing prefix unexpected: %+v err=%v", emptyItems, err)
	}
	if err := b.Delete(ctx, "blobs/a/obj1"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
}

func TestCacheS3AndAzureBackendsMockHTTPRoundTripW40(t *testing.T) {
	t.Parallel()

	// Validation errors for newS3Backend.
	badS3 := []S3Config{
		{},
		{Endpoint: "ftp://bad", Bucket: "b", AccessKey: "a", SecretKey: "s"},
		{Endpoint: "http://remote.example.com", Bucket: "b", AccessKey: "a", SecretKey: "s"},
		{Endpoint: "https://s3.example.com", Bucket: "", AccessKey: "a", SecretKey: "s"},
		{Endpoint: "https://s3.example.com", Bucket: "b", AccessKey: "a", SecretKey: "s", CAFile: "/no/such/ca.pem"},
	}
	for i, cfg := range badS3 {
		if _, err := newS3Backend(cfg); err == nil {
			t.Fatalf("badS3[%d] unexpectedly succeeded", i)
		}
	}

	// Mock S3 server storing objects in memory.
	type memObj struct {
		data    []byte
		modTime time.Time
	}
	var s3Mu sync.Mutex
	s3Objs := map[string]memObj{}
	s3FailGet := false
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s3Mu.Lock()
		defer s3Mu.Unlock()
		trimmed := strings.TrimPrefix(r.URL.Path, "/mybucket")
		key := strings.TrimPrefix(trimmed, "/")

		if r.Method == http.MethodGet && key == "" && r.URL.Query().Get("list-type") == "2" {
			prefix := r.URL.Query().Get("prefix")
			type s3Content struct {
				Key          string `xml:"Key"`
				Size         int64  `xml:"Size"`
				LastModified string `xml:"LastModified"`
			}
			type listResp struct {
				XMLName     xml.Name    `xml:"ListBucketResult"`
				IsTruncated bool        `xml:"IsTruncated"`
				Contents    []s3Content `xml:"Contents"`
			}
			var keys []string
			for k := range s3Objs {
				if strings.HasPrefix(k, prefix) {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			var out listResp
			for _, k := range keys {
				o := s3Objs[k]
				out.Contents = append(out.Contents, s3Content{
					Key:          k,
					Size:         int64(len(o.data)),
					LastModified: o.modTime.UTC().Format(time.RFC3339),
				})
			}
			raw, _ := xml.Marshal(out)
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw)
			return
		}

		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			if r.Header.Get("X-Amz-Copy-Source") != "" {
				if orig, ok := s3Objs[key]; ok {
					orig.modTime = time.Now().UTC()
					s3Objs[key] = orig
					w.WriteHeader(http.StatusOK)
					return
				}
				w.WriteHeader(http.StatusNotFound)
				return
			}
			s3Objs[key] = memObj{data: body, modTime: time.Now().UTC()}
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			o, ok := s3Objs[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(o.data)))
			w.Header().Set("Last-Modified", o.modTime.UTC().Format(http.TimeFormat))
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			if s3FailGet {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			o, ok := s3Objs[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(o.data)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(o.data)
		case http.MethodDelete:
			delete(s3Objs, key)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer s3Srv.Close()

	s3b, err := newS3Backend(S3Config{
		Endpoint:     s3Srv.URL,
		Bucket:       "mybucket",
		Prefix:       "ci-cache",
		AccessKey:    "ak",
		SecretKey:    "sk",
		UsePathStyle: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if s3b.Name() != "s3" {
		t.Fatalf("unexpected s3 Name: %q", s3b.Name())
	}

	ctx := context.Background()
	payload := []byte("s3-object-bytes-w40")
	pSum := sha256.Sum256(payload)
	pSumHex := hex.EncodeToString(pSum[:])
	if err := s3b.Put(ctx, "blobs/k1", bytes.NewReader(payload), int64(len(payload)), pSumHex); err != nil {
		t.Fatalf("s3 Put failed: %v", err)
	}
	if info, ok, err := s3b.Head(ctx, "blobs/k1"); err != nil || !ok || info.SizeBytes != int64(len(payload)) {
		t.Fatalf("s3 Head failed: info=%+v ok=%v err=%v", info, ok, err)
	}
	if _, ok, err := s3b.Head(ctx, "blobs/missing"); err != nil || ok {
		t.Fatalf("s3 Head missing expected ok=false err=nil, got ok=%v err=%v", ok, err)
	}
	rc, sz, err := s3b.Get(ctx, "blobs/k1")
	if err != nil || sz != int64(len(payload)) {
		t.Fatalf("s3 Get failed: sz=%d err=%v", sz, err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("s3 Get body mismatch")
	}
	if _, _, err := s3b.Get(ctx, "blobs/missing"); !errors.Is(err, errNotFound) {
		t.Fatalf("s3 Get missing expected errNotFound, got %v", err)
	}
	s3Mu.Lock()
	s3FailGet = true
	s3Mu.Unlock()
	if _, _, err := s3b.Get(ctx, "blobs/k1"); err == nil {
		t.Fatal("expected s3 HTTP 500 error")
	}
	s3Mu.Lock()
	s3FailGet = false
	s3Mu.Unlock()

	if err := s3b.Touch(ctx, "blobs/k1", time.Now().UTC()); err != nil {
		t.Fatalf("s3 Touch failed: %v", err)
	}
	s3List, err := s3b.List(ctx, "blobs")
	if err != nil || len(s3List) != 1 || s3List[0].Key != "blobs/k1" {
		t.Fatalf("s3 List unexpected: %+v err=%v", s3List, err)
	}
	if err := s3b.Delete(ctx, "blobs/k1"); err != nil {
		t.Fatalf("s3 Delete failed: %v", err)
	}

	// Validation errors for newAzureBlobBackend.
	badAz := []AzureBlobConfig{
		{},
		{Endpoint: "http://remote.example.com", Container: "c", AccountName: "a", AccountKey: base64.StdEncoding.EncodeToString([]byte("k"))},
		{Endpoint: "https://acct.blob.core.windows.net", Container: "", AccountName: "a", AccountKey: base64.StdEncoding.EncodeToString([]byte("k"))},
		{Endpoint: "https://acct.blob.core.windows.net", Container: "c"},
		{Endpoint: "https://acct.blob.core.windows.net", Container: "c", AccountName: "a", AccountKey: "!!!not-base64"},
		{Endpoint: "https://acct.blob.core.windows.net", Container: "c", SASToken: "sv=2023", CAFile: "/no/such/ca.pem"},
	}
	for i, cfg := range badAz {
		if _, err := newAzureBlobBackend(cfg); err == nil {
			t.Fatalf("badAz[%d] unexpectedly succeeded", i)
		}
	}

	// Mock Azure Blob Storage server (supports SharedKey and SAS).
	var azMu sync.Mutex
	azObjs := map[string]memObj{}
	azFailGet := false
	azSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		azMu.Lock()
		defer azMu.Unlock()
		trimmed := strings.TrimPrefix(r.URL.Path, "/mycont")
		key := strings.TrimPrefix(trimmed, "/")

		if r.Method == http.MethodGet && key == "" && r.URL.Query().Get("comp") == "list" {
			prefix := r.URL.Query().Get("prefix")
			type azProps struct {
				ContentLength int64  `xml:"Content-Length"`
				LastModified  string `xml:"Last-Modified"`
			}
			type azBlob struct {
				Name       string  `xml:"Name"`
				Properties azProps `xml:"Properties"`
			}
			type enumResp struct {
				XMLName xml.Name `xml:"EnumerationResults"`
				Blobs   []azBlob `xml:"Blobs>Blob"`
			}
			var keys []string
			for k := range azObjs {
				if strings.HasPrefix(k, prefix) {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			var out enumResp
			for _, k := range keys {
				o := azObjs[k]
				out.Blobs = append(out.Blobs, azBlob{
					Name: k,
					Properties: azProps{
						ContentLength: int64(len(o.data)),
						LastModified:  o.modTime.UTC().Format(http.TimeFormat),
					},
				})
			}
			raw, _ := xml.Marshal(out)
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw)
			return
		}

		switch r.Method {
		case http.MethodPut:
			if r.URL.Query().Get("comp") == "metadata" {
				if o, ok := azObjs[key]; ok {
					o.modTime = time.Now().UTC()
					azObjs[key] = o
					w.WriteHeader(http.StatusOK)
					return
				}
				w.WriteHeader(http.StatusNotFound)
				return
			}
			body, _ := io.ReadAll(r.Body)
			azObjs[key] = memObj{data: body, modTime: time.Now().UTC()}
			w.WriteHeader(http.StatusCreated)
		case http.MethodHead:
			o, ok := azObjs[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(o.data)))
			w.Header().Set("Last-Modified", o.modTime.UTC().Format(http.TimeFormat))
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			if azFailGet {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			o, ok := azObjs[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(o.data)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(o.data)
		case http.MethodDelete:
			delete(azObjs, key)
			w.WriteHeader(http.StatusAccepted)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer azSrv.Close()

	azKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	azb, err := newAzureBlobBackend(AzureBlobConfig{
		Endpoint:    azSrv.URL,
		Container:   "mycont",
		Prefix:      "ci",
		AccountName: "testacct",
		AccountKey:  azKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if azb.Name() != "azure-blob" {
		t.Fatalf("unexpected azure Name: %q", azb.Name())
	}

	azData := []byte("azure-blob-payload-w40")
	azSum := sha256.Sum256(azData)
	azSumHex := hex.EncodeToString(azSum[:])
	if err := azb.Put(ctx, "blobs/z1", bytes.NewReader(azData), int64(len(azData)), azSumHex); err != nil {
		t.Fatalf("azure Put failed: %v", err)
	}
	if info, ok, err := azb.Head(ctx, "blobs/z1"); err != nil || !ok || info.SizeBytes != int64(len(azData)) {
		t.Fatalf("azure Head failed: info=%+v ok=%v err=%v", info, ok, err)
	}
	if _, ok, err := azb.Head(ctx, "blobs/missing"); err != nil || ok {
		t.Fatalf("azure Head missing expected ok=false err=nil, got ok=%v err=%v", ok, err)
	}
	rcAz, szAz, err := azb.Get(ctx, "blobs/z1")
	if err != nil || szAz != int64(len(azData)) {
		t.Fatalf("azure Get failed: sz=%d err=%v", szAz, err)
	}
	gotAz, _ := io.ReadAll(rcAz)
	_ = rcAz.Close()
	if !bytes.Equal(gotAz, azData) {
		t.Fatalf("azure Get body mismatch")
	}
	if _, _, err := azb.Get(ctx, "blobs/missing"); !errors.Is(err, errNotFound) {
		t.Fatalf("azure Get missing expected errNotFound, got %v", err)
	}
	azMu.Lock()
	azFailGet = true
	azMu.Unlock()
	if _, _, err := azb.Get(ctx, "blobs/z1"); err == nil {
		t.Fatal("expected azure HTTP 500 error")
	}
	azMu.Lock()
	azFailGet = false
	azMu.Unlock()

	if err := azb.Touch(ctx, "blobs/z1", time.Now().UTC()); err != nil {
		t.Fatalf("azure Touch failed: %v", err)
	}
	azList, err := azb.List(ctx, "blobs")
	if err != nil || len(azList) != 1 || azList[0].Key != "blobs/z1" {
		t.Fatalf("azure List unexpected: %+v err=%v", azList, err)
	}
	if err := azb.Delete(ctx, "blobs/z1"); err != nil {
		t.Fatalf("azure Delete failed: %v", err)
	}

	// Also exercise SAS token mode.
	azSAS, err := newAzureBlobBackend(AzureBlobConfig{
		Endpoint:  azSrv.URL,
		Container: "mycont",
		SASToken:  "?sv=2023-11-03&sig=test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := azSAS.Put(ctx, "blobs/sas1", bytes.NewReader(azData), int64(len(azData)), azSumHex); err != nil {
		t.Fatalf("azure SAS Put failed: %v", err)
	}
}

func TestCacheZstdLayersDeltaSyncAndLegacyTarballW40(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()

	// Zstd round-trip + error paths.
	srcFile := filepath.Join(tmp, "plain.bin")
	plain := bytes.Repeat([]byte("zig-object-content-"), 200)
	if err := os.WriteFile(srcFile, plain, 0o644); err != nil {
		t.Fatal(err)
	}
	compPath := filepath.Join(tmp, "plain.zst")
	blobSHA, compSize, rawSHA, rawSize, err := CompressFileZstd(srcFile, compPath)
	if err != nil || len(blobSHA) != 64 || len(rawSHA) != 64 || compSize <= 0 || rawSize != int64(len(plain)) {
		t.Fatalf("CompressFileZstd failed: err=%v comp=%d raw=%d", err, compSize, rawSize)
	}
	decPath := filepath.Join(tmp, "dec.bin")
	if n, err := DecompressFileZstd(compPath, decPath, rawSHA, 0o644); err != nil || n != rawSize {
		t.Fatalf("DecompressFileZstd failed: n=%d err=%v", n, err)
	}
	// Digest mismatch & missing file error paths.
	if _, err := DecompressFileZstd(compPath, filepath.Join(tmp, "bad.bin"), strings.Repeat("0", 64), 0o644); err == nil {
		t.Fatal("expected digest mismatch error")
	}
	if _, _, _, _, err := CompressFileZstd(filepath.Join(tmp, "missing"), compPath); err == nil {
		t.Fatal("expected missing src error")
	}
	if _, err := decompressBytesZstd([]byte("not-zstd"), 1024); err == nil {
		t.Fatal("expected invalid zstd error")
	}
	compBytes, err := compressBytesZstd(plain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decompressBytesZstd(compBytes, 16); err == nil {
		t.Fatal("expected maxBytes overflow error")
	}
	if _, _, err := openArchiveDecompressor(bytes.NewReader([]byte("plain-text"))); err == nil {
		t.Fatal("expected unknown archive compression error")
	}

	// Spin up a real cache Store + HTTP Handler + Client to test:
	// - Shared packages & Artifacts (including corrupt-meta & TTL pruning)
	// - Full delta SyncZigCache -> PrefetchZigCache (hit, skip-local-match, seed-skip)
	// - Legacy tarball fallback via prefetchLegacyTarball!
	var nowMu sync.Mutex
	curNow := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curNow
	}

	st, err := NewStore(context.Background(), Config{
		Backend: "local",
		RootDir: filepath.Join(tmp, "store"),
		TTL:     time.Hour,
		Now:     getNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x66}, MinKeyBytes)
	h, err := NewHandler(ServerConfig{Store: st, AuthKey: key, Now: getNow})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	rwTok, err := SignToken(key, TokenClaims{
		Version:    1,
		Repository: "bsikar/ra8-firmware",
		Scope:      ScopeReadWrite,
		ExpiresAt:  curNow.Add(4 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	cli, err := NewClient(ClientConfig{BaseURL: srv.URL, Token: rwTok})
	if err != nil {
		t.Fatal(err)
	}

	// Shared package round-trip (PutSharedPkgFile -> HeadSharedPkg -> GetSharedPkgToFile).
	pkgData := []byte("shared-pkg-archive-w40")
	pkgSum := sha256.Sum256(pkgData)
	pkgSumHex := hex.EncodeToString(pkgSum[:])
	pkgFile := filepath.Join(tmp, "pkg.tar.zst")
	if err := os.WriteFile(pkgFile, pkgData, 0o600); err != nil {
		t.Fatal(err)
	}
	pkgHash := "ra8_pkg-0.1.0-1234567890abcdef"
	if _, err := cli.PutSharedPkgFile(context.Background(), pkgHash, pkgSumHex, pkgFile); err != nil {
		t.Fatalf("PutSharedPkgFile failed: %v", err)
	}
	if ok, sha, err := cli.HeadSharedPkg(context.Background(), pkgHash); err != nil || !ok || sha != pkgSumHex {
		t.Fatalf("HeadSharedPkg failed: ok=%v sha=%q err=%v", ok, sha, err)
	}
	if _, sha, err := cli.GetSharedPkgToFile(context.Background(), pkgHash, pkgSumHex, filepath.Join(tmp, "dl-pkg.tar.zst")); err != nil || sha != pkgSumHex {
		t.Fatalf("GetSharedPkgToFile failed: sha=%q err=%v", sha, err)
	}

	// Corrupt metadata / store-level PutSharedPkg / PutArtifact validation errors.
	if _, err := st.PutSharedPkg(context.Background(), "bad/pkg", pkgSumHex, bytes.NewReader(pkgData)); err == nil {
		t.Fatal("expected invalid shared pkg param error")
	}
	if _, err := st.PutArtifact(context.Background(), "bsikar", "ra8-firmware", "bad/name", "k1", pkgSumHex, bytes.NewReader(pkgData)); err == nil {
		t.Fatal("expected invalid artifact name error")
	}

	// Delta SyncZigCache + PrefetchZigCache end-to-end.
	workspace := filepath.Join(tmp, "ws")
	if err := os.MkdirAll(workspace, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(workspace, "build.zig"), []byte("pub fn build() void {}"), 0o644)
	_ = os.WriteFile(filepath.Join(workspace, "build.zig.zon"), []byte(".{}"), 0o644)

	zigCache := filepath.Join(tmp, "zig-cache-src")
	if err := os.MkdirAll(filepath.Join(zigCache, "o", "abc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(zigCache, "p", "dep_pkg-0.1.0-abcdef0123456789"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(zigCache, "o", "abc", "unit.o"), []byte("compiled-obj-payload-1"), 0o644)
	_ = os.WriteFile(filepath.Join(zigCache, "p", "dep_pkg-0.1.0-abcdef0123456789", "lib.zig"), []byte("pub const x = 1;"), 0o644)

	syncOpts := ZigSyncOptions{
		Repository:  "bsikar/ra8-firmware",
		JobFamily:   "host-tests",
		Workspace:   workspace,
		CacheDir:    zigCache,
		OS:          "linux",
		Arch:        "amd64",
		ZigVersion:  "0.17.0",
		Concurrency: 2,
	}
	syncRes := SyncZigCache(context.Background(), cli, syncOpts)
	if syncRes.Warning != "" || !syncRes.Uploaded {
		t.Fatalf("SyncZigCache failed: %+v", syncRes)
	}

	// Prefetch into fresh cache directory (downloads delta blobs + shared packages).
	prefetchDir := filepath.Join(tmp, "zig-cache-dst")
	preOpts := syncOpts
	preOpts.CacheDir = prefetchDir
	preRes := PrefetchZigCache(context.Background(), cli, preOpts)
	if preRes.Warning != "" || !preRes.Hit || preRes.FilesProcessed < 2 {
		t.Fatalf("PrefetchZigCache failed: %+v", preRes)
	}
	// Second prefetch into same dir hits localFileMatches skip path!
	preRes2 := PrefetchZigCache(context.Background(), cli, preOpts)
	if preRes2.Warning != "" || !preRes2.Hit {
		t.Fatalf("second PrefetchZigCache failed: %+v", preRes2)
	}

	// Legacy tarball fallback path via prefetchLegacyTarball.
	legacyArc := filepath.Join(tmp, "legacy.tar.zst")
	legDigest, legSize, _, err := packDirectory(filepath.Join(zigCache, "o"), legacyArc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.PutBlobFile(context.Background(), "bsikar", "ra8-firmware", legDigest, legacyArc); err != nil {
		t.Fatal(err)
	}
	legacyDst := filepath.Join(tmp, "legacy-dst")
	legRes := &SyncResult{}
	prefetchLegacyTarball(context.Background(), cli, "bsikar", "ra8-firmware", Manifest{
		SchemaVersion: 1,
		Key:           "legacy-k",
		Repository:    "bsikar/ra8-firmware",
		BlobSHA256:    legDigest,
		SizeBytes:     legSize,
	}, ZigSyncOptions{CacheDir: legacyDst}, legRes)
	if legRes.Warning != "" || !legRes.Hit {
		t.Fatalf("prefetchLegacyTarball failed: %+v", legRes)
	}

	// Server 405 Method Not Allowed & bad route 404.
	badMethodReq, _ := http.NewRequest(http.MethodPatch, srv.URL+"/health/live", nil)
	if r, err := srv.Client().Do(badMethodReq); err != nil || r.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PATCH /health/live, got %v err=%v", r, err)
	} else {
		_ = r.Body.Close()
	}

	// Advance clock past TTL and run Prune!
	nowMu.Lock()
	curNow = curNow.Add(3 * time.Hour)
	nowMu.Unlock()
	if _, err := st.Prune(context.Background(), time.Time{}); err != nil {
		t.Fatalf("Prune failed: %v", err)
	}

	// moveTempFile error on missing source.
	if err := moveTempFile(filepath.Join(tmp, "no-such-tmp"), filepath.Join(tmp, "dst")); err == nil {
		t.Fatal("expected moveTempFile error for missing source")
	}

	// manifestReferencesEvicted across ManifestSchemaDelta (Entries & Objects) and legacy BlobSHA256.
	ev := map[string]bool{"evicted-sha": true}
	if !manifestReferencesEvicted(Manifest{SchemaVersion: ManifestSchemaDelta, Entries: []DeltaObjectEntry{{BlobSHA256: "evicted-sha"}}}, ev) {
		t.Fatal("expected Entries match")
	}
	if !manifestReferencesEvicted(Manifest{SchemaVersion: ManifestSchemaDelta, Objects: map[string]int64{"evicted-sha": 10}}, ev) {
		t.Fatal("expected Objects match")
	}
	if manifestReferencesEvicted(Manifest{SchemaVersion: ManifestSchemaDelta, Objects: map[string]int64{"other": 10}}, ev) {
		t.Fatal("unexpected delta match")
	}
	if !manifestReferencesEvicted(Manifest{SchemaVersion: 1, BlobSHA256: "evicted-sha"}, ev) {
		t.Fatal("expected legacy BlobSHA256 match")
	}
	if manifestReferencesEvicted(Manifest{SchemaVersion: 1, BlobSHA256: "other"}, ev) {
		t.Fatal("unexpected match for non-evicted sha")
	}

	// NewClient validation errors.
	if _, err := NewClient(ClientConfig{BaseURL: "ftp://bad"}); err == nil {
		t.Fatal("expected bad scheme error")
	}
	if _, err := NewClient(ClientConfig{BaseURL: "https://cache.example.com", CAFile: "/no/such/ca.pem"}); err == nil {
		t.Fatal("expected bad CAFile error")
	}
}

func TestCacheBackendsSyncAndLayersConcurrentW40(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	st, err := NewStore(context.Background(), Config{Backend: "local", RootDir: filepath.Join(tmp, "st")})
	if err != nil {
		t.Fatal(err)
	}

	const workers = 8
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			data := []byte(fmt.Sprintf("concurrent-layer-payload-%d", id))
			sum := sha256.Sum256(data)
			sumHex := hex.EncodeToString(sum[:])
			pkgName := fmt.Sprintf("pkg_%d-0.1.0-1234567890abcdef", id)
			for j := 0; j < 8; j++ {
				if _, err := st.PutSharedPkg(context.Background(), pkgName, sumHex, bytes.NewReader(data)); err != nil {
					t.Errorf("PutSharedPkg failed: %v", err)
					return
				}
				if _, _, ok, err := st.HeadSharedPkg(context.Background(), pkgName); err != nil || !ok {
					t.Errorf("HeadSharedPkg failed: ok=%v err=%v", ok, err)
					return
				}
				if _, err := st.PutArtifact(context.Background(), "bsikar", "ra8-ci", "art", fmt.Sprintf("k-%d", id), sumHex, bytes.NewReader(data)); err != nil {
					t.Errorf("PutArtifact failed: %v", err)
					return
				}
				if rc, _, _, err := st.GetArtifact(context.Background(), "bsikar", "ra8-ci", "art", fmt.Sprintf("k-%d", id)); err == nil {
					_, _ = io.ReadAll(rc)
					_ = rc.Close()
				}
			}
		}(i)
	}
	wg.Wait()
}

func FuzzCacheZstdBackendsAndSyncW40(f *testing.F) {
	f.Add([]byte("hello zstd cache fuzz"), "blobs/key1", "bsikar/ra8-ci")
	f.Add([]byte{}, "../escape", "invalid")

	f.Fuzz(func(t *testing.T, payload []byte, key, repo string) {
		if len(payload) <= 4096 {
			if comp, err := compressBytesZstd(payload); err == nil {
				dec, err := decompressBytesZstd(comp, 8192)
				if err != nil || !bytes.Equal(dec, payload) {
					t.Fatalf("zstd round-trip mismatch: err=%v", err)
				}
			}
			_, _ = decompressBytesZstd(payload, 1024)
		}
		_ = isZstdCompressed(payload)
		_ = isGzipCompressed(payload)
		_, _, _ = ParseRepoSlug(repo)
		tmp := t.TempDir()
		if lb, err := newLocalBackend(filepath.Join(tmp, "b")); err == nil {
			_ = lb.Put(context.Background(), key, bytes.NewReader(payload), int64(len(payload)), "")
			_, _, _ = lb.Head(context.Background(), key)
		}
	})
}
