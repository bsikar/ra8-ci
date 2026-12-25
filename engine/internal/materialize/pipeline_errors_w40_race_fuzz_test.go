// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package materialize

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/cache"
)

func makeGzipTarW40(t *testing.T, files []struct {
	name string
	body string
	typ  byte
	mode int64
	link string
}) []byte {
	t.Helper()
	var tbuf bytes.Buffer
	tw := tar.NewWriter(&tbuf)
	for _, f := range files {
		typ := f.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     f.name,
			Typeflag: typ,
			Mode:     f.mode,
			Size:     int64(len(f.body)),
			Linkname: f.link,
		}
		if typ != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write([]byte(f.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	var gbuf bytes.Buffer
	gw := gzip.NewWriter(&gbuf)
	if _, err := gw.Write(tbuf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return gbuf.Bytes()
}

func TestMaterializeFullPipelineCacheAndRedirectsW40(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	commit := strings.Repeat("a", 40)
	wantHash := "ra8_emulator-0.1.0-1234567890abcdef1234"
	archive := makeGzipTarW40(t, []struct {
		name string
		body string
		typ  byte
		mode int64
		link string
	}{
		{name: "ra8-emulator-" + commit + "/", typ: tar.TypeDir, mode: 0o755},
		{name: "ra8-emulator-" + commit + "/build.zig.zon", body: ".{}", typ: tar.TypeReg, mode: 0o644},
		{name: "ra8-emulator-" + commit + "/tool.sh", body: "#!/bin/sh\n", typ: tar.TypeReg, mode: 0o755},
	})

	// Mock archive server with valid redirect, excessive redirect, and direct serve.
	var fetches int
	var mu sync.Mutex
	archiveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/bsikar/ra8-emulator/archive/"):
			mu.Lock()
			fetches++
			mu.Unlock()
			http.Redirect(w, r, "/final-archive.tar.gz", http.StatusFound)
		case r.URL.Path == "/final-archive.tar.gz":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(archive)
		case strings.HasPrefix(r.URL.Path, "/bsikar/fw-rpc/archive/"):
			http.Redirect(w, r, "/loop/next", http.StatusFound)
		case strings.HasPrefix(r.URL.Path, "/loop/"):
			http.Redirect(w, r, "/loop/next", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer archiveSrv.Close()

	// Spin up an in-process Layer-1 cache server to exercise both cache miss->upload and cache hit!
	cacheStore, err := cache.NewStore(context.Background(), cache.Config{
		Backend: "local",
		RootDir: filepath.Join(tmp, "cache-store"),
	})
	if err != nil {
		t.Fatal(err)
	}
	authKey := bytes.Repeat([]byte{0x22}, cache.MinKeyBytes)
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	cacheHandler, err := cache.NewHandler(cache.ServerConfig{
		Store:   cacheStore,
		AuthKey: authKey,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	cacheSrv := httptest.NewServer(cacheHandler)
	defer cacheSrv.Close()

	rwTok, err := cache.SignToken(authKey, cache.TokenClaims{
		Version:    1,
		Repository: "bsikar/ra8-ci",
		Scope:      cache.ScopeReadWrite,
		ExpiresAt:  now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	cacheCli, err := cache.NewClient(cache.ClientConfig{BaseURL: cacheSrv.URL, Token: rwTok})
	if err != nil {
		t.Fatal(err)
	}

	cand := CandidateSpec{
		Name:            "ra8_emulator",
		Repo:            "ra8-emulator",
		Commit:          commit,
		ExpectedZigHash: wantHash,
	}

	// Run 1: cache miss -> HTTP redirect fetch -> upload to cache -> extract + receipt.
	recPath := filepath.Join(tmp, "dep-receipt.json")
	rec1, err := Materialize(context.Background(), Options{
		Candidates:   []CandidateSpec{cand},
		SystemDir:    filepath.Join(tmp, "sys"),
		CandidateDir: filepath.Join(tmp, "cands-1"),
		ReceiptPath:  recPath,
		HTTPBaseURL:  archiveSrv.URL,
		CacheClient:  cacheCli,
		Now:          func() time.Time { return now },
		ComputeZigHash: func(_ context.Context, _ string) (string, error) {
			return wantHash, nil
		},
	})
	if err != nil {
		t.Fatalf("Materialize run 1 failed: %v", err)
	}
	if len(rec1.Candidates) != 1 || rec1.Candidates[0].FilesExtracted != 2 {
		t.Fatalf("unexpected run 1 receipt: %+v", rec1)
	}
	if _, err := os.Stat(recPath); err != nil {
		t.Fatalf("expected receipt file: %v", err)
	}

	// Run 2: pre-populate Layer-1 shared pkg cache, then verify cache hit path!
	arcFileTmp := filepath.Join(tmp, "cached-pkg.tar.gz")
	if err := os.WriteFile(arcFileTmp, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cacheCli.PutSharedPkgFile(context.Background(), wantHash, rec1.Candidates[0].ArchiveSHA256, arcFileTmp); err != nil {
		t.Fatalf("PutSharedPkgFile failed: %v", err)
	}
	rec2, err := Materialize(context.Background(), Options{
		Candidates:   []CandidateSpec{cand},
		SystemDir:    filepath.Join(tmp, "sys"),
		CandidateDir: filepath.Join(tmp, "cands-2"),
		HTTPBaseURL:  archiveSrv.URL,
		CacheClient:  cacheCli,
		ComputeZigHash: func(_ context.Context, _ string) (string, error) {
			return wantHash, nil
		},
	})
	if err != nil {
		t.Fatalf("Materialize run 2 (cache hit) failed: %v", err)
	}
	if !strings.HasPrefix(rec2.Candidates[0].Source, "layer1-cache:") {
		t.Fatalf("expected layer1-cache hit, got source=%q", rec2.Candidates[0].Source)
	}

	// Run 3: hash mismatch hard-fails with ErrZigHashMismatch.
	if _, err := Materialize(context.Background(), Options{
		Candidates:   []CandidateSpec{cand},
		SystemDir:    filepath.Join(tmp, "sys"),
		CandidateDir: filepath.Join(tmp, "cands-bad"),
		HTTPBaseURL:  archiveSrv.URL,
		ComputeZigHash: func(_ context.Context, _ string) (string, error) {
			return "wrong-hash-0.0.0-deadbeef", nil
		},
	}); !errors.Is(err, ErrZigHashMismatch) {
		t.Fatalf("expected ErrZigHashMismatch, got %v", err)
	}

	// Run 4: duplicate candidate name hard-fails with ErrInvalidCandidate.
	if _, err := Materialize(context.Background(), Options{
		Candidates:   []CandidateSpec{cand, cand},
		SystemDir:    filepath.Join(tmp, "sys"),
		CandidateDir: filepath.Join(tmp, "cands-dup"),
		HTTPBaseURL:  archiveSrv.URL,
	}); !errors.Is(err, ErrInvalidCandidate) {
		t.Fatalf("expected duplicate candidate ErrInvalidCandidate, got %v", err)
	}

	// Redirect loop exceeds maxArchiveRedirects (exercises default HTTP client CheckRedirect).
	if _, err := Materialize(context.Background(), Options{
		Candidates: []CandidateSpec{{
			Name:            "loop_cand",
			Repo:            "fw-rpc",
			Commit:          commit,
			ExpectedZigHash: wantHash,
		}},
		SystemDir:    filepath.Join(tmp, "sys"),
		CandidateDir: filepath.Join(tmp, "cands-loop"),
		HTTPBaseURL:  archiveSrv.URL,
	}); err == nil {
		t.Fatal("expected redirect loop error")
	}

	// computeZigFetchHash with a fake zig executable script (Unix).
	if runtime.GOOS != "windows" {
		fakeZig := filepath.Join(tmp, "fake-zig.sh")
		if err := os.WriteFile(fakeZig, []byte("#!/bin/sh\nprintf '%s\\n' '"+wantHash+"'\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		arcFile := filepath.Join(tmp, "pkg.tar.gz")
		if err := os.WriteFile(arcFile, archive, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := computeZigFetchHash(context.Background(), fakeZig, arcFile)
		if err != nil || got != wantHash {
			t.Fatalf("computeZigFetchHash fake zig got %q err=%v", got, err)
		}
		failZig := filepath.Join(tmp, "fail-zig.sh")
		if err := os.WriteFile(failZig, []byte("#!/bin/sh\necho boom >&2\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := computeZigFetchHash(context.Background(), failZig, arcFile); err == nil {
			t.Fatal("expected non-zero zig fetch error")
		}
	}
}

func TestMaterializeUnsafeTarVariantsW40(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	// Multiple top-level roots do not strip root and extract both files cleanly.
	multiRaw := makeGzipTarW40(t, []struct {
		name string
		body string
		typ  byte
		mode int64
		link string
	}{
		{name: "root-a/a.txt", body: "a", typ: tar.TypeReg, mode: 0o644},
		{name: "root-b/b.txt", body: "b", typ: tar.TypeReg, mode: 0o644},
	})
	multiPath := filepath.Join(tmp, "multi.tar.gz")
	if err := os.WriteFile(multiPath, multiRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := extractArchiveStripSingleRoot(multiPath, filepath.Join(tmp, "out-multi")); err != nil || n != 2 {
		t.Fatalf("multi-root extract expected n=2 err=nil, got n=%d err=%v", n, err)
	}

	cases := []struct {
		name  string
		files []struct {
			name string
			body string
			typ  byte
			mode int64
			link string
		}
	}{
		{
			name: "hardlink",
			files: []struct {
				name string
				body string
				typ  byte
				mode int64
				link string
			}{
				{name: "root/a.txt", body: "a", typ: tar.TypeReg, mode: 0o644},
				{name: "root/hl", typ: tar.TypeLink, mode: 0o644, link: "root/a.txt"},
			},
		},
		{
			name: "fifo",
			files: []struct {
				name string
				body string
				typ  byte
				mode int64
				link string
			}{
				{name: "root/pipe", typ: tar.TypeFifo, mode: 0o644},
			},
		},
		{
			name: "traversal",
			files: []struct {
				name string
				body string
				typ  byte
				mode int64
				link string
			}{
				{name: "root/../../evil.txt", body: "x", typ: tar.TypeReg, mode: 0o644},
			},
		},
	}

	for _, tc := range cases {
		raw := makeGzipTarW40(t, tc.files)
		p := filepath.Join(tmp, tc.name+".tar.gz")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := extractArchiveStripSingleRoot(p, filepath.Join(tmp, "out-"+tc.name)); !errors.Is(err, ErrUnsafeArchive) {
			t.Fatalf("%s: expected ErrUnsafeArchive, got %v", tc.name, err)
		}
	}

	// Truncated gzip stream must fail.
	truncPath := filepath.Join(tmp, "trunc.tar.gz")
	if err := os.WriteFile(truncPath, []byte{0x1F, 0x8B, 0x08, 0x00, 0x01}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := extractArchiveStripSingleRoot(truncPath, filepath.Join(tmp, "out-trunc")); err == nil {
		t.Fatal("expected error on truncated gzip")
	}
}

func TestMaterializePipelineConcurrentW40(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	commit := strings.Repeat("b", 40)
	wantHash := "fw_rpc-0.1.0-abcdef0123456789abcd"
	archive := makeGzipTarW40(t, []struct {
		name string
		body string
		typ  byte
		mode int64
		link string
	}{
		{name: "fw-rpc-" + commit + "/build.zig", body: "pub fn build() void {}", typ: tar.TypeReg, mode: 0o644},
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(archive)
	}))
	defer srv.Close()

	const workers = 8
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			wdir := filepath.Join(tmp, fmt.Sprintf("w-%d", id))
			rec, err := Materialize(context.Background(), Options{
				Candidates: []CandidateSpec{{
					Name:            "fw_rpc",
					Repo:            "fw-rpc",
					Commit:          commit,
					ExpectedZigHash: wantHash,
				}},
				SystemDir:    filepath.Join(wdir, "sys"),
				CandidateDir: filepath.Join(wdir, "cands"),
				ReceiptPath:  filepath.Join(wdir, "receipt.json"),
				HTTPBaseURL:  srv.URL,
				ComputeZigHash: func(_ context.Context, _ string) (string, error) {
					return wantHash, nil
				},
			})
			if err != nil || len(rec.Candidates) != 1 {
				t.Errorf("worker %d Materialize failed: rec=%+v err=%v", id, rec, err)
			}
		}(i)
	}
	wg.Wait()
}

func FuzzMaterializeEndToEndW40(f *testing.F) {
	f.Add("pkg/src/main.zig", "hello world")
	f.Add("root/a/b.txt", "")

	f.Fuzz(func(t *testing.T, entryName, body string) {
		if len(entryName) > 128 || len(body) > 2048 || strings.ContainsRune(entryName, 0) {
			return
		}
		var tbuf bytes.Buffer
		tw := tar.NewWriter(&tbuf)
		_ = tw.WriteHeader(&tar.Header{
			Name:     entryName,
			Typeflag: tar.TypeReg,
			Mode:     0o644,
			Size:     int64(len(body)),
		})
		_, _ = tw.Write([]byte(body))
		_ = tw.Close()
		var gbuf bytes.Buffer
		gw := gzip.NewWriter(&gbuf)
		_, _ = gw.Write(tbuf.Bytes())
		_ = gw.Close()

		tmp := t.TempDir()
		p := filepath.Join(tmp, "fuzz.tar.gz")
		if err := os.WriteFile(p, gbuf.Bytes(), 0o600); err == nil {
			_, _ = extractArchiveStripSingleRoot(p, filepath.Join(tmp, "out"))
		}
	})
}
