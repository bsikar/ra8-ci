// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package materialize

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func buildTarBytesW31(t *testing.T, entries []struct {
	name string
	body string
	typ  byte
	mode int64
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: typ,
			Mode:     e.mode,
			Size:     int64(len(e.body)),
		}
		if typ == tar.TypeDir {
			hdr.Size = 0
		}
		if typ == tar.TypeSymlink {
			hdr.Linkname = "/etc/passwd"
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %q: %v", e.name, err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("write tar body %q: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	return buf.Bytes()
}

func compressGzipW31(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func compressZstdW31(t *testing.T, raw []byte) []byte {
	t.Helper()
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	return enc.EncodeAll(raw, nil)
}

func TestMaterializeValidationAndHelpersW31(t *testing.T) {
	t.Parallel()

	goodSHA := strings.Repeat("a", 40)
	goodHash := "ra8_emulator-0.1.0-1234567890abcdef1234"

	norm, err := (CandidateSpec{
		Repo:            "ra8-emulator",
		Commit:          strings.ToUpper(goodSHA),
		ExpectedZigHash: goodHash,
	}).Validate()
	if err != nil {
		t.Fatalf("valid candidate failed: %v", err)
	}
	if norm.Name != "ra8-emulator" || norm.Commit != goodSHA {
		t.Fatalf("unexpected normalized candidate: %+v", norm)
	}

	badCands := []CandidateSpec{
		{Repo: "evil-repo", Commit: goodSHA, ExpectedZigHash: goodHash},
		{Name: "bad..name", Repo: "ra8-emulator", Commit: goodSHA, ExpectedZigHash: goodHash},
		{Name: "ra8-emulator", Repo: "ra8-emulator", Commit: "short", ExpectedZigHash: goodHash},
		{Name: "ra8-emulator", Repo: "ra8-emulator", Commit: goodSHA, ExpectedZigHash: "bad/hash"},
	}
	for i, c := range badCands {
		if _, err := c.Validate(); !errors.Is(err, ErrInvalidCandidate) {
			t.Fatalf("badCands[%d] expected ErrInvalidCandidate, got %v", i, err)
		}
	}

	u, err := ArchiveURL("", "fw-rpc", goodSHA)
	if err != nil || !strings.HasPrefix(u, defaultGitHubBaseURL+"/bsikar/fw-rpc/archive/"+goodSHA) {
		t.Fatalf("unexpected default ArchiveURL: %q err=%v", u, err)
	}
	uCustom, err := ArchiveURL("http://127.0.0.1:9999///", "ra8-target-model", strings.ToUpper(goodSHA))
	if err != nil || uCustom != "http://127.0.0.1:9999/bsikar/ra8-target-model/archive/"+goodSHA+".tar.gz" {
		t.Fatalf("unexpected custom ArchiveURL: %q err=%v", uCustom, err)
	}
	if _, err := ArchiveURL("", "unknown", goodSHA); !errors.Is(err, ErrInvalidCandidate) {
		t.Fatalf("expected disallowed repo error, got %v", err)
	}
	if _, err := ArchiveURL("", "fw-rpc", "zzz"); !errors.Is(err, ErrInvalidCandidate) {
		t.Fatalf("expected invalid commit error, got %v", err)
	}

	if got, err := ValidateOptimize(""); err != nil || got != "ReleaseSafe" {
		t.Fatalf("empty optimize got %q err=%v", got, err)
	}
	if got, err := ValidateOptimize("ReleaseFast"); err != nil || got != "ReleaseFast" {
		t.Fatalf("ReleaseFast got %q err=%v", got, err)
	}
	if _, err := ValidateOptimize("Debug"); !errors.Is(err, ErrInvalidCandidate) {
		t.Fatalf("expected invalid optimize error, got %v", err)
	}

	args := BuildStage2Args("", "/sys/p", "ReleaseSafe", []MaterializedCandidate{{ForkPath: "/cand/a"}})
	if len(args) != 7 || args[2] != "tools/eil_harness/build.zig" || args[5] != "--fork=/cand/a" {
		t.Fatalf("unexpected BuildStage2Args: %v", args)
	}

	for _, bad := range []string{"", ".", "/", "/etc/passwd", "..", "../escape", "a\x00b"} {
		if _, ok := safeRelativePath(bad); ok {
			t.Fatalf("safeRelativePath accepted unsafe %q", bad)
		}
	}
	if rel, ok := safeRelativePath("./root/src/main.zig"); !ok || rel != "root/src/main.zig" {
		t.Fatalf("unexpected safeRelativePath: %q ok=%v", rel, ok)
	}

	// detectArchiveExtension & writeReceiptAtomic.
	tmp := t.TempDir()
	if _, err := detectArchiveExtension(filepath.Join(tmp, "missing")); err == nil {
		t.Fatal("expected missing archive error")
	}
	gzPath := filepath.Join(tmp, "a.bin")
	if err := os.WriteFile(gzPath, []byte{0x1F, 0x8B, 0x08, 0x00}, 0o600); err != nil {
		t.Fatal(err)
	}
	if ext, err := detectArchiveExtension(gzPath); err != nil || ext != ".tar.gz" {
		t.Fatalf("gzip ext got %q err=%v", ext, err)
	}
	zstPath := filepath.Join(tmp, "b.bin")
	if err := os.WriteFile(zstPath, []byte{0x28, 0xB5, 0x2F, 0xFD, 0x00}, 0o600); err != nil {
		t.Fatal(err)
	}
	if ext, err := detectArchiveExtension(zstPath); err != nil || ext != ".tar.zst" {
		t.Fatalf("zstd ext got %q err=%v", ext, err)
	}
	unkPath := filepath.Join(tmp, "c.bin")
	if err := os.WriteFile(unkPath, []byte("plain"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := detectArchiveExtension(unkPath); !errors.Is(err, ErrUnsafeArchive) {
		t.Fatalf("expected ErrUnsafeArchive for unknown header, got %v", err)
	}

	recPath := filepath.Join(tmp, "nested", "dep-receipt.json")
	rec := Receipt{
		SchemaVersion: 1,
		Candidates: []MaterializedCandidate{
			{Name: "z-cand", Repo: "fw-rpc"},
			{Name: "a-cand", Repo: "ra8-emulator"},
		},
	}
	if err := writeReceiptAtomic(recPath, rec); err != nil {
		t.Fatalf("writeReceiptAtomic failed: %v", err)
	}
	rawRec, err := os.ReadFile(recPath)
	if err != nil || !strings.Contains(string(rawRec), "a-cand") {
		t.Fatalf("receipt read failed: %v", err)
	}
	if err := writeReceiptAtomic(filepath.Join(recPath, "child.json"), rec); err == nil {
		t.Fatal("expected error writing receipt beneath regular file")
	}
}

func TestMaterializeExtractDownloadAndErrorsW31(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	tarBytes := buildTarBytesW31(t, []struct {
		name string
		body string
		typ  byte
		mode int64
	}{
		{name: "pkg-root/", typ: tar.TypeDir, mode: 0o755},
		{name: "pkg-root/build.zig.zon", body: ".{}", typ: tar.TypeReg, mode: 0},
	})
	gzArchive := compressGzipW31(t, tarBytes)
	zstArchive := compressZstdW31(t, tarBytes)

	// downloadArchive HTTP 200 + SHA-256 verification and HTTP 404 failure.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok.tar.gz" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gzArchive)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	dlDst := filepath.Join(tmp, "dl.tar.gz")
	gotSum, err := downloadArchive(context.Background(), srv.Client(), srv.URL+"/ok.tar.gz", dlDst)
	if err != nil {
		t.Fatalf("downloadArchive 200 failed: %v", err)
	}
	wantSum := sha256.Sum256(gzArchive)
	if gotSum != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("downloadArchive sha=%q, want %q", gotSum, hex.EncodeToString(wantSum[:]))
	}
	if _, err := downloadArchive(context.Background(), srv.Client(), srv.URL+"/missing", dlDst); err == nil {
		t.Fatal("expected HTTP 404 error")
	}
	if _, err := downloadArchive(context.Background(), srv.Client(), "://bad-url", dlDst); err == nil {
		t.Fatal("expected bad URL error")
	}

	// extractArchiveStripSingleRoot for both .tar.gz and .tar.zst, plus negative cases.
	zstPath := filepath.Join(tmp, "cand.tar.zst")
	if err := os.WriteFile(zstPath, zstArchive, 0o600); err != nil {
		t.Fatal(err)
	}
	destZst := filepath.Join(tmp, "out-zst")
	n, err := extractArchiveStripSingleRoot(zstPath, destZst)
	if err != nil || n != 1 {
		t.Fatalf("zst extract failed: n=%d err=%v", n, err)
	}
	if _, err := os.Stat(filepath.Join(destZst, "build.zig.zon")); err != nil {
		t.Fatalf("expected stripped root build.zig.zon: %v", err)
	}

	// Empty tar archive must fail.
	emptyTar := buildTarBytesW31(t, []struct {
		name string
		body string
		typ  byte
		mode int64
	}{{name: "only-dir/", typ: tar.TypeDir, mode: 0o755}})
	emptyPath := filepath.Join(tmp, "empty.tar.gz")
	if err := os.WriteFile(emptyPath, compressGzipW31(t, emptyTar), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := extractArchiveStripSingleRoot(emptyPath, filepath.Join(tmp, "out-empty")); !errors.Is(err, ErrUnsafeArchive) {
		t.Fatalf("expected ErrUnsafeArchive on empty tar, got %v", err)
	}

	// Symlink tar entry must fail.
	symTar := buildTarBytesW31(t, []struct {
		name string
		body string
		typ  byte
		mode int64
	}{{name: "pkg/link", typ: tar.TypeSymlink, mode: 0o777}})
	symPath := filepath.Join(tmp, "sym.tar.gz")
	if err := os.WriteFile(symPath, compressGzipW31(t, symTar), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := extractArchiveStripSingleRoot(symPath, filepath.Join(tmp, "out-sym")); !errors.Is(err, ErrUnsafeArchive) {
		t.Fatalf("expected ErrUnsafeArchive on symlink tar, got %v", err)
	}

	// Unsupported magic header must fail.
	rawBad := filepath.Join(tmp, "bad.bin")
	if err := os.WriteFile(rawBad, []byte("not-compressed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := extractArchiveStripSingleRoot(rawBad, filepath.Join(tmp, "out-bad")); !errors.Is(err, ErrUnsafeArchive) {
		t.Fatalf("expected ErrUnsafeArchive on bad compression header, got %v", err)
	}

	// computeZigFetchHash with nonexistent zig binary fails cleanly.
	if _, err := computeZigFetchHash(context.Background(), filepath.Join(tmp, "no-such-zig"), dlDst); err == nil {
		t.Fatal("expected computeZigFetchHash error on missing binary")
	}

	// Materialize validation errors.
	if _, err := Materialize(context.Background(), Options{}); !errors.Is(err, ErrInvalidCandidate) {
		t.Fatalf("empty candidates got %v", err)
	}
	goodCand := CandidateSpec{Name: "emu", Repo: "ra8-emulator", Commit: strings.Repeat("c", 40), ExpectedZigHash: "ra8_emulator-0.1.0-1234567890abcdef1234"}
	if _, err := Materialize(context.Background(), Options{Candidates: []CandidateSpec{goodCand}, EmuOptimize: "Debug", SystemDir: tmp, CandidateDir: tmp}); !errors.Is(err, ErrInvalidCandidate) {
		t.Fatalf("invalid optimize got %v", err)
	}
	if _, err := Materialize(context.Background(), Options{Candidates: []CandidateSpec{goodCand}, CandidateDir: tmp}); !errors.Is(err, ErrInvalidCandidate) {
		t.Fatalf("missing SystemDir got %v", err)
	}
	if _, err := Materialize(context.Background(), Options{Candidates: []CandidateSpec{goodCand}, SystemDir: tmp}); !errors.Is(err, ErrInvalidCandidate) {
		t.Fatalf("missing CandidateDir got %v", err)
	}
}

func TestMaterializeConcurrentRaceW31(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	tarBytes := buildTarBytesW31(t, []struct {
		name string
		body string
		typ  byte
		mode int64
	}{
		{name: "root/a.txt", body: "hello", typ: tar.TypeReg, mode: 0o644},
	})
	gzPath := filepath.Join(tmp, "shared.tar.gz")
	if err := os.WriteFile(gzPath, compressGzipW31(t, tarBytes), 0o600); err != nil {
		t.Fatal(err)
	}

	const workers = 8
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			wdir := filepath.Join(tmp, "w-"+strings.Repeat("x", id+1))
			if err := os.MkdirAll(wdir, 0o755); err != nil {
				t.Errorf("mkdir wdir failed: %v", err)
				return
			}
			for j := 0; j < 10; j++ {
				if _, err := detectArchiveExtension(gzPath); err != nil {
					t.Errorf("detect ext failed: %v", err)
					return
				}
				dest := filepath.Join(wdir, "out")
				if _, err := extractArchiveStripSingleRoot(gzPath, dest); err != nil {
					t.Errorf("extract failed: %v", err)
					return
				}
				if err := writeReceiptAtomic(filepath.Join(wdir, "receipt.json"), Receipt{SchemaVersion: 1}); err != nil {
					t.Errorf("writeReceiptAtomic failed: %v", err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}

func FuzzMaterializePathsAndArchivesW31(f *testing.F) {
	f.Add("ra8-emulator", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "ReleaseSafe", "./pkg/src/main.zig", []byte{0x1F, 0x8B, 0x00})
	f.Add("bad-repo", "zz", "Debug", "../escape", []byte{0x28, 0xB5, 0x2F, 0xFD})

	f.Fuzz(func(t *testing.T, repo, commit, opt, rel string, payload []byte) {
		_, _ = (CandidateSpec{Repo: repo, Commit: commit, ExpectedZigHash: "pkg-0.1.0-1234567890abcdef"}).Validate()
		_, _ = ArchiveURL("", repo, commit)
		_, _ = ValidateOptimize(opt)
		if cleaned, ok := safeRelativePath(rel); ok {
			if strings.HasPrefix(cleaned, "/") || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
				t.Fatalf("unsafe relative path escaped: %q -> %q", rel, cleaned)
			}
		}
		if len(payload) <= 8192 {
			tmp := t.TempDir()
			arc := filepath.Join(tmp, "fuzz.bin")
			if err := os.WriteFile(arc, payload, 0o600); err == nil {
				_, _ = detectArchiveExtension(arc)
				_, _ = extractArchiveStripSingleRoot(arc, filepath.Join(tmp, "out"))
			}
		}
	})
}
