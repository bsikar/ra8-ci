// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package materialize

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/cache"
	"github.com/klauspost/compress/zstd"
)

func buildTestTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, body := range files {
		hdr := &tar.Header{
			Name:    name,
			Mode:    0o644,
			Size:    int64(len(body)),
			ModTime: time.Unix(0, 0).UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildTestTarZst(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for name, body := range files {
		hdr := &tar.Header{
			Name:    name,
			Mode:    0o644,
			Size:    int64(len(body)),
			ModTime: time.Unix(0, 0).UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestMaterializeValidCandidatesAndReceipt(t *testing.T) {
	ctx := context.Background()
	emuSHA := strings.Repeat("a", 40)
	rpcSHA := strings.Repeat("b", 40)

	emuTar := buildTestTarGz(t, map[string]string{
		"ra8-emulator-" + emuSHA + "/build.zig.zon": ".{ .name = .ra8 }\n",
		"ra8-emulator-" + emuSHA + "/src/root.zig":  "pub const ok = true;\n",
	})
	rpcTar := buildTestTarGz(t, map[string]string{
		"fw-rpc-" + rpcSHA + "/build.zig.zon": ".{ .name = .fw_rpc }\n",
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bsikar/ra8-emulator/archive/" + emuSHA + ".tar.gz":
			_, _ = w.Write(emuTar)
		case "/bsikar/fw-rpc/archive/" + rpcSHA + ".tar.gz":
			_, _ = w.Write(rpcTar)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sysDir := filepath.Join(t.TempDir(), "zig-system")
	candDir := filepath.Join(t.TempDir(), "candidates")
	receiptPath := filepath.Join(t.TempDir(), "dep-receipt.json")

	emuExpected := "ra8-0.1.0-EmuHash1234567890"
	rpcExpected := "fw_rpc-0.1.0-RpcHash1234567890"

	receipt, err := Materialize(ctx, Options{
		Candidates: []CandidateSpec{
			{Name: "emu-candidate", Repo: "ra8-emulator", Commit: emuSHA, ExpectedZigHash: emuExpected},
			{Name: "fw-rpc-candidate", Repo: "fw-rpc", Commit: rpcSHA, ExpectedZigHash: rpcExpected},
		},
		SystemDir:    sysDir,
		CandidateDir: candDir,
		ReceiptPath:  receiptPath,
		EmuOptimize:  "ReleaseSafe",
		HTTPBaseURL:  srv.URL,
		ComputeZigHash: func(_ context.Context, arcPath string) (string, error) {
			if !strings.HasSuffix(arcPath, ".tar.gz") {
				t.Errorf("expected .tar.gz path for GitHub archive, got %q", arcPath)
			}
			raw, _ := os.ReadFile(arcPath)
			if bytes.Equal(raw, emuTar) {
				return emuExpected, nil
			}
			if bytes.Equal(raw, rpcTar) {
				return rpcExpected, nil
			}
			return "unexpected-hash", nil
		},
	})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	if len(receipt.Candidates) != 2 || receipt.EmuOptimize != "ReleaseSafe" {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	// Top-level GitHub directory must be stripped so build.zig.zon is at fork root.
	if _, err := os.Stat(filepath.Join(candDir, "emu-candidate", "build.zig.zon")); err != nil {
		t.Fatalf("expected stripped build.zig.zon at fork root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(candDir, "fw-rpc-candidate", "build.zig.zon")); err != nil {
		t.Fatalf("expected stripped fw-rpc build.zig.zon at fork root: %v", err)
	}
	joined := strings.Join(receipt.Stage2Args, " ")
	if !strings.Contains(joined, "--system "+filepath.Join(sysDir, "p")) ||
		!strings.Contains(joined, "--fork="+filepath.Join(candDir, "emu-candidate")) ||
		!strings.Contains(joined, "-Demu-optimize=ReleaseSafe") {
		t.Fatalf("unexpected Stage2Args: %v", receipt.Stage2Args)
	}

	rawReceipt, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatalf("read dep-receipt.json: %v", err)
	}
	var decoded Receipt
	if err := json.Unmarshal(rawReceipt, &decoded); err != nil || len(decoded.Candidates) != 2 {
		t.Fatalf("invalid dep-receipt.json: %v %+v", err, decoded)
	}
}

func TestMaterializeHardFailsOnZigHashMismatchBeforeExtraction(t *testing.T) {
	ctx := context.Background()
	emuSHA := strings.Repeat("c", 40)
	emuTar := buildTestTarGz(t, map[string]string{
		"ra8-emulator-" + emuSHA + "/build.zig.zon": ".{ .name = .ra8 }\n",
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(emuTar)
	}))
	defer srv.Close()

	candDir := filepath.Join(t.TempDir(), "candidates")
	receiptPath := filepath.Join(t.TempDir(), "dep-receipt.json")

	_, err := Materialize(ctx, Options{
		Candidates: []CandidateSpec{
			{Name: "emu-candidate", Repo: "ra8-emulator", Commit: emuSHA, ExpectedZigHash: "ra8-0.1.0-ExpectedGoodHash"},
		},
		SystemDir:    filepath.Join(t.TempDir(), "sys"),
		CandidateDir: candDir,
		ReceiptPath:  receiptPath,
		HTTPBaseURL:  srv.URL,
		ComputeZigHash: func(_ context.Context, _ string) (string, error) {
			return "ra8-0.1.0-ActualDifferentHash", nil
		},
	})
	if !errors.Is(err, ErrZigHashMismatch) {
		t.Fatalf("expected ErrZigHashMismatch, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(candDir, "emu-candidate")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("hash mismatch must not extract candidate tree; stat err=%v", statErr)
	}
	if _, statErr := os.Stat(receiptPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("hash mismatch must not emit dep-receipt.json; stat err=%v", statErr)
	}
}

func TestMaterializeRejectsInvalidSHARepoAndTraversalTar(t *testing.T) {
	ctx := context.Background()

	badCases := []CandidateSpec{
		{Repo: "ra8-emulator", Commit: "main", ExpectedZigHash: "ra8-0.1.0-hash1234"},
		{Repo: "ra8-emulator", Commit: "deadbeef", ExpectedZigHash: "ra8-0.1.0-hash1234"},
		{Repo: "evil-repo", Commit: strings.Repeat("a", 40), ExpectedZigHash: "ra8-0.1.0-hash1234"},
		{Repo: "ra8-emulator", Commit: strings.Repeat("a", 40), ExpectedZigHash: "../escape"},
	}
	for _, bc := range badCases {
		if _, err := bc.Validate(); !errors.Is(err, ErrInvalidCandidate) {
			t.Fatalf("expected ErrInvalidCandidate for %+v, got %v", bc, err)
		}
	}

	// Malicious tar archive with path traversal must fail cleanly.
	evilTar := buildTestTarGz(t, map[string]string{
		"../outside.txt": "pwned",
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(evilTar)
	}))
	defer srv.Close()

	_, err := Materialize(ctx, Options{
		Candidates: []CandidateSpec{
			{Name: "emu", Repo: "ra8-emulator", Commit: strings.Repeat("d", 40), ExpectedZigHash: "ra8-0.1.0-hash1234"},
		},
		SystemDir:    filepath.Join(t.TempDir(), "sys"),
		CandidateDir: filepath.Join(t.TempDir(), "cands"),
		HTTPBaseURL:  srv.URL,
		ComputeZigHash: func(_ context.Context, _ string) (string, error) {
			return "ra8-0.1.0-hash1234", nil
		},
	})
	if !errors.Is(err, ErrUnsafeArchive) {
		t.Fatalf("expected ErrUnsafeArchive on traversal tar, got %v", err)
	}
}

func TestMaterializeLayer1CacheFastPathAndConcurrency(t *testing.T) {
	ctx := context.Background()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	now := time.Now().UTC()

	st, err := cache.NewStore(ctx, cache.Config{Backend: "local", RootDir: t.TempDir(), MaxTotalBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	h, err := cache.NewHandler(cache.ServerConfig{Store: st, AuthKey: key, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	cacheSrv := httptest.NewServer(h)
	defer cacheSrv.Close()

	tok, _ := cache.SignToken(key, cache.TokenClaims{
		Version: 1, Repository: "bsikar/ra8-firmware", Scope: cache.ScopeReadWrite, ExpiresAt: now.Add(time.Hour).Unix(),
	})
	cacheClient, _ := cache.NewClient(cache.ClientConfig{BaseURL: cacheSrv.URL, Token: tok})

	// Seed Layer-1 cache with a real zstd-compressed .tar.zst package.
	pkgHash := "ra8-0.1.0-CachedLayer1Hash"
	emuSHA := strings.Repeat("e", 40)
	tarBytes := buildTestTarZst(t, map[string]string{
		"ra8-emulator-" + emuSHA + "/build.zig.zon": ".{ .name = .ra8 }\n",
	})
	tmpArc := filepath.Join(t.TempDir(), "pkg.tar.zst")
	_ = os.WriteFile(tmpArc, tarBytes, 0o600)
	sum := sha256.Sum256(tarBytes)
	if _, err := cacheClient.PutSharedPkgFile(ctx, pkgHash, hex.EncodeToString(sum[:]), tmpArc); err != nil {
		t.Fatalf("PutSharedPkgFile: %v", err)
	}

	// Point HTTPBaseURL at a closed server to prove Layer-1 cache satisfied fetch with 0 GitHub traffic!
	deadGitHub := httptest.NewServer(http.NotFoundHandler())
	deadURL := deadGitHub.URL
	deadGitHub.Close()

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec, mErr := Materialize(ctx, Options{
				Candidates: []CandidateSpec{
					{Name: "emu-candidate", Repo: "ra8-emulator", Commit: emuSHA, ExpectedZigHash: pkgHash},
				},
				SystemDir:    filepath.Join(t.TempDir(), "sys"),
				CandidateDir: filepath.Join(t.TempDir(), "cands"),
				CacheClient:  cacheClient,
				HTTPBaseURL:  deadURL,
				ComputeZigHash: func(_ context.Context, arcPath string) (string, error) {
					if !strings.HasSuffix(arcPath, ".tar.zst") {
						t.Errorf("expected .tar.zst path for Layer-1 zstd archive, got %q", arcPath)
					}
					return pkgHash, nil
				},
			})
			if mErr != nil {
				t.Errorf("concurrent Materialize(Layer1): %v", mErr)
				return
			}
			if !strings.HasPrefix(rec.Candidates[0].Source, "layer1-cache:") {
				t.Errorf("expected layer1-cache source, got %q", rec.Candidates[0].Source)
			}
		}()
	}
	wg.Wait()
}
