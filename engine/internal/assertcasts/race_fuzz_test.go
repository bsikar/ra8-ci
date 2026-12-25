// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package assertcasts

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestScanDecodeAndRegressionBounds(t *testing.T) {
	// Regression: input ending with bare "TEST_ASSERT_EQ(" must NOT panic on slice bounds.
	if got := scan("TEST_ASSERT_EQ(", "eof.c"); len(got) != 0 {
		t.Fatalf("bare EOF macro expected 0 findings, got %v", got)
	}
	// Unclosed macro with casts must still scan without dropping the trailing char or panicking.
	if got := scan("TEST_ASSERT_EQ((int)a, (uint32_t)b", "unclosed.c"); len(got) != 2 {
		t.Fatalf("unclosed macro expected 2 findings, got %v", got)
	}
	if got := decodeASCIIReplace([]byte{'o', 'k', 0xff, 0x80}); got != "ok\ufffd\ufffd" {
		t.Fatalf("decodeASCIIReplace = %q", got)
	}
	if got := trunc(strings.Repeat("x", 80), 60); len(got) != 60 {
		t.Fatalf("trunc len = %d, want 60", len(got))
	}
}

func TestRunDiscoverAndConcurrency(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run(nil, "/tmp", nil, &out, &errBuf); code != 2 {
		t.Fatalf("nil ctx expected 2, got %d", code)
	}
	if code := Run(context.Background(), "", nil, &out, nil); code != 2 {
		t.Fatalf("empty root expected 2, got %d", code)
	}
	if code := Run(context.Background(), "/tmp", nil, &out, &errBuf); code != 1 {
		t.Fatalf("no args expected 1, got %d", code)
	}
	if code := Run(context.Background(), "/tmp", []string{"--bad-flag"}, &out, &errBuf); code != 2 {
		t.Fatalf("unknown flag expected 2, got %d", code)
	}
	if code := Run(context.Background(), "/tmp", []string{"--selftest"}, &out, &errBuf); code != 0 {
		t.Fatalf("--selftest expected 0, got %d", code)
	}

	root := t.TempDir()
	// --all with missing tests/ dir -> exit 2.
	if code := Run(context.Background(), root, []string{"--all"}, &out, &errBuf); code != 2 {
		t.Fatalf("missing tests/ dir expected 2, got %d", code)
	}

	testsDir := filepath.Join(root, "tests", "unit")
	if err := os.MkdirAll(testsDir, 0o755); err != nil {
		t.Fatalf("mkdir tests: %v", err)
	}
	clean := filepath.Join(testsDir, "clean.c")
	bad := filepath.Join(testsDir, "bad.c")
	if err := os.WriteFile(clean, []byte("TEST_ASSERT_EQ(actual, expected);\n"), 0o644); err != nil {
		t.Fatalf("write clean.c: %v", err)
	}
	if err := os.WriteFile(bad, []byte("TEST_ASSERT_EQ((uint16_t)actual, (int)expected);\n"), 0o644); err != nil {
		t.Fatalf("write bad.c: %v", err)
	}

	// Clean explicit file -> exit 0.
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, []string{"tests/unit/clean.c"}, &out, &errBuf); code != 0 {
		t.Fatalf("clean Run expected 0, got %d (stderr=%s)", code, errBuf.String())
	}

	// --all discovers clean.c + bad.c -> exit 1 with 2 findings.
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, []string{"--all"}, &out, &errBuf); code != 1 {
		t.Fatalf("--all expected 1, got %d", code)
	}
	if !strings.Contains(errBuf.String(), "2 redundant cast(s)") {
		t.Fatalf("unexpected stderr: %s", errBuf.String())
	}

	// Missing explicit file -> exit 2.
	if code := Run(context.Background(), root, []string{"tests/unit/missing.c"}, &out, &errBuf); code != 2 {
		t.Fatalf("missing file expected 2, got %d", code)
	}

	// Cancelled ctx -> exit 2.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := Run(cctx, root, []string{"tests/unit/clean.c"}, &out, &errBuf); code != 2 {
		t.Fatalf("cancelled ctx expected 2, got %d", code)
	}

	// Concurrent Run invocations under -race.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var o, e bytes.Buffer
			if code := Run(context.Background(), root, []string{"tests/unit/clean.c"}, &o, &e); code != 0 {
				t.Errorf("concurrent clean Run got %d", code)
			}
			if code := Run(context.Background(), root, []string{"tests/unit/bad.c"}, &o, &e); code != 1 {
				t.Errorf("concurrent bad Run got %d", code)
			}
		}()
	}
	wg.Wait()
}

func FuzzScanAndDecodeASCII(f *testing.F) {
	f.Add([]byte("TEST_ASSERT_EQ((int)a, (size_t)b);\n"))
	f.Add([]byte("TEST_ASSERT_EQ("))
	f.Add([]byte("TEST_ASSERT_EQ(f(1, 2), (int)x"))
	f.Add([]byte{0xff, 0x00})
	f.Fuzz(func(_ *testing.T, raw []byte) {
		_ = scan(decodeASCIIReplace(raw), "fuzz.c")
	})
}
