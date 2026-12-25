// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package nullgate

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

func TestStripNoncodeDecodeReplaceAndViolations(t *testing.T) {
	if got := stripNoncode(`int *p = "NULL"; /* NULL */ char c = '\''; // NULL`); strings.Contains(got, "NULL") {
		t.Fatalf("stripNoncode leaked NULL: %q", got)
	}
	if got := stripNoncode(`int *p = NULL;`); !strings.Contains(got, "NULL") {
		t.Fatalf("stripNoncode removed real NULL: %q", got)
	}

	// Malformed UTF-8 sequences must decode to valid UTF-8 replacement strings.
	malformed := [][]byte{
		{0x80},
		{0xc2},
		{0xc2, 0x20},
		{0xe0, 0x80, 0x80},
		{0xe0, 0xa0},
		{0xed, 0xa0, 0x80},
		{0xf0, 0x80, 0x80, 0x80},
		{0xf0, 0x90, 0x80},
		{0xf4, 0x90, 0x80, 0x80},
		{0xf4, 0x80, 0x80},
		{0xff, 'N', 'U', 'L', 'L'},
	}
	for _, raw := range malformed {
		decoded := decodeReplace(raw)
		if !utf8.ValidString(decoded) {
			t.Errorf("decodeReplace(%x) produced invalid UTF-8: %q", raw, decoded)
		}
	}

	root := t.TempDir()
	srcDir := filepath.Join(root, "libs", "drv")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	multi := filepath.Join(srcDir, "multi.c")
	content := strings.Join([]string{
		"/* start block",
		"   NULL inside multi-line comment",
		"*/ int *a = nullptr;",
		"int *b = UX_NULL;",
		"int *c = NULL; /* bare */",
	}, "\n")
	if err := os.WriteFile(multi, []byte(content), 0o644); err != nil {
		t.Fatalf("write multi.c: %v", err)
	}
	v := findViolations(multi)
	if len(v) != 1 || v[0].line != 5 {
		t.Fatalf("expected 1 violation on line 5, got %+v", v)
	}

	if !needsCheck(root, filepath.Join("libs", "drv", "multi.c")) {
		t.Fatalf("first-party .c file must need check")
	}
	if needsCheck(root, filepath.Join("tests", "unit", "t.c")) || needsCheck(root, "README.md") {
		t.Fatalf("tests/ and .md must not need check")
	}
	if inScope("docs/build-arm/gen.c") || inScope("examples/build/x.c") || inScope("libs/CMakeFiles/x.c") {
		t.Fatalf("build/tool output dirs must be out of scope")
	}
}

func TestRunSelftestAllFilesAndConcurrency(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run(nil, "/tmp", nil, &out, &errBuf); code != 2 {
		t.Fatalf("nil ctx expected 2, got %d", code)
	}
	if code := Run(context.Background(), "", nil, &out, nil); code != 2 {
		t.Fatalf("empty root expected 2, got %d", code)
	}
	if code := Run(context.Background(), "/tmp", nil, &out, &errBuf); code != 2 {
		t.Fatalf("no args expected 2, got %d", code)
	}
	if code := Run(context.Background(), "/tmp", []string{"--bogus"}, &out, &errBuf); code != 2 {
		t.Fatalf("unknown flag expected 2, got %d", code)
	}
	if code := Run(context.Background(), "/tmp", []string{"--selftest"}, &out, &errBuf); code != 0 {
		t.Fatalf("--selftest expected 0, got %d (stderr=%s)", code, errBuf.String())
	}

	root := t.TempDir()
	dir := filepath.Join(root, "libs", "hal")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	clean := filepath.Join(dir, "clean.c")
	dirty := filepath.Join(dir, "dirty.c")
	if err := os.WriteFile(clean, []byte("void *p = nullptr;\n"), 0o644); err != nil {
		t.Fatalf("write clean: %v", err)
	}
	if err := os.WriteFile(dirty, []byte("void *p = NULL;\n"), 0o644); err != nil {
		t.Fatalf("write dirty: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, []string{"libs/hal/clean.c"}, &out, &errBuf); code != 0 {
		t.Fatalf("clean Run expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, []string{"libs/hal/dirty.c"}, &out, &errBuf); code != 1 {
		t.Fatalf("dirty Run expected 1, got %d", code)
	}

	// Cancelled ctx -> exit 2.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := Run(cctx, root, []string{"libs/hal/clean.c"}, &out, &errBuf); code != 2 {
		t.Fatalf("cancelled ctx expected 2, got %d", code)
	}

	// --all on tiny git repo trips 1000-file floor -> exit 2.
	if _, err := exec.LookPath("git"); err == nil {
		if err := exec.Command("git", "-C", root, "init", "-b", "main").Run(); err == nil {
			if code := Run(context.Background(), root, []string{"--all"}, &out, &errBuf); code != 2 {
				t.Fatalf("--all below floor expected 2, got %d", code)
			}
		}
	}

	// Concurrent Run invocations under -race.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var o, e bytes.Buffer
			if code := Run(context.Background(), root, []string{"libs/hal/clean.c"}, &o, &e); code != 0 {
				t.Errorf("concurrent clean Run got %d", code)
			}
			if code := Run(context.Background(), root, []string{"libs/hal/dirty.c"}, &o, &e); code != 1 {
				t.Errorf("concurrent dirty Run got %d", code)
			}
		}()
	}
	wg.Wait()
}

func FuzzDecodeReplaceAndStripNoncode(f *testing.F) {
	f.Add([]byte("int *p = NULL; /* comment */ \"str\""))
	f.Add([]byte{0xe0, 0x80, 0xf0, 0x90, 0xff})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		decoded := decodeReplace(raw)
		if !utf8.ValidString(decoded) {
			t.Fatalf("decodeReplace returned invalid UTF-8")
		}
		_ = stripNoncode(decoded)
	})
}
