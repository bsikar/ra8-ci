// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gnuattribute

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestScanMaskAttrParsingAndScope(t *testing.T) {
	src := strings.Join([]string{
		"/* __attribute__((weak))",
		"   still comment */",
		"const char *s = \"escaped \\\" __attribute__((packed))\";",
		"char c = '\\''; // __attribute__((weak))",
		"void ok1(void) __attribute__((interrupt));",
		"void ok2(void) __attribute__((__cmse_nonsecure_entry__, cmse_nonsecure_call));",
		"void waived(void) __attribute__((packed)); /* ATTR-OK: wire ABI */",
		"void bad1(void) __attribute__((interrupt, packed));",
		"void bad2(void) __attribute__((aligned(16), section(\".boot\")));",
	}, "\n")

	got := scan(src)
	if len(got) != 2 || got[0].line != 8 || got[1].line != 9 {
		t.Fatalf("expected violations on lines 8 & 9, got %+v", got)
	}

	// attrBody handles nested parens and missing close.
	if body, ok := attrBody("__attribute__((aligned(16), packed))", 0); !ok || body != "aligned(16), packed" {
		t.Fatalf("attrBody nested got %q ok=%v", body, ok)
	}
	if _, ok := attrBody("__attribute__((unclosed", 0); ok {
		t.Fatalf("unclosed attrBody must return ok=false")
	}

	// Scope checks.
	if !inScope("libs/ra8_hal/src/uart.c") || !inScope("apps/reader/main.cpp") {
		t.Fatalf("first-party C/C++ must be in scope")
	}
	for _, outPath := range []string{
		"",
		"/abs/path.c",
		"../escape.c",
		"docs/readme.c",
		"libs/ra8_hal/README.md",
		"libs/ra8_fonts/f.c",
		"examples/build-arm/gen.c",
		"libs/CMakeFiles/x.c",
	} {
		if inScope(outPath) {
			t.Errorf("inScope(%q) = true, want false", outPath)
		}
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
	if code := Run(context.Background(), "/tmp", []string{"--bad-flag"}, &out, &errBuf); code != 2 {
		t.Fatalf("unknown flag expected 2, got %d", code)
	}
	if code := Run(context.Background(), "/tmp", []string{"--selftest"}, &out, &errBuf); code != 0 {
		t.Fatalf("--selftest expected 0, got %d", code)
	}

	root := t.TempDir()
	dir := filepath.Join(root, "libs", "drv")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	clean := filepath.Join(dir, "clean.c")
	bad := filepath.Join(dir, "bad.c")
	if err := os.WriteFile(clean, []byte("[[gnu::weak]] void f(void);\n"), 0o644); err != nil {
		t.Fatalf("write clean: %v", err)
	}
	if err := os.WriteFile(bad, []byte("void g(void) __attribute__((weak));\n"), 0o644); err != nil {
		t.Fatalf("write bad: %v", err)
	}

	// Whole-tree scan below fileFloor refuses vacuous pass -> exit 2.
	if code := Run(context.Background(), root, nil, &out, &errBuf); code != 2 {
		t.Fatalf("below floor expected 2, got %d", code)
	}
	discovered, err := discover(root)
	if err != nil || len(discovered) != 2 {
		t.Fatalf("discover got %v err=%v", discovered, err)
	}

	// Explicit clean & out-of-scope -> exit 0.
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, []string{"libs/drv/clean.c", "docs/ignored.md"}, &out, &errBuf); code != 0 {
		t.Fatalf("clean Run expected 0, got %d (err=%s)", code, errBuf.String())
	}

	// Explicit violating file (deduplicated) -> exit 1.
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, []string{"libs/drv/bad.c", "libs/drv/bad.c"}, &out, &errBuf); code != 1 {
		t.Fatalf("violating Run expected 1, got %d", code)
	}
	if !strings.Contains(out.String(), "1 violation(s)") {
		t.Fatalf("unexpected violation output: %s", out.String())
	}

	// Unreadable explicit file -> exit 2.
	if code := Run(context.Background(), root, []string{"libs/drv/missing.c"}, &out, &errBuf); code != 2 {
		t.Fatalf("missing file expected 2, got %d", code)
	}

	// Cancelled ctx -> exit 2.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := Run(cctx, root, []string{"libs/drv/clean.c"}, &out, &errBuf); code != 2 {
		t.Fatalf("cancelled ctx expected 2, got %d", code)
	}

	// Concurrent Run invocations under -race.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var o, e bytes.Buffer
			if code := Run(context.Background(), root, []string{"libs/drv/clean.c"}, &o, &e); code != 0 {
				t.Errorf("concurrent clean Run got %d", code)
			}
			if code := Run(context.Background(), root, []string{"libs/drv/bad.c"}, &o, &e); code != 1 {
				t.Errorf("concurrent bad Run got %d", code)
			}
		}()
	}
	wg.Wait()
}

func FuzzMaskAndScan(f *testing.F) {
	f.Add("void f(void) __attribute__((weak));\n")
	f.Add("/* __attribute__((packed)) */ char *s = \"\\\"\";\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, src string) {
		masked := mask(src)
		wantLines := strings.Count(src, "\n") + 1
		if strings.Count(masked, "\n")+1 != wantLines {
			t.Fatalf("mask changed newline count")
		}
		for _, item := range scan(src) {
			if item.line < 1 || item.line > wantLines {
				t.Fatalf("finding line %d out of range [1,%d]", item.line, wantLines)
			}
		}
	})
}
