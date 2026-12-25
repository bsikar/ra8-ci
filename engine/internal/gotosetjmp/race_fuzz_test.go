// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gotosetjmp

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestScanTextScopeAndSplitLines(t *testing.T) {
	if got := splitLines(""); got != nil {
		t.Fatalf("splitLines empty = %v, want nil", got)
	}
	if got := splitLines("a\r\nb\rc\nd"); len(got) != 4 || got[0] != "a" || got[3] != "d" {
		t.Fatalf("splitLines mixed = %v", got)
	}

	// Multiline block comment, line comment, escaped string continuation, char literal, and real findings.
	src := strings.Join([]string{
		"/* goto",
		"   setjmp */",
		"const char *s = \"line1 \\",
		"goto inside continued string\";",
		"char q = '\\''; // longjmp",
		"int goto_ok = 0;",
		"void f(void) { goto err; }",
		"void g(int *b) { if (setjmp(b)) longjmp(b, 1); }",
	}, "\r\n")
	findings := scanText(src)
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings, got %+v", findings)
	}
	if findings[0].line != 7 || findings[0].token != "goto" ||
		findings[1].line != 8 || findings[1].token != "setjmp" ||
		findings[2].line != 8 || findings[2].token != "longjmp" {
		t.Fatalf("unexpected findings: %+v", findings)
	}

	for _, badPath := range []string{
		"",
		"/abs/a.c",
		"../a.c",
		"docs/a.c",
		"libs/a.py",
		"libs/ra8_fonts/f.c",
		"build/a.c",
		"examples/build-arm/a.c",
		"libs/CMakeFiles/a.c",
	} {
		if isScopedPath(badPath) {
			t.Errorf("isScopedPath(%q) = true, want false", badPath)
		}
	}
	for _, okPath := range []string{"libs/ra8_hal/src/uart.c", "apps/demo/main.cpp", "port/x/init.hpp"} {
		if !isScopedPath(okPath) {
			t.Errorf("isScopedPath(%q) = false, want true", okPath)
		}
	}
}

func TestRunGitRepoAndConcurrency(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run(nil, "/tmp", nil, &out, &errBuf); code != 2 {
		t.Fatalf("nil ctx expected 2, got %d", code)
	}
	if code := Run(context.Background(), "", nil, &out, nil); code != 2 {
		t.Fatalf("empty root expected 2, got %d", code)
	}
	if code := Run(context.Background(), "/tmp", []string{"extra"}, &out, &errBuf); code != 2 {
		t.Fatalf("extra arg expected 2, got %d", code)
	}
	if code := Run(context.Background(), "/tmp", []string{"--selftest"}, &out, &errBuf); code != 0 {
		t.Fatalf("--selftest expected 0, got %d", code)
	}

	// Non-git dir -> exit 2.
	if code := Run(context.Background(), t.TempDir(), nil, &out, &errBuf); code != 2 {
		t.Fatalf("non-git dir expected 2, got %d", code)
	}

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary unavailable")
	}
	root := t.TempDir()
	if err := exec.Command("git", "-C", root, "init", "-b", "main").Run(); err != nil {
		t.Fatalf("git init: %v", err)
	}
	srcDir := filepath.Join(root, "libs", "hal")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	cleanFile := filepath.Join(srcDir, "clean.c")
	if err := os.WriteFile(cleanFile, []byte("int ok(void) { return 0; }\n"), 0o644); err != nil {
		t.Fatalf("write clean.c: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, nil, &out, &errBuf); code != 0 {
		t.Fatalf("clean repo expected 0, got %d (stderr=%s)", code, errBuf.String())
	}

	// Concurrent clean Runs under -race.
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var o, e bytes.Buffer
			if code := Run(context.Background(), root, nil, &o, &e); code != 0 {
				t.Errorf("concurrent Run got %d: %s", code, e.String())
			}
		}()
	}
	wg.Wait()

	// Cancelled ctx -> exit 2.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := Run(cctx, root, nil, &out, &errBuf); code != 2 {
		t.Fatalf("cancelled ctx expected 2, got %d", code)
	}

	// Add violating file -> exit 1.
	badFile := filepath.Join(srcDir, "bad.c")
	if err := os.WriteFile(badFile, []byte("void f(void) { goto end; end: return; }\n"), 0o644); err != nil {
		t.Fatalf("write bad.c: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, nil, &out, &errBuf); code != 1 {
		t.Fatalf("violating repo expected 1, got %d", code)
	}
	if !strings.Contains(errBuf.String(), "libs/hal/bad.c:1: `goto` is banned") {
		t.Fatalf("unexpected stderr: %s", errBuf.String())
	}
}

func FuzzScanTextAndSplitLines(f *testing.F) {
	f.Add("void f(void) { goto end; }\n")
	f.Add("/* setjmp */ \"longjmp\\\"\"\r\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, src string) {
		lines := splitLines(src)
		for _, item := range scanText(src) {
			if item.line < 1 || item.line > len(lines) {
				t.Fatalf("finding line %d out of range [1,%d]", item.line, len(lines))
			}
			if item.token != "goto" && item.token != "setjmp" && item.token != "longjmp" {
				t.Fatalf("unexpected token %q", item.token)
			}
		}
	})
}
