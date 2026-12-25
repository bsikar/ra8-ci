// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package nscveneers

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestDefinesVeneerAndHelpers(t *testing.T) {
	validSources := []string{
		"RA8_NSC_VENEER ra8_err_t ra8_nsc_foo(void) { return 0; }",
		"RA8_NSC_VENEER void *ra8_nsc_foo(int (*cb)(int, int)) /* body */ {\n  return 0;\n}",
		"RA8_NSC_VENEER int ra8_nsc_foo(void); // forward decl\nRA8_NSC_VENEER int ra8_nsc_foo(void) // real\n{\n  return 1;\n}\n",
	}
	for _, src := range validSources {
		if !definesVeneer("ra8_nsc_foo", []byte(src)) {
			t.Errorf("definesVeneer(%q) = false, want true", src)
		}
	}

	nonDefs := []string{
		"RA8_NSC_VENEER ra8_err_t ra8_nsc_foo(void);",
		"RA8_NSC_VENEER ra8_err_t ra8_nsc_foo(void) /* unterminated",
		"RA8_NSC_VENEER ra8_err_t ra8_nsc_foo(void) // eof",
		"RA8_NSC_VENEER ra8_err_t ra8_nsc_foo(int a",
		"void caller(void) { ra8_nsc_foo(); }",
	}
	for _, src := range nonDefs {
		if definesVeneer("ra8_nsc_foo", []byte(src)) {
			t.Errorf("definesVeneer(%q) = true, want false", src)
		}
	}

	if definesVeneer(string([]byte{0xd6}), []byte("RA8_NSC_VENEER int x(void) {}")) {
		t.Fatalf("invalid UTF-8 name must return false without panicking")
	}

	hdr := "RA8_NSC_VENEER int ra8_nsc_a(void);\nRA8_NSC_VENEER int ra8_nsc_a(void);\nRA8_NSC_VENEER void *ra8_nsc_b(int x);\n"
	names := declared(hdr)
	if len(names) != 2 || names[0] != "ra8_nsc_a" || names[1] != "ra8_nsc_b" {
		t.Fatalf("declared() = %v", names)
	}
}

func TestRunMultiHeaderPhantomAndConcurrency(t *testing.T) {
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
		t.Fatalf("--selftest expected 0, got %d (stderr=%s)", code, errBuf.String())
	}

	// Missing inc/src directories -> exit 1.
	emptyRoot := t.TempDir()
	if code := Run(context.Background(), emptyRoot, nil, &out, &errBuf); code != 1 {
		t.Fatalf("missing headers expected 1, got %d", code)
	}

	root := t.TempDir()
	incDir := filepath.Join(root, "libs", "ra8_nsc", "inc")
	srcDir := filepath.Join(root, "libs", "ra8_nsc", "src")
	if err := os.MkdirAll(incDir, 0o755); err != nil {
		t.Fatalf("mkdir inc: %v", err)
	}
	if err := os.WriteFile(filepath.Join(incDir, "ra8_nsc.h"), []byte("RA8_NSC_VENEER int ra8_nsc_one(void);\n"), 0o644); err != nil {
		t.Fatalf("write h1: %v", err)
	}
	// Missing src dir -> exit 1.
	if code := Run(context.Background(), root, nil, &out, &errBuf); code != 1 {
		t.Fatalf("missing src dir expected 1, got %d", code)
	}

	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	// Second public header + non-.h file ignored.
	if err := os.WriteFile(filepath.Join(incDir, "ra8_nsc_crypto.h"), []byte("RA8_NSC_VENEER int ra8_nsc_two(int (*fn)(int));\nRA8_NSC_VENEER int ra8_nsc_one(void);\n"), 0o644); err != nil {
		t.Fatalf("write h2: %v", err)
	}
	if err := os.WriteFile(filepath.Join(incDir, "README.txt"), []byte("ignored\n"), 0o644); err != nil {
		t.Fatalf("write readme: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "veneers.c"), []byte(
		"RA8_NSC_VENEER int ra8_nsc_one(void) { return 0; }\n"+
			"RA8_NSC_VENEER int ra8_nsc_two(int (*fn)(int)) /* ok */ { return fn(1); }\n",
	), 0o644); err != nil {
		t.Fatalf("write veneers.c: %v", err)
	}

	// All veneers defined across 2 headers -> exit 0.
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, nil, &out, &errBuf); code != 0 {
		t.Fatalf("all defined expected 0, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "all 2 RA8_NSC_VENEER declaration(s) across 2 header(s)") {
		t.Fatalf("unexpected PASS line: %s", out.String())
	}

	// Concurrent Runs under -race.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var o, e bytes.Buffer
			if code := Run(context.Background(), root, nil, &o, &e); code != 0 {
				t.Errorf("concurrent Run got %d", code)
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

	// Add phantom veneer with only a forward declaration in src -> exit 1.
	if err := os.WriteFile(filepath.Join(incDir, "ra8_nsc_extra.h"), []byte("RA8_NSC_VENEER void ra8_nsc_ghost(void);\n"), 0o644); err != nil {
		t.Fatalf("write extra h: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "ghost.c"), []byte("RA8_NSC_VENEER void ra8_nsc_ghost(void);\n"), 0o644); err != nil {
		t.Fatalf("write ghost.c: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, nil, &out, &errBuf); code != 1 {
		t.Fatalf("phantom veneer expected 1, got %d", code)
	}
	if !strings.Contains(out.String(), "ra8_nsc_ghost") {
		t.Fatalf("expected ra8_nsc_ghost in output, got: %s", out.String())
	}
}

func FuzzDefinesVeneer(f *testing.F) {
	f.Add("ra8_nsc_foo", []byte("RA8_NSC_VENEER int ra8_nsc_foo(void) { return 0; }"))
	f.Add("ra8_nsc_foo", []byte("RA8_NSC_VENEER int ra8_nsc_foo(void);"))
	f.Add("ra8_nsc_bar", []byte(""))
	f.Fuzz(func(_ *testing.T, name string, src []byte) {
		_ = declared(string(src))
		if len(name) > 0 && len(name) < 64 {
			_ = definesVeneer(name, src)
		}
	})
}
