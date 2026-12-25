// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package driverasmguard

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestCheckSourceDirectivesAndComments(t *testing.T) {
	// ParseDirective boundary checks including #if(...) without space.
	dir, expr, ok := parseDirective("  #if(defined(RA8_OFF_TARGET))")
	if !ok || dir != "if" || expr != "(defined(RA8_OFF_TARGET))" {
		t.Fatalf("parseDirective #if(...) got dir=%q expr=%q ok=%v", dir, expr, ok)
	}
	if _, _, ok := parseDirective("not a directive"); ok {
		t.Fatalf("non-directive must return ok=false")
	}
	if _, _, ok := parseDirective("   #   "); ok {
		t.Fatalf("bare hash must return ok=false")
	}
	dir, expr, ok = parseDirective("#define MACRO __asm(\"nop\")")
	if !ok || dir != "define" || !strings.Contains(expr, "__asm") {
		t.Fatalf("parseDirective #define got dir=%q expr=%q ok=%v", dir, expr, ok)
	}

	// Unguarded asm is allowed; asm inside #if/#elif/#else of RA8_OFF_TARGET is flagged;
	// comments hiding fake asm or fake #ifdef are stripped cleanly.
	src := strings.Join([]string{
		"/* #ifdef RA8_OFF_TARGET",
		"   __asm__(\"fake\"); */",
		"void bare(void) { __asm__(\"dsb\"); }",
		"#if defined(OTHER)",
		"  #if(defined(RA8_OFF_TARGET))",
		"    #define MY_NOP() __asm(\"nop\")",
		"  #else",
		"    void h(void) { __asm__(\"wfe\"); }",
		"  #endif",
		"#elif defined(RA8_OFF_TARGET)",
		"  void e(void) { __asm(\"isb\"); } // trailing comment",
		"#endif",
		"void after(void) { __asm(\"nop\"); }",
	}, "\n")
	got := checkSource("libs/ra8_hal/src/test.c", src)
	if len(got) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(got), got)
	}
	if got[0].line != 6 || got[1].line != 8 || got[2].line != 11 {
		t.Fatalf("unexpected finding lines: %+v", got)
	}

	// Identifier boundary: my__asm_helper must NOT trigger hasInlineAsm.
	if hasInlineAsm("void my__asm_helper(void);") || !hasInlineAsm("  __asm__ volatile (\"nop\");") {
		t.Fatalf("hasInlineAsm identifier boundary mismatch")
	}
}

func TestRunAndConcurrency(t *testing.T) {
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

	// Missing libs/ra8_hal/src -> exit 1.
	if code := Run(context.Background(), t.TempDir(), nil, &out, &errBuf); code != 1 {
		t.Fatalf("missing driver dir expected 1, got %d", code)
	}

	root := t.TempDir()
	srcDir := filepath.Join(root, "libs", "ra8_hal", "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	cleanFile := filepath.Join(srcDir, "ra8_uart.c")
	if err := os.WriteFile(cleanFile, []byte("void ra8_uart_wait(void) { ra8_hw_wfi(); }\n"), 0o644); err != nil {
		t.Fatalf("write clean: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, nil, &out, &errBuf); code != 0 {
		t.Fatalf("clean tree expected 0, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}

	// Concurrent clean Runs under -race.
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

	// Add violating driver -> exit 1.
	badFile := filepath.Join(srcDir, "ra8_bad.c")
	if err := os.WriteFile(badFile, []byte("#ifndef RA8_OFF_TARGET\nvoid x(void) { __asm(\"nop\"); }\n#endif\n"), 0o644); err != nil {
		t.Fatalf("write bad: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, nil, &out, &errBuf); code != 1 {
		t.Fatalf("violating driver expected 1, got %d", code)
	}
	if !strings.Contains(out.String(), "libs/ra8_hal/src/ra8_bad.c:2:") {
		t.Fatalf("expected finding location in output, got: %s", out.String())
	}
}

func FuzzCheckSourceAndStripComments(f *testing.F) {
	f.Add("#ifdef RA8_OFF_TARGET\n__asm(\"nop\");\n#endif\n")
	f.Add("/* comment */ #if(defined(RA8_OFF_TARGET))\n__asm__(\"wfi\");\n#endif\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, src string) {
		lines := stripComments(src)
		if len(lines) != strings.Count(src, "\n")+1 {
			t.Fatalf("stripComments changed line count: got %d want %d", len(lines), strings.Count(src, "\n")+1)
		}
		findings := checkSource("libs/ra8_hal/src/fuzz.c", src)
		for _, item := range findings {
			if item.line < 1 || item.line > len(lines) {
				t.Fatalf("finding line %d out of range [1,%d]", item.line, len(lines))
			}
		}
	})
}
