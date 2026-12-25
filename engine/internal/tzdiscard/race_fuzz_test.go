// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package tzdiscard

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestDefinesBootEntryAndScopeHelpers(t *testing.T) {
	shouldMatch := []string{
		"void SystemInit(void) { return; }",
		"__attribute__((section(\".boot\")))\nvoid\nSystemInit ( void )\n/* init */ {\n}\n",
		"void ra8_trustzone_init(void) // comment\n{\n}\n",
	}
	for _, src := range shouldMatch {
		if !definesBootEntry(src) {
			t.Errorf("definesBootEntry(%q) = false, want true", src)
		}
	}

	shouldNotMatch := []string{
		"extern void SystemInit(void);",
		"void ra8_trustzone_init(void);",
		"void my_SystemInit(void) {}",
		"void x_ra8_trustzone_init(void) {}",
		"void SystemInit(void) /* unterminated",
		"void SystemInit(void) // eof",
	}
	for _, src := range shouldNotMatch {
		if definesBootEntry(src) {
			t.Errorf("definesBootEntry(%q) = true, want false", src)
		}
	}

	if !isExempt("libs/third_party/foo.c") || !isExempt("libs/ra8_fonts/a.c") || isExempt("libs/ra8_hal/a.c") {
		t.Fatalf("isExempt mismatch")
	}
	if !isBuildOutput("build/a.c") || !isBuildOutput("examples/build-arm/a.c") || !isBuildOutput("libs/_deps/a.c") || isBuildOutput("libs/ra8_hal/a.c") {
		t.Fatalf("isBuildOutput mismatch")
	}
	if !commentPosition("  // (void)ra8_x();", 5) || !commentPosition("  * (void)ra8_x();", 4) ||
		!commentPosition("int x; /* (void)ra8_x(); */", 11) || commentPosition("int x; (void)ra8_x();", 7) {
		t.Fatalf("commentPosition mismatch")
	}
}

func TestRunRulesDiscoveryAndConcurrency(t *testing.T) {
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

	// --selftest passes cleanly.
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), "/tmp", []string{"--selftest"}, &out, &errBuf); code != 0 {
		t.Fatalf("--selftest expected 0, got %d (stderr=%s)", code, errBuf.String())
	}

	root := t.TempDir()
	libsDir := filepath.Join(root, "libs", "boot")
	exemptDir := filepath.Join(root, "libs", "third_party")
	buildDir := filepath.Join(root, "examples", "build-test")
	for _, d := range []string{libsDir, exemptDir, buildDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	cleanFile := filepath.Join(libsDir, "clean.c")
	ruleAFile := filepath.Join(libsDir, "world_switch.c")
	ruleBFile := filepath.Join(libsDir, "boot_unit.c")
	multilineFile := filepath.Join(libsDir, "multiline.c")
	exemptFile := filepath.Join(exemptDir, "skip.c")
	buildFile := filepath.Join(buildDir, "gen.c")

	files := map[string]string{
		cleanFile:     "void SystemInit(void) {\n  if (ra8_cgc_init() != 0) { halt(); }\n  /* (void)ra8_cgc_init(); */\n  (void)ra8_tz_secure_boot_lock(); // TZ-DISCARD-OK: documented\n}\n",
		ruleAFile:     "void f(void) { (void)ra8_tz_secure_boot_enter(); }\n",
		ruleBFile:     "void ra8_trustzone_init(void) {\n  (void)ra8_sau_configure();\n}\n",
		multilineFile: "void SystemInit(void) {\n  (void)\n  ra8_clock_setup();\n}\n",
		exemptFile:    "void f(void) { (void)ra8_tz_secure_boot_enter(); }\n",
		buildFile:     "void f(void) { (void)ra8_tz_secure_boot_enter(); }\n",
	}
	for p, body := range files {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	// Whole-tree scan below fileFloor refuses vacuous clean (exit 2).
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, nil, &out, &errBuf); code != 2 {
		t.Fatalf("below fileFloor expected 2, got %d", code)
	}

	// discover finds first-party files and skips third_party/build output.
	discovered, err := discover(context.Background(), root)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(discovered) != 4 {
		t.Fatalf("expected 4 discovered files, got %v", discovered)
	}

	// Clean + exempt + build files pass (exit 0).
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, []string{cleanFile, exemptFile, buildFile}, &out, &errBuf); code != 0 {
		t.Fatalf("clean/exempt/build expected 0, got %d (out=%s)", code, out.String())
	}

	// Violations in ruleA, ruleB, multiline (with duplicate arg dedup) -> exit 1.
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, []string{ruleAFile, ruleAFile, ruleBFile, multilineFile}, &out, &errBuf); code != 1 {
		t.Fatalf("violations expected 1, got %d (out=%s)", code, out.String())
	}
	if !strings.Contains(out.String(), "[rule A]") || !strings.Contains(out.String(), "[rule B]") || !strings.Contains(out.String(), "3 violation(s)") {
		t.Fatalf("unexpected violation output: %s", out.String())
	}

	// Cancelled context returns 2.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := Run(cctx, root, []string{cleanFile}, &out, &errBuf); code != 2 {
		t.Fatalf("cancelled ctx expected 2, got %d", code)
	}

	// Concurrent Run invocations under -race.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var o, e bytes.Buffer
			if code := Run(context.Background(), root, []string{cleanFile}, &o, &e); code != 0 {
				t.Errorf("concurrent clean Run got %d", code)
			}
			if code := Run(context.Background(), root, []string{ruleAFile, ruleBFile}, &o, &e); code != 1 {
				t.Errorf("concurrent violation Run got %d", code)
			}
		}()
	}
	wg.Wait()
}

func FuzzDefinesBootEntry(f *testing.F) {
	f.Add("void SystemInit(void) { (void)ra8_init(); }")
	f.Add("void ra8_trustzone_init(void);")
	f.Add("void SystemInit(void) /* comment */ {")
	f.Add("")
	f.Fuzz(func(_ *testing.T, text string) {
		_ = definesBootEntry(text)
		_ = commentPosition(text, len(text)/2)
	})
}
