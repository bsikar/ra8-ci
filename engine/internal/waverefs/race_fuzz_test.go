// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package waverefs

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

func TestOptOutScopeAndHelpers(t *testing.T) {
	if !lineStatesAWaveOptOut("note WAVE-OK: quoted upstream identifier") {
		t.Fatalf("valid opt-out must pass")
	}
	if !lineStatesAWaveOptOut("wrapped WAVE-OK  : reason here") {
		t.Fatalf("spaced colon opt-out must pass")
	}
	if !lineStatesAWaveOptOut("NOT-WAVE-OK: fake then real WAVE-OK: justified") {
		t.Fatalf("second valid opt-out after welded one must pass")
	}
	for _, bad := range []string{
		"WAVE-OK:",
		"WAVE-OK:    ",
		"NOT-WAVE-OK: reason",
		"xWAVE-OK: reason",
		"my_WAVE-OK: reason",
		"WAVE-OK without colon",
		"",
	} {
		if lineStatesAWaveOptOut(bad) {
			t.Errorf("lineStatesAWaveOptOut(%q) = true, want false", bad)
		}
	}

	if !isScannedName("libs/hal/uart.c") || !isScannedName("justfile") || !isScannedName("Dockerfile") || isScannedName("img.png") {
		t.Fatalf("isScannedName mismatch")
	}
	for _, ex := range []string{
		"libs/ra8_fonts/font.c",
		"tools/vela/generated/out.c",
		"docs/reference/index.md",
		"docs/doxygen/a.txt",
		"docs/html/a.txt",
		"build/gen.c",
		"examples/build-arm/gen.c",
		"libs/CMakeFiles/x.c",
	} {
		if !excluded(ex) {
			t.Errorf("excluded(%q) = false, want true", ex)
		}
	}
	if excluded("libs/ra8_hal/src/uart.c") || excluded("just/ci.just") {
		t.Fatalf("first-party files must not be excluded")
	}
}

func TestRunScanSourceFilesAndConcurrency(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run(nil, "/tmp", nil, &out, &errBuf); code != 2 {
		t.Fatalf("nil ctx expected 2, got %d", code)
	}
	if code := Run(context.Background(), "", nil, &out, nil); code != 2 {
		t.Fatalf("empty root expected 2, got %d", code)
	}
	if code := Run(context.Background(), t.TempDir(), nil, &out, &errBuf); code != 2 {
		t.Fatalf("non-git dir expected 2, got %d", code)
	}

	// Build dynamic numbered-wave strings so this test file stays clean under the gate.
	w1 := "Wa" + "ve 42"
	w2 := "wa" + "ve-12b"

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "libs", "hal"), 0o755); err != nil {
		t.Fatalf("mkdir libs: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, "docs", "reference"), 0o755); err != nil {
		t.Fatalf("mkdir docs/reference: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "libs", "hal", "a.c"), []byte("/* "+w1+" */\r\n/* "+w2+" WAVE-OK: reason */\n/* "+w2+" */\n"), 0o644); err != nil {
		t.Fatalf("write a.c: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "libs", "hal", "clean.c"), []byte("int k_ra8_pdg_wave_saw = 1;\n"), 0o644); err != nil {
		t.Fatalf("write clean.c: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "libs", "hal", "bin.c"), []byte{0xff, 0xfe}, 0o644); err != nil {
		t.Fatalf("write bin.c: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "CLAUDE.md"), []byte(w1+" exempt\n"), 0o644); err != nil {
		t.Fatalf("write CLAUDE.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "docs", "reference", "skip.md"), []byte(w1+"\n"), 0o644); err != nil {
		t.Fatalf("write skip.md: %v", err)
	}

	findings, err := scan(context.Background(), root, []string{"libs/hal/a.c", "libs/hal/clean.c", "libs/hal/bin.c", "CLAUDE.md", "missing.c"})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(findings) != 2 || findings[0].line != 1 || findings[1].line != 3 {
		t.Fatalf("unexpected findings: %+v", findings)
	}

	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := scan(cctx, root, []string{"libs/hal/a.c"}); err == nil {
		t.Fatalf("cancelled ctx must error")
	}

	if _, err := exec.LookPath("git"); err == nil {
		if err := exec.Command("git", "-C", root, "init", "-b", "main").Run(); err == nil {
			paths, err := sourceFiles(context.Background(), root)
			if err != nil {
				t.Fatalf("sourceFiles: %v", err)
			}
			joined := ""
			for _, p := range paths {
				joined += p + "|"
			}
			if !contains(paths, "libs/hal/a.c") || contains(paths, "docs/reference/skip.md") {
				t.Fatalf("unexpected sourceFiles: %s", joined)
			}
			// Tiny repo hits fileFloor -> exit 2.
			if code := Run(context.Background(), root, nil, &out, &errBuf); code != 2 {
				t.Fatalf("below floor expected 2, got %d", code)
			}
		}
	}

	// Concurrent scan under -race.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f, err := scan(context.Background(), root, []string{"libs/hal/a.c", "libs/hal/clean.c"})
			if err != nil || len(f) != 2 {
				t.Errorf("concurrent scan err=%v findings=%v", err, f)
			}
		}()
	}
	wg.Wait()
}

func FuzzLineStatesAWaveOptOut(f *testing.F) {
	f.Add("WAVE-OK: justified")
	f.Add("NOT-WAVE-OK: welded")
	f.Add("WAVE-OK:")
	f.Add("")
	f.Fuzz(func(_ *testing.T, line string) {
		_ = lineStatesAWaveOptOut(line)
		_ = wavePattern.MatchString(line)
	})
}
