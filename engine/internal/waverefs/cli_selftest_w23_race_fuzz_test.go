// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package waverefs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func w23InitGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cmd := exec.Command("git", "init", "-q", dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	return dir
}

func TestWaveRefsRunSelfTestFloorAndTruncationW23(t *testing.T) {
	ctx := context.Background()

	// Invalid input guards (including nil stderr).
	if code := Run(nil, ".", nil, io.Discard, io.Discard); code != 2 {
		t.Fatalf("nil ctx Run = %d, want 2", code)
	}
	if code := Run(ctx, "", nil, io.Discard, nil); code != 2 {
		t.Fatalf("empty root nil stderr Run = %d, want 2", code)
	}
	if code := Run(ctx, ".", nil, nil, io.Discard); code != 2 {
		t.Fatalf("nil stdout Run = %d, want 2", code)
	}

	// Non-git directory fails both normal Run and --selftest.
	nonGit := t.TempDir()
	var outBuf, errBuf bytes.Buffer
	if code := Run(ctx, nonGit, nil, &outBuf, &errBuf); code != 2 {
		t.Fatalf("non-git Run = %d, want 2", code)
	}
	if code := Run(ctx, nonGit, []string{"--selftest"}, &outBuf, &errBuf); code != 1 {
		t.Fatalf("non-git --selftest = %d, want 1", code)
	}

	// Small git repo: selftest fails without libs/ and just/, passes once both exist; normal Run hits fileFloor.
	smallRepo := w23InitGitRepo(t)
	_ = os.WriteFile(filepath.Join(smallRepo, "README.md"), []byte("clean text\n"), 0o600)
	outBuf.Reset()
	errBuf.Reset()
	if code := Run(ctx, smallRepo, []string{"--selftest"}, &outBuf, &errBuf); code != 1 {
		t.Fatalf("selftest missing libs/just = %d, want 1", code)
	}
	if code := Run(ctx, smallRepo, nil, &outBuf, &errBuf); code != 2 || !strings.Contains(errBuf.String(), "FATAL") {
		t.Fatalf("below-floor Run = (%d, %q), want 2 + FATAL", code, errBuf.String())
	}

	_ = os.MkdirAll(filepath.Join(smallRepo, "libs"), 0o755)
	_ = os.MkdirAll(filepath.Join(smallRepo, "just"), 0o755)
	_ = os.WriteFile(filepath.Join(smallRepo, "libs", "core.c"), []byte("int x = 1;\n"), 0o600)
	_ = os.WriteFile(filepath.Join(smallRepo, "just", "ci.just"), []byte("default:\n\techo ok\n"), 0o600)
	outBuf.Reset()
	errBuf.Reset()
	if code := Run(ctx, smallRepo, []string{"--selftest"}, &outBuf, &errBuf); code != 0 || !strings.Contains(outBuf.String(), "PASS") {
		t.Fatalf("selftest valid = (%d, out=%q, err=%q)", code, outBuf.String(), errBuf.String())
	}

	// Full-floor git repo (>= 2500 scanned files): clean pass, then >50 violations + >120-rune snippet truncation.
	fullRepo := w23InitGitRepo(t)
	srcDir := filepath.Join(fullRepo, "libs", "demo")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("mkdir srcDir: %v", err)
	}
	// Also populate excluded directories to exercise excluded() branches in sourceFiles().
	_ = os.MkdirAll(filepath.Join(fullRepo, "libs", "ra8_fonts"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "libs", "ra8_fonts", "f.c"), []byte("// Wave 99\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(fullRepo, "docs", "doxygen"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "docs", "doxygen", "d.md"), []byte("Wave 99\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(fullRepo, "docs", "build-out"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "docs", "build-out", "b.md"), []byte("Wave 99\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(fullRepo, "CMakeFiles"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "CMakeFiles", "c.txt"), []byte("Wave 99\n"), 0o600)
	_ = os.WriteFile(filepath.Join(fullRepo, "Justfile"), []byte("build:\n\techo ok\n"), 0o600)
	_ = os.WriteFile(filepath.Join(fullRepo, "CLAUDE.md"), []byte("Wave 99 ignored\n"), 0o600)
	_ = os.WriteFile(filepath.Join(fullRepo, "libs", "demo", "binary.c"), []byte{0xff, 0xfe, 0x00}, 0o600)

	for i := 0; i < fileFloor+5; i++ {
		name := filepath.Join(srcDir, fmt.Sprintf("f_%04d.c", i))
		if err := os.WriteFile(name, []byte("int ok;\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	outBuf.Reset()
	errBuf.Reset()
	if code := Run(ctx, fullRepo, nil, &outBuf, &errBuf); code != 0 || !strings.Contains(outBuf.String(), "0 violations") {
		t.Fatalf("clean full Run = (%d, out=%q, err=%q)", code, outBuf.String(), errBuf.String())
	}

	// Add 55 violations including a >120-rune line to trigger truncation and snippet trimming.
	var violLines strings.Builder
	violLines.WriteString("// " + strings.Repeat("x", 130) + " Wave 42 long snippet\n")
	for i := 0; i < 54; i++ {
		fmt.Fprintf(&violLines, "// tracked in wave-%d\n", i+1)
	}
	violFile := filepath.Join(srcDir, "f_0000.c")
	if err := os.WriteFile(violFile, []byte(violLines.String()), 0o600); err != nil {
		t.Fatalf("write violations: %v", err)
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := Run(ctx, fullRepo, nil, &outBuf, &errBuf); code != 1 ||
		!strings.Contains(outBuf.String(), "55 violations") ||
		!strings.Contains(outBuf.String(), "5 more (truncated)") ||
		!strings.Contains(outBuf.String(), "...") {
		t.Fatalf("violating Run = (%d, out=%q, err=%q)", code, outBuf.String(), errBuf.String())
	}

	// Cancelled context during scan returns error.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := scan(cancelCtx, fullRepo, []string{"libs/demo/f_0000.c"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled scan err = %v", err)
	}

	// 8-goroutine -race stress on Run(--selftest) and scan().
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if id%2 == 0 {
				if code := Run(ctx, smallRepo, []string{"--selftest"}, io.Discard, io.Discard); code != 0 {
					t.Errorf("worker %d selftest = %d", id, code)
				}
			} else {
				findings, err := scan(ctx, fullRepo, []string{"libs/demo/f_0000.c", "libs/demo/f_0001.c"})
				if err != nil || len(findings) != 55 {
					t.Errorf("worker %d scan = (%d, %v)", id, len(findings), err)
				}
			}
		}(i)
	}
	wg.Wait()
}

func FuzzWaveRefsScanAndOptOutW23(f *testing.F) {
	f.Add("fixed in Wave 70", "libs/demo/foo.c")
	f.Add("see Wave 12 WAVE-OK: quoted symbol", "docs/doxygen/index.md")
	f.Add("see Wave 12 WAVE-OK:", "Justfile")
	f.Add("sine wave", "libs/ra8_fonts/font.c")

	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, line, rel string) {
		if len(line) > 512 || len(rel) > 256 {
			return
		}
		_ = lineStatesAWaveOptOut(line)
		_ = excluded(rel)
		_ = isScannedName(rel)
		p := filepath.Join(dir, "sample.c")
		if err := os.WriteFile(p, []byte(line+"\n"), 0o600); err == nil {
			_, _ = scan(context.Background(), dir, []string{"sample.c"})
		}
	})
}
