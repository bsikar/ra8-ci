// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package pointerboilerplate

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

func TestRunScanScopedFilesAndConcurrency(t *testing.T) {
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

	// Non-git directory -> exit 2.
	if code := Run(context.Background(), t.TempDir(), nil, &out, &errBuf); code != 2 {
		t.Fatalf("non-git dir expected 2, got %d", code)
	}

	root := t.TempDir()
	appsDir := filepath.Join(root, "apps", "demo")
	exDir := filepath.Join(root, "examples", "blink")
	libsDir := filepath.Join(root, "libs", "hal")
	for _, d := range []string{appsDir, exDir, libsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	cleanFile := filepath.Join(appsDir, "clean.c")
	badFile := filepath.Join(exDir, "bad.c")
	badUTF8 := filepath.Join(appsDir, "badutf8.c")
	outScope := filepath.Join(libsDir, "ignored.c")
	if err := os.WriteFile(cleanFile, []byte("/* Implementation detail: bounded scan. */\nint ok(void) { return 0; }\n"), 0o644); err != nil {
		t.Fatalf("write clean.c: %v", err)
	}
	if err := os.WriteFile(badFile, []byte("int a;\r\n/* See the private header for the documented contract. */\n// see header for the documented contract.\n"), 0o644); err != nil {
		t.Fatalf("write bad.c: %v", err)
	}
	if err := os.WriteFile(badUTF8, []byte{0xff, 0xfe}, 0o644); err != nil {
		t.Fatalf("write badutf8.c: %v", err)
	}
	if err := os.WriteFile(outScope, []byte("// see header for the documented contract.\n"), 0o644); err != nil {
		t.Fatalf("write ignored.c: %v", err)
	}

	findings, err := scan(context.Background(), root, []string{"apps/demo/clean.c", "examples/blink/bad.c"})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(findings) != 2 || findings[0].line != 2 || findings[1].line != 3 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
	if _, err := scan(context.Background(), root, []string{"apps/demo/badutf8.c"}); err == nil {
		t.Fatalf("invalid UTF-8 must error")
	}
	if _, err := scan(context.Background(), root, []string{"apps/demo/missing.c"}); err == nil {
		t.Fatalf("missing file must error")
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := scan(cctx, root, []string{"apps/demo/clean.c"}); err == nil {
		t.Fatalf("cancelled ctx must error")
	}

	if _, err := exec.LookPath("git"); err == nil {
		if err := exec.Command("git", "-C", root, "init", "-b", "main").Run(); err == nil {
			paths, err := scopedFiles(context.Background(), root)
			if err != nil {
				t.Fatalf("scopedFiles: %v", err)
			}
			// Only apps/ and examples/ C/C++ files are in scope; libs/ is excluded.
			if len(paths) != 3 {
				t.Fatalf("expected 3 scoped files, got %v", paths)
			}
			// Remove badUTF8 so Run reaches the minimumScopedFiles floor check -> exit 2.
			_ = os.Remove(badUTF8)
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
			f, err := scan(context.Background(), root, []string{"apps/demo/clean.c", "examples/blink/bad.c"})
			if err != nil || len(f) != 2 {
				t.Errorf("concurrent scan err=%v findings=%v", err, f)
			}
		}()
	}
	wg.Wait()
}

func FuzzLineIsGeneratedPointerComment(f *testing.F) {
	f.Add("/* see header for the documented contract. */")
	f.Add("// See the public header for the documented contract.")
	f.Add("const char *s = \"see header for the documented contract.\";")
	f.Add("")
	f.Fuzz(func(_ *testing.T, line string) {
		_ = lineIsGeneratedPointerComment(line)
	})
}
