// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package unsafeinstall

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

func TestStatesTheOverrideAndScanText(t *testing.T) {
	// Assemble override tokens dynamically so this test file stays clean under the gate.
	envKey := "PIP" + "_BREAK_SYSTEM_" + "PACKAGES"

	mustDetect := []string{
		"pip install " + forbidden + " pkg",
		"ENV " + envKey + "=1",
		"export " + envKey + "=true",
		"pip config set global." + overrideKey + " yes",
		overrideKey + ": \"on\"",
		"flag " + forbidden,
	}
	for _, line := range mustDetect {
		if !statesTheOverride(line) {
			t.Errorf("statesTheOverride(%q) = false, want true", line)
		}
	}

	mustAllow := []string{
		"python3 -m venv .venv",
		envKey + "=0",
		envKey + "=\"false\"",
		overrideKey + " = no",
		overrideKey + ": off",
		envKey + "=n",
	}
	for _, line := range mustAllow {
		if statesTheOverride(line) {
			t.Errorf("statesTheOverride(%q) = true, want false", line)
		}
	}

	// Non-standard line breaks (\r\n, \v, \f, \u0085, \u2028) split line numbers cleanly.
	multi := "ok\r\n" + forbidden + "\vclean\u2028" + envKey + "=1"
	got := scanText(multi)
	if len(got) != 2 || got[0] != 2 || got[1] != 4 {
		t.Fatalf("scanText multi-break got %v, want [2 4]", got)
	}

	if !isExcluded("port/netxduo/file.py") || !isExcluded("tests/fixtures/a.txt") || isExcluded("scripts/build.py") {
		t.Fatalf("isExcluded mismatch")
	}
	if !hasPath([]string{"a", self}, self) || hasPath([]string{"a"}, self) {
		t.Fatalf("hasPath mismatch")
	}
}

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
	nonGit := t.TempDir()
	if code := Run(context.Background(), nonGit, nil, &out, &errBuf); code != 2 {
		t.Fatalf("non-git dir expected 2, got %d", code)
	}

	// Direct scan() tests: clean, violation, invalid UTF-8 skipped, missing file error, cancelled ctx.
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "clean.sh"), []byte("python3 -m venv .venv\n"), 0o644); err != nil {
		t.Fatalf("write clean.sh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "bad.sh"), []byte("ok\npip install "+forbidden+" x\n"), 0o644); err != nil {
		t.Fatalf("write bad.sh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "bin.dat"), []byte{0xff, 0xfe, 0x00}, 0o644); err != nil {
		t.Fatalf("write bin.dat: %v", err)
	}
	findings, err := scan(context.Background(), root, []string{"clean.sh", "bad.sh", "bin.dat"})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(findings) != 1 || findings[0].path != "bad.sh" || findings[0].line != 2 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
	if _, err := scan(context.Background(), root, []string{"missing.sh"}); err == nil {
		t.Fatalf("missing file must error")
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := scan(cctx, root, []string{"clean.sh"}); err == nil {
		t.Fatalf("cancelled ctx must error")
	}

	// scopedFiles + anti-collapse floor on a real temp git repo.
	if _, err := exec.LookPath("git"); err == nil {
		if err := exec.Command("git", "-C", root, "init", "-b", "main").Run(); err == nil {
			if err := os.MkdirAll(filepath.Join(root, "port", "netxduo"), 0o755); err != nil {
				t.Fatalf("mkdir port: %v", err)
			}
			if err := os.WriteFile(filepath.Join(root, "port", "netxduo", "skip.txt"), []byte("x"), 0o644); err != nil {
				t.Fatalf("write skip: %v", err)
			}
			if err := os.WriteFile(filepath.Join(root, self), []byte("// zig\n"), 0o644); err != nil {
				t.Fatalf("write build.zig: %v", err)
			}
			paths, err := scopedFiles(context.Background(), root)
			if err != nil {
				t.Fatalf("scopedFiles: %v", err)
			}
			if !hasPath(paths, self) || !hasPath(paths, "clean.sh") || hasPath(paths, "port/netxduo/skip.txt") {
				t.Fatalf("unexpected scopedFiles: %v", paths)
			}
			// Tiny repo below minimumScopedFiles triggers anti-collapse refusal (exit 2).
			if code := Run(context.Background(), root, nil, &out, &errBuf); code != 2 {
				t.Fatalf("below floor expected 2, got %d", code)
			}
		}
	}

	// Concurrent scan & statesTheOverride under -race.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f, err := scan(context.Background(), root, []string{"clean.sh", "bad.sh", "bin.dat"})
			if err != nil || len(f) != 1 {
				t.Errorf("concurrent scan err=%v findings=%v", err, f)
			}
		}()
	}
	wg.Wait()
}

func FuzzStatesTheOverrideAndScanText(f *testing.F) {
	f.Add("pip install " + forbidden + " pkg")
	f.Add("PIP" + "_BREAK_SYSTEM_" + "PACKAGES=0")
	f.Add("")
	f.Fuzz(func(t *testing.T, input string) {
		lines := scanText(input)
		for _, ln := range lines {
			if ln < 1 {
				t.Fatalf("invalid line number %d", ln)
			}
		}
		_ = statesTheOverride(input)
	})
}
