// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package newlinegate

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

func TestScopeExcludedAndShebangHelpers(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"a.c", "b.py", "CMakeLists.txt", "justfile", "Justfile", "x.ld"} {
		if !isSource(p) {
			t.Errorf("isSource(%q) = false, want true", p)
		}
	}
	if isSource("README.md") || isSource("data.json") {
		t.Fatalf("non-source files must return false")
	}

	for _, rel := range []string{
		"libs/ra8_fonts/font.c",
		"tools/vela/generated/out.c",
		"foo/_unsupported/a.c",
		"build/gen.c",
		"examples/build-arm/gen.c",
		"web/node_modules/a.py",
	} {
		if !excluded(root, filepath.Join(root, filepath.FromSlash(rel))) {
			t.Errorf("excluded(%q) = false, want true", rel)
		}
	}
	if excluded(root, filepath.Join(root, "libs", "ra8_hal", "src", "uart.c")) {
		t.Fatalf("first-party source must not be excluded")
	}

	hook := filepath.Join(root, "commit-msg")
	pyHook := filepath.Join(root, "helper")
	plain := filepath.Join(root, "LICENSE")
	if err := os.WriteFile(hook, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write hook: %v", err)
	}
	if err := os.WriteFile(pyHook, []byte("#!/usr/bin/python3\nprint('ok')\n"), 0o755); err != nil {
		t.Fatalf("write pyHook: %v", err)
	}
	if err := os.WriteFile(plain, []byte("MIT License\n"), 0o644); err != nil {
		t.Fatalf("write LICENSE: %v", err)
	}
	if !isScriptWithoutSuffix(hook) || !isScriptWithoutSuffix(pyHook) || isScriptWithoutSuffix(plain) || isScriptWithoutSuffix(hook+".txt") {
		t.Fatalf("isScriptWithoutSuffix mismatch")
	}
	if got := displayPath(root, hook); got != "commit-msg" {
		t.Fatalf("displayPath = %q, want commit-msg", got)
	}
}

func TestRunExplicitDerivedAndConcurrency(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run(nil, "/tmp", nil, &out, &errBuf); code != 2 {
		t.Fatalf("nil ctx expected 2, got %d", code)
	}
	if code := Run(context.Background(), "", nil, &out, nil); code != 2 {
		t.Fatalf("empty root expected 2, got %d", code)
	}
	if code := Run(context.Background(), "/tmp", []string{"--all", "extra.c"}, &out, &errBuf); code != 2 {
		t.Fatalf("--all with extra arg expected 2, got %d", code)
	}

	root := t.TempDir()
	srcDir := filepath.Join(root, "scripts")
	exclDir := filepath.Join(root, "libs", "ra8_fonts")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("mkdir scripts: %v", err)
	}
	if err := os.MkdirAll(exclDir, 0o755); err != nil {
		t.Fatalf("mkdir excl: %v", err)
	}

	good := filepath.Join(srcDir, "ok.py")
	empty := filepath.Join(srcDir, "empty.py")
	hook := filepath.Join(srcDir, "hook")
	bad := filepath.Join(srcDir, "missing_nl.py")
	doc := filepath.Join(srcDir, "README.md")
	ignored := filepath.Join(exclDir, "no_nl.c")

	if err := os.WriteFile(good, []byte("x = 1\n"), 0o644); err != nil {
		t.Fatalf("write good: %v", err)
	}
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatalf("write empty: %v", err)
	}
	if err := os.WriteFile(hook, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatalf("write hook: %v", err)
	}
	if err := os.WriteFile(bad, []byte("x = 1"), 0o644); err != nil {
		t.Fatalf("write bad: %v", err)
	}
	if err := os.WriteFile(doc, []byte("no newline ok for md"), 0o644); err != nil {
		t.Fatalf("write doc: %v", err)
	}
	if err := os.WriteFile(ignored, []byte("int x;"), 0o644); err != nil {
		t.Fatalf("write ignored: %v", err)
	}

	// Clean explicit files + empty + hook -> exit 0.
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, []string{"scripts/ok.py", "scripts/empty.py", "scripts/hook"}, &out, &errBuf); code != 0 {
		t.Fatalf("clean Run expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	// Non-source only -> exit 0 ("no files to scan").
	if code := Run(context.Background(), root, []string{"scripts/README.md"}, &out, &errBuf); code != 0 {
		t.Fatalf("non-source Run expected 0, got %d", code)
	}
	// Directory scan finds missing_nl.py (and skips third_party) -> exit 1.
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, []string{"scripts", "libs/ra8_fonts"}, &out, &errBuf); code != 1 {
		t.Fatalf("missing newline expected 1, got %d", code)
	}
	if !strings.Contains(errBuf.String(), "scripts/missing_nl.py") || strings.Contains(errBuf.String(), "ra8_fonts") {
		t.Fatalf("unexpected missing newline stderr: %s", errBuf.String())
	}

	// Unreadable/missing explicit path -> exit 2 (never silent pass!).
	if code := Run(context.Background(), root, []string{"scripts/does_not_exist.py"}, &out, &errBuf); code != 2 {
		t.Fatalf("missing path expected 2, got %d", code)
	}

	// Cancelled ctx -> exit 2.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := Run(cctx, root, []string{"scripts/ok.py"}, &out, &errBuf); code != 2 {
		t.Fatalf("cancelled ctx expected 2, got %d", code)
	}

	// --all on tiny git repo hits trackedFloor -> exit 2.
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
			if code := Run(context.Background(), root, []string{"scripts/ok.py", "scripts/hook"}, &o, &e); code != 0 {
				t.Errorf("concurrent clean Run got %d", code)
			}
			if code := Run(context.Background(), root, []string{"scripts/missing_nl.py"}, &o, &e); code != 1 {
				t.Errorf("concurrent bad Run got %d", code)
			}
		}()
	}
	wg.Wait()
}

func FuzzDisplayAndExcluded(f *testing.F) {
	f.Add("libs/ra8_hal/src/uart.c")
	f.Add("libs/third_party/foo.c")
	f.Add("examples/build-arm/x.c")
	f.Add("")
	root := "/tmp/ra8-fuzz-root"
	f.Fuzz(func(_ *testing.T, rel string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		_ = displayPath(root, p)
		_ = excluded(root, p)
		_ = isSource(rel)
	})
}
