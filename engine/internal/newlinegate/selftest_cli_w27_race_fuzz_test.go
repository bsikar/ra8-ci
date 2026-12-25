// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package newlinegate

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func w27InitNewlineGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cmd := exec.Command("git", "init", "-q", dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	return dir
}

func TestNewlineGateSelfTestAllAndErrorsW27(t *testing.T) {
	ctx := context.Background()

	// Invalid inputs & bad arg combinations.
	if code := Run(nil, ".", nil, io.Discard, io.Discard); code != 2 {
		t.Fatalf("nil ctx = %d, want 2", code)
	}
	if code := Run(ctx, "", nil, io.Discard, nil); code != 2 {
		t.Fatalf("empty root nil stderr = %d, want 2", code)
	}
	if code := Run(ctx, ".", []string{"--all", "a.c"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("--all with file = %d, want 2", code)
	}

	// Non-git dir fails --all and --selftest.
	nonGit := t.TempDir()
	if code := Run(ctx, nonGit, []string{"--all"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("non-git --all = %d, want 2", code)
	}
	if code := Run(ctx, nonGit, []string{"--selftest"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("non-git --selftest = %d, want 2", code)
	}

	// Small git repo fails trackedFloor & fileFloor.
	smallRepo := w27InitNewlineGitRepo(t)
	_ = os.WriteFile(filepath.Join(smallRepo, "a.c"), []byte("int a;\n"), 0o600)
	if code := Run(ctx, smallRepo, []string{"--all"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("small repo --all = %d, want 2", code)
	}
	if code := Run(ctx, smallRepo, []string{"--selftest"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("small repo --selftest = %d, want 2", code)
	}

	// Full-floor git repo (>= fileFloor source files) exercises --selftest fail -> pass and --all clean -> fail.
	fullRepo := w27InitNewlineGitRepo(t)
	srcDir := filepath.Join(fullRepo, "src")
	_ = os.MkdirAll(srcDir, 0o755)
	_ = os.MkdirAll(filepath.Join(fullRepo, "libs", "ra8_fonts"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "libs", "ra8_fonts", "f.c"), []byte("no newline"), 0o600)
	_ = os.MkdirAll(filepath.Join(fullRepo, "tools", "vela", "generated"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "tools", "vela", "generated", "g.c"), []byte("no newline"), 0o600)
	_ = os.MkdirAll(filepath.Join(fullRepo, "docs", "build-tmp"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "docs", "build-tmp", "b.c"), []byte("no newline"), 0o600)
	_ = os.MkdirAll(filepath.Join(fullRepo, "foo_unsupported"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "foo_unsupported", "u.c"), []byte("no newline"), 0o600)

	for i := 0; i < fileFloor+5; i++ {
		p := filepath.Join(srcDir, fmt.Sprintf("f_%04d.c", i))
		if err := os.WriteFile(p, []byte("int ok;\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	// Without just/, --selftest returns 2.
	if code := Run(ctx, fullRepo, []string{"--selftest"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("selftest without just/ = %d, want 2", code)
	}
	_ = os.MkdirAll(filepath.Join(fullRepo, "just"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "just", "ci.just"), []byte("default:\n\techo ok\n"), 0o600)

	// Without scripts/git/commit-msg and scriptFloor scripts, --selftest returns 2.
	if code := Run(ctx, fullRepo, []string{"--selftest"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("selftest without commit-msg = %d, want 2", code)
	}

	// Populate scripts/git/commit-msg and scriptFloor extensionless scripts -> --selftest passes!
	gitHooks := filepath.Join(fullRepo, "scripts", "git")
	_ = os.MkdirAll(gitHooks, 0o755)
	_ = os.WriteFile(filepath.Join(gitHooks, "commit-msg"), []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755)
	for i := 0; i < scriptFloor+1; i++ {
		name := filepath.Join(gitHooks, fmt.Sprintf("hook-%d", i))
		_ = os.WriteFile(name, []byte("#!/usr/bin/env python3\nprint('ok')\n"), 0o755)
	}
	// Non-shell extensionless file should be ignored by isScriptWithoutSuffix.
	_ = os.WriteFile(filepath.Join(gitHooks, "README"), []byte("plain text\n"), 0o600)

	var outBuf, errBuf bytes.Buffer
	if code := Run(ctx, fullRepo, []string{"--selftest"}, &outBuf, &errBuf); code != 0 || !strings.Contains(outBuf.String(), "selftest passed") {
		t.Fatalf("selftest valid = (%d, out=%q, err=%q)", code, outBuf.String(), errBuf.String())
	}

	// Clean --all passes with 0.
	outBuf.Reset()
	errBuf.Reset()
	if code := Run(ctx, fullRepo, []string{"--all"}, &outBuf, &errBuf); code != 0 {
		t.Fatalf("clean --all = (%d, out=%q, err=%q)", code, outBuf.String(), errBuf.String())
	}

	// Missing trailing newline in --all returns 1.
	badFile := filepath.Join(srcDir, "f_0000.c")
	_ = os.WriteFile(badFile, []byte("int missing_nl;"), 0o600)
	outBuf.Reset()
	errBuf.Reset()
	if code := Run(ctx, fullRepo, []string{"--all"}, &outBuf, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "missing a trailing newline") {
		t.Fatalf("missing nl --all = (%d, err=%q)", code, errBuf.String())
	}

	// Explicit target directory with no source files returns 0 ("no files to scan").
	emptySub := filepath.Join(fullRepo, "empty_sub")
	_ = os.MkdirAll(emptySub, 0o755)
	if code := Run(ctx, fullRepo, []string{"empty_sub"}, io.Discard, io.Discard); code != 0 {
		t.Fatalf("empty explicit dir = %d, want 0", code)
	}

	// Cancelled ctx returns 2.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if code := Run(cancelCtx, fullRepo, []string{"src/f_0001.c"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("cancelled explicit Run = %d, want 2", code)
	}

	// displayPath outside root falls back to raw path; isScriptWithoutSuffix on missing file returns false.
	outside := filepath.Join(t.TempDir(), "other.c")
	if got := displayPath(fullRepo, outside); got != outside {
		t.Fatalf("displayPath outside = %q, want %q", got, outside)
	}
	if isScriptWithoutSuffix(filepath.Join(fullRepo, "nonexistent")) {
		t.Fatal("isScriptWithoutSuffix missing file should be false")
	}

	// 8-goroutine -race stress on --selftest and --all.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if id%2 == 0 {
				if code := Run(ctx, fullRepo, []string{"--selftest"}, io.Discard, io.Discard); code != 0 {
					t.Errorf("worker %d --selftest = %d", id, code)
				}
			} else {
				if code := Run(ctx, fullRepo, []string{"--all"}, io.Discard, io.Discard); code != 1 {
					t.Errorf("worker %d --all = %d, want 1", id, code)
				}
			}
		}(i)
	}
	wg.Wait()
}

func FuzzNewlineGateScopeAndDisplayW27(f *testing.F) {
	f.Add("src/main.c", "#!/usr/bin/env bash\n")
	f.Add("libs/ra8_fonts/font.c", "not a shebang")
	f.Add("docs/build-out/x.py", "#!/bin/sh\n")
	f.Add("Justfile", "")

	root := f.TempDir()
	f.Fuzz(func(t *testing.T, rel, content string) {
		if len(rel) > 256 || len(content) > 256 || strings.ContainsRune(rel, 0) {
			return
		}
		_ = isSource(rel)
		_ = excluded(root, filepath.Join(root, filepath.FromSlash(rel)))
		_ = displayPath(root, filepath.Join(root, filepath.FromSlash(rel)))
		p := filepath.Join(root, "script_probe")
		if err := os.WriteFile(p, []byte(content), 0o600); err == nil {
			_ = isScriptWithoutSuffix(p)
		}
	})
}
