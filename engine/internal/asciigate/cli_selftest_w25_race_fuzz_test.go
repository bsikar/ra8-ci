// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package asciigate

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

func w25InitAsciiGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cmd := exec.Command("git", "init", "-q", dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	return dir
}

func TestAsciiGateSelfTestProcessWalkAndRunW25(t *testing.T) {
	ctx := context.Background()

	// Invalid inputs & option parsing edge cases.
	if code := Run(nil, ".", nil, io.Discard, io.Discard); code != 2 {
		t.Fatalf("nil ctx = %d, want 2", code)
	}
	if code := Run(ctx, "", nil, io.Discard, nil); code != 2 {
		t.Fatalf("empty root nil stderr = %d, want 2", code)
	}
	if code := Run(ctx, ".", []string{"--bogus-flag"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("unknown flag = %d, want 2", code)
	}
	if code := Run(ctx, ".", []string{"--checkout", "--all"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("checkout+all = %d, want 2", code)
	}

	// process(): clean, check-only non-ASCII, rewrite non-ASCII, invalid UTF-8, missing file, directory.
	dir := t.TempDir()
	cleanFile := filepath.Join(dir, "clean.md")
	_ = os.WriteFile(cleanFile, []byte("pure ascii\r\n"), 0o600)
	if n, err := process(cleanFile, false); err != nil || n != 0 {
		t.Fatalf("process clean = (%d, %v)", n, err)
	}
	dirtyFile := filepath.Join(dir, "dirty.md")
	_ = os.WriteFile(dirtyFile, []byte("em\u2014dash and \u00b5\r\n"), 0o600)
	if n, err := process(dirtyFile, false); err != nil || n != 2 {
		t.Fatalf("process check dirty = (%d, %v)", n, err)
	}
	if n, err := process(dirtyFile, true); err != nil || n != 2 {
		t.Fatalf("process rewrite dirty = (%d, %v)", n, err)
	}
	rewritten, _ := os.ReadFile(dirtyFile)
	if string(rewritten) != "em--dash and u\n" {
		t.Fatalf("rewritten = %q", string(rewritten))
	}
	badUTF8 := filepath.Join(dir, "bad.md")
	_ = os.WriteFile(badUTF8, []byte{0xff, 0xfe}, 0o600)
	if _, err := process(badUTF8, false); err == nil {
		t.Fatal("process invalid UTF-8 must fail")
	}
	if _, err := process(filepath.Join(dir, "missing.md"), false); err == nil {
		t.Fatal("process missing must fail")
	}
	if _, err := process(dir, false); err == nil {
		t.Fatal("process directory must fail")
	}

	// processCheckout() rewrite & error branches.
	coFile := filepath.Join(dir, "co.md")
	_ = os.WriteFile(coFile, []byte("arrow \u2192 ok\n"), 0o600)
	if n, err := processCheckout(dir, "co.md", true); err != nil || n != 1 {
		t.Fatalf("processCheckout rewrite = (%d, %v)", n, err)
	}
	if _, err := processCheckout(dir, "bad.md", false); err == nil {
		t.Fatal("processCheckout invalid UTF-8 must fail")
	}
	if _, err := processCheckout(dir, "missing.md", false); err == nil {
		t.Fatal("processCheckout missing must fail")
	}
	if _, err := processCheckout(filepath.Join(dir, "no-such-root"), "co.md", false); err == nil {
		t.Fatal("processCheckout missing root must fail")
	}

	// walkTargets() & hasExcludedWalkPart() & hasShellOrPythonShebang().
	if _, err := walkTargets(""); err == nil {
		t.Fatal("walkTargets empty must fail")
	}
	if _, err := walkTargets(filepath.Join(dir, "absent")); err == nil {
		t.Fatal("walkTargets missing must fail")
	}
	if single, err := walkTargets(cleanFile); err != nil || len(single) != 1 {
		t.Fatalf("walkTargets single = (%v, %v)", single, err)
	}
	walkDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(walkDir, "third_party"), 0o755)
	_ = os.WriteFile(filepath.Join(walkDir, "third_party", "skip.c"), []byte("x\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(walkDir, "src"), 0o755)
	_ = os.WriteFile(filepath.Join(walkDir, "src", "keep.c"), []byte("int a;\n"), 0o600)
	_ = os.Symlink(filepath.Join(walkDir, "src", "keep.c"), filepath.Join(walkDir, "src", "link.c"))
	walked, err := walkTargets(walkDir)
	if err != nil || len(walked) != 1 {
		t.Fatalf("walkTargets dir = (%v, %v)", walked, err)
	}
	if !hasExcludedWalkPart("a/third_party/b.c") || hasExcludedWalkPart("a/src/b.c") {
		t.Fatal("hasExcludedWalkPart mismatch")
	}
	shScript := filepath.Join(dir, "run_tool")
	_ = os.WriteFile(shScript, []byte("#!/usr/bin/env python3\nprint('ok')\n"), 0o755)
	perlScript := filepath.Join(dir, "perl_tool")
	_ = os.WriteFile(perlScript, []byte("#!/usr/bin/perl\n"), 0o755)
	plainFile := filepath.Join(dir, "plain_tool")
	_ = os.WriteFile(plainFile, []byte("no shebang\n"), 0o600)
	if !hasShellOrPythonShebang(shScript) || hasShellOrPythonShebang(perlScript) ||
		hasShellOrPythonShebang(plainFile) || hasShellOrPythonShebang(filepath.Join(dir, "nope")) {
		t.Fatal("hasShellOrPythonShebang mismatch")
	}

	// Self-test failure on small repo, and full-floor git repo where --selftest and --all pass.
	smallRepo := w25InitAsciiGitRepo(t)
	_ = os.WriteFile(filepath.Join(smallRepo, "a.md"), []byte("ok\n"), 0o600)
	if code := Run(ctx, smallRepo, []string{"--selftest"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("small repo --selftest = %d, want 2", code)
	}

	fullRepo := w25InitAsciiGitRepo(t)
	srcDir := filepath.Join(fullRepo, "src")
	_ = os.MkdirAll(srcDir, 0o755)
	_ = os.MkdirAll(filepath.Join(fullRepo, "libs", "ra8_fonts"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "libs", "ra8_fonts", "f.c"), []byte("em\u2014dash\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(fullRepo, "docs", "build-tmp"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "docs", "build-tmp", "b.md"), []byte("em\u2014dash\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(fullRepo, "scripts", "git"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "scripts", "git", "commit-msg"), []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "my_script"), []byte("#!/usr/bin/env bash\necho ok\n"), 0o755)
	for i := 0; i < fileFloor+5; i++ {
		p := filepath.Join(srcDir, fmt.Sprintf("f_%04d.c", i))
		if err := os.WriteFile(p, []byte("int x = 0;\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	var outBuf, errBuf bytes.Buffer
	if code := Run(ctx, fullRepo, []string{"--selftest"}, &outBuf, &errBuf); code != 0 {
		t.Fatalf("full repo --selftest = (%d, out=%q, err=%q)", code, outBuf.String(), errBuf.String())
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := Run(ctx, fullRepo, []string{"--check", "--all"}, &outBuf, &errBuf); code != 0 {
		t.Fatalf("clean --check --all = (%d, out=%q, err=%q)", code, outBuf.String(), errBuf.String())
	}

	// Non-ASCII file in --check --all returns 1, then rewrite fixes it.
	dirtyRepoFile := filepath.Join(srcDir, "f_0000.c")
	_ = os.WriteFile(dirtyRepoFile, []byte("// em\u2014dash\n"), 0o600)
	if code := Run(ctx, fullRepo, []string{"--check", "--all"}, io.Discard, io.Discard); code != 1 {
		t.Fatalf("dirty --check --all = %d, want 1", code)
	}
	if code := Run(ctx, fullRepo, []string{"--checkout", "src/f_0000.c"}, io.Discard, io.Discard); code != 0 {
		t.Fatalf("rewrite --checkout = %d, want 0", code)
	}

	// 8-goroutine -race stress on --selftest, process, transliterate, and walkTargets.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			switch id % 3 {
			case 0:
				if code := Run(ctx, fullRepo, []string{"--selftest"}, io.Discard, io.Discard); code != 0 {
					t.Errorf("worker %d --selftest = %d", id, code)
				}
			case 1:
				if _, err := process(cleanFile, false); err != nil {
					t.Errorf("worker %d process: %v", id, err)
				}
			case 2:
				if _, err := walkTargets(walkDir); err != nil {
					t.Errorf("worker %d walkTargets: %v", id, err)
				}
			}
		}(i)
	}
	wg.Wait()
}

func FuzzAsciiGateTransliterateAndPathsW25(f *testing.F) {
	f.Add("em\u2014dash \u00b5 \u2603\r\n", "docs/build-tmp/a.md", "#!/usr/bin/env bash\n")
	f.Add("plain ascii\n", "third_party/foo.c", "not a shebang")
	f.Add("", "libs/ra8_fonts/font.c", "#!/bin/sh\n")

	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, text, rel, shebang string) {
		if len(text) > 512 || len(rel) > 256 || len(shebang) > 256 {
			return
		}
		out, _ := transliterate(normalizeNewlines(text))
		for i := 0; i < len(out); i++ {
			if out[i] > 0x7f {
				t.Fatalf("transliterate emitted non-ASCII byte 0x%x", out[i])
			}
		}
		_ = isExcluded(rel)
		_ = hasExcludedWalkPart(rel)
		p := filepath.Join(dir, "fuzz_script")
		if err := os.WriteFile(p, []byte(shebang), 0o600); err == nil {
			_ = hasShellOrPythonShebang(p)
		}
	})
}
