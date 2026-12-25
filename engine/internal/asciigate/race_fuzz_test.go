// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package asciigate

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

func TestTransliterateNormalizeAndScopeHelpers(t *testing.T) {
	if got := normalizeNewlines("a\r\nb\rc\n"); got != "a\nb\nc\n" {
		t.Fatalf("normalizeNewlines = %q", got)
	}

	// Use Unicode escapes so this test file remains strictly 7-bit ASCII.
	in := "em\u2014dash en\u2013dash \u2018q\u2019 \u201cd\u201d \u2026 \u00a0 25\u00b0 \u00b11 10\u00b5s \u2264 \u2265 \u2260 \u2192 \u2190 2\u00d73 6\u00f72 \u2603"
	got, count := transliterate(in)
	want := "em--dash en-dash 'q' \"d\" ...   25 deg +/-1 10us <= >= != -> <- 2x3 6/2 ?"
	if got != want || count != 19 {
		t.Fatalf("transliterate got=%q count=%d, want=%q count=19", got, count, want)
	}

	clean, zero := transliterate("pure ASCII 0123\n")
	if clean != "pure ASCII 0123\n" || zero != 0 {
		t.Fatalf("clean transliterate mismatch: %q %d", clean, zero)
	}

	for _, ex := range []string{
		"libs/ra8_fonts/font.c",
		"tools/vela/generated/out.h",
		"build/gen.c",
		"examples/build-arm/gen.c",
		"docs/cmake-build-debug/a.md",
		"src/CMakeFiles/x.c",
		"src/_deps/x.h",
		"tools/__pycache__/x.py",
		"web/node_modules/a.json",
	} {
		if !isExcluded(ex) {
			t.Errorf("isExcluded(%q) = false, want true", ex)
		}
	}
	if isExcluded("libs/ra8_hal/src/uart.c") || isExcluded("scripts/build/helper.py") {
		t.Fatalf("first-party files must not be excluded")
	}

	vals := []string{"c", "a", "b", "a"}
	sortStrings(vals)
	if strings.Join(vals, ",") != "a,a,b,c" {
		t.Fatalf("sortStrings = %v", vals)
	}
}

func TestRunCheckoutWalkDerivedAndConcurrency(t *testing.T) {
	// Invalid inputs.
	var out, errBuf bytes.Buffer
	if code := Run(nil, "/tmp", nil, &out, &errBuf); code != 2 {
		t.Fatalf("nil ctx expected 2, got %d", code)
	}
	if code := Run(context.Background(), "", nil, &out, nil); code != 2 {
		t.Fatalf("empty root + nil stderr expected 2, got %d", code)
	}
	if code := Run(context.Background(), "/tmp", []string{"--selftest", "--check"}, &out, &errBuf); code != 2 {
		t.Fatalf("conflicting selftest flags expected 2, got %d", code)
	}
	if code := Run(context.Background(), "/tmp", []string{"--all", "extra"}, &out, &errBuf); code != 2 {
		t.Fatalf("--all with arg expected 2, got %d", code)
	}

	root := t.TempDir()
	sub := filepath.Join(root, "docs")
	excl := filepath.Join(root, "third_party")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatalf("mkdir docs: %v", err)
	}
	if err := os.MkdirAll(excl, 0o755); err != nil {
		t.Fatalf("mkdir third_party: %v", err)
	}

	mdFile := filepath.Join(sub, "note.md")
	hookFile := filepath.Join(sub, "run-hook")
	plainFile := filepath.Join(sub, "LICENSE")
	ignoredFile := filepath.Join(excl, "vendor.md")
	if err := os.WriteFile(mdFile, []byte("hello \u2014 world\r\n"), 0o644); err != nil {
		t.Fatalf("write note.md: %v", err)
	}
	if err := os.WriteFile(hookFile, []byte("#!/usr/bin/env bash\necho ok\n"), 0o755); err != nil {
		t.Fatalf("write hook: %v", err)
	}
	if err := os.WriteFile(plainFile, []byte("MIT \u2014 out of walk scope\n"), 0o644); err != nil {
		t.Fatalf("write LICENSE: %v", err)
	}
	if err := os.WriteFile(ignoredFile, []byte("vendor \u2014 ignored\n"), 0o644); err != nil {
		t.Fatalf("write vendor.md: %v", err)
	}

	// Walk scope includes .md and extensionless shell scripts, excludes LICENSE and third_party.
	targets, err := walkTargets(root)
	if err != nil {
		t.Fatalf("walkTargets: %v", err)
	}
	joined := strings.Join(targets, "|")
	if !strings.Contains(joined, "note.md") || !strings.Contains(joined, "run-hook") ||
		strings.Contains(joined, "LICENSE") || strings.Contains(joined, "vendor.md") {
		t.Fatalf("unexpected walkTargets: %v", targets)
	}

	// --check detects non-ASCII (exit 1) without modifying file.
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, []string{"--check", "--checkout", "docs/note.md"}, &out, &errBuf); code != 1 {
		t.Fatalf("checkout --check expected 1, got %d (stderr=%s)", code, errBuf.String())
	}

	// Rewrite mode fixes file in place (exit 0), then --check is clean (exit 0).
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, []string{"--checkout", "docs/note.md"}, &out, &errBuf); code != 0 {
		t.Fatalf("checkout rewrite expected 0, got %d (stderr=%s)", code, errBuf.String())
	}
	rewritten, err := os.ReadFile(mdFile)
	if err != nil || string(rewritten) != "hello -- world\n" {
		t.Fatalf("unexpected rewritten contents: %q err=%v", string(rewritten), err)
	}
	if code := Run(context.Background(), root, []string{"--check", "--checkout", "docs/note.md"}, &out, &errBuf); code != 0 {
		t.Fatalf("post-rewrite --check expected 0, got %d", code)
	}

	// --checkout rejects traversal, abs path, directory, and symlink escape.
	for _, bad := range []string{"", "../escape.md", mdFile, "docs"} {
		if _, err := checkoutTargets(root, bad); err == nil {
			t.Errorf("checkoutTargets(%q) expected error", bad)
		}
	}
	outside := filepath.Join(t.TempDir(), "ext.md")
	if err := os.WriteFile(outside, []byte("ext\n"), 0o644); err != nil {
		t.Fatalf("write ext: %v", err)
	}
	symPath := filepath.Join(sub, "link.md")
	if err := os.Symlink(outside, symPath); err == nil {
		if _, err := checkoutTargets(root, "docs/link.md"); err == nil {
			t.Fatalf("symlink checkout target must be refused")
		}
	}

	// Invalid UTF-8 file refuses scan (exit 2).
	badUTF8 := filepath.Join(sub, "bad.txt")
	if err := os.WriteFile(badUTF8, []byte{0xff, 0xfe}, 0o644); err != nil {
		t.Fatalf("write bad.txt: %v", err)
	}
	if code := Run(context.Background(), root, []string{"--check", "--checkout", "docs/bad.txt"}, &out, &errBuf); code != 2 {
		t.Fatalf("invalid UTF-8 expected 2, got %d", code)
	}
	_ = os.Remove(badUTF8)

	// Cancelled context aborts scan (exit 2).
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := Run(cctx, root, []string{"--check", mdFile}, &out, &errBuf); code != 2 {
		t.Fatalf("cancelled ctx expected 2, got %d", code)
	}

	// --all on tiny git repo triggers anti-collapse floor (exit 2).
	if _, err := exec.LookPath("git"); err == nil {
		cmd := exec.Command("git", "-C", root, "init", "-b", "main")
		if err := cmd.Run(); err == nil {
			out.Reset()
			errBuf.Reset()
			if code := Run(context.Background(), root, []string{"--all", "--check"}, &out, &errBuf); code != 2 {
				t.Fatalf("--all below floor expected 2, got %d", code)
			}
		}
	}

	// Concurrent read-only scans under -race.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var o, e bytes.Buffer
			if code := Run(context.Background(), root, []string{"--check", "--checkout", "docs/note.md"}, &o, &e); code != 0 {
				t.Errorf("concurrent check got %d: %s", code, e.String())
			}
		}()
	}
	wg.Wait()
}

func FuzzTransliterate(f *testing.F) {
	f.Add("plain ascii")
	f.Add("dash \u2014 and \u00b5 and \u2603")
	f.Add("")
	f.Fuzz(func(t *testing.T, input string) {
		out, count := transliterate(input)
		for _, r := range out {
			if r > 0x7f {
				t.Fatalf("transliterate emitted non-ASCII rune %U", r)
			}
		}
		wantCount := 0
		for _, r := range input {
			if r > 0x7f {
				wantCount++
			}
		}
		if count != wantCount {
			t.Fatalf("count=%d want %d", count, wantCount)
		}
	})
}
