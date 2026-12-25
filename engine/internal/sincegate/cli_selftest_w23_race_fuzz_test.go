// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package sincegate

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

func w23InitSinceGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cmd := exec.Command("git", "init", "-q", dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	return dir
}

func TestSinceGateSelfTestAllFloorAndErrorsW23(t *testing.T) {
	ctx := context.Background()

	// Invalid inputs.
	if code := Run(nil, ".", nil, io.Discard, io.Discard); code != 2 {
		t.Fatalf("nil ctx = %d, want 2", code)
	}
	if code := Run(ctx, "", nil, io.Discard, nil); code != 2 {
		t.Fatalf("empty root nil stderr = %d, want 2", code)
	}

	// Missing VERSION & bad VERSION fail both Run and --selftest.
	emptyDir := t.TempDir()
	if code := Run(ctx, emptyDir, []string{"--selftest"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("missing VERSION selftest = %d, want 2", code)
	}
	if code := Run(ctx, emptyDir, []string{"--all"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("missing VERSION --all = %d, want 2", code)
	}
	_ = os.WriteFile(filepath.Join(emptyDir, "VERSION"), []byte("not-semver\n"), 0o600)
	if code := Run(ctx, emptyDir, []string{"--selftest"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("bad VERSION selftest = %d, want 2", code)
	}

	// Valid VERSION in non-git dir -> --all & --selftest fail collectRepoPaths; usage error on bad flags.
	_ = os.WriteFile(filepath.Join(emptyDir, "VERSION"), []byte("1.2.3\n"), 0o600)
	if code := Run(ctx, emptyDir, []string{"--all"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("non-git --all = %d, want 2", code)
	}
	if code := Run(ctx, emptyDir, []string{"--unknown"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("unknown flag = %d, want 2", code)
	}
	if code := Run(ctx, emptyDir, nil, io.Discard, io.Discard); code != 2 {
		t.Fatalf("no args = %d, want 2", code)
	}

	// Small git repo (<1000 tracked files) fails floor on --all and --selftest.
	smallRepo := w23InitSinceGitRepo(t)
	_ = os.WriteFile(filepath.Join(smallRepo, "VERSION"), []byte("1.2.3\n"), 0o600)
	if code := Run(ctx, smallRepo, []string{"--all"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("small repo --all = %d, want 2", code)
	}
	if code := Run(ctx, smallRepo, []string{"--selftest"}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("small repo --selftest = %d, want 2", code)
	}

	// Full-floor git repo (>= 1000 files) without tools/ fails --selftest, then passes once tools/ added.
	fullRepo := w23InitSinceGitRepo(t)
	_ = os.WriteFile(filepath.Join(fullRepo, "VERSION"), []byte("1.2.3\n"), 0o600)
	incDir := filepath.Join(fullRepo, "libs", "ra8_demo", "inc")
	_ = os.MkdirAll(incDir, 0o755)
	_ = os.MkdirAll(filepath.Join(fullRepo, "libs", "ra8_fonts"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "libs", "ra8_fonts", "gen.c"), []byte("/** @since 9.9.9 */\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(fullRepo, "tools", "vela", "generated"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "tools", "vela", "generated", "g.c"), []byte("/** @since 9.9.9 */\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(fullRepo, "build"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "build", "b.c"), []byte("/** @since 9.9.9 */\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(fullRepo, "docs", "build-tmp"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "docs", "build-tmp", "d.c"), []byte("/** @since 9.9.9 */\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(fullRepo, "CMakeFiles"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "CMakeFiles", "c.c"), []byte("/** @since 9.9.9 */\n"), 0o600)

	padDir := filepath.Join(fullRepo, "pad")
	_ = os.MkdirAll(padDir, 0o755)
	for i := 0; i < trackedFloor+5; i++ {
		p := filepath.Join(padDir, fmt.Sprintf("p_%04d.txt", i))
		if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
			t.Fatalf("write pad %d: %v", i, err)
		}
	}
	goodHdr := filepath.Join(incDir, "demo.h")
	_ = os.WriteFile(goodHdr, []byte("/** @since 1.2.3 */\nra8_err_t ra8_demo_init(void);\n"), 0o600)

	var outBuf, errBuf bytes.Buffer
	if code := Run(ctx, fullRepo, []string{"--selftest"}, &outBuf, &errBuf); code != 2 {
		t.Fatalf("selftest without tools/ = %d, want 2", code)
	}

	// Add tools/ source file so --selftest passes.
	_ = os.MkdirAll(filepath.Join(fullRepo, "tools", "checker"), 0o755)
	_ = os.WriteFile(filepath.Join(fullRepo, "tools", "checker", "main.c"), []byte("/** @since 1.2.3 */\nint main(void) { return 0; }\n"), 0o600)
	outBuf.Reset()
	errBuf.Reset()
	if code := Run(ctx, fullRepo, []string{"--selftest"}, &outBuf, &errBuf); code != 0 || !strings.Contains(outBuf.String(), "selftest passed") {
		t.Fatalf("selftest valid = (%d, out=%q, err=%q)", code, outBuf.String(), errBuf.String())
	}

	// Clean --all passes with 0.
	outBuf.Reset()
	errBuf.Reset()
	if code := Run(ctx, fullRepo, []string{"--all"}, &outBuf, &errBuf); code != 0 {
		t.Fatalf("clean --all = (%d, err=%q)", code, errBuf.String())
	}

	// Introduce stale @since + missing public API @since -> --all returns 1.
	badHdr := filepath.Join(incDir, "bad.h")
	_ = os.WriteFile(badHdr, []byte("/** @since 0.1.0 */\nra8_err_t ra8_stale(void);\n\nra8_err_t ra8_missing_tag(void);\n"), 0o600)
	outBuf.Reset()
	errBuf.Reset()
	if code := Run(ctx, fullRepo, []string{"--all"}, &outBuf, &errBuf); code != 1 ||
		!strings.Contains(errBuf.String(), "missing @since") ||
		!strings.Contains(errBuf.String(), "!= project 1.2.3") {
		t.Fatalf("failing --all = (%d, err=%q)", code, errBuf.String())
	}

	// Explicit file list with non-existent path skipped + cancelled ctx returns 2.
	if code := Run(ctx, fullRepo, []string{filepath.Join(fullRepo, "absent.c"), goodHdr}, io.Discard, io.Discard); code != 0 {
		t.Fatalf("explicit clean file = %d, want 0", code)
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if code := Run(cancelCtx, fullRepo, []string{goodHdr}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("cancelled Run = %d, want 2", code)
	}

	// Missing-file reads in checkPresence / checkValues return nil safely.
	if probs := checkPresence(filepath.Join(fullRepo, "nope.h")); len(probs) != 0 {
		t.Fatalf("checkPresence missing = %v", probs)
	}
	if probs := checkValues(filepath.Join(fullRepo, "nope.c"), "1.2.3"); len(probs) != 0 {
		t.Fatalf("checkValues missing = %v", probs)
	}

	// 8-goroutine -race stress on --selftest, --all, checkPresence, checkValues.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			switch id % 3 {
			case 0:
				if code := Run(ctx, fullRepo, []string{"--selftest"}, io.Discard, io.Discard); code != 0 {
					t.Errorf("worker %d selftest = %d", id, code)
				}
			case 1:
				if code := Run(ctx, fullRepo, []string{"--all"}, io.Discard, io.Discard); code != 1 {
					t.Errorf("worker %d --all = %d, want 1", id, code)
				}
			case 2:
				_ = checkPresence(badHdr)
				_ = checkValues(badHdr, "1.2.3")
			}
		}(i)
	}
	wg.Wait()
}

func FuzzSinceGateCheckersW23(f *testing.F) {
	f.Add("/** @since 1.2.3 */\nra8_err_t ra8_foo(void);\n", "1.2.3", "libs/ra8_foo/inc/foo.h")
	f.Add("ra8_err_t ra8_bar(void);\r\n", "2.0.0", "libs/ra8_fonts/a.h")
	f.Add("/* @since 9.9.9 */\n", "1.2.3", "docs/build-test/x.c")

	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, body, ver, rel string) {
		if len(body) > 1024 || len(ver) > 32 || len(rel) > 256 {
			return
		}
		_ = excluded(rel)
		_ = isUnderLibInc(rel)
		_ = splitLines(body)
		p := filepath.Join(dir, "sample.h")
		if err := os.WriteFile(p, []byte(body), 0o600); err == nil {
			_ = checkPresence(p)
			_ = checkValues(p, ver)
		}
	})
}
