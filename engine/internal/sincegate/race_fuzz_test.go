// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package sincegate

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

func TestCommentAbovePresenceValuesAndScope(t *testing.T) {
	// Second public declaration must NOT inherit @since from the earlier public declaration.
	headerLines := []string{
		"/** @since 0.1.0 */",
		"ra8_err_t ra8_first(void);",
		"/* comment without tag */",
		"ra8_err_t ra8_second(void);",
	}
	aboveSecond := commentAbove(headerLines, 3)
	if strings.Contains(strings.Join(aboveSecond, "\n"), "@since") {
		t.Fatalf("commentAbove leaked prior declaration's @since: %v", aboveSecond)
	}

	// Lookback capped at presenceLookback lines.
	padded := make([]string, presenceLookback+5)
	padded[0] = "/** @since 0.1.0 */"
	padded[len(padded)-1] = "ra8_err_t ra8_far(void);"
	if got := commentAbove(padded, len(padded)-1); len(got) != presenceLookback {
		t.Fatalf("expected lookback len %d, got %d", presenceLookback, len(got))
	}

	if !isUnderLibInc("libs/ra8_hal/inc/ra8_uart.h") || isUnderLibInc("libs/ra8_hal/src/ra8_uart.c") || isUnderLibInc("apps/demo/a.h") {
		t.Fatalf("isUnderLibInc mismatch")
	}
	for _, ex := range []string{"libs/ra8_fonts/f.h", "tools/vela/generated/m.c", "build/a.c", "examples/build-arm/a.c", "libs/_deps/a.h"} {
		if !excluded(ex) {
			t.Errorf("excluded(%q) = false, want true", ex)
		}
	}
	if excluded("libs/ra8_hal/inc/ra8_uart.h") {
		t.Fatalf("first-party header must not be excluded")
	}
}

func TestRunVersionChecksAndConcurrency(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run(nil, "/tmp", nil, &out, &errBuf); code != 2 {
		t.Fatalf("nil ctx expected 2, got %d", code)
	}
	if code := Run(context.Background(), "", nil, &out, nil); code != 2 {
		t.Fatalf("empty root expected 2, got %d", code)
	}

	root := t.TempDir()
	// Missing VERSION -> exit 2.
	if code := Run(context.Background(), root, []string{"--all"}, &out, &errBuf); code != 2 {
		t.Fatalf("missing VERSION expected 2, got %d", code)
	}
	// Bad VERSION -> exit 2.
	if err := os.WriteFile(filepath.Join(root, "VERSION"), []byte("not-semver\n"), 0o644); err != nil {
		t.Fatalf("write bad VERSION: %v", err)
	}
	if code := Run(context.Background(), root, []string{"--all"}, &out, &errBuf); code != 2 {
		t.Fatalf("bad VERSION expected 2, got %d", code)
	}

	// Valid VERSION.
	if err := os.WriteFile(filepath.Join(root, "VERSION"), []byte("1.2.3\n"), 0o644); err != nil {
		t.Fatalf("write VERSION: %v", err)
	}
	if code := Run(context.Background(), root, nil, &out, &errBuf); code != 2 {
		t.Fatalf("no args expected 2, got %d", code)
	}
	if code := Run(context.Background(), root, []string{"--bad-flag"}, &out, &errBuf); code != 2 {
		t.Fatalf("unknown flag expected 2, got %d", code)
	}

	incDir := filepath.Join(root, "libs", "ra8_hal", "inc")
	if err := os.MkdirAll(incDir, 0o755); err != nil {
		t.Fatalf("mkdir inc: %v", err)
	}
	goodHdr := filepath.Join(incDir, "ra8_good.h")
	badHdr := filepath.Join(incDir, "ra8_bad.h")
	if err := os.WriteFile(goodHdr, []byte("/** @since 1.2.3 */\n[[nodiscard]] ra8_err_t ra8_ok(void);\n"), 0o644); err != nil {
		t.Fatalf("write good header: %v", err)
	}
	badBody := strings.Join([]string{
		"/** @since 1.2.3 */",
		"ra8_err_t ra8_first(void);",
		"ra8_err_t ra8_missing_tag(void);",
		"/** @since 9.9.9 */",
		"ra8_err_t ra8_stale(void);",
	}, "\r\n")
	if err := os.WriteFile(badHdr, []byte(badBody), 0o644); err != nil {
		t.Fatalf("write bad header: %v", err)
	}

	// Clean header passes (exit 0).
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, []string{goodHdr}, &out, &errBuf); code != 0 {
		t.Fatalf("good header expected 0, got %d (stderr=%s)", code, errBuf.String())
	}

	// Bad header reports both missing @since and stale @since value (exit 1).
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, []string{badHdr}, &out, &errBuf); code != 1 {
		t.Fatalf("bad header expected 1, got %d", code)
	}
	if !strings.Contains(errBuf.String(), "ra8_missing_tag missing @since") || !strings.Contains(errBuf.String(), "@since 9.9.9 != project 1.2.3") {
		t.Fatalf("unexpected stderr: %s", errBuf.String())
	}

	// Cancelled ctx -> exit 2.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := Run(cctx, root, []string{goodHdr}, &out, &errBuf); code != 2 {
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

	// Concurrent Runs under -race.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var o, e bytes.Buffer
			if code := Run(context.Background(), root, []string{goodHdr}, &o, &e); code != 0 {
				t.Errorf("concurrent good Run got %d", code)
			}
			if code := Run(context.Background(), root, []string{badHdr}, &o, &e); code != 1 {
				t.Errorf("concurrent bad Run got %d", code)
			}
		}()
	}
	wg.Wait()
}

func FuzzCommentAboveAndSplitLines(f *testing.F) {
	f.Add("/** @since 1.0.0 */\nra8_err_t ra8_a(void);\nra8_err_t ra8_b(void);\n")
	f.Add("a\r\nb\rc\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, text string) {
		lines := splitLines(text)
		for i := range lines {
			got := commentAbove(lines, i)
			if len(got) > presenceLookback || len(got) > i {
				t.Fatalf("commentAbove len=%d invalid for i=%d", len(got), i)
			}
		}
	})
}
