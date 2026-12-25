// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package telemetryemit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

func TestTelemetryemitW36RunAndParseOptionErrors(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()

	// Nil stdout/stderr handled safely with --selftest.
	if code := Run(ctx, root, []string{"--selftest"}, nil, nil); code != 0 {
		t.Fatalf("Run --selftest with nil writers: code=%d", code)
	}

	var out, errBuf bytes.Buffer
	if code := Run(ctx, root, []string{"--selftest"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "selftest ok") {
		t.Fatalf("Run --selftest failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// CLI flag validation errors (exit code 2).
	badArgSets := [][]string{
		{"--unknown-flag"},
		{"--target", "blink", "unexpected-positional"},
		{"--selftest", "--target", "blink"},
		{},
	}
	for i, args := range badArgSets {
		errBuf.Reset()
		if code := Run(ctx, root, args, &out, &errBuf); code != 2 {
			t.Fatalf("badArgSets[%d] (%v): code=%d want 2", i, args, code)
		}
	}

	// Build/validation error cases (exit code 1).
	if err := os.WriteFile(filepath.Join(root, "bad.elf"), []byte("not-an-elf"), 0o600); err != nil {
		t.Fatalf("write bad.elf: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "bad_emu.json"), []byte("{invalid"), 0o600); err != nil {
		t.Fatalf("write bad_emu.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "bad_cov.json"), []byte("{invalid"), 0o600); err != nil {
		t.Fatalf("write bad_cov.json: %v", err)
	}
	if err := writeSyntheticELF32(filepath.Join(root, "good.elf"), 1024, 256, 64, 128); err != nil {
		t.Fatalf("write good.elf: %v", err)
	}

	errCases := [][]string{
		{"--target", "blink", "--source", "bogus-source"},
		{"--target", "blink", "--commit", "not-40-hex"},
		{"--target", "blink", "--elf", "missing.elf"},
		{"--target", "blink", "--elf", "bad.elf"},
		{"--target", "blink", "--elf", "../escape.elf"},
		{"--target", "blink", "--emulator-json", "missing.json"},
		{"--target", "blink", "--emulator-json", "bad_emu.json"},
		{"--target", "blink", "--coverage-json", "missing.json"},
		{"--target", "blink", "--coverage-json", "bad_cov.json"},
		{"--target", "blink", "--elf", "good.elf", "--out", "../escape.json"},
		{"--target", "blink", "--elf", "good.elf", "--out", "/tmp/abs.json"},
	}
	for i, args := range errCases {
		out.Reset()
		errBuf.Reset()
		if code := Run(ctx, root, args, &out, &errBuf); code != 1 {
			t.Fatalf("errCases[%d] (%v): code=%d want 1 (err=%q)", i, args, code, errBuf.String())
		}
	}

	// Valid emulator-json + coverage-json + ELF written to stdout and nested --out path.
	emuJSON := `{"mips": 18.5, "duration_ms": 250}`
	covJSON := `{"mcdc_pct": 94.2}`
	if err := os.WriteFile(filepath.Join(root, "emu.json"), []byte(emuJSON), 0o600); err != nil {
		t.Fatalf("write emu.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "cov.json"), []byte(covJSON), 0o600); err != nil {
		t.Fatalf("write cov.json: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	code := Run(ctx, root, []string{
		"--source", telemetry.SourceFirmware,
		"--target", "ek_ra8d2::blink",
		"--elf", "good.elf",
		"--emulator-json", "emu.json",
		"--coverage-json", "cov.json",
		"--repo", "bsikar/ra8-firmware",
		"--branch", "dev",
		"--commit", strings.Repeat("c", 40),
		"--pr", "42",
		"--run-id", "12345",
		"--provider", "azure",
		"--cost-usd", "0.12",
		"--duration-ms", "333",
		"--mips", "20.1",
		"--mcdc-pct", "96.5",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("stdout Run failed: code=%d err=%q", code, errBuf.String())
	}
	var req telemetry.IngestRequest
	if err := json.Unmarshal(out.Bytes(), &req); err != nil {
		t.Fatalf("unmarshal stdout json: %v", err)
	}
	if len(req.Samples) != 1 || req.Samples[0].ELFSections.FlashBytes != 1344 || req.Samples[0].ELFSections.RAMBytes != 192 {
		t.Fatalf("unexpected sample: %+v", req.Samples)
	}

	// Nested --out path creation + atomic write.
	out.Reset()
	errBuf.Reset()
	code = Run(ctx, root, []string{
		"--target", "ek_ra8d2::blink",
		"--elf", "good.elf",
		"--out", "nested/dir/telemetry.json",
	}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "wrote nested/dir/telemetry.json") {
		t.Fatalf("--out Run failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	rawOut, err := os.ReadFile(filepath.Join(root, "nested", "dir", "telemetry.json"))
	if err != nil || len(rawOut) == 0 {
		t.Fatalf("read nested output: err=%v len=%d", err, len(rawOut))
	}
}

func TestTelemetryemitW36PathAndSymlinkEscapeGuards(t *testing.T) {
	outside := t.TempDir()
	root := t.TempDir()

	if pathWithinRoot(root, outside) {
		t.Fatal("outside dir must not be within root")
	}
	if !pathWithinRoot(root, root) {
		t.Fatal("root must be within root")
	}
	if !pathWithinRoot(root, filepath.Join(root, "sub", "file.json")) {
		t.Fatal("nested file must be within root")
	}

	// Symlink directory inside root pointing outside root must be rejected.
	escapeLink := filepath.Join(root, "escape_dir")
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := resolveSafePath(root, filepath.Join("escape_dir", "out.json")); err == nil {
		t.Fatal("expected symlink dir escape rejection")
	}
	if err := writeOutputWithinRoot(root, filepath.Join("escape_dir", "out.json"), []byte("{}\n")); err == nil {
		t.Fatal("expected writeOutputWithinRoot symlink escape rejection")
	}

	// Even an in-root symlink component is rejected by verifyNoSymlinkEscape.
	innerDir := filepath.Join(root, "inner")
	if err := os.MkdirAll(innerDir, 0o750); err != nil {
		t.Fatalf("mkdir inner: %v", err)
	}
	innerLink := filepath.Join(root, "inner_link")
	if err := os.Symlink(innerDir, innerLink); err != nil {
		t.Fatalf("symlink inner: %v", err)
	}
	if _, err := resolveSafePath(root, filepath.Join("inner_link", "ok.json")); err == nil {
		t.Fatal("expected in-root symlink component rejection")
	}

	// Relative / empty / parent-escape rejections.
	for _, bad := range []string{"", "..", "../foo", filepath.Join(root, "abs.json")} {
		if _, err := resolveSafePath(root, bad); err == nil {
			t.Fatalf("expected resolveSafePath rejection for %q", bad)
		}
	}
}

func TestTelemetryemitW36ConcurrentRunRace(t *testing.T) {
	root := t.TempDir()
	if err := writeSyntheticELF32(filepath.Join(root, "app.elf"), 512, 128, 32, 64); err != nil {
		t.Fatalf("write app.elf: %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var stdout, stderr bytes.Buffer
			if id%2 == 0 {
				if code := Run(context.Background(), root, []string{"--selftest"}, &stdout, &stderr); code != 0 {
					t.Errorf("goroutine %d selftest failed: %d %s", id, code, stderr.String())
				}
				return
			}
			relOut := filepath.Join("out", fmt.Sprintf("w%d.json", id))
			code := Run(context.Background(), root, []string{
				"--target", fmt.Sprintf("t%d", id),
				"--elf", "app.elf",
				"--out", relOut,
			}, &stdout, &stderr)
			if code != 0 {
				t.Errorf("goroutine %d Run failed: %d %s", id, code, stderr.String())
			}
		}(g)
	}
	wg.Wait()
}

func FuzzTelemetryemitSafePathAndParseW36(f *testing.F) {
	f.Add("sub/out.json", "blink")
	f.Add("../escape.json", "blink")
	f.Add("/etc/passwd", "blink")
	f.Add("", "")

	root := f.TempDir()
	absRoot, _ := filepath.Abs(root)

	f.Fuzz(func(t *testing.T, rel, target string) {
		if resolved, err := resolveSafePath(absRoot, rel); err == nil {
			if !pathWithinRoot(absRoot, resolved) {
				t.Fatalf("resolveSafePath(%q) escaped root %q -> %q", rel, absRoot, resolved)
			}
		}
		var errBuf bytes.Buffer
		_, _ = parseOptions([]string{"--target", target, "--out", rel}, &errBuf)
	})
}
