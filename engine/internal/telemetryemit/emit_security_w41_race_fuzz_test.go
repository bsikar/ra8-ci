// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package telemetryemit

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

func TestTelemetryEmitRunOptionsInputsAndPathSafetyW41(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()

	// 1. Nil writers + selftest + bad option combinations.
	if code := Run(ctx, root, []string{"--selftest"}, nil, nil); code != 0 {
		t.Fatalf("Run(--selftest, nil writers) = %d, want 0", code)
	}
	var out, errBuf bytes.Buffer
	if code := Run(ctx, root, []string{"--selftest", "--target", "x"}, &out, &errBuf); code != 2 {
		t.Fatalf("Run(--selftest + extra) = %d, want 2", code)
	}
	if code := Run(ctx, root, []string{"--unknown-flag"}, &out, &errBuf); code != 2 {
		t.Fatalf("Run(unknown flag) = %d, want 2", code)
	}
	if code := Run(ctx, root, []string{"--target", "a", "extra-positional"}, &out, &errBuf); code != 2 {
		t.Fatalf("Run(positional) = %d, want 2", code)
	}
	if code := Run(ctx, root, []string{}, &out, &errBuf); code != 2 {
		t.Fatalf("Run(missing target) = %d, want 2", code)
	}

	// 2. Full valid pipeline with ELF + emulator JSON + coverage JSON + PR cost + --out file write.
	elfRel := filepath.Join("build", "demo.elf")
	if err := os.MkdirAll(filepath.Join(root, "build"), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := writeSyntheticELF32(filepath.Join(root, elfRel), 4096, 512, 256, 1024); err != nil {
		t.Fatalf("writeSyntheticELF32: %v", err)
	}
	emuRel := filepath.Join("build", "emu.json")
	if err := os.WriteFile(filepath.Join(root, emuRel), []byte(`{"test_duration_ms":321,"emulator_mips":55.5,"mcdc_coverage_pct":88.2}`), 0o600); err != nil {
		t.Fatalf("WriteFile(emu.json): %v", err)
	}
	covRel := filepath.Join("build", "cov.json")
	if err := os.WriteFile(filepath.Join(root, covRel), []byte(`{"mcdc_coverage_pct":92.4}`), 0o600); err != nil {
		t.Fatalf("WriteFile(cov.json): %v", err)
	}

	out.Reset()
	errBuf.Reset()
	outRel := filepath.Join("out", "nested", "telemetry.json")
	code := Run(ctx, root, []string{
		"--source", telemetry.SourceFirmware,
		"--target", "ek-ra8d2::blinky",
		"--elf", elfRel,
		"--emulator-json", emuRel,
		"--coverage-json", covRel,
		"--repo", "bsikar/ra8-firmware",
		"--branch", "dev",
		"--commit", strings.Repeat("a", 40),
		"--pr", "42",
		"--run-id", "9001",
		"--provider", "azure",
		"--cost-usd", "0.45",
		"--out", outRel,
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("Run(full valid --out) = %d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "telemetry-emit: wrote") {
		t.Fatalf("stdout = %q, want wrote message", out.String())
	}
	rawOut, err := os.ReadFile(filepath.Join(root, outRel))
	if err != nil {
		t.Fatalf("ReadFile(out): %v", err)
	}
	var decoded telemetry.IngestRequest
	if err := json.Unmarshal(rawOut, &decoded); err != nil {
		t.Fatalf("Unmarshal output JSON: %v", err)
	}
	if len(decoded.Samples) != 1 || len(decoded.PRCosts) != 1 || decoded.Samples[0].TestDurationMS != 321 || decoded.Samples[0].EmulatorMIPS != 55.5 {
		t.Fatalf("unexpected decoded telemetry: %+v", decoded)
	}

	// Coverage JSON fallback when emulator JSON is omitted (mcdcPct == 0 -> loaded from cov.json).
	out.Reset()
	errBuf.Reset()
	if code := Run(ctx, root, []string{
		"--target", "ek-ra8d2::cov",
		"--coverage-json", covRel,
		"--commit", strings.Repeat("b", 40),
	}, &out, &errBuf); code != 0 {
		t.Fatalf("Run(coverage-json stdout) = %d, stderr=%s", code, errBuf.String())
	}

	// 3. Error paths in buildRequest & Run: bad ELF, bad emulator JSON, bad coverage JSON, invalid commit, escaping --out.
	for i, args := range [][]string{
		{"--target", "t", "--elf", "missing.elf"},
		{"--target", "t", "--elf", "../escape.elf"},
		{"--target", "t", "--emulator-json", "missing-emu.json"},
		{"--target", "t", "--emulator-json", "../escape.json"},
		{"--target", "t", "--coverage-json", "missing-cov.json"},
		{"--target", "t", "--coverage-json", "../escape.json"},
		{"--target", "t", "--commit", "not-40-hex"},
		{"--target", "t", "--out", "../escape-out.json"},
	} {
		out.Reset()
		errBuf.Reset()
		if c := Run(ctx, root, args, &out, &errBuf); c != 1 {
			t.Fatalf("error case %d (%v) returned %d, want 1", i, args, c)
		}
	}

	// 4. pathWithinRoot, resolveSafePath, and verifyNoSymlinkEscape coverage.
	sep := string(filepath.Separator)
	if !pathWithinRoot(root, root) {
		t.Fatal("pathWithinRoot(root, root) = false")
	}
	if !pathWithinRoot(root+sep, filepath.Join(root, "sub")) {
		t.Fatal("pathWithinRoot(trailing sep) = false")
	}
	if pathWithinRoot(root, root+"-sibling") {
		t.Fatal("pathWithinRoot(sibling prefix) = true, want false")
	}
	if _, err := resolveSafePath(root, ""); err == nil {
		t.Fatal("resolveSafePath(empty) expected error")
	}
	if _, err := resolveSafePath(root, filepath.Join(root, "abs.json")); err == nil {
		t.Fatal("resolveSafePath(abs) expected error")
	}
	if _, err := resolveSafePath(root, ".."); err == nil {
		t.Fatal("resolveSafePath(..) expected error")
	}
	if err := verifyNoSymlinkEscape(filepath.Join(root, "does-not-exist"), filepath.Join(root, "does-not-exist", "a")); err == nil {
		t.Fatal("verifyNoSymlinkEscape(missing root) expected error")
	}
	if err := verifyNoSymlinkEscape(root, filepath.Dir(root)); err == nil {
		t.Fatal("verifyNoSymlinkEscape(parent escape) expected error")
	}
	if err := verifyNoSymlinkEscape(root, root); err != nil {
		t.Fatalf("verifyNoSymlinkEscape(root, root) = %v, want nil", err)
	}
	if runtime.GOOS != "windows" {
		outside := t.TempDir()
		linkPath := filepath.Join(root, "evil-link")
		if err := os.Symlink(outside, linkPath); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		if _, err := resolveSafePath(root, filepath.Join("evil-link", "out.json")); err == nil {
			t.Fatal("resolveSafePath(symlink escape) expected error")
		}
	}
}

func TestTelemetryEmitConcurrentRaceW41(t *testing.T) {
	root := t.TempDir()
	elfRel := "demo.elf"
	if err := writeSyntheticELF32(filepath.Join(root, elfRel), 1024, 256, 64, 128); err != nil {
		t.Fatalf("writeSyntheticELF32: %v", err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 16; i++ {
				var out, errBuf bytes.Buffer
				code := Run(context.Background(), root, []string{
					"--target", "ek-ra8d2::race",
					"--elf", elfRel,
					"--commit", strings.Repeat("c", 40),
					"--duration-ms", "15",
				}, &out, &errBuf)
				if code != 0 {
					t.Errorf("worker %d iter %d Run = %d (%s)", worker, i, code, errBuf.String())
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func FuzzTelemetryEmitSafePathAndOptionsW41(f *testing.F) {
	f.Add("sub/file.json", "--target", "demo")
	f.Add("../escape.json", "--selftest", "")
	f.Add("/abs/path.json", "--bad-flag", "x")

	root := f.TempDir()
	f.Fuzz(func(t *testing.T, relPath, arg1, arg2 string) {
		_, _ = resolveSafePath(root, relPath)
		_ = pathWithinRoot(root, filepath.Join(root, relPath))
		var errBuf bytes.Buffer
		_, _ = parseOptions([]string{arg1, arg2}, &errBuf)
	})
}
