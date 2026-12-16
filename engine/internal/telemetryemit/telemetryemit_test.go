// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package telemetryemit

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

func TestTelemetryEmitSelftestAndOutput(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), t.TempDir(), []string{"--selftest"}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "selftest ok") {
		t.Fatalf("selftest = (%d, %q, %q)", code, out.String(), errBuf.String())
	}

	// Selftest combined with another flag fails with exit 2.
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), t.TempDir(), []string{"--selftest", "--target=a"}, &out, &errBuf); code != 2 {
		t.Fatalf("selftest+extra flag = %d, want 2", code)
	}

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "zig-out", "arm"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeSyntheticELF32(filepath.Join(root, "zig-out", "arm", "blink.elf"), 12000, 1024, 256, 512); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "emu.json"), []byte(`{"test_duration_ms":450,"emulator_mips":58.4}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cov.json"), []byte(`{"covered":89,"total":100}`), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	code = Run(context.Background(), root, []string{
		"--source=ra8-firmware",
		"--target=ek_ra8d2::blink",
		"--elf=zig-out/arm/blink.elf",
		"--emulator-json=emu.json",
		"--coverage-json=cov.json",
		"--repo=bsikar/ra8-firmware",
		"--branch=dev",
		"--commit=" + strings.Repeat("b", 40),
		"--out=telemetry.json",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("Run() = %d, stderr=%s", code, errBuf.String())
	}
	raw, err := os.ReadFile(filepath.Join(root, "telemetry.json"))
	if err != nil {
		t.Fatal(err)
	}
	var req telemetry.IngestRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatal(err)
	}
	if len(req.Samples) != 1 || req.Samples[0].ELFSections.FlashBytes != 13280 || req.Samples[0].EmulatorMIPS != 58.4 || req.Samples[0].MCDCCoveragePct != 89.0 {
		t.Fatalf("unexpected emitted telemetry: %+v", req)
	}
}
