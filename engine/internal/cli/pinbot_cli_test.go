// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/pinbot"
)

func TestPinBotCLICheckDiamondAndDryRuns(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	fwZon := filepath.Join(tmp, "fw.zig.zon")
	emuZon := filepath.Join(tmp, "emu.zig.zon")
	emuSkewZon := filepath.Join(tmp, "emu-skew.zig.zon")

	const (
		rpcURL  = "https://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.0.tar.gz"
		rpcHash = "fw_rpc-0.1.0-FrPYnWJGAwCxcIV_jWIIMR6riwqD4pinU8uxdxjekNox"
		tmURL   = "https://github.com/bsikar/ra8-target-model/archive/refs/tags/v0.1.0.tar.gz"
		tmHash  = "ra8_target_model-0.1.0-Pd-ljctFAABgjgygeIw518k8iNelW8WZ0wZASc28LElN"
	)

	fwSrc := `.{
    .name = .ra8_firmware,
    .version = "0.1.0",
    .dependencies = .{
        .fw_rpc = .{ .url = "` + rpcURL + `", .hash = "` + rpcHash + `" },
        .ra8_target_model = .{ .url = "` + tmURL + `", .hash = "` + tmHash + `" },
    },
}`
	emuSrc := `.{
    .name = .ra8_emulator,
    .version = "0.0.0",
    .dependencies = .{
        .fw_rpc = .{ .url = "` + rpcURL + `", .hash = "` + rpcHash + `" },
        .ra8_target_model = .{ .url = "` + tmURL + `", .hash = "` + tmHash + `" },
    },
}`
	emuSkewSrc := `.{
    .name = .ra8_emulator,
    .version = "0.0.0",
    .dependencies = .{
        .fw_rpc = .{ .url = "` + rpcURL + `", .hash = "fw_rpc-0.1.0-DIFFERENTHASH1234567890123456789012345678" },
        .ra8_target_model = .{ .url = "` + tmURL + `", .hash = "` + tmHash + `" },
    },
}`

	if err := os.WriteFile(fwZon, []byte(fwSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(emuZon, []byte(emuSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(emuSkewZon, []byte(emuSkewSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if err := runPinBotCommand(context.Background(), []string{
		"check-diamond", "--firmware-zon", fwZon, "--emulator-zon", emuZon, "--json",
	}, &out, &errBuf); err != nil {
		t.Fatalf("clean check-diamond failed: %v", err)
	}
	var rep pinbot.DiamondReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || !rep.OK {
		t.Fatalf("expected OK JSON report, got %q err=%v", out.String(), err)
	}

	out.Reset()
	errBuf.Reset()
	if err := runPinBotCommand(context.Background(), []string{
		"check-diamond", "--firmware-zon", fwZon, "--emulator-zon", emuSkewZon,
	}, &out, &errBuf); err == nil {
		t.Fatal("expected skewed check-diamond to return non-nil error")
	}

	out.Reset()
	errBuf.Reset()
	if err := runPinBotCommand(context.Background(), []string{
		"wave1", "--leaf-repo", "bsikar/zig-mcp", "--tag", "v0.1.0", "--dry-run", "--json",
	}, &out, &errBuf); err != nil {
		t.Fatalf("wave1 dry-run failed: %v", err)
	}
	if !strings.Contains(out.String(), `"propagates_to_firmware": false`) {
		t.Fatalf("expected zig-mcp propagates_to_firmware=false in %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if err := runPinBotCommand(context.Background(), []string{
		"parity-dispatch",
		"--sha", "0123456789abcdef0123456789abcdef01234567",
		"--zig-hash", tmHash,
		"--pr", "7",
		"--dry-run",
		"--json",
	}, &out, &errBuf); err != nil {
		t.Fatalf("parity-dispatch dry-run failed: %v", err)
	}
	if !strings.Contains(out.String(), `"workflow_file": "target-model-parity.yml"`) {
		t.Fatalf("unexpected parity-dispatch output: %s", out.String())
	}
}
