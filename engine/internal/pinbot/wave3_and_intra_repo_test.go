// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package pinbot

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckDiamondPinsIntraRepoTestsEIL(t *testing.T) {
	emu := ZonManifest{
		Name: "ra8_emulator",
		Dependencies: map[string]ZonDependency{
			FWRPCDepName:       {Name: FWRPCDepName, URL: "https://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.3.tar.gz", Hash: "fw_rpc-0.1.3-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
			TargetModelDepName: {Name: TargetModelDepName, URL: "https://github.com/bsikar/ra8-target-model/archive/refs/tags/v0.1.3.tar.gz", Hash: "ra8_target_model-0.1.3-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
		},
	}
	fw := ZonManifest{
		Name: "ra8_firmware",
		Dependencies: map[string]ZonDependency{
			FWRPCDepName:       emu.Dependencies[FWRPCDepName],
			TargetModelDepName: emu.Dependencies[TargetModelDepName],
		},
	}
	emuPin := ZonDependency{
		Name: EmulatorDepName,
		URL:  "https://github.com/bsikar/ra8-emulator/archive/" + strings.Repeat("1", 40) + ".tar.gz",
		Hash: "ra8_emulator-0.1.0-cccccccccccccccccccccccccccccccccccccccc",
	}
	harness := ZonManifest{
		Name: "eil_harness",
		Dependencies: map[string]ZonDependency{
			FWRPCDepName:       emu.Dependencies[FWRPCDepName],
			TargetModelDepName: emu.Dependencies[TargetModelDepName],
			EmulatorDepName:    emuPin,
		},
	}
	testsEILClean := ZonManifest{
		Name: "eil_tier2",
		Dependencies: map[string]ZonDependency{
			FWRPCDepName:       emu.Dependencies[FWRPCDepName],
			TargetModelDepName: emu.Dependencies[TargetModelDepName],
			EmulatorDepName:    emuPin,
		},
	}
	if rep := CheckDiamondPins(DiamondInput{Firmware: fw, Emulator: emu, Harness: &harness, TestsEIL: &testsEILClean}); !rep.OK {
		t.Fatalf("clean intra-repo check failed: %+v", rep.Violations)
	}

	testsEILSkew := ZonManifest{
		Name: "eil_tier2",
		Dependencies: map[string]ZonDependency{
			FWRPCDepName:       {Name: FWRPCDepName, URL: "https://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.1.tar.gz", Hash: "fw_rpc-0.1.1-oldoldoldoldoldoldoldoldoldoldoldoldoldo"},
			TargetModelDepName: emu.Dependencies[TargetModelDepName],
			EmulatorDepName:    {Name: EmulatorDepName, URL: "https://github.com/bsikar/ra8-emulator/archive/" + strings.Repeat("0", 40) + ".tar.gz", Hash: ""},
			ZigMCPDepName:      {Name: ZigMCPDepName, URL: "https://github.com/bsikar/zig-mcp/archive/refs/tags/v0.2.2.tar.gz", Hash: "zig_mcp-0.2.2-dddddddddddddddddddddddddddddddddddddddd"},
		},
	}
	rep := CheckDiamondPins(DiamondInput{Firmware: fw, Emulator: emu, Harness: &harness, TestsEIL: &testsEILSkew})
	if rep.OK {
		t.Fatal("skewed tests/eil manifest must fail CheckDiamondPins")
	}
	codes := make(map[string]bool)
	for _, v := range rep.Violations {
		codes[v.Code] = true
	}
	for _, want := range []string{"tests_eil_zig_mcp_pin", "missing_tests_eil_emulator_hash", "tests_eil_emulator_skew", "tests_eil_leaf_skew"} {
		if !codes[want] {
			t.Fatalf("expected violation %q, got %+v", want, rep.Violations)
		}
	}
}

func TestWave2SynchronizesHarnessAndTestsEIL(t *testing.T) {
	dir := t.TempDir()
	emuSHA := strings.Repeat("a", 40)
	emuZonPath := filepath.Join(dir, "emu.build.zig.zon")
	emuZon := `.{
    .name = .ra8_emulator,
    .version = "0.1.0",
    .dependencies = .{
        .fw_rpc = .{
            .url = "https://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.3.tar.gz",
            .hash = "fw_rpc-0.1.3-FrPYnVULBADSBU22X472oJ4_6SvRLjqh3_Z3jyfXURVp",
        },
        .ra8_target_model = .{
            .url = "https://github.com/bsikar/ra8-target-model/archive/refs/tags/v0.1.3.tar.gz",
            .hash = "ra8_target_model-0.1.3-Pd-ljRL1AACRmxA0EvJb71EYvluB1UkP8BJ9BNocSdtb",
        },
    },
}`
	if err := os.WriteFile(emuZonPath, []byte(emuZon), 0o644); err != nil {
		t.Fatalf("write emu zon: %v", err)
	}

	fwDir := filepath.Join(dir, "ra8-firmware")
	for _, sub := range []string{"", "tools/eil_harness", "tests/eil"} {
		if err := os.MkdirAll(filepath.Join(fwDir, sub), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", sub, err)
		}
	}
	oldRootZon := `.{
    .name = .ra8_firmware,
    .version = "0.1.2",
    .dependencies = .{
        .fw_rpc = .{
            .url = "https://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.2.tar.gz",
            .hash = "fw_rpc-0.1.2-FrPYnVULBADSBU22X472oJ4_6SvRLjqh3_Z3jyfXURVp",
        },
        .ra8_target_model = .{
            .url = "https://github.com/bsikar/ra8-target-model/archive/refs/tags/v0.1.2.tar.gz",
            .hash = "ra8_target_model-0.1.2-Pd-ljRL1AACRmxA0EvJb71EYvluB1UkP8BJ9BNocSdtb",
        },
    },
}`
	oldSubZon := `.{
    .name = .eil_sub,
    .version = "0.1.0",
    .dependencies = .{
        .fw_rpc = .{
            .url = "https://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.1.tar.gz",
            .hash = "fw_rpc-0.1.1-FrPYnQHOAwDyvDyQLxeru8JaArmWVj7fZ4jUsfML8DmT",
        },
        .ra8_target_model = .{
            .url = "https://github.com/bsikar/ra8-target-model/archive/refs/tags/v0.1.1.tar.gz",
            .hash = "ra8_target_model-0.1.1-Pd-ljWMkAQB3WgHm2xANpaF7g1Sav7v14LuJUKaCknQD",
        },
        .ra8_emulator = .{
            .url = "https://github.com/bsikar/ra8-emulator/archive/01b3dd55c50b03f2a475ec37e6391f3db0b8ac71.tar.gz",
            .hash = "ra8_emulator-0.0.0-6kUoUxaJgAH0APjbQqzZtb6cV0B3mNAy2xpsgM9gBLnm",
        },
    },
}`
	if err := os.WriteFile(filepath.Join(fwDir, "build.zig.zon"), []byte(oldRootZon), 0o644); err != nil {
		t.Fatalf("write root zon: %v", err)
	}
	if err := os.WriteFile(filepath.Join(fwDir, FirmwareHarnessZonPath), []byte(oldSubZon), 0o644); err != nil {
		t.Fatalf("write harness zon: %v", err)
	}
	if err := os.WriteFile(filepath.Join(fwDir, FirmwareTestsEILZonPath), []byte(oldSubZon), 0o644); err != nil {
		t.Fatalf("write tests/eil zon: %v", err)
	}

	dryRes, err := RunWave2(context.Background(), Wave2Request{
		EmulatorSHA:     emuSHA,
		EmulatorZonPath: emuZonPath,
		FirmwareDir:     fwDir,
		DryRun:          true,
	})
	if err != nil {
		t.Fatalf("RunWave2 dry-run: %v", err)
	}
	if !dryRes.DiamondPostPass || !dryRes.RootZonTouched || !dryRes.TestsEILZonTouched {
		t.Fatalf("unexpected Wave2 dry-run flags: %+v", dryRes)
	}
	if len(dryRes.AtomicUpdates) != 8 {
		t.Fatalf("expected 8 atomic updates across root + harness + tests/eil, got %d: %+v", len(dryRes.AtomicUpdates), dryRes.AtomicUpdates)
	}

	// Live run with fake runner rewriting all 3 build.zig.zon files.
	newRootZon := strings.ReplaceAll(oldRootZon, "v0.1.2", "v0.1.3")
	newRootZon = strings.ReplaceAll(newRootZon, "-0.1.2-", "-0.1.3-")
	newSubZon := `.{
    .name = .eil_sub,
    .version = "0.1.0",
    .dependencies = .{
        .fw_rpc = .{
            .url = "https://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.3.tar.gz",
            .hash = "fw_rpc-0.1.3-FrPYnVULBADSBU22X472oJ4_6SvRLjqh3_Z3jyfXURVp",
        },
        .ra8_target_model = .{
            .url = "https://github.com/bsikar/ra8-target-model/archive/refs/tags/v0.1.3.tar.gz",
            .hash = "ra8_target_model-0.1.3-Pd-ljRL1AACRmxA0EvJb71EYvluB1UkP8BJ9BNocSdtb",
        },
        .ra8_emulator = .{
            .url = "https://github.com/bsikar/ra8-emulator/archive/` + emuSHA + `.tar.gz",
            .hash = "ra8_emulator-0.1.0-6kUoUxUPgQEOeSv4uIvbVhcBThg5mND2qS16Iz2oJU0G",
        },
    },
}`
	var gitAddCmd string
	runner := fakeCmdRunner{fn: func(_ context.Context, runDir, name string, args ...string) (string, error) {
		if name == "zig" {
			if runDir == fwDir {
				return "", os.WriteFile(filepath.Join(fwDir, "build.zig.zon"), []byte(newRootZon), 0o644)
			}
			return "", os.WriteFile(filepath.Join(runDir, "build.zig.zon"), []byte(newSubZon), 0o644)
		}
		if name == "git" && len(args) > 0 && args[0] == "add" {
			gitAddCmd = strings.Join(args, " ")
		}
		return "", nil
	}}
	liveRes, err := RunWave2(context.Background(), Wave2Request{
		EmulatorSHA:     emuSHA,
		EmulatorZonPath: emuZonPath,
		FirmwareDir:     fwDir,
		Runner:          runner,
	})
	if err != nil {
		t.Fatalf("RunWave2 live: %v", err)
	}
	if !liveRes.DiamondPostPass || !strings.Contains(gitAddCmd, FirmwareTestsEILZonPath) || !strings.Contains(gitAddCmd, FirmwareHarnessZonPath) || !strings.Contains(gitAddCmd, "build.zig.zon") {
		t.Fatalf("expected all 3 ZON files staged atomically, git add = %q", gitAddCmd)
	}
}

type fakeCmdRunner struct {
	fn func(ctx context.Context, dir, name string, args ...string) (string, error)
}

func (f fakeCmdRunner) Run(ctx context.Context, dir, name string, args ...string) (string, error) {
	return f.fn(ctx, dir, name, args...)
}

type fakeGHWave3 struct {
	lastPR RollingPRRequest
}

func (f *fakeGHWave3) FetchFileAtRef(context.Context, string, string, string) (string, error) {
	return "", nil
}

func (f *fakeGHWave3) UpsertRollingPR(_ context.Context, req RollingPRRequest) (RollingPRResult, error) {
	f.lastPR = req
	return RollingPRResult{Number: 42, URL: "https://github.com/" + req.Repo + "/pull/42"}, nil
}

func (f *fakeGHWave3) DispatchWorkflow(context.Context, string, string, string, map[string]string) error {
	return nil
}

func TestWave3DownstreamConsumers(t *testing.T) {
	emuSHA := strings.Repeat("b", 40)
	fwSHA := strings.Repeat("c", 40)

	// Error validation doors.
	if _, err := RunWave3(context.Background(), Wave3Request{ConsumerRepo: "bsikar/unknown", EmulatorSHA: emuSHA, DryRun: true}); err == nil {
		t.Fatal("expected error for unknown consumer repo")
	}
	if _, err := RunWave3(context.Background(), Wave3Request{ConsumerRepo: DAPReaderRepo, DryRun: true}); err == nil {
		t.Fatal("expected error when no source pin is supplied")
	}
	if _, err := RunWave3(context.Background(), Wave3Request{ConsumerRepo: DAPReaderRepo, LeafRepo: "bsikar/nope", Tag: "v0.1.0", DryRun: true}); err == nil {
		t.Fatal("expected error for unknown leaf repo")
	}
	if _, err := RunWave3(context.Background(), Wave3Request{ConsumerRepo: DAPReaderRepo, EmulatorSHA: emuSHA, DryRun: false}); err == nil {
		t.Fatal("expected error when ConsumerDir is missing for live Wave3")
	}

	// 1. ra8-dap-ereader: updates ra8_emulator, ra8_firmware, fw_pdf while preserving .lazy = true.
	dapDir := t.TempDir()
	dapZon := `.{
    .name = .ra8_dap_ereader,
    .version = "0.1.0",
    .dependencies = .{
        .ra8_firmware = .{
            .url = "https://github.com/bsikar/ra8-firmware/archive/` + strings.Repeat("1", 40) + `.tar.gz",
            .hash = "ra8_firmware-0.1.1-HagwjdhhPAl1hQ7BZszvUK3E8Z44nxF5ORKChL2DBSd9",
            .lazy = true,
        },
        .ra8_emulator = .{
            .url = "https://github.com/bsikar/ra8-emulator/archive/` + strings.Repeat("2", 40) + `.tar.gz",
            .hash = "ra8_emulator-0.1.0-6kUoUyRbdgGqGDUonAmYSNBkA4h1iLYj9zYgLJo3svWz",
            .lazy = true,
        },
        .fw_pdf = .{
            .url = "https://github.com/bsikar/fw-pdf/archive/refs/tags/v0.1.1.tar.gz",
            .hash = "fw_pdf-0.1.1-NcvFNoPqBQDgiVa5BI10KK0-rJsd-wJI9N0CR5iTiQVJ",
            .lazy = true,
        },
    },
}`
	if err := os.WriteFile(filepath.Join(dapDir, "build.zig.zon"), []byte(dapZon), 0o644); err != nil {
		t.Fatalf("write dap zon: %v", err)
	}
	dryDap, err := RunWave3(context.Background(), Wave3Request{
		ConsumerRepo: DAPReaderRepo,
		ConsumerDir:  dapDir,
		EmulatorSHA:  emuSHA,
		FirmwareSHA:  fwSHA,
		LeafRepo:     "bsikar/fw-pdf",
		Tag:          "v0.1.2",
		DryRun:       true,
	})
	if err != nil {
		t.Fatalf("Wave3 dry-run dap: %v", err)
	}
	if len(dryDap.Updates) != 3 || dryDap.TargetBranch != "main" || !dryDap.PreserveLazy {
		t.Fatalf("unexpected Wave3 dry-run dap: %+v", dryDap)
	}

	// Simulate zig fetch stripping .lazy = true; Wave3 must restore .lazy = true!
	dapZonFetchedNoLazy := `.{
    .name = .ra8_dap_ereader,
    .version = "0.1.0",
    .dependencies = .{
        .ra8_firmware = .{
            .url = "https://github.com/bsikar/ra8-firmware/archive/` + fwSHA + `.tar.gz",
            .hash = "ra8_firmware-0.1.2-HagwjdhhPAl1hQ7BZszvUK3E8Z44nxF5ORKChL2DBSd9",
        },
        .ra8_emulator = .{
            .url = "https://github.com/bsikar/ra8-emulator/archive/` + emuSHA + `.tar.gz",
            .hash = "ra8_emulator-0.1.0-6kUoUyRbdgGqGDUonAmYSNBkA4h1iLYj9zYgLJo3svWz",
        },
        .fw_pdf = .{
            .url = "https://github.com/bsikar/fw-pdf/archive/refs/tags/v0.1.2.tar.gz",
            .hash = "fw_pdf-0.1.2-NcvFNoPqBQDgiVa5BI10KK0-rJsd-wJI9N0CR5iTiQVJ",
        },
    },
}`
	gh := &fakeGHWave3{}
	liveDap, err := RunWave3(context.Background(), Wave3Request{
		ConsumerRepo: DAPReaderRepo,
		ConsumerDir:  dapDir,
		EmulatorSHA:  emuSHA,
		FirmwareSHA:  fwSHA,
		LeafRepo:     "bsikar/fw-pdf",
		Tag:          "v0.1.2",
		Runner: fakeCmdRunner{fn: func(_ context.Context, runDir, name string, _ ...string) (string, error) {
			if name == "zig" {
				return "", os.WriteFile(filepath.Join(runDir, "build.zig.zon"), []byte(dapZonFetchedNoLazy), 0o644)
			}
			return "", nil
		}},
		GitHub: gh,
	})
	if err != nil {
		t.Fatalf("Wave3 live dap: %v", err)
	}
	if liveDap.PR == nil || liveDap.PR.Number != 42 || gh.lastPR.Base != "main" {
		t.Fatalf("unexpected Wave3 PR result: %+v", liveDap.PR)
	}
	parsedDap, err := ParseZonFile(filepath.Join(dapDir, "build.zig.zon"))
	if err != nil {
		t.Fatalf("ParseZonFile dap: %v", err)
	}
	for _, depName := range []string{FirmwareDepName, EmulatorDepName, FWPDFDepName} {
		if !parsedDap.Dependencies[depName].Lazy {
			t.Fatalf("Wave3 dropped .lazy = true on %s", depName)
		}
	}

	// 2. ra8-espresso-controller: updates only ra8_emulator; unrelated fw-pdf leaf is a clean no-op.
	espDir := t.TempDir()
	espZon := `.{
    .name = .ra8_espresso,
    .version = "0.1.0",
    .dependencies = .{
        .ra8_emulator = .{
            .url = "https://github.com/bsikar/ra8-emulator/archive/` + strings.Repeat("3", 40) + `.tar.gz",
            .hash = "ra8_emulator-0.1.0-6kUoUzedgAG-R5rXrYzxCZ9W_7fc3_t1s6pKfmJM4xCm",
            .lazy = true,
        },
    },
}`
	if err := os.WriteFile(filepath.Join(espDir, "build.zig.zon"), []byte(espZon), 0o644); err != nil {
		t.Fatalf("write espresso zon: %v", err)
	}
	noOpRes, err := RunWave3(context.Background(), Wave3Request{
		ConsumerRepo: EspressoControllerRepo,
		ConsumerDir:  espDir,
		LeafRepo:     "bsikar/fw-pdf",
		Tag:          "v0.1.2",
		DryRun:       true,
	})
	if err != nil || !noOpRes.NoOp || len(noOpRes.Updates) != 0 {
		t.Fatalf("expected no-op for fw-pdf on espresso, got %+v, err=%v", noOpRes, err)
	}
	espDry, err := RunWave3(context.Background(), Wave3Request{
		ConsumerRepo: EspressoControllerRepo,
		ConsumerDir:  espDir,
		EmulatorSHA:  emuSHA,
		DryRun:       true,
	})
	if err != nil || espDry.NoOp || len(espDry.Updates) != 1 || espDry.Updates[0].DepName != EmulatorDepName {
		t.Fatalf("expected 1 ra8_emulator update on espresso, got %+v, err=%v", espDry, err)
	}
}
