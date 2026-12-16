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

	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

func TestTelemetryDeltaCLIFileModeDeterministic(t *testing.T) {
	dir := t.TempDir()
	baseFile := filepath.Join(dir, "base.json")
	headFile := filepath.Join(dir, "head.json")
	outFile := filepath.Join(dir, "comment.md")

	writeReq := func(path, branch, sha string, pr int, textBytes, dur int64, mips, cov float64) {
		req := telemetry.IngestRequest{
			SchemaVersion: telemetry.SchemaVersion,
			Repository:    "bsikar/ra8-firmware",
			Branch:        branch,
			CommitSHA:     sha,
			PRNumber:      pr,
			Samples: []telemetry.Sample{{
				Source:          telemetry.SourceFirmware,
				Target:          "ek_ra8d2::blink",
				ELFSections:     telemetry.ELFSections{TextBytes: textBytes, RodataBytes: 1000, DataBytes: 200, BSSBytes: 800},
				TestDurationMS:  dur,
				EmulatorMIPS:    mips,
				MCDCCoveragePct: cov,
			}},
		}
		raw, _ := json.Marshal(req)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeReq(baseFile, "dev", strings.Repeat("a", 40), 0, 10000, 1000, 100.0, 88.0)
	writeReq(headFile, "feat/x", strings.Repeat("b", 40), 55, 10200, 950, 101.0, 89.25)

	var out bytes.Buffer
	if err := runTelemetryDelta(context.Background(), []string{
		"--base", baseFile,
		"--head", headFile,
		"--format", "markdown",
		"--out", outFile,
	}, &out); err != nil {
		t.Fatalf("runTelemetryDelta() error = %v", err)
	}
	mdBytes, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	md := string(mdBytes)
	if !strings.Contains(md, "PR #55 vs `dev`") || !strings.Contains(md, "+200 B") || !strings.Contains(md, "+1.25 pp") {
		t.Fatalf("unexpected delta markdown:\n%s", md)
	}
}
