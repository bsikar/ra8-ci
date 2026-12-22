// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/prreport"
)

func TestBisectCLIDryRunAndValidation(t *testing.T) {
	var out bytes.Buffer
	if err := bisectCommand(context.Background(), []string{"--repo", "bsikar/ra8-firmware"}, &out); err == nil {
		t.Fatal("expected usage error when --good/--bad/--task missing")
	}

	repoDir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, b)
		}
	}
	runGit("init", "--quiet")
	var shas []string
	for i := 0; i < 4; i++ {
		if err := os.WriteFile(filepath.Join(repoDir, "f.txt"), []byte(fmt.Sprintf("%d\n", i)), 0o644); err != nil {
			t.Fatal(err)
		}
		runGit("add", "f.txt")
		runGit("commit", "--quiet", "-m", fmt.Sprintf("c%d", i))
		b, err := exec.Command("git", "-C", repoDir, "rev-parse", "HEAD").Output()
		if err != nil {
			t.Fatal(err)
		}
		shas = append(shas, strings.TrimSpace(string(b)))
	}

	out.Reset()
	err := bisectCommand(context.Background(), []string{
		"--repo", "bsikar/ra8-firmware",
		"--good", shas[0],
		"--bad", shas[3],
		"--task", "test-suites",
		"--repo-dir", repoDir,
		"--dry-run",
		"--json",
	}, &out)
	if err != nil {
		t.Fatalf("bisectCommand dry-run: %v", err)
	}
	var payload struct {
		DryRun       bool `json:"dry_run"`
		TotalCommits int  `json:"total_commits"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("decode bisect dry-run JSON: %v (%s)", err, out.String())
	}
	if !payload.DryRun || payload.TotalCommits != 3 {
		t.Fatalf("unexpected bisect dry-run payload: %+v", payload)
	}
}

func TestGithubCommentPRCLIDryRun(t *testing.T) {
	dir := t.TempDir()
	repFile := filepath.Join(dir, "report.json")
	rep := prreport.Report{
		Repository: "bsikar/ra8-firmware",
		PRNumber:   123,
		CommitSHA:  "abc123def456",
		BinarySizeDeltas: []prreport.BinarySizeDelta{{
			Target:   "blink.elf",
			Board:    "ek-ra8d2",
			Baseline: prreport.SectionSizes{Text: 1000, Rodata: 200, Data: 50, BSS: 100},
			Current:  prreport.SectionSizes{Text: 1020, Rodata: 200, Data: 50, BSS: 100},
		}},
	}
	raw, _ := json.Marshal(rep)
	if err := os.WriteFile(repFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	err := githubCommentPRCommand(context.Background(), []string{
		"--input", repFile,
		"--dry-run",
	}, nil, &out)
	if err != nil {
		t.Fatalf("githubCommentPRCommand: %v", err)
	}
	if !strings.Contains(out.String(), prreport.CommentMarker) || !strings.Contains(out.String(), "+20 B") {
		t.Fatalf("unexpected dry-run PR comment output:\n%s", out.String())
	}
}

func TestNightlySubcommandsDryRunAndRouteCheck(t *testing.T) {
	// 1. nightly fuzz --dry-run
	var out bytes.Buffer
	err := nightlyCommand(context.Background(), []string{
		"fuzz", "--firmware-dir", "/tmp/fw", "--emulator-dir", "/tmp/emu", "--duration", "45m", "--dry-run",
	}, &out)
	if err != nil {
		t.Fatalf("nightly fuzz dry-run: %v", err)
	}
	if !strings.Contains(out.String(), "firmware-zig-fuzz") || !strings.Contains(out.String(), "ra8-emulator-fuzz") {
		t.Fatalf("unexpected nightly fuzz output: %s", out.String())
	}

	// 2. nightly triage --dry-run
	dir := t.TempDir()
	logFile := filepath.Join(dir, "crash.log")
	reproFile := filepath.Join(dir, "min.bin")
	traceFile := filepath.Join(dir, "fault.ra8trace")
	if err := os.WriteFile(logFile, []byte("HardFault at 0x20001000\n#0 0x08001234 in step src/cpu.zig:10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reproFile, []byte("ABC"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(traceFile, []byte("TRACE"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	err = nightlyCommand(context.Background(), []string{
		"triage",
		"--target", "ra8_emulator",
		"--kind", "emulator",
		"--repo", "bsikar/ra8-emulator",
		"--log", logFile,
		"--reproducer", reproFile,
		"--trace", traceFile,
		"--dry-run",
	}, &out)
	if err != nil {
		t.Fatalf("nightly triage dry-run: %v", err)
	}
	if !strings.Contains(out.String(), "action=dry-run") || !strings.Contains(out.String(), "ra8fuzz-") {
		t.Fatalf("unexpected nightly triage output: %s", out.String())
	}

	// 3. nightly soak --dry-run
	out.Reset()
	err = nightlyCommand(context.Background(), []string{
		"soak", "--duration", "2h", "--dry-run", "--json",
	}, &out)
	if err != nil {
		t.Fatalf("nightly soak dry-run: %v", err)
	}
	if !strings.Contains(out.String(), "ek-ra8d2") || !strings.Contains(out.String(), "fpb-ra8e1") || !strings.Contains(out.String(), "fpb-ra4t1") {
		t.Fatalf("unexpected nightly soak output: %s", out.String())
	}

	// 4. nightly route-check (>80% -> proxmox)
	out.Reset()
	err = nightlyCommand(context.Background(), []string{
		"route-check", "--provider", "azure", "--daily-spend", "21.0", "--daily-cap", "25.0", "--proxmox-slots", "2",
	}, &out)
	if err != nil {
		t.Fatalf("nightly route-check: %v", err)
	}
	var dec nightlyRouteDecision
	if err := json.Unmarshal(out.Bytes(), &dec); err != nil {
		t.Fatalf("decode route-check JSON: %v", err)
	}
	if !dec.ReroutedToLocal || dec.SelectedProvider != "proxmox" {
		t.Fatalf("expected proxmox reroute at 84%%, got %+v", dec)
	}
}
