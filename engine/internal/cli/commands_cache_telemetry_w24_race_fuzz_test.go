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
	"sync"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

func TestCLITopLevelDepsCacheRunAndPinBotDoorsW24(t *testing.T) {
	// Top-level dispatch & usage surface
	if u := usageLine(); !strings.Contains(u, "usage: ra8-ci") || !strings.Contains(u, "pin-bot") || !strings.Contains(u, "deps") {
		t.Fatalf("unexpected usageLine: %q", u)
	}
	if names := githubUsageNames(); len(names) == 0 {
		t.Fatal("githubUsageNames returned empty")
	}
	if cmds := topLevelCommands(); len(cmds) < 10 {
		t.Fatalf("expected >=10 top-level commands, got %d", len(cmds))
	}
	ctx := context.Background()
	if code := run(ctx, nil); code == 0 {
		t.Fatal("run(nil) should return non-zero")
	}
	if code := run(ctx, []string{"server", "extra"}); code == 0 {
		t.Fatal("run(server extra) should fail")
	}
	if code := run(ctx, []string{"exec-gate"}); code == 0 {
		t.Fatal("run(exec-gate) without gate should fail")
	}

	// depsCommand & depsMaterializeCommand flag/pair validation
	for _, args := range [][]string{
		nil,
		{"unknown"},
		{"materialize", "--bad-flag"},
		{"materialize", "positional"},
		{"materialize", "--emulator-commit", strings.Repeat("a", 40)},
		{"materialize", "--fw-rpc-zig-hash", "h1"},
		{"materialize", "--target-model-commit", strings.Repeat("b", 40)},
		{"materialize"},
	} {
		if err := depsCommand(ctx, args); err == nil {
			t.Errorf("depsCommand(%v) = nil, want error", args)
		}
	}

	// cacheServerCommand & cacheCommand flag/usage validation
	for _, args := range [][]string{
		{"--bad-flag"},
		{"positional"},
		{"--ttl", "not-a-duration"},
		{"--ttl", "-1s"},
		{"--key-file", filepath.Join(t.TempDir(), "missing.key")},
		{"--backend", "bogus-backend", "--root-dir", t.TempDir()},
	} {
		if err := cacheServerCommand(ctx, args); err == nil {
			t.Errorf("cacheServerCommand(%v) = nil, want error", args)
		}
	}
	for _, args := range [][]string{
		nil,
		{"unknown-cache-subcmd"},
		{"seed", "--bad-flag"},
		{"prefetch", "--bad-flag"},
		{"sync", "--bad-flag"},
		{"pkg-get", "--bad-flag"},
		{"pkg-put", "--bad-flag"},
		{"artifact-get", "--bad-flag"},
		{"artifact-put", "--bad-flag"},
		{"get", "--bad-flag"},
		{"put", "--bad-flag"},
		{"metrics", "--bad-flag"},
		{"mint-token", "--bad-flag"},
	} {
		if err := cacheCommand(ctx, args); err == nil {
			t.Errorf("cacheCommand(%v) = nil, want error", args)
		}
	}

	// runCommand subcommand validation
	for _, args := range [][]string{
		nil,
		{"unknown-run-subcmd"},
		{"submit", "--bad-flag"},
		{"submit"},
		{"submit", "--idempotency-key", "k1"},
		{"submit", "--idempotency-key", "k1", "board=ek"},
		{"status"},
		{"status", "not-a-uuid"},
		{"cancel"},
		{"cancel", "not-a-uuid"},
		{"logs"},
		{"logs", "not-a-uuid"},
		{"events"},
		{"events", "not-a-uuid"},
	} {
		if err := runCommand(ctx, args); err == nil {
			t.Errorf("runCommand(%v) = nil, want error", args)
		}
	}

	// pin-bot remaining subcommands flag validation
	var out, errBuf bytes.Buffer
	for _, args := range [][]string{
		{"wave1", "--bad-flag"},
		{"wave1"},
		{"wave2", "--bad-flag"},
		{"wave2"},
		{"mint-token", "--bad-flag"},
		{"parity-dispatch", "--bad-flag"},
		{"parity-dispatch"},
	} {
		out.Reset()
		errBuf.Reset()
		if err := runPinBotCommand(ctx, args, &out, &errBuf); err == nil {
			t.Errorf("runPinBotCommand(%v) = nil, want error", args)
		}
	}

	// boardFreeCommand & boardFinishRecoveryCommand arg validation
	for _, args := range [][]string{nil, {"bad/board"}, {"ek-ra8d2", "extra"}} {
		if err := boardFreeCommand(ctx, args); err == nil {
			t.Errorf("boardFreeCommand(%v) = nil, want error", args)
		}
		if err := boardFinishRecoveryCommand(ctx, args); err == nil {
			t.Errorf("boardFinishRecoveryCommand(%v) = nil, want error", args)
		}
	}
}

func TestCLITelemetryDeltaAndIngestOfflineRaceW24(t *testing.T) {
	ctx := context.Background()
	if code := telemetryCommand(ctx, nil); code == 0 {
		t.Fatal("telemetryCommand(nil) should fail")
	}
	if code := telemetryCommand(ctx, []string{"unknown"}); code == 0 {
		t.Fatal("telemetryCommand(unknown) should fail")
	}

	dir := t.TempDir()
	shaBase := strings.Repeat("a", 40)
	shaHead := strings.Repeat("b", 40)
	baseReq := telemetry.IngestRequest{
		SchemaVersion: telemetry.SchemaVersion,
		Repository:    "bsikar/ra8-ci",
		Branch:        "dev",
		CommitSHA:     shaBase,
		Samples: []telemetry.Sample{
			{Target: "ek-ra8d2", Source: telemetry.SourceFirmware, ELFSections: telemetry.ELFSections{TextBytes: 10000, DataBytes: 1000, BSSBytes: 3000}, TestDurationMS: 1200},
		},
	}
	headReq := telemetry.IngestRequest{
		SchemaVersion: telemetry.SchemaVersion,
		Repository:    "bsikar/ra8-ci",
		Branch:        "feat/test",
		CommitSHA:     shaHead,
		PRNumber:      99,
		Samples: []telemetry.Sample{
			{Target: "ek-ra8d2", Source: telemetry.SourceFirmware, ELFSections: telemetry.ELFSections{TextBytes: 10500, DataBytes: 1000, BSSBytes: 3000}, TestDurationMS: 1300},
		},
	}
	basePath := filepath.Join(dir, "base.json")
	headPath := filepath.Join(dir, "head.json")
	rawBase, _ := json.Marshal(baseReq)
	rawHead, _ := json.Marshal(headReq)
	if err := os.WriteFile(basePath, rawBase, 0o600); err != nil {
		t.Fatalf("write base.json: %v", err)
	}
	if err := os.WriteFile(headPath, rawHead, 0o600); err != nil {
		t.Fatalf("write head.json: %v", err)
	}

	// Markdown stdout
	var out bytes.Buffer
	if err := runTelemetryDelta(ctx, []string{"--base", basePath, "--head", headPath, "--format", "markdown"}, &out); err != nil {
		t.Fatalf("runTelemetryDelta markdown = %v", err)
	}
	if !strings.Contains(out.String(), "ek-ra8d2") {
		t.Fatalf("markdown delta missing target: %q", out.String())
	}

	// JSON file output
	outPath := filepath.Join(dir, "delta.json")
	out.Reset()
	if err := runTelemetryDelta(ctx, []string{"--base", basePath, "--head", headPath, "--format", "json", "--out", outPath}, &out); err != nil {
		t.Fatalf("runTelemetryDelta json out = %v", err)
	}
	written, err := os.ReadFile(outPath)
	if err != nil || !strings.Contains(string(written), "ek-ra8d2") {
		t.Fatalf("delta.json read = (%q, %v)", string(written), err)
	}

	// Error doors for delta & ingest
	for _, args := range [][]string{
		{"--bad-flag"},
		{"--base", basePath},
		{"--head", headPath},
		{},
		{"--base", basePath, "--head", headPath, "--format", "xml"},
		{"--base", filepath.Join(dir, "missing.json"), "--head", headPath},
	} {
		out.Reset()
		if err := runTelemetryDelta(ctx, args, &out); err == nil {
			t.Errorf("runTelemetryDelta(%v) = nil, want error", args)
		}
	}
	for _, tc := range []struct {
		args  []string
		stdin string
	}{
		{[]string{"--bad-flag"}, ""},
		{[]string{"--file", filepath.Join(dir, "missing.json")}, ""},
		{nil, `{bad json`},
		{nil, `{"schema_version":999,"repository":"bsikar/ra8-ci"}`},
	} {
		out.Reset()
		if err := runTelemetryIngest(ctx, tc.args, strings.NewReader(tc.stdin), &out); err == nil {
			t.Errorf("runTelemetryIngest(%v, %q) = nil, want error", tc.args, tc.stdin)
		}
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var buf bytes.Buffer
			if err := runTelemetryDelta(ctx, []string{"--base", basePath, "--head", headPath, "--format", "json"}, &buf); err != nil {
				t.Errorf("concurrent runTelemetryDelta: %v", err)
			}
		}()
	}
	wg.Wait()
}

func TestCLIGithubHilDbBisectInitDoctorW24(t *testing.T) {
	ctx := context.Background()
	var out, errBuf bytes.Buffer

	// githubCommand usage, unknown, extra-arg rejection, reconcile-page invalid JSON, comment-pr --dry-run
	if !strings.Contains(githubUsage(), "comment-pr") {
		t.Fatalf("unexpected githubUsage: %q", githubUsage())
	}
	for _, args := range [][]string{
		nil,
		{"unknown-gh"},
		{"ensure-scale-set", "extra"},
		{"delete-scale-set", "extra"},
		{"listen", "extra"},
		{"check", "extra"},
		{"reap-unclaimed", "extra"},
		{"shadow", "extra"},
		{"publish-check-run", "extra"},
		{"required-checks", "extra"},
		{"gate", "extra"},
		{"reconcile", "extra"},
		{"reconcile-page", "extra"},
		{"budget-status", "--bad-flag"},
		{"comment-pr", "--bad-flag"},
		{"comment-pr"},
	} {
		out.Reset()
		if err := githubCommand(ctx, args); err == nil {
			t.Errorf("githubCommand(%v) = nil, want error", args)
		}
	}
	out.Reset()
	if err := githubReconcilePage(strings.NewReader(`{bad`), &out); err == nil {
		t.Fatal("expected error for bad reconcile-page JSON")
	}

	dir := t.TempDir()
	prRep := filepath.Join(dir, "pr.json")
	prBody := `{"repository":"bsikar/ra8-ci","pr_number":42,"commit_sha":"` + strings.Repeat("a", 40) + `","status":"passed","tasks":[{"name":"zig-abi","status":"passed","duration_seconds":3.2}]}`
	if err := os.WriteFile(prRep, []byte(prBody), 0o600); err != nil {
		t.Fatalf("write pr.json: %v", err)
	}
	out.Reset()
	if err := githubCommentPRCommand(ctx, []string{"--dry-run", "--input", prRep, "--repo", "bsikar/ra8-ci", "--pr", "42"}, nil, &out); err != nil {
		t.Fatalf("githubCommentPRCommand dry-run = %v", err)
	}
	out.Reset()
	if err := githubCommentPRCommand(ctx, []string{"--dry-run", "--json", "--input", prRep, "--pr", "42"}, nil, &out); err != nil {
		t.Fatalf("githubCommentPRCommand dry-run json = %v", err)
	}
	if err := githubCommentPRCommand(nil, nil, nil, nil); err == nil {
		t.Fatal("expected nil ctx/out error for githubCommentPRCommand")
	}

	// hilCommand usage & flag validation
	if !strings.Contains(hilUsage(), "verify-capture") {
		t.Fatalf("unexpected hilUsage: %q", hilUsage())
	}
	for _, args := range [][]string{
		nil,
		{"unknown"},
		{"budget", "--bad-flag"},
		{"budget"},
		{"verify-capture", "--bad-flag"},
		{"verify-capture"},
		{"sign-neutral", "--bad-flag"},
		{"sign-neutral"},
	} {
		if err := hilCommand(ctx, args); err == nil {
			t.Errorf("hilCommand(%v) = nil, want error", args)
		}
	}

	// dbPruneCommand & bisectCommand validation
	if err := runDBPrune(ctx, []string{"--bad-flag"}, &out); err == nil {
		t.Fatal("expected runDBPrune bad flag error")
	}
	out.Reset()
	if err := printPruneOutput(&out, []store.PruneCount{{Table: "log_chunks", Deleted: 4}}, true); err != nil {
		t.Fatalf("printPruneOutput dryRun = %v", err)
	}
	out.Reset()
	if err := printPruneOutput(&out, []store.PruneCount{{Table: "log_chunks", Deleted: 4}}, false); err != nil {
		t.Fatalf("printPruneOutput live = %v", err)
	}
	for _, args := range [][]string{{"--bad-flag"}, {}, {"--repo", "bsikar/ra8-ci"}} {
		out.Reset()
		if err := bisectCommand(ctx, args, &out); err == nil {
			t.Errorf("bisectCommand(%v) = nil, want error", args)
		}
	}

	// initCommand & doctorCommand
	initDir := filepath.Join(dir, "init-proj")
	out.Reset()
	errBuf.Reset()
	if code := initCommand(ctx, []string{"--bad-flag"}, &out, &errBuf); code == 0 {
		t.Fatal("initCommand bad flag should fail")
	}
	out.Reset()
	errBuf.Reset()
	_ = initCommand(ctx, []string{"--dir", initDir}, &out, &errBuf)
	out.Reset()
	errBuf.Reset()
	if code := doctorCommand(ctx, []string{"--bad-flag"}, &out, &errBuf); code == 0 {
		t.Fatal("doctorCommand bad flag should fail")
	}
	out.Reset()
	errBuf.Reset()
	_ = doctorCommand(ctx, []string{"--json"}, &out, &errBuf)
}

func FuzzCLIDepsTelemetryAndCacheArgsW24(f *testing.F) {
	f.Add("unknown", "--bad-flag")
	f.Add("materialize", "--emulator-commit")
	f.Add("", "")

	ctx := context.Background()
	f.Fuzz(func(t *testing.T, sub, flagArg string) {
		if sub != "materialize" {
			_ = depsCommand(ctx, []string{sub})
		}
		if sub == "" || strings.HasPrefix(sub, "bad-") {
			_ = cacheCommand(ctx, []string{sub, flagArg})
		}
		var buf bytes.Buffer
		_ = runTelemetryIngest(ctx, nil, strings.NewReader(sub+flagArg), &buf)
	})
}
