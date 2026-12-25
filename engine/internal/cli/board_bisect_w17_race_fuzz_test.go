// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/bisect"
	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/boardclient"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func TestCLITaskArgumentsAndUsageBoundaries(t *testing.T) {
	vals, err := parseTaskArguments(nil)
	if err != nil || len(vals) != 0 {
		t.Fatalf("parseTaskArguments(nil) = (%v, %v)", vals, err)
	}
	vals, err = parseTaskArguments([]string{"board=ek-ra8d2", "filter=a=b"})
	if err != nil || vals["board"] != "ek-ra8d2" || vals["filter"] != "a=b" {
		t.Fatalf("parseTaskArguments valid = (%+v, %v)", vals, err)
	}
	for _, bad := range [][]string{
		{"bareword"},
		{"BAD=val"},
		{"board=a", "board=b"},
		{"board=-flag"},
		{"board=a;b"},
	} {
		if _, err := parseTaskArguments(bad); err == nil {
			t.Errorf("parseTaskArguments(%v) = nil, want error", bad)
		}
	}
	tooMany := make([]string, maxCommandLineArguments+1)
	for i := range tooMany {
		tooMany[i] = "a=b"
	}
	if _, err := parseTaskArguments(tooMany); err == nil {
		t.Fatal("expected error for >maxCommandLineArguments")
	}

	noArgTask := catalog.Task{Name: "plain"}
	if got := argumentUsage(noArgTask); got != "no arguments" {
		t.Fatalf("argumentUsage(plain) = %q", got)
	}
	if _, err := taskArgumentValues(noArgTask, []string{"extra"}); err == nil {
		t.Fatal("expected error for extra arg on no-arg task")
	}
	argTask := catalog.Task{
		Name:       "param",
		ArgsSchema: catalog.ArgsSchema{Positional: []string{"board"}, Flags: []string{"mode"}},
	}
	if got := argumentUsage(argTask); got != "board, mode" {
		t.Fatalf("argumentUsage(param) = %q", got)
	}
	if v, err := taskArgumentValues(argTask, []string{"board=ek"}); err != nil || v["board"] != "ek" {
		t.Fatalf("taskArgumentValues(param) = (%+v, %v)", v, err)
	}
	if _, err := taskArgumentValues(argTask, []string{"bare"}); err == nil {
		t.Fatal("expected usage error for bare arg on param task")
	}
}

func TestCLIBoardAgentAndBisectHelpersAndRace(t *testing.T) {
	if usage := boardUsage(); !strings.Contains(usage, "status") {
		t.Fatalf("unexpected boardUsage: %q", usage)
	}
	if err := boardCommand(context.Background(), nil); err == nil {
		t.Fatal("expected usage error for empty boardCommand")
	}
	if err := boardCommand(context.Background(), []string{"unknown-board-subcmd"}); err == nil {
		t.Fatal("expected error for unknown board subcommand")
	}

	reqID := "0195b6a0-0000-7000-8000-000000000001"
	leaseID := "0195b6a0-0000-7000-8000-000000000002"
	ticket, err := parseBoardCancel([]string{"ek-ra8d2", reqID, leaseID})
	if err != nil || ticket.BoardID != "ek-ra8d2" || ticket.RequestID != reqID {
		t.Fatalf("parseBoardCancel valid = (%+v, %v)", ticket, err)
	}
	if _, err := parseBoardCancel([]string{"bad board!", reqID, leaseID}); err == nil {
		t.Fatal("expected error for invalid board ID in parseBoardCancel")
	}
	if !validBoardIDArgument("ek-ra8d2_bench.01") || validBoardIDArgument("") || validBoardIDArgument("bad/id") {
		t.Fatal("unexpected validBoardIDArgument result")
	}

	if res, err := parseAgentArgs(nil); err != nil || res != "" {
		t.Fatalf("parseAgentArgs(nil) = (%q, %v)", res, err)
	}
	if res, err := parseAgentArgs([]string{"--reservation", reqID}); err != nil || res != reqID {
		t.Fatalf("parseAgentArgs valid = (%q, %v)", res, err)
	}
	if _, err := parseAgentArgs([]string{"--reservation", "not-a-uuid"}); err == nil {
		t.Fatal("expected error for non-UUIDv7 reservation")
	}

	if classifyRunExecutionResult("passed") != bisect.VerdictGood ||
		classifyRunExecutionResult("cancelled") != bisect.VerdictSkip ||
		classifyRunExecutionResult("failed") != bisect.VerdictBad {
		t.Fatal("unexpected classifyRunExecutionResult verdicts")
	}
	if minInt(3, 7) != 3 || minInt(9, 2) != 2 {
		t.Fatal("unexpected minInt results")
	}

	var buf bytes.Buffer
	if err := writeBisectResult(&buf, bisect.Result{
		Target:  "ek-ra8d2",
		Culprit: &bisect.CommitInfo{SHA: "abc123", Subject: "regression"},
	}, false); err != nil || !strings.Contains(buf.String(), "culprit=abc123") {
		t.Fatalf("writeBisectResult culprit = (%q, %v)", buf.String(), err)
	}
	buf.Reset()
	if err := writeBisectResult(&buf, bisect.Result{AmbiguousSkipped: true}, false); err != nil || !strings.Contains(buf.String(), "ambiguous_skipped=true") {
		t.Fatalf("writeBisectResult ambiguous = (%q, %v)", buf.String(), err)
	}
	buf.Reset()
	if err := writeBisectResult(&buf, bisect.Result{}, true); err != nil || !strings.HasPrefix(strings.TrimSpace(buf.String()), "{") {
		t.Fatalf("writeBisectResult json = (%q, %v)", buf.String(), err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = parseTaskArguments([]string{"board=ek-ra8d2"})
			_, _ = parseBoardCancel([]string{"ek-ra8d2", reqID, leaseID})
			_, _ = parseAgentArgs([]string{"--reservation", reqID})
			_ = boardUsage()
		}()
	}
	wg.Wait()
}

type fakeBoardLeaseOps struct {
	snap     board.Snapshot
	liveness boardclient.HolderLiveness
	err      error
}

func (f *fakeBoardLeaseOps) Checkpoint(context.Context, boardclient.LeaseToken) (board.Snapshot, error) {
	return f.snap, f.err
}

func (f *fakeBoardLeaseOps) Extend(context.Context, boardclient.LeaseToken, time.Time, string) (board.Snapshot, error) {
	return f.snap, f.err
}

func (f *fakeBoardLeaseOps) Heartbeat(context.Context, boardclient.LeaseToken) (board.Snapshot, boardclient.HolderLiveness, error) {
	return f.snap, f.liveness, f.err
}

func TestCLIBoardLeaseFileLifecycleAndRace(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "leases")
	reqID := "0195b6a0-0000-7000-8000-000000000001"
	leaseID := "0195b6a0-0000-7000-8000-000000000002"
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	tok := boardclient.LeaseToken{
		BoardID:    "ek-ra8d2",
		RequestID:  reqID,
		LeaseID:    leaseID,
		Generation: 2,
		Version:    3,
		ExpiresAt:  t0.Add(10 * time.Minute),
	}

	if err := writeBoardLeaseToken(dir, boardclient.LeaseToken{}); err == nil {
		t.Fatal("expected error for invalid lease token")
	}
	if err := writeBoardLeaseToken(dir, tok); err != nil {
		t.Fatalf("writeBoardLeaseToken = %v", err)
	}
	got, err := readBoardLeaseToken(dir, "ek-ra8d2")
	if err != nil || got.LeaseID != leaseID || got.Version != 3 {
		t.Fatalf("readBoardLeaseToken = (%+v, %v)", got, err)
	}
	if _, err := readBoardLeaseToken(dir, "bad/board"); err == nil {
		t.Fatal("expected error for invalid boardID in readBoardLeaseToken")
	}

	ops := &fakeBoardLeaseOps{
		snap: board.Snapshot{
			BoardID: "ek-ra8d2",
			Phase:   board.Draining,
			Version: 4,
			Lease:   &board.Lease{ID: leaseID, WaiterID: reqID, Generation: 2, ExpiresAt: tok.ExpiresAt},
		},
	}
	if _, err := checkpointBoardLease(context.Background(), nil, dir, "ek-ra8d2"); err == nil {
		t.Fatal("expected nil client checkpoint error")
	}
	if snap, err := checkpointBoardLease(context.Background(), ops, dir, "ek-ra8d2"); err != nil || snap.Phase != board.Draining {
		t.Fatalf("checkpointBoardLease = (%+v, %v)", snap, err)
	}
	ops.snap.Phase = board.Active
	if _, err := checkpointBoardLease(context.Background(), ops, dir, "ek-ra8d2"); err == nil {
		t.Fatal("expected non-Draining checkpoint error")
	}

	newExp := tok.ExpiresAt.Add(5 * time.Minute)
	ops.snap.Version = 5
	ops.snap.Lease.ExpiresAt = newExp
	if _, err := extendBoardLease(context.Background(), nil, dir, "ek-ra8d2", newExp, "more"); err == nil {
		t.Fatal("expected nil client extend error")
	}
	if snap, err := extendBoardLease(context.Background(), ops, dir, "ek-ra8d2", newExp, "more"); err != nil || snap.Version != 5 {
		t.Fatalf("extendBoardLease = (%+v, %v)", snap, err)
	}

	ops.snap.Version = 6
	ops.liveness = boardclient.HolderLiveness{
		Held: true, LeaseID: leaseID, Holder: "h1", LastSeenAt: t0, Beat: true,
		Silence: 2 * time.Second, Interval: 10 * time.Second, NextBeatBy: t0.Add(10 * time.Second),
		ExpiresAt: newExp, Explain: "healthy",
	}
	if _, _, err := heartbeatBoardLease(context.Background(), nil, dir, "ek-ra8d2"); err == nil {
		t.Fatal("expected nil client heartbeat error")
	}
	if snap, live, err := heartbeatBoardLease(context.Background(), ops, dir, "ek-ra8d2"); err != nil || snap.Version != 6 || !live.Held {
		t.Fatalf("heartbeatBoardLease = (%+v, %+v, %v)", snap, live, err)
	}
	ops.snap.Lease.ExpiresAt = newExp.Add(time.Minute)
	if _, _, err := heartbeatBoardLease(context.Background(), ops, dir, "ek-ra8d2"); err == nil {
		t.Fatal("heartbeat extending lease deadline must be refused")
	}

	line := boardLivenessLineFrom(ops.liveness)
	if !line.Held || line.LastSeenAt == nil || line.NextBeatBy == nil || line.ExpiresAt == nil || line.SilenceSeconds != 2 {
		t.Fatalf("boardLivenessLineFrom = %+v", line)
	}
	zeroLine := boardLivenessLineFrom(boardclient.HolderLiveness{})
	if zeroLine.LastSeenAt != nil || zeroLine.NextBeatBy != nil || zeroLine.ExpiresAt != nil {
		t.Fatalf("zero boardLivenessLineFrom = %+v", zeroLine)
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := readBoardLeaseToken(dir, "ek-ra8d2"); err != nil {
				t.Errorf("concurrent readBoardLeaseToken: %v", err)
			}
			_ = boardLivenessLineFrom(ops.liveness)
		}()
	}
	wg.Wait()

	badPath := filepath.Join(dir, "trailing.json")
	if err := os.WriteFile(badPath, []byte(`{"BoardID":"trailing"} extra`), 0o600); err != nil {
		t.Fatalf("write trailing file: %v", err)
	}
	if _, err := readBoardLeaseToken(dir, "trailing"); err == nil {
		t.Fatal("expected error for trailing JSON lease file")
	}
}

func TestCLISubmitArgsClientEnvRunOutcomesAndDemandRace(t *testing.T) {
	if _, err := splitSubmitTasks(nil); err == nil {
		t.Fatal("expected error for empty splitSubmitTasks")
	}
	if _, err := splitSubmitTasks([]string{"board=ek"}); err == nil {
		t.Fatal("expected error for arg before task")
	}
	tasks, err := splitSubmitTasks([]string{"zig-abi", "hil-test", "board=ek-ra8d2", "mode=fast"})
	if err != nil || len(tasks) != 2 || len(tasks[1].Words) != 2 {
		t.Fatalf("splitSubmitTasks = (%+v, %v)", tasks, err)
	}
	tooMany := make([]string, maxSubmittedTasks+1)
	for i := range tooMany {
		tooMany[i] = "zig-abi"
	}
	if _, err := splitSubmitTasks(tooMany); err == nil {
		t.Fatal("expected error for >maxSubmittedTasks")
	}

	if submissionIdentity("zig-abi", nil) != "zig-abi" {
		t.Fatal("empty submissionIdentity mismatch")
	}
	idA := submissionIdentity("hil", map[string]string{"b": "2", "a": "1"})
	idB := submissionIdentity("hil", map[string]string{"a": "1", "b": "2"})
	if idA != idB {
		t.Fatalf("submissionIdentity not order-independent: %q != %q", idA, idB)
	}

	if environmentValue(nil, envServerURL) != "" {
		t.Fatal("nil lookup should return empty string")
	}
	env := map[string]string{
		envServerURL:  "https://ci.example.test",
		envServerCA:   "/tmp/ca.pem",
		envClientCert: "/tmp/client.crt",
		envClientKey:  "/tmp/client.key",
	}
	lookup := func(k string) string { return env[k] }
	ep, err := resolveClientEndpoint("run", roleOperator, lookup)
	if err != nil || ep.ServerURL != env[envServerURL] {
		t.Fatalf("resolveClientEndpoint = (%+v, %v)", ep, err)
	}
	if _, err := resolveClientEndpoint("agent", roleRunnerAgent, lookup); err == nil || !strings.Contains(err.Error(), envAgentCert) {
		t.Fatalf("missing agent env = %v", err)
	}
	if environmentError("cmd", nil) != nil || !strings.Contains(environmentError("cmd", []string{"A"}).Error(), "A") ||
		!strings.Contains(environmentError("cmd", []string{"A", "B", "C"}).Error(), "A, B and C") {
		t.Fatal("unexpected environmentError formatting")
	}

	reqID := "0195b6a0-0000-7000-8000-000000000001"
	if req, err := readCheckRunPublishRequest(strings.NewReader(`{"run_id":"` + reqID + `"}`)); err != nil || req.RunID != reqID {
		t.Fatalf("readCheckRunPublishRequest valid = (%+v, %v)", req, err)
	}
	for _, bad := range []string{
		`{"unknown":1}`,
		`{"run_id":"` + reqID + `"} trailing`,
		`{"run_id":"` + reqID + `","head_sha":"` + strings.Repeat("a", 40) + `"}`,
	} {
		if _, err := readCheckRunPublishRequest(strings.NewReader(bad)); err == nil {
			t.Errorf("readCheckRunPublishRequest(%s) = nil, want error", bad)
		}
	}

	run := store.Run{ID: reqID, Repository: "bsikar/ra8-ci", CatalogSHA256: "cat1", State: "running"}
	if _, err := checkRunOutcomesFromRun(run, "other/repo", "cat1", nil); err == nil {
		t.Fatal("expected repo mismatch error")
	}
	if _, err := checkRunOutcomesFromRun(run, "bsikar/ra8-ci", "cat2", nil); err == nil {
		t.Fatal("expected catalog mismatch error")
	}
	if _, err := checkRunOutcomesFromRun(run, "bsikar/ra8-ci", "cat1", nil); err == nil {
		t.Fatal("expected non-terminal run error")
	}

	if err := validateDemandAdapters([]string{"scaleset", "webhook"}); err != nil {
		t.Fatalf("valid demand adapters = %v", err)
	}
	for _, bad := range [][]string{{""}, {" lead"}, {"a b"}, {strings.Repeat("x", 65)}} {
		if err := validateDemandAdapters(bad); err == nil {
			t.Errorf("validateDemandAdapters(%v) = nil, want error", bad)
		}
	}
	if _, err := buildDemandRegistry(nil, nil); err == nil {
		t.Fatal("expected error for nil demand recorder")
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = splitSubmitTasks([]string{"zig-abi", "board=ek"})
			_ = submissionIdentity("hil", map[string]string{"a": "1", "b": "2"})
			_, _ = resolveClientEndpoint("run", roleOperator, lookup)
			_ = validateDemandAdapters([]string{"scaleset"})
		}()
	}
	wg.Wait()
}

func FuzzCLITaskArgsAndBoardID(f *testing.F) {
	f.Add("board=ek-ra8d2", "ek-ra8d2", "passed", "0195b6a0-0000-7000-8000-000000000001")
	f.Add("bad;arg", "bad/board", "cancelled", "not-uuid")
	f.Add("", "", "", "")

	f.Fuzz(func(t *testing.T, argWord, boardID, runResult, resID string) {
		_, _ = parseTaskArguments([]string{argWord})
		_, _ = splitSubmitTasks([]string{"zig-abi", argWord})
		_ = submissionIdentity(boardID, map[string]string{"k": argWord})
		_ = validateDemandAdapters([]string{boardID})
		_ = validBoardIDArgument(boardID)
		_, _ = parseBoardCancel([]string{boardID, resID, resID})
		_, _ = parseAgentArgs([]string{"--reservation", resID})
		_ = classifyRunExecutionResult(runResult)
	})
}
