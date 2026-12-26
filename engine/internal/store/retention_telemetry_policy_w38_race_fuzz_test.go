// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestStoreRetentionAndTelemetryPruneTxRaceW38(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	policy := DefaultRetentionPolicy()
	if err := policy.Validate(); err != nil {
		t.Fatalf("DefaultRetentionPolicy.Validate: %v", err)
	}

	for i, bad := range []RetentionPolicy{
		func() RetentionPolicy { p := policy; p.TerminalEvidence = 0; return p }(),
		func() RetentionPolicy { p := policy; p.Processed = -time.Second; return p }(),
		func() RetentionPolicy { p := policy; p.YieldSamples = 0; return p }(),
		func() RetentionPolicy {
			p := policy
			p.YieldSamples = board.MaxHandoffSampleAge - time.Second
			return p
		}(),
		func() RetentionPolicy { p := policy; p.HILObservations = 0; return p }(),
		func() RetentionPolicy { p := policy; p.TelemetryRaw = 0; return p }(),
		func() RetentionPolicy { p := policy; p.BatchSize = 0; return p }(),
		func() RetentionPolicy { p := policy; p.BatchSize = 50001; return p }(),
	} {
		if err := bad.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("RetentionPolicy.Validate bad[%d] = %v, want ErrInvalid", i, err)
		}
		if _, err := Prune(ctx, nil, bad, now); !errors.Is(err, ErrInvalid) {
			t.Errorf("Prune bad[%d] = %v, want ErrInvalid", i, err)
		}
		if _, err := PruneDryRun(ctx, nil, bad, now); !errors.Is(err, ErrInvalid) {
			t.Errorf("PruneDryRun bad[%d] = %v, want ErrInvalid", i, err)
		}
	}
	if _, err := Prune(ctx, nil, policy, now); !errors.Is(err, ErrInvalid) {
		t.Errorf("Prune nil pool = %v", err)
	}
	if _, err := PruneDryRun(ctx, nil, policy, now); !errors.Is(err, ErrInvalid) {
		t.Errorf("PruneDryRun nil pool = %v", err)
	}

	for _, target := range pruneTargets {
		cutoff := target.cutoff(policy, now)
		if cutoff.IsZero() {
			t.Errorf("pruneTarget %q zero cutoff", target.table)
		}
		sqlText := telemetryPruneSQL(target)
		if !strings.Contains(sqlText, target.table) {
			t.Errorf("telemetryPruneSQL(%q) missing table name", target.table)
		}
	}

	txScope := &fakeTxW38{}
	if err := setHILPruneScope(ctx, txScope, true, now.Add(-time.Hour)); err != nil {
		t.Fatalf("setHILPruneScope on: %v", err)
	}
	if err := setHILPruneScope(ctx, txScope, false, time.Time{}); err != nil {
		t.Fatalf("setHILPruneScope off: %v", err)
	}
	if len(txScope.execCalls) != 2 || txScope.execCalls[0].args[0] != "on" || txScope.execCalls[1].args[0] != "off" {
		t.Fatalf("setHILPruneScope calls = %+v", txScope.execCalls)
	}

	txBatch := &fakeTxW38{
		queryRowFn: func(context.Context, string, ...any) pgx.Row {
			return fakeRowW38{scanFn: func(dest ...any) error {
				*(dest[0].(*int64)) = 7
				return nil
			}}
		},
		execFn: func(context.Context, string, ...any) (pgconn.CommandTag, error) {
			return pgconn.NewCommandTag("DELETE 4"), nil
		},
	}
	if n, err := execPruneBatch(ctx, txBatch, "commit_telemetry", "SQL", now, 10); err != nil || n != 7 {
		t.Fatalf("execPruneBatch commit_telemetry = (%d, %v)", n, err)
	}
	if n, err := execPruneBatch(ctx, txBatch, "pr_cost_telemetry", "SQL", now, 10); err != nil || n != 7 {
		t.Fatalf("execPruneBatch pr_cost_telemetry = (%d, %v)", n, err)
	}
	if n, err := execPruneBatch(ctx, txBatch, "log_chunks", "SQL", now, 10); err != nil || n != 4 {
		t.Fatalf("execPruneBatch log_chunks = (%d, %v)", n, err)
	}
	txBatchErr := &fakeTxW38{
		queryRowFn: func(context.Context, string, ...any) pgx.Row {
			return fakeRowW38{scanFn: func(...any) error { return errors.New("scan err") }}
		},
		execFn: func(context.Context, string, ...any) (pgconn.CommandTag, error) {
			return pgconn.CommandTag{}, errors.New("exec err")
		},
	}
	if _, err := execPruneBatch(ctx, txBatchErr, "commit_telemetry", "SQL", now, 10); err == nil {
		t.Fatalf("execPruneBatch commit_telemetry err = nil")
	}
	if _, err := execPruneBatch(ctx, txBatchErr, "log_chunks", "SQL", now, 10); err == nil {
		t.Fatalf("execPruneBatch log_chunks err = nil")
	}

	var logTarget pruneTarget
	for _, tgt := range pruneTargets {
		if tgt.table == "log_chunks" {
			logTarget = tgt
			break
		}
	}
	batchSeq := []string{"DELETE 5", "DELETE 5", "DELETE 2"}
	batchIdx := 0
	txBegins := 0
	beginnerMulti := fakeBeginnerW38(func(context.Context) (pgx.Tx, error) {
		txBegins++
		return &fakeTxW38{
			execFn: func(context.Context, string, ...any) (pgconn.CommandTag, error) {
				tag := pgconn.NewCommandTag(batchSeq[batchIdx])
				batchIdx++
				return tag, nil
			},
		}, nil
	})
	var hookCounts []int64
	total, err := pruneTargetBatched(ctx, beginnerMulti, logTarget, now, 5, func(_ string, n int64) {
		hookCounts = append(hookCounts, n)
	})
	if err != nil || total != 12 || len(hookCounts) != 3 || txBegins != 3 {
		t.Fatalf("pruneTargetBatched multi = (%d, %v, hooks=%v, txBegins=%d)", total, err, hookCounts, txBegins)
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := pruneTargetBatched(canceledCtx, beginnerMulti, logTarget, now, 5, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("pruneTargetBatched canceled = %v", err)
	}
	beginnerErr := fakeBeginnerW38(func(context.Context) (pgx.Tx, error) { return txBatchErr, nil })
	if _, err := pruneTargetBatched(ctx, beginnerErr, logTarget, now, 5, nil); err == nil {
		t.Fatalf("pruneTargetBatched err = nil")
	}

	var hilTarget pruneTarget
	for _, tgt := range pruneTargets {
		if tgt.table == "hil_observations" {
			hilTarget = tgt
			break
		}
	}
	txHIL := &fakeTxW38{
		execFn: func(_ context.Context, sqlText string, _ ...any) (pgconn.CommandTag, error) {
			if strings.HasPrefix(sqlText, "DELETE") {
				return pgconn.NewCommandTag("DELETE 3"), nil
			}
			return pgconn.NewCommandTag("SELECT 1"), nil
		},
	}
	if n, err := pruneTargetBatched(ctx, fakeBeginnerW38(func(context.Context) (pgx.Tx, error) { return txHIL, nil }), hilTarget, now, 10, nil); err != nil || n != 3 || len(txHIL.execCalls) != 2 {
		t.Fatalf("pruneTargetBatched hil_observations = (%d, %v, calls=%d)", n, err, len(txHIL.execCalls))
	}
	for failAt := 1; failAt <= 2; failAt++ {
		callNo := 0
		txFailAt := &fakeTxW38{
			execFn: func(_ context.Context, sqlText string, _ ...any) (pgconn.CommandTag, error) {
				callNo++
				if callNo == failAt {
					return pgconn.CommandTag{}, errors.New("fail")
				}
				if strings.HasPrefix(sqlText, "DELETE") {
					return pgconn.NewCommandTag("DELETE 1"), nil
				}
				return pgconn.NewCommandTag("SELECT 1"), nil
			},
		}
		if _, err := pruneTargetBatched(ctx, fakeBeginnerW38(func(context.Context) (pgx.Tx, error) { return txFailAt, nil }), hilTarget, now, 10, nil); err == nil {
			t.Errorf("pruneTargetBatched hil failAt=%d succeeded unexpectedly", failAt)
		}
	}

	txAudit := &fakeTxW38{}
	counts := []PruneCount{{Table: "log_chunks", Deleted: 12}, {Table: "hil_observations", Deleted: 3}}
	if err := recordPruneAudit(ctx, txAudit, counts, policy, now); err != nil {
		t.Fatalf("recordPruneAudit: %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				tx := &fakeTxW38{
					queryRowFn: func(context.Context, string, ...any) pgx.Row {
						return fakeRowW38{scanFn: func(dest ...any) error {
							*(dest[0].(*int64)) = 1
							return nil
						}}
					},
					execFn: func(context.Context, string, ...any) (pgconn.CommandTag, error) {
						return pgconn.NewCommandTag("DELETE 1"), nil
					},
				}
				tgt := pruneTargets[(idx+i)%len(pruneTargets)]
				if _, err := pruneTargetBatched(ctx, fakeBeginnerW38(func(context.Context) (pgx.Tx, error) { return tx, nil }), tgt, tgt.cutoff(policy, now), 10, nil); err != nil {
					t.Errorf("race pruneTargetBatched(%s): %v", tgt.table, err)
					return
				}
				if err := recordPruneAudit(ctx, tx, counts, policy, now); err != nil {
					t.Errorf("race recordPruneAudit: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestStoreTelemetryResourcesReportsAndPolicyRaceW38(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	attemptID, _ := NewID()
	commit := strings.Repeat("a", 40)

	linuxFacts := protocol.HostFacts{
		Cores:        8,
		RAMBytes:     16 << 30,
		RAMFreeBytes: 8 << 30,
		Load1:        1.25,
		LoadKind:     "linux_load1",
		OS:           "linux",
		Arch:         "amd64",
		CapturedAt:   now,
	}
	winFacts := protocol.HostFacts{
		Cores:        4,
		RAMBytes:     8 << 30,
		RAMFreeBytes: 4 << 30,
		Load1:        42.5,
		LoadKind:     "cpu_busy_equivalent",
		OS:           "windows",
		Arch:         "amd64",
		CapturedAt:   now,
	}
	txRes := &fakeTxW38{}
	if err := recordResourceSample(ctx, nil, attemptID, linuxFacts); !errors.Is(err, ErrInvalid) {
		t.Errorf("recordResourceSample nil tx = %v", err)
	}
	if err := recordResourceSample(ctx, txRes, "bad", linuxFacts); !errors.Is(err, ErrInvalid) {
		t.Errorf("recordResourceSample bad id = %v", err)
	}
	badFacts := linuxFacts
	badFacts.LoadKind = "cpu_busy_equivalent"
	if err := recordResourceSample(ctx, txRes, attemptID, badFacts); !errors.Is(err, ErrInvalid) {
		t.Errorf("recordResourceSample bad facts = %v", err)
	}
	if err := recordResourceSample(ctx, txRes, attemptID, linuxFacts); err != nil {
		t.Fatalf("recordResourceSample linux = %v", err)
	}
	if err := recordResourceSample(ctx, txRes, attemptID, winFacts); err != nil {
		t.Fatalf("recordResourceSample windows = %v", err)
	}
	txResErr := &fakeTxW38{execFn: func(context.Context, string, ...any) (pgconn.CommandTag, error) {
		return pgconn.CommandTag{}, errors.New("insert failed")
	}}
	if err := recordResourceSample(ctx, txResErr, attemptID, linuxFacts); !errors.Is(err, ErrUnavailable) {
		t.Errorf("recordResourceSample exec err = %v", err)
	}

	req := telemetry.IngestRequest{
		SchemaVersion: telemetry.SchemaVersion,
		Repository:    "bsikar/ra8-ci",
		Branch:        "main",
		CommitSHA:     commit,
		PRNumber:      123,
		WorkflowRunID: 9001,
		Samples: []telemetry.Sample{
			{
				Source:         "firmware",
				Target:         "ek-ra8d2",
				TestDurationMS: 1200,
				Metadata:       map[string]any{"board": "ek-ra8d2"},
			},
			{
				Source:         "emulator",
				Target:         "ra8m1",
				TestDurationMS: 500,
			},
		},
		PRCosts: []telemetry.PRCostSample{
			{Provider: "azure", Tier: 1, VMRuns: 2, DurationSeconds: 180, CostUSD: 0.12},
			{Provider: "gcp", Tier: 2, VMRuns: 1, DurationSeconds: 90, CostUSD: 0.05},
		},
	}
	callIdx := 0
	txTel := &fakeTxW38{execFn: func(context.Context, string, ...any) (pgconn.CommandTag, error) {
		callIdx++
		if callIdx == 2 {
			return pgconn.NewCommandTag("INSERT 0 0"), nil
		}
		return pgconn.NewCommandTag("INSERT 0 1"), nil
	}}
	if n, err := insertCommitTelemetrySamples(ctx, txTel, "ci-bot", req, now); err != nil || n != 1 {
		t.Fatalf("insertCommitTelemetrySamples = (%d, %v)", n, err)
	}
	if n, err := insertPRCostSamples(ctx, txTel, "ci-bot", req); err != nil || n != 2 {
		t.Fatalf("insertPRCostSamples = (%d, %v)", n, err)
	}
	badMetaReq := req
	badMetaReq.Samples = []telemetry.Sample{{Source: "firmware", Target: "ek-ra8d2", Metadata: map[string]any{"bad": make(chan int)}}}
	if _, err := insertCommitTelemetrySamples(ctx, txTel, "ci-bot", badMetaReq, now); !errors.Is(err, ErrInvalid) {
		t.Errorf("insertCommitTelemetrySamples bad meta = %v", err)
	}
	if _, err := insertCommitTelemetrySamples(ctx, txResErr, "ci-bot", req, now); !errors.Is(err, ErrUnavailable) {
		t.Errorf("insertCommitTelemetrySamples exec err = %v", err)
	}
	noPRReq := req
	noPRReq.PRNumber = 0
	if _, err := insertPRCostSamples(ctx, txTel, "ci-bot", noPRReq); !errors.Is(err, ErrInvalid) {
		t.Errorf("insertPRCostSamples PRNumber=0 = %v", err)
	}
	if _, err := insertPRCostSamples(ctx, txResErr, "ci-bot", req); !errors.Is(err, ErrUnavailable) {
		t.Errorf("insertPRCostSamples exec err = %v", err)
	}

	nilStore := &Store{}
	withPool := &Store{pool: new(pgxpool.Pool)}
	if _, err := nilStore.IngestTelemetry(ctx, "actor", req); !errors.Is(err, ErrInvalid) {
		t.Errorf("IngestTelemetry nil pool = %v", err)
	}
	if _, err := withPool.IngestTelemetry(ctx, "   ", req); !errors.Is(err, ErrInvalid) {
		t.Errorf("IngestTelemetry blank actor = %v", err)
	}
	if _, err := withPool.IngestTelemetry(ctx, "actor", telemetry.IngestRequest{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("IngestTelemetry invalid req = %v", err)
	}
	if _, err := nilStore.QueryTelemetryTrends(ctx, TelemetryTrendQuery{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("QueryTelemetryTrends nil pool = %v", err)
	}
	if _, err := nilStore.QueryLatestTargetPoints(ctx, "bsikar/ra8-ci", "main", 0, ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("QueryLatestTargetPoints nil pool = %v", err)
	}
	if _, err := withPool.QueryLatestTargetPoints(ctx, "bsikar/ra8-ci", "", 0, ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("QueryLatestTargetPoints missing selectors = %v", err)
	}
	if _, err := nilStore.QueryTelemetryCosts(ctx, TelemetryCostQuery{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("QueryTelemetryCosts nil pool = %v", err)
	}
	if _, err := nilStore.SlowTasks(ctx, "bsikar/ra8-ci", now, 10); !errors.Is(err, ErrUnavailable) {
		t.Errorf("SlowTasks nil pool = %v", err)
	}
	for i, call := range []struct {
		repo  string
		since time.Time
		limit int
	}{
		{"", now, 10},
		{strings.Repeat("r", 513), now, 10},
		{"bsikar/ra8-ci", time.Time{}, 10},
		{"bsikar/ra8-ci", now, 0},
		{"bsikar/ra8-ci", now, 501},
	} {
		if _, err := withPool.SlowTasks(ctx, call.repo, call.since, call.limit); !errors.Is(err, ErrInvalid) {
			t.Errorf("SlowTasks bad[%d] = %v, want ErrInvalid", i, err)
		}
	}

	roles := grantRolesForPermission(PermissionRead)
	roles[0] = "tampered"
	if grantRolesForPermission(PermissionRead)[0] == "tampered" {
		t.Fatalf("grantRolesForPermission leaked backing slice")
	}
	kinds := principalKindsForPermission(PermissionSubmit)
	kinds[0] = "tampered"
	if principalKindsForPermission(PermissionSubmit)[0] == "tampered" {
		t.Fatalf("principalKindsForPermission leaked backing slice")
	}
	if len(apiPermissions()) != 3 || !validAPIPermission(permissionTerraformState) || validAPIPermission("bogus") {
		t.Fatalf("apiPermissions unexpected")
	}

	emptyPol, err := NewWorkerSourcePolicy(commit, map[string][]string{})
	if err != nil || emptyPol.Enabled() || emptyPol.allows("bsikar/ra8-ci", commit) {
		t.Fatalf("empty map WorkerSourcePolicy should disable legacy pin")
	}
	if _, err := NewWorkerSourcePolicy("bad-commit", nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("NewWorkerSourcePolicy bad legacy = %v", err)
	}
	if _, err := NewWorkerSourcePolicy("", map[string][]string{"badrepo": {commit}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("NewWorkerSourcePolicy bad repo = %v", err)
	}
	if _, err := NewWorkerSourcePolicy("", map[string][]string{"bsikar/ra8-ci": {commit, commit}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("NewWorkerSourcePolicy dup commit = %v", err)
	}

	hilDef := catalog.Task{
		Name: "hil-smoke",
		HIL: &catalog.HILTask{
			BoardID: "ek-ra8d2", BoardModel: "ek-ra8d2", ManifestPath: "examples/blinky/hil.conf",
			ProgramFamily: "blinky", Mode: "alive", ObservationStep: "observe",
			Artifact: catalog.HILArtifact{FromTask: "build", Path: "build/fw.elf"},
		},
	}
	rawHIL, _ := json.Marshal(persistedArguments{Args: []string{}, Values: map[string]string{}, HIL: hilDef.HIL})
	if _, err := checkedPersistedArguments(rawHIL, hilDef); err != nil {
		t.Fatalf("checkedPersistedArguments valid HIL = %v", err)
	}
	if _, err := checkedPersistedArguments([]byte(`   `), hilDef); err == nil {
		t.Errorf("checkedPersistedArguments blank = nil")
	}
	if _, err := checkedPersistedArguments(append(rawHIL, []byte(`{"extra":1}`)...), hilDef); err == nil {
		t.Errorf("checkedPersistedArguments trailing = nil")
	}
	if _, err := checkedPersistedArguments([]byte(`{"unknown":1}`), hilDef); err == nil {
		t.Errorf("checkedPersistedArguments unknown field = nil")
	}
	if err := checkPersistedBoardContract(hilDef.HIL, catalog.Task{Name: "plain"}); err == nil {
		t.Errorf("checkPersistedBoardContract unexpected HIL = nil")
	}
	if err := checkPersistedBoardContract(nil, hilDef); err == nil {
		t.Errorf("checkPersistedBoardContract missing HIL = nil")
	}
	diffHIL := *hilDef.HIL
	diffHIL.Mode = "changed"
	if err := checkPersistedBoardContract(&diffHIL, hilDef); err == nil {
		t.Errorf("checkPersistedBoardContract drifted HIL = nil")
	}

	if err := checkRecordedStepDuration(StepInput{Key: "build", DurationNS: int64(2 * time.Second), StartedAt: now, EndedAt: now.Add(3 * time.Second)}); err != nil {
		t.Errorf("checkRecordedStepDuration valid = %v", err)
	}
	if err := checkRecordedStepDuration(StepInput{Key: "build", DurationNS: int64(30 * time.Second), StartedAt: now, EndedAt: now.Add(time.Second)}); err == nil {
		t.Errorf("checkRecordedStepDuration overrun = nil")
	}

	pol, err := NewWorkerSourcePolicy("", map[string][]string{"bsikar/ra8-ci": {commit}})
	if err != nil {
		t.Fatalf("NewWorkerSourcePolicy: %v", err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tx := &fakeTxW38{}
			for i := 0; i < 40; i++ {
				if !clientAPIGrantAllowed(kindHuman, "operator", PermissionSubmit) || clientAPIGrantAllowed(kindAgent, "operator", PermissionRead) {
					t.Errorf("race clientAPIGrantAllowed mismatch")
					return
				}
				if !pol.allows("bsikar/ra8-ci", commit) || pol.allows("bsikar/other", commit) {
					t.Errorf("race WorkerSourcePolicy mismatch")
					return
				}
				if !KnownRunState("queued") || !TerminalRunState("terminal") || !runStartable("queued") || !attemptReapable("issued") {
					t.Errorf("race transitions mismatch")
					return
				}
				if err := checkRunTransition("queued", "running"); err != nil {
					t.Errorf("race checkRunTransition: %v", err)
					return
				}
				if err := checkTaskTransition("running", "scheduled"); err != nil {
					t.Errorf("race checkTaskTransition: %v", err)
					return
				}
				if err := checkAttemptTransition("issued", "acknowledged"); err != nil {
					t.Errorf("race checkAttemptTransition: %v", err)
					return
				}
				if err := recordResourceSample(ctx, tx, attemptID, linuxFacts); err != nil {
					t.Errorf("race recordResourceSample: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func FuzzStoreTelemetryRetentionAndArgsW38(f *testing.F) {
	f.Add(int64(24*time.Hour), int64(48*time.Hour), 100, `{"argv":[],"values":{}}`, "human", "operator", "submit", "queued", "running")
	f.Add(int64(0), int64(-1), 0, `{"unknown":true}`, "agent", "observer", "read", "terminal", "queued")
	f.Add(int64(90*24*time.Hour), int64(2*board.MaxHandoffSampleAge), 50000, `{"argv":[],"values":{}}{}`, "github_app", "terraform_state", "terraform_state", "running", "terminal")

	def := catalog.Task{Name: "lint"}

	f.Fuzz(func(t *testing.T, durNS, yieldNS int64, batchSize int, rawArgs, kind, role, perm, fromState, toState string) {
		if len(rawArgs) > 4096 {
			return
		}
		p := RetentionPolicy{
			TerminalEvidence: time.Duration(durNS),
			Processed:        time.Duration(durNS),
			YieldSamples:     time.Duration(yieldNS),
			HILObservations:  time.Duration(durNS),
			TelemetryRaw:     time.Duration(durNS),
			BatchSize:        batchSize,
		}
		if err := p.Validate(); err == nil {
			if p.BatchSize < 1 || p.BatchSize > 50000 || p.YieldSamples < board.MaxHandoffSampleAge {
				t.Fatalf("RetentionPolicy.Validate accepted invalid policy: %+v", p)
			}
		}
		_, _ = checkedPersistedArguments([]byte(rawArgs), def)
		if clientAPIGrantAllowed(kind, role, perm) {
			if !validPrincipalKind(kind) || !validAPIPermission(perm) {
				t.Fatalf("clientAPIGrantAllowed accepted invalid kind/perm: %q %q", kind, perm)
			}
		}
		_ = checkRunTransition(fromState, toState)
		_ = checkTaskTransition(fromState, toState)
		_ = checkAttemptTransition(fromState, toState)
		_ = terminalTaskState(fromState)
		_ = TerminalRunState(fromState)
		_ = KnownRunState(fromState)
	})
}

type fakeBeginnerW38 func(context.Context) (pgx.Tx, error)

func (f fakeBeginnerW38) Begin(ctx context.Context) (pgx.Tx, error) {
	return f(ctx)
}
