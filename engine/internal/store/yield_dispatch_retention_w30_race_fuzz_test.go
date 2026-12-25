// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/hilspec"
)

const reviewableManifestW30 = `{"schema_version":1,"tasks":[{"name":"zig-abi","version":1,"tier":"required","scope":"safe-local-read-only","os":["linux"],"capabilities":[],"args_schema":{"positional":[],"flags":[]},"deadline_seconds":1800,"board_policy":"none","steps":[{"name":"abi","program":"zig","args":["build","abi"]}],"outputs":[],"retry":{"max_attempts":1},"resource_hints":{}}]}`

func reviewedCatalogW30(tb testing.TB) *catalog.Catalog {
	tb.Helper()
	raw := []byte(reviewableManifestW30)
	canonical, err := catalog.CanonicalJSON(raw)
	if err != nil {
		tb.Fatalf("canonicalize reviewable manifest: %v", err)
	}
	digest := sha256.Sum256(canonical)
	cat, err := catalog.Parse(raw, hex.EncodeToString(digest[:]))
	if err != nil {
		tb.Fatalf("parse reviewable manifest: %v", err)
	}
	return cat
}

func TestYieldSampleRowForMatrixW30(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	cohort := board.YieldCohort{
		BoardID:         "ek-ra8d2",
		BoardModel:      "ek-ra8d2",
		FixtureRevision: "rev-a",
		TaskName:        "hil-smoke",
		CatalogDigest:   strings.Repeat("a", 64),
		ImageSHA256:     strings.Repeat("b", 64),
	}
	leaseID := "0196f800-0000-7000-8000-000000000331"
	waiterID := "0196f800-0000-7000-8000-000000000332"

	// 1. Automatic priority yield (zero HandoffTarget & zero HandoffCohort) -> ok=false, err=nil.
	autoBefore := board.Snapshot{
		BoardID: "ek-ra8d2",
		Lease: &board.Lease{
			ID:               leaseID,
			WaiterID:         waiterID,
			YieldRequestedAt: now.Add(-10 * time.Second),
		},
	}
	if _, ok, err := yieldSampleRowFor(autoBefore, []board.Event{{Kind: board.LeaseReleased, LeaseID: leaseID, At: now}}); err != nil || ok {
		t.Fatalf("auto priority yield = ok:%v err:%v, want false, nil", ok, err)
	}

	// 2. Valid measured handoff (LeaseReleased after YieldRequestedAt) -> measured row + SafetyOverrun check.
	before := board.Snapshot{
		BoardID: "ek-ra8d2",
		Lease: &board.Lease{
			ID:               leaseID,
			WaiterID:         waiterID,
			YieldRequestedAt: now.Add(-30 * time.Second),
			HandoffTarget:    15 * time.Second,
			HandoffCohort:    cohort,
		},
	}
	row, ok, err := yieldSampleRowFor(before, []board.Event{{
		Kind:    board.LeaseReleased,
		LeaseID: leaseID,
		At:      now,
	}})
	if err != nil || !ok {
		t.Fatalf("measured handoff = ok:%v err:%v, want true, nil", ok, err)
	}
	if row.NeutralAt.IsZero() || row.ExclusionReason != "" || !row.SafetyOverrun || row.ShownTarget != 15*time.Second {
		t.Fatalf("unexpected measured row: %+v", row)
	}

	// 3. Censored handoff (LeaseExpired, RecoveryNeeded, BoardQuarantined, YieldCleared).
	for _, ev := range []board.Event{
		{Kind: board.LeaseExpired, LeaseID: leaseID, At: now},
		{Kind: board.RecoveryNeeded, LeaseID: leaseID, Actor: "server", At: now},
		{Kind: board.RecoveryNeeded, LeaseID: leaseID, Actor: "agent-1", At: now},
		{Kind: board.BoardQuarantined, LeaseID: leaseID, At: now},
		{Kind: board.YieldCleared, LeaseID: leaseID, At: now},
	} {
		crow, ok, err := yieldSampleRowFor(before, []board.Event{ev})
		if err != nil || !ok {
			t.Fatalf("censored event %v = ok:%v err:%v", ev.Kind, ok, err)
		}
		if !crow.NeutralAt.IsZero() || crow.ExclusionReason == "" {
			t.Fatalf("censored event %v unexpected row: %+v", ev.Kind, crow)
		}
	}

	// 4. Missing terminal event -> ok=false, err=nil.
	if _, ok, err := yieldSampleRowFor(before, nil); err != nil || ok {
		t.Fatalf("no terminal event = ok:%v err:%v, want false, nil", ok, err)
	}

	// 5. Invalid timestamp order (terminal before request) -> error.
	if _, ok, err := yieldSampleRowFor(before, []board.Event{{
		Kind:    board.LeaseReleased,
		LeaseID: leaseID,
		At:      now.Add(-60 * time.Second),
	}}); err == nil || ok {
		t.Fatalf("inverted timestamps = ok:%v err:%v, want error", ok, err)
	}
}

func TestDispatchAssignableArgumentsAndRetryableW30(t *testing.T) {
	cat := reviewedCatalogW30(t)
	plainTask, foundPlain := cat.Task("zig-abi")
	if !foundPlain {
		t.Fatal("expected zig-abi in reviewed catalog")
	}

	// checkedAssignableArguments: empty/nil JSON on parameterless task -> ok; invalid JSON -> error.
	if _, err := checkedAssignableArguments(nil, plainTask); err == nil {
		t.Fatal("checkedAssignableArguments(nil, plain) expected missing stored arguments error")
	}
	if _, err := checkedAssignableArguments([]byte(`{}`), plainTask); err != nil {
		t.Fatalf("checkedAssignableArguments({}, plain): %v", err)
	}
	if _, err := checkedAssignableArguments([]byte(`{invalid`), plainTask); err == nil {
		t.Fatal("checkedAssignableArguments(bad json) expected error")
	}

	// Task declaring an argument with bound args/values must be refused for outbound agent dispatch.
	paramTask := plainTask
	paramTask.Name = "param-task-w30"
	paramTask.ArgsSchema = catalog.ArgsSchema{
		Positional: []string{"board"},
		Flags:      []string{"mode"},
	}
	rawBound := []byte(`{"argv":["ek-ra8d2","--mode=smoke"],"values":{"board":"ek-ra8d2","mode":"smoke"}}`)
	if _, err := checkedAssignableArguments(rawBound, paramTask); err == nil || !strings.Contains(err.Error(), "outbound assignment carries none") {
		t.Fatalf("checkedAssignableArguments(bound) = %v, want outbound assignment refusal", err)
	}

	// retryable + reapedTaskState checks.
	if !retryable(cat, plainTask.Name, cat.Digest(), 0) {
		t.Fatal("retryable(valid, attempt 0 < max 1) = false, want true")
	}
	if retryable(cat, plainTask.Name, strings.Repeat("0", 64), 0) {
		t.Fatal("retryable(wrong digest) = true, want false")
	}
	if retryable(cat, "unknown-task-w30", cat.Digest(), 0) {
		t.Fatal("retryable(unknown task) = true, want false")
	}
	if retryable(cat, plainTask.Name, cat.Digest(), plainTask.Retry.MaxAttempts) {
		t.Fatal("retryable(exhausted attempts) = true, want false")
	}
	if got := reapedTaskState(true); got != "scheduled" {
		t.Fatalf("reapedTaskState(true) = %q, want scheduled", got)
	}
	if got := reapedTaskState(false); got != "lost" {
		t.Fatalf("reapedTaskState(false) = %q, want lost", got)
	}

	// ReapAgentAssignments configuration doors.
	var nilStore *Store
	if _, err := nilStore.ReapAgentAssignments(context.Background(), cat, 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ReapAgentAssignments(nil store) = %v, want ErrInvalid", err)
	}
	if _, err := (&Store{}).ReapAgentAssignments(context.Background(), cat, 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ReapAgentAssignments(nil pool) = %v, want ErrInvalid", err)
	}
	if _, err := (&Store{}).ReapAgentAssignments(context.Background(), nil, 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ReapAgentAssignments(nil catalog) = %v, want ErrInvalid", err)
	}
	if _, err := (&Store{}).ReapAgentAssignments(context.Background(), cat, 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ReapAgentAssignments(limit 0) = %v, want ErrInvalid", err)
	}
	if _, err := (&Store{}).ReapAgentAssignments(context.Background(), cat, 1001); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ReapAgentAssignments(limit 1001) = %v, want ErrInvalid", err)
	}
}

func TestHILWorkloadTimingRunnerVMAndTelemetryRetentionW30(t *testing.T) {
	sha64 := strings.Repeat("a", 64)
	commit40 := "0123456789abcdef0123456789abcdef01234567"
	validWorkload := hilspec.Workload{
		ManifestPath:    "examples/ek_ra8d2/blinky/hil.conf",
		BoardModel:      "ek-ra8d2",
		FixtureRevision: "rev-1",
		ProfileSHA256:   sha64,
		ProgramFamily:   "blinky",
		Mode:            hilspec.ModeAlive,
	}
	for _, mode := range []hilspec.Mode{
		hilspec.ModeAlive, hilspec.ModeUARTScrape, hilspec.ModeRTTScrape,
		hilspec.ModeJLinkMemprobe, hilspec.ModeEthernetTCP, hilspec.ModeC6CameraLivestream,
	} {
		w := validWorkload
		w.Mode = mode
		if !validHILWorkload(w) {
			t.Fatalf("validHILWorkload(%q) = false, want true", mode)
		}
	}
	badWorkloads := []hilspec.Workload{
		func() hilspec.Workload { w := validWorkload; w.ManifestPath = "other/hil.conf"; return w }(),
		func() hilspec.Workload { w := validWorkload; w.ManifestPath = "examples/../hil.conf"; return w }(),
		func() hilspec.Workload { w := validWorkload; w.ManifestPath = "examples/a/notconf"; return w }(),
		func() hilspec.Workload { w := validWorkload; w.BoardModel = " ek-ra8d2 "; return w }(),
		func() hilspec.Workload { w := validWorkload; w.ProfileSHA256 = "short"; return w }(),
		func() hilspec.Workload { w := validWorkload; w.Mode = "bogus"; return w }(),
	}
	for i, w := range badWorkloads {
		if validHILWorkload(w) {
			t.Fatalf("badWorkload[%d] unexpectedly accepted", i)
		}
	}

	def := catalog.HILTask{
		BoardID:             "ek-ra8d2",
		BoardModel:          "ek-ra8d2",
		ManifestPath:        validWorkload.ManifestPath,
		ProgramFamily:       validWorkload.ProgramFamily,
		Mode:                string(hilspec.ModeAlive),
		FlashRestoreSeconds: 20,
	}
	baseEvidence := HILTimingEvidence{
		Workload: validWorkload,
		Decision: hilspec.Decision{
			Source:            "default",
			Samples:           2,
			RejectedRows:      0,
			ValidityWindow:    30 * time.Second,
			FlashRestoreBound: 20 * time.Second,
			SafetyMaximum:     60 * time.Second,
		},
	}
	if !validateHILTimingEvidence(baseEvidence, def, 120) {
		t.Fatal("validateHILTimingEvidence(default, 2 samples) = false, want true")
	}
	obsEvidence := baseEvidence
	obsEvidence.Decision.Source = "observed"
	obsEvidence.Decision.Samples = 5
	if !validateHILTimingEvidence(obsEvidence, def, 120) {
		t.Fatal("validateHILTimingEvidence(observed, 5 samples) = false, want true")
	}
	obsEvidence.Decision.Source = "observed-capped"
	if !validateHILTimingEvidence(obsEvidence, def, 120) {
		t.Fatal("validateHILTimingEvidence(observed-capped, 5 samples) = false, want true")
	}
	badEvidenceCases := []HILTimingEvidence{
		func() HILTimingEvidence {
			e := baseEvidence
			e.Decision.Source = "default"
			e.Decision.Samples = 5
			return e
		}(),
		func() HILTimingEvidence {
			e := baseEvidence
			e.Decision.Source = "observed"
			e.Decision.Samples = 4
			return e
		}(),
		func() HILTimingEvidence { e := baseEvidence; e.Decision.Source = "unknown"; return e }(),
		func() HILTimingEvidence {
			e := baseEvidence
			e.Decision.ValidityWindow = 1500 * time.Millisecond
			return e
		}(),
		func() HILTimingEvidence { e := baseEvidence; e.Decision.ValidityWindow = 200 * time.Second; return e }(),
		func() HILTimingEvidence { e := baseEvidence; e.Decision.SafetyMaximum = 10 * time.Second; return e }(),
		func() HILTimingEvidence { e := baseEvidence; e.Decision.FlashRestoreBound = 5 * time.Second; return e }(),
	}
	for i, e := range badEvidenceCases {
		if validateHILTimingEvidence(e, def, 120) {
			t.Fatalf("badEvidence[%d] unexpectedly accepted", i)
		}
	}

	// validRunnerVMInput matrix.
	validVM := RunnerVMInput{
		ScaleSetID:      12,
		JobID:           "job-w30-1",
		RunnerRequestID: 1,
		WorkflowRunID:   5001,
		WorkflowAttempt: 1,
		Repository:      "bsikar/ra8-ci",
		WorkflowRef:     "refs/heads/main",
		CommitSHA:       commit40,
		Provider:        "azure",
		InstanceID:      "vm-inst-001",
		Location:        "eastus",
		Scope:           "rg-ra8ci",
		Storage:         "nvme",
		Name:            "ra8ci-vm-001",
		TemplateID:      "tmpl-001",
		TemplateName:    "ra8ci-tmpl-linux",
		TemplateDigest:  commit40,
	}
	if !validRunnerVMInput(validVM) {
		t.Fatal("validRunnerVMInput(valid) = false, want true")
	}
	badVMs := []RunnerVMInput{
		func() RunnerVMInput { v := validVM; v.ScaleSetID = 0; return v }(),
		func() RunnerVMInput { v := validVM; v.TemplateID = v.InstanceID; return v }(),
		func() RunnerVMInput { v := validVM; v.CommitSHA = "short"; return v }(),
		func() RunnerVMInput { v := validVM; v.Provider = "INVALID PROVIDER"; return v }(),
		func() RunnerVMInput { v := validVM; v.Location = ""; return v }(),
	}
	for i, v := range badVMs {
		if validRunnerVMInput(v) {
			t.Fatalf("badVM[%d] unexpectedly accepted", i)
		}
	}

	// validRunnerVMBootstrapEvidence + validateVMSafety matrix.
	now := time.Now().UTC()
	resUUID := "0196f800-0000-7000-8000-000000000340"
	evUUID := "0196f800-0000-7000-8000-000000000341"
	apprUUID := "0196f800-0000-7000-8000-000000000342"
	validBoot := RunnerVMBootstrapEvidence{
		ReservationID:       resUUID,
		InstanceID:          "vm-inst-001",
		CommitSHA:           commit40,
		GuestOS:             "linux",
		GuestArchitecture:   "amd64",
		ServiceAccount:      "ra8runner",
		RunnerBinarySHA256:  sha64,
		AgentBinarySHA256:   sha64,
		ReadinessSHA256:     sha64,
		JITConfigSHA256:     sha64,
		JITConfigExpiresAt:  now.Add(20 * time.Minute),
		EvidenceID:          evUUID,
		StartedAt:           now.Add(-90 * time.Second),
		CompletedAt:         now.Add(-10 * time.Second),
		PreparedAt:          now.Add(-5 * time.Second),
		PostBootIdleTimeout: 5 * time.Minute,
	}
	if !validRunnerVMBootstrapEvidence(validBoot, now) {
		t.Fatal("validRunnerVMBootstrapEvidence(valid) = false, want true")
	}
	badBoots := []RunnerVMBootstrapEvidence{
		func() RunnerVMBootstrapEvidence { b := validBoot; b.GuestOS = "plan9"; return b }(),
		func() RunnerVMBootstrapEvidence { b := validBoot; b.GuestArchitecture = "mips"; return b }(),
		func() RunnerVMBootstrapEvidence { b := validBoot; b.StartedAt = now; return b }(),
		func() RunnerVMBootstrapEvidence {
			b := validBoot
			b.JITConfigExpiresAt = now.Add(-time.Second)
			return b
		}(),
		func() RunnerVMBootstrapEvidence {
			b := validBoot
			b.JITConfigExpiresAt = now.Add(2 * time.Hour)
			return b
		}(),
		func() RunnerVMBootstrapEvidence { b := validBoot; b.CompletedAt = now.Add(-10 * time.Minute); return b }(),
	}
	for i, b := range badBoots {
		if validRunnerVMBootstrapEvidence(b, now) {
			t.Fatalf("badBoot[%d] unexpectedly accepted", i)
		}
	}

	validSafety := RunnerVMSafetyEvidence{
		EvidenceID:           evUUID,
		ObservedAt:           now.Add(-2 * time.Second),
		Drained:              true,
		NoActiveJob:          true,
		RunnerDeregistered:   true,
		ExpectedConfigDigest: commit40,
		ApprovalID:           apprUUID,
	}
	if err := validateVMSafety(now, "create", RunnerVMSafetyEvidence{}); err != nil {
		t.Fatalf("validateVMSafety(create) = %v, want nil", err)
	}
	if err := validateVMSafety(now, "stop", validSafety); err != nil {
		t.Fatalf("validateVMSafety(stop, valid) = %v, want nil", err)
	}
	if err := validateVMSafety(now, "destroy", validSafety); err != nil {
		t.Fatalf("validateVMSafety(destroy, valid) = %v, want nil", err)
	}
	staleSafety := validSafety
	staleSafety.ObservedAt = now.Add(-30 * time.Second)
	if err := validateVMSafety(now, "stop", staleSafety); !errors.Is(err, ErrDenied) {
		t.Fatalf("validateVMSafety(stop, stale) = %v, want ErrDenied", err)
	}
	undereg := validSafety
	undereg.RunnerDeregistered = false
	if err := validateVMSafety(now, "destroy", undereg); !errors.Is(err, ErrDenied) {
		t.Fatalf("validateVMSafety(destroy, not deregistered) = %v, want ErrDenied", err)
	}

	// telemetryPruneSQL across all pruneTargets.
	if len(pruneTargets) == 0 {
		t.Fatal("expected non-empty pruneTargets")
	}
	sawCommit := false
	sawCost := false
	sawGeneric := false
	for _, target := range pruneTargets {
		sqlText := telemetryPruneSQL(target)
		switch target.table {
		case "commit_telemetry":
			sawCommit = true
			if !strings.Contains(sqlText, "telemetry_daily_rollups") {
				t.Fatalf("commit_telemetry SQL missing rollup CTE: %s", sqlText)
			}
		case "pr_cost_telemetry":
			sawCost = true
			if !strings.Contains(sqlText, "telemetry_provider_daily_rollups") {
				t.Fatalf("pr_cost_telemetry SQL missing provider rollup CTE: %s", sqlText)
			}
		default:
			sawGeneric = true
			if !strings.HasPrefix(sqlText, "DELETE FROM "+target.table+" WHERE ctid IN") {
				t.Fatalf("generic SQL for %s unexpected: %s", target.table, sqlText)
			}
		}
	}
	if !sawCommit || !sawCost || !sawGeneric {
		t.Fatalf("pruneTargets coverage incomplete: commit=%v cost=%v generic=%v", sawCommit, sawCost, sawGeneric)
	}
}

func TestStoreValidatorsAndRetentionConcurrentRaceW30(t *testing.T) {
	cat := reviewedCatalogW30(t)
	plainTask, _ := cat.Task("zig-abi")
	sha64 := strings.Repeat("c", 64)
	commit40 := "0123456789abcdef0123456789abcdef01234567"
	workload := hilspec.Workload{
		ManifestPath:    "examples/ek_ra8d2/blinky/hil.conf",
		BoardModel:      "ek-ra8d2",
		FixtureRevision: "rev-1",
		ProfileSHA256:   sha64,
		ProgramFamily:   "blinky",
		Mode:            hilspec.ModeUARTScrape,
	}
	now := time.Now().UTC()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 16; i++ {
				if _, err := checkedAssignableArguments([]byte(`{}`), plainTask); err != nil {
					t.Errorf("worker %d iter %d checkedAssignableArguments: %v", worker, i, err)
					return
				}
				if !retryable(cat, plainTask.Name, cat.Digest(), 0) {
					t.Errorf("worker %d iter %d retryable=false", worker, i)
					return
				}
				if !validHILWorkload(workload) {
					t.Errorf("worker %d iter %d validHILWorkload=false", worker, i)
					return
				}
				_ = telemetryPruneSQL(pruneTargets[(worker+i)%len(pruneTargets)])
				_ = validRunnerVMInput(RunnerVMInput{
					ScaleSetID: 1, JobID: "j1", WorkflowRunID: 1, WorkflowAttempt: 1,
					Repository: "bsikar/ra8-ci", WorkflowRef: "refs/heads/main",
					CommitSHA: commit40, Provider: "azure", InstanceID: "inst-1",
					Location: "eastus", Scope: "rg", Storage: "nvme",
					Name: "vm-1", TemplateID: "tmpl-1", TemplateName: "tmpl-name",
					TemplateDigest: commit40,
				})
				_ = validateVMSafety(now, "create", RunnerVMSafetyEvidence{})
			}
		}(g)
	}
	wg.Wait()
}

func FuzzStoreAssignableArgsAndRetryableW30(f *testing.F) {
	f.Add([]byte(`{}`), "examples/ek_ra8d2/demo/hil.conf", "alive", "azure", 0)
	f.Add([]byte(`{"argv":["--flag"]}`), "../escape/hil.conf", "uart_scrape", "proxmox", 3)
	f.Add([]byte(`not-json`), "examples/a/b", "unknown", "", -1)

	cat := reviewedCatalogW30(f)
	plainTask, _ := cat.Task("zig-abi")
	sha64 := strings.Repeat("d", 64)
	commit40 := "0123456789abcdef0123456789abcdef01234567"

	f.Fuzz(func(t *testing.T, raw []byte, manifest, mode, provider string, attempt int) {
		_, _ = checkedAssignableArguments(raw, plainTask)
		_ = retryable(cat, plainTask.Name, cat.Digest(), attempt)
		_ = validHILWorkload(hilspec.Workload{
			ManifestPath:    manifest,
			BoardModel:      "ek-ra8d2",
			FixtureRevision: "rev-1",
			ProfileSHA256:   sha64,
			ProgramFamily:   "demo",
			Mode:            hilspec.Mode(mode),
		})
		_ = validRunnerVMInput(RunnerVMInput{
			ScaleSetID: 1, JobID: "j", WorkflowRunID: 1, WorkflowAttempt: 1,
			Repository: "bsikar/ra8-ci", WorkflowRef: "refs/heads/main",
			CommitSHA: commit40, Provider: provider, InstanceID: "inst-1",
			Location: "eastus", Scope: "rg", Storage: "nvme",
			Name: "vm-1", TemplateID: "tmpl-1", TemplateName: "tmpl-1",
			TemplateDigest: commit40,
		})
	})
}
