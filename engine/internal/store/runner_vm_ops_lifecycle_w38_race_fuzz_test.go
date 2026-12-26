// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func validRunnerVMInputW38() RunnerVMInput {
	commit := strings.Repeat("a", 40)
	return RunnerVMInput{
		ScaleSetID:      42,
		JobID:           "job-100",
		RunnerRequestID: 1,
		WorkflowRunID:   99,
		WorkflowAttempt: 1,
		Repository:      "bsikar/ra8-ci",
		WorkflowRef:     "refs/heads/main",
		CommitSHA:       commit,
		Provider:        "azure",
		InstanceID:      "vm-instance-01",
		Location:        "ukwest",
		Scope:           "linux-vm",
		Storage:         "nvme",
		Name:            "ra8-runner-01",
		TemplateID:      "tmpl-linux-01",
		TemplateName:    "ra8-template-01",
		TemplateDigest:  commit,
	}
}

func TestStoreRunnerVMOperationsValidationAndTxRaceW38(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	evID, _ := NewID()
	opID, _ := NewID()
	resID, _ := NewID()
	approvalID, _ := NewID()
	planSHA := strings.Repeat("a", 64)
	stateIDSHA := strings.Repeat("b", 64)
	reconSHA := strings.Repeat("c", 64)
	applyAt := now.Add(-5 * time.Second)

	baseDirectOp := RunnerVMOperation{
		ID:             opID,
		RunnerVMID:     resID,
		Kind:           "clone",
		FromState:      "reserved",
		PendingState:   "cloning",
		Generation:     2,
		Status:         "unresolved",
		ProviderKind:   ProviderKindDirect,
		ProviderTaskID: "task-123456",
	}
	baseProof := RunnerVMResolution{
		Outcome:           "succeeded",
		EvidenceID:        evID,
		Source:            "provider_task_id",
		ObservedAt:        now.Add(-2 * time.Second),
		PostStateVerified: true,
	}

	if err := validateVMResolution(now, baseDirectOp, baseProof); err != nil {
		t.Fatalf("validateVMResolution provider_task_id ok: %v", err)
	}
	for i, bad := range []RunnerVMResolution{
		func() RunnerVMResolution { p := baseProof; p.Outcome = "pending"; return p }(),
		func() RunnerVMResolution { p := baseProof; p.EvidenceID = "bad"; return p }(),
		func() RunnerVMResolution { p := baseProof; p.PostStateVerified = false; return p }(),
		func() RunnerVMResolution { p := baseProof; p.ObservedAt = time.Time{}; return p }(),
		func() RunnerVMResolution { p := baseProof; p.ObservedAt = now.Add(2 * time.Second); return p }(),
		func() RunnerVMResolution { p := baseProof; p.ObservedAt = now.Add(-31 * time.Second); return p }(),
		func() RunnerVMResolution { p := baseProof; p.Source = "unknown"; return p }(),
	} {
		if err := validateVMResolution(now, baseDirectOp, bad); !errors.Is(err, ErrDenied) {
			t.Errorf("validateVMResolution common bad[%d] = %v, want ErrDenied", i, err)
		}
	}

	noTaskOp := baseDirectOp
	noTaskOp.ProviderTaskID = ""
	if err := validateVMResolution(now, noTaskOp, baseProof); !errors.Is(err, ErrDenied) {
		t.Errorf("provider_task_id empty = %v", err)
	}
	tfKindOp := baseDirectOp
	tfKindOp.ProviderKind = ProviderKindTerraform
	if err := validateVMResolution(now, tfKindOp, baseProof); !errors.Is(err, ErrDenied) {
		t.Errorf("provider_task_id terraform kind = %v", err)
	}

	cloneMarkerProof := baseProof
	cloneMarkerProof.Source = "clone_marker"
	if err := validateVMResolution(now, baseDirectOp, cloneMarkerProof); err != nil {
		t.Errorf("clone_marker valid = %v", err)
	}
	startDirectOp := baseDirectOp
	startDirectOp.Kind = "start"
	if err := validateVMResolution(now, startDirectOp, cloneMarkerProof); !errors.Is(err, ErrDenied) {
		t.Errorf("clone_marker non-clone = %v", err)
	}

	opProof := baseProof
	opProof.Source = "operator"
	opProof.OperatorApprovalID = approvalID
	if err := validateVMResolution(now, baseDirectOp, opProof); err != nil {
		t.Errorf("operator valid = %v", err)
	}
	opProofBadID := opProof
	opProofBadID.OperatorApprovalID = "not-uuid"
	if err := validateVMResolution(now, baseDirectOp, opProofBadID); !errors.Is(err, ErrDenied) {
		t.Errorf("operator bad approval = %v", err)
	}
	opProofWithSHA := opProof
	opProofWithSHA.ReconciliationSHA256 = reconSHA
	if err := validateVMResolution(now, baseDirectOp, opProofWithSHA); !errors.Is(err, ErrDenied) {
		t.Errorf("operator with reconSHA = %v", err)
	}

	type tfCase struct {
		kind     string
		outcome  string
		hasVM    bool
		vmAbsent bool
		status   string
		wantOK   bool
	}
	tfCases := []tfCase{
		{"clone", "succeeded", true, false, "stopped", true},
		{"clone", "failed", false, true, "", true},
		{"clone", "succeeded", false, true, "", false},
		{"start", "succeeded", true, false, "running", true},
		{"start", "failed", true, false, "stopped", true},
		{"start", "succeeded", true, false, "stopped", false},
		{"stop", "succeeded", true, false, "stopped", true},
		{"stop", "failed", true, false, "running", true},
		{"stop", "failed", false, true, "", false},
		{"destroy", "succeeded", false, true, "", true},
		{"destroy", "failed", true, false, "stopped", true},
		{"destroy", "succeeded", true, false, "stopped", false},
		{"bogus", "succeeded", true, false, "stopped", false},
	}
	for _, tc := range tfCases {
		got := validTerraformObservedState(tc.kind, tc.outcome, tc.hasVM, tc.vmAbsent, tc.status)
		if got != tc.wantOK {
			t.Errorf("validTerraformObservedState(%+v) = %v, want %v", tc, got, tc.wantOK)
		}
		tfOp := RunnerVMOperation{
			ID:                      opID,
			RunnerVMID:              resID,
			Kind:                    tc.kind,
			ProviderKind:            ProviderKindTerraform,
			PlanSHA256:              planSHA,
			StateIdentitySHA256:     stateIDSHA,
			TerraformApplyStartedAt: &applyAt,
		}
		tfProof := RunnerVMResolution{
			Outcome:              tc.outcome,
			EvidenceID:           evID,
			Source:               "terraform_state",
			ObservedAt:           now.Add(-time.Second),
			PostStateVerified:    true,
			PlanSHA256:           planSHA,
			StateIdentitySHA256:  stateIDSHA,
			ReconciliationSHA256: reconSHA,
			TerraformStateHasVM:  tc.hasVM,
			TerraformVMAbsent:    tc.vmAbsent,
			TerraformVMStatus:    tc.status,
		}
		err := validateVMResolution(now, tfOp, tfProof)
		if tc.wantOK && err != nil {
			t.Errorf("validateVMResolution terraform_state(%+v) = %v", tc, err)
		}
		if !tc.wantOK && !errors.Is(err, ErrDenied) {
			t.Errorf("validateVMResolution terraform_state(%+v) = %v, want ErrDenied", tc, err)
		}
	}
	tfOpNoApply := RunnerVMOperation{
		Kind:                "clone",
		ProviderKind:        ProviderKindTerraform,
		PlanSHA256:          planSHA,
		StateIdentitySHA256: stateIDSHA,
	}
	tfGoodProof := RunnerVMResolution{
		Outcome:              "succeeded",
		EvidenceID:           evID,
		Source:               "terraform_state",
		ObservedAt:           now,
		PostStateVerified:    true,
		PlanSHA256:           planSHA,
		StateIdentitySHA256:  stateIDSHA,
		ReconciliationSHA256: reconSHA,
		TerraformStateHasVM:  true,
		TerraformVMStatus:    "stopped",
	}
	if err := validateVMResolution(now, tfOpNoApply, tfGoodProof); !errors.Is(err, ErrDenied) {
		t.Errorf("terraform_state without applyStartedAt = %v", err)
	}

	preflightDirectOp := RunnerVMOperation{Kind: "clone", ProviderKind: ProviderKindDirect}
	preflightDirectProof := RunnerVMResolution{
		Outcome:           "failed",
		EvidenceID:        evID,
		Source:            "terraform_preflight",
		ObservedAt:        now,
		PostStateVerified: true,
	}
	if err := validateVMResolution(now, preflightDirectOp, preflightDirectProof); err != nil {
		t.Errorf("terraform_preflight direct ok = %v", err)
	}
	preflightDirectBad := preflightDirectProof
	preflightDirectBad.PlanSHA256 = planSHA
	if err := validateVMResolution(now, preflightDirectOp, preflightDirectBad); !errors.Is(err, ErrDenied) {
		t.Errorf("terraform_preflight direct stray plan = %v", err)
	}
	preflightDirectSucc := preflightDirectProof
	preflightDirectSucc.Outcome = "succeeded"
	if err := validateVMResolution(now, preflightDirectOp, preflightDirectSucc); !errors.Is(err, ErrDenied) {
		t.Errorf("terraform_preflight succeeded = %v", err)
	}

	preflightTFOp := RunnerVMOperation{
		Kind:                "clone",
		ProviderKind:        ProviderKindTerraform,
		PlanSHA256:          planSHA,
		StateIdentitySHA256: stateIDSHA,
	}
	preflightTFProof := preflightDirectProof
	preflightTFProof.PlanSHA256 = planSHA
	preflightTFProof.StateIdentitySHA256 = stateIDSHA
	if err := validateVMResolution(now, preflightTFOp, preflightTFProof); err != nil {
		t.Errorf("terraform_preflight terraform ok = %v", err)
	}
	preflightTFMismatch := preflightTFProof
	preflightTFMismatch.StateIdentitySHA256 = reconSHA
	if err := validateVMResolution(now, preflightTFOp, preflightTFMismatch); !errors.Is(err, ErrDenied) {
		t.Errorf("terraform_preflight terraform mismatch = %v", err)
	}

	txNoRows := &fakeTxW38{queryRowFn: func(context.Context, string, ...any) pgx.Row {
		return fakeRowW38{scanFn: func(...any) error { return pgx.ErrNoRows }}
	}}
	if _, err := getRunnerVMOperation(ctx, txNoRows, opID); !errors.Is(err, ErrNotFound) {
		t.Errorf("getRunnerVMOperation no rows = %v", err)
	}
	txErr := &fakeTxW38{queryRowFn: func(context.Context, string, ...any) pgx.Row {
		return fakeRowW38{scanFn: func(...any) error { return errors.New("conn reset") }}
	}}
	if _, err := getRunnerVMOperation(ctx, txErr, opID); !errors.Is(err, ErrUnavailable) {
		t.Errorf("getRunnerVMOperation err = %v", err)
	}
	txPopulated := &fakeTxW38{queryRowFn: func(context.Context, string, ...any) pgx.Row {
		return fakeRowW38{scanFn: func(dest ...any) error {
			*(dest[0].(*string)) = opID
			*(dest[1].(*string)) = resID
			*(dest[2].(*string)) = "clone"
			*(dest[3].(*string)) = "reserved"
			*(dest[4].(*string)) = "cloning"
			*(dest[5].(*int64)) = 2
			*(dest[6].(*string)) = "unresolved"
			*(dest[7].(*sql.NullString)) = sql.NullString{String: "ptask-1", Valid: true}
			*(dest[8].(*sql.NullString)) = sql.NullString{String: ProviderKindTerraform, Valid: true}
			*(dest[9].(*sql.NullString)) = sql.NullString{String: "1.9.8", Valid: true}
			*(dest[10].(*sql.NullString)) = sql.NullString{String: planSHA, Valid: true}
			*(dest[11].(*sql.NullString)) = sql.NullString{String: planSHA, Valid: true}
			*(dest[12].(*sql.NullString)) = sql.NullString{String: planSHA, Valid: true}
			*(dest[13].(*sql.NullString)) = sql.NullString{String: planSHA, Valid: true}
			*(dest[14].(*sql.NullString)) = sql.NullString{String: stateIDSHA, Valid: true}
			*(dest[15].(*sql.NullString)) = sql.NullString{String: reconSHA, Valid: true}
			*(dest[16].(*sql.NullTime)) = sql.NullTime{Time: applyAt, Valid: true}
			return nil
		}}
	}}
	gotOp, err := getRunnerVMOperation(ctx, txPopulated, opID)
	if err != nil || gotOp.ID != opID || gotOp.TerraformApplyStartedAt == nil || !gotOp.TerraformApplyStartedAt.Equal(applyAt) || gotOp.ReconciliationSHA256 != reconSHA {
		t.Fatalf("getRunnerVMOperation populated = (%+v, %v)", gotOp, err)
	}

	noStateSum := sha256.Sum256([]byte("ra8ci-no-state"))
	noStateHex := hex.EncodeToString(noStateSum[:])
	makeReconTx := func(sha sql.NullString, locked bool, scanErr error) *fakeTxW38 {
		return &fakeTxW38{queryRowFn: func(context.Context, string, ...any) pgx.Row {
			return fakeRowW38{scanFn: func(dest ...any) error {
				if scanErr != nil {
					return scanErr
				}
				*(dest[0].(*sql.NullString)) = sha
				*(dest[1].(*bool)) = locked
				return nil
			}}
		}}
	}
	if err := lockTerraformReconciliationState(ctx, makeReconTx(sql.NullString{}, false, pgx.ErrNoRows), resID, reconSHA); !errors.Is(err, ErrDenied) {
		t.Errorf("lockTerraformReconciliationState no rows = %v", err)
	}
	if err := lockTerraformReconciliationState(ctx, makeReconTx(sql.NullString{}, false, errors.New("db")), resID, reconSHA); !errors.Is(err, ErrUnavailable) {
		t.Errorf("lockTerraformReconciliationState err = %v", err)
	}
	if err := lockTerraformReconciliationState(ctx, makeReconTx(sql.NullString{String: reconSHA, Valid: true}, true, nil), resID, reconSHA); !errors.Is(err, ErrDenied) {
		t.Errorf("lockTerraformReconciliationState locked = %v", err)
	}
	if err := lockTerraformReconciliationState(ctx, makeReconTx(sql.NullString{String: "not-hex", Valid: true}, false, nil), resID, "not-hex"); !errors.Is(err, ErrDenied) {
		t.Errorf("lockTerraformReconciliationState bad sha = %v", err)
	}
	if err := lockTerraformReconciliationState(ctx, makeReconTx(sql.NullString{String: planSHA, Valid: true}, false, nil), resID, reconSHA); !errors.Is(err, ErrDenied) {
		t.Errorf("lockTerraformReconciliationState sha mismatch = %v", err)
	}
	if err := lockTerraformReconciliationState(ctx, makeReconTx(sql.NullString{String: reconSHA, Valid: true}, false, nil), resID, reconSHA); err != nil {
		t.Errorf("lockTerraformReconciliationState sha match = %v", err)
	}
	if err := lockTerraformReconciliationState(ctx, makeReconTx(sql.NullString{}, false, nil), resID, reconSHA); !errors.Is(err, ErrDenied) {
		t.Errorf("lockTerraformReconciliationState no-state mismatch = %v", err)
	}
	if err := lockTerraformReconciliationState(ctx, makeReconTx(sql.NullString{}, false, nil), resID, noStateHex); err != nil {
		t.Errorf("lockTerraformReconciliationState no-state match = %v", err)
	}

	nilStore := &Store{}
	if _, err := nilStore.BeginRunnerVMOperation(ctx, "actor", resID, 1, "clone", RunnerVMSafetyEvidence{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("BeginRunnerVMOperation = %v", err)
	}
	if _, err := nilStore.GetRunnerVMOperation(ctx, opID); !errors.Is(err, ErrInvalid) {
		t.Errorf("GetRunnerVMOperation = %v", err)
	}
	if err := nilStore.RecordRunnerVMTerraformPlan(ctx, "actor", resID, 1, opID, RunnerVMTerraformPlanEvidence{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("RecordRunnerVMTerraformPlan = %v", err)
	}
	if _, err := nilStore.BeginRunnerVMTerraformApply(ctx, "actor", resID, 1, opID, planSHA); !errors.Is(err, ErrInvalid) {
		t.Errorf("BeginRunnerVMTerraformApply = %v", err)
	}
	if err := nilStore.RecordRunnerVMProviderTaskID(ctx, "actor", resID, 1, opID, "task-123456"); !errors.Is(err, ErrInvalid) {
		t.Errorf("RecordRunnerVMProviderTaskID = %v", err)
	}
	if _, err := nilStore.ResolveRunnerVMOperation(ctx, "actor", resID, 1, opID, baseProof); !errors.Is(err, ErrInvalid) {
		t.Errorf("ResolveRunnerVMOperation = %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				if err := validateVMResolution(now, baseDirectOp, baseProof); err != nil {
					t.Errorf("race validateVMResolution: %v", err)
					return
				}
				if _, err := getRunnerVMOperation(ctx, txPopulated, opID); err != nil {
					t.Errorf("race getRunnerVMOperation: %v", err)
					return
				}
				if err := lockTerraformReconciliationState(ctx, makeReconTx(sql.NullString{}, false, nil), resID, noStateHex); err != nil {
					t.Errorf("race lockTerraformReconciliationState: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestStoreRunnerVMsLifecycleScanAndOrphanUnclaimedRaceW38(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	resID, _ := NewID()
	creationID, _ := NewID()
	opID, _ := NewID()
	evID, _ := NewID()
	approvalID, _ := NewID()
	commit := strings.Repeat("a", 40)
	sha64 := strings.Repeat("d", 64)

	goodIn := validRunnerVMInputW38()
	if !validRunnerVMInput(goodIn) {
		t.Fatalf("validRunnerVMInput(goodIn) = false")
	}
	mutateIn := func(fn func(*RunnerVMInput)) RunnerVMInput {
		cp := validRunnerVMInputW38()
		fn(&cp)
		return cp
	}
	for i, bad := range []RunnerVMInput{
		mutateIn(func(v *RunnerVMInput) { v.ScaleSetID = 0 }),
		mutateIn(func(v *RunnerVMInput) { v.JobID = "" }),
		mutateIn(func(v *RunnerVMInput) { v.JobID = strings.Repeat("j", 129) }),
		mutateIn(func(v *RunnerVMInput) { v.RunnerRequestID = -1 }),
		mutateIn(func(v *RunnerVMInput) { v.WorkflowRunID = 0 }),
		mutateIn(func(v *RunnerVMInput) { v.WorkflowAttempt = 0 }),
		mutateIn(func(v *RunnerVMInput) { v.Repository = "" }),
		mutateIn(func(v *RunnerVMInput) { v.Repository = strings.Repeat("r", 513) }),
		mutateIn(func(v *RunnerVMInput) { v.WorkflowRef = "" }),
		mutateIn(func(v *RunnerVMInput) { v.WorkflowRef = strings.Repeat("w", 1025) }),
		mutateIn(func(v *RunnerVMInput) { v.CommitSHA = "short" }),
		mutateIn(func(v *RunnerVMInput) { v.Provider = "INVALID!" }),
		mutateIn(func(v *RunnerVMInput) { v.InstanceID = "" }),
		mutateIn(func(v *RunnerVMInput) { v.TemplateID = "" }),
		mutateIn(func(v *RunnerVMInput) { v.TemplateID = v.InstanceID }),
		mutateIn(func(v *RunnerVMInput) { v.Location = "" }),
		mutateIn(func(v *RunnerVMInput) { v.Scope = "" }),
		mutateIn(func(v *RunnerVMInput) { v.Storage = "" }),
		mutateIn(func(v *RunnerVMInput) { v.Name = "" }),
		mutateIn(func(v *RunnerVMInput) { v.TemplateName = "" }),
		mutateIn(func(v *RunnerVMInput) { v.TemplateDigest = "bad" }),
	} {
		if validRunnerVMInput(bad) {
			t.Errorf("validRunnerVMInput bad[%d] = true, want false", i)
		}
	}

	if nullablePositive(-1) != nil || nullablePositive(0) != nil || nullablePositive(7) != int64(7) {
		t.Errorf("nullablePositive unexpected result")
	}

	makeVMScanFn := func(withOptional bool) func(dest ...any) error {
		return func(dest ...any) error {
			*(dest[0].(*string)) = resID
			*(dest[1].(*int64)) = 42
			*(dest[2].(*string)) = "job-1"
			*(dest[3].(*int64)) = 1
			*(dest[4].(*int64)) = 99
			*(dest[5].(*int)) = 1
			*(dest[6].(*string)) = "bsikar/ra8-ci"
			*(dest[7].(*string)) = "refs/heads/main"
			*(dest[8].(*string)) = "push"
			*(dest[9].(*string)) = commit
			*(dest[10].(*string)) = "azure"
			*(dest[11].(*string)) = "inst-1"
			*(dest[12].(*string)) = "ukwest"
			*(dest[13].(*string)) = "linux-vm"
			*(dest[14].(*string)) = "nvme"
			*(dest[15].(*string)) = "ra8-runner-01"
			*(dest[16].(*string)) = "tmpl-1"
			*(dest[17].(*string)) = "ra8-template-01"
			if withOptional {
				*(dest[18].(*sql.NullString)) = sql.NullString{String: commit, Valid: true}
			} else {
				*(dest[18].(*sql.NullString)) = sql.NullString{}
			}
			*(dest[19].(*string)) = creationID
			*(dest[20].(*string)) = "running"
			*(dest[21].(*int64)) = 3
			*(dest[22].(*bool)) = false
			*(dest[23].(*bool)) = false
			if withOptional {
				*(dest[24].(*sql.NullString)) = sql.NullString{String: opID, Valid: true}
				*(dest[25].(*sql.NullInt64)) = sql.NullInt64{Int64: 777, Valid: true}
				*(dest[26].(*sql.NullString)) = sql.NullString{String: "ra8-runner-01", Valid: true}
			} else {
				*(dest[24].(*sql.NullString)) = sql.NullString{}
				*(dest[25].(*sql.NullInt64)) = sql.NullInt64{}
				*(dest[26].(*sql.NullString)) = sql.NullString{}
			}
			*(dest[27].(*time.Time)) = now.Add(10 * time.Minute)
			*(dest[28].(*sql.NullTime)) = sql.NullTime{Time: now, Valid: withOptional}
			*(dest[29].(*float64)) = 0.25
			*(dest[30].(*float64)) = 0.05
			*(dest[31].(*time.Time)) = now.Add(-5 * time.Minute)
			*(dest[32].(*time.Time)) = now
			*(dest[33].(*sql.NullTime)) = sql.NullTime{Time: now.Add(time.Minute), Valid: withOptional}
			return nil
		}
	}
	vmOpt, err := scanRunnerVM(fakeRowW38{scanFn: makeVMScanFn(true)})
	if err != nil || vmOpt.ID != resID || vmOpt.ClaimedAt == nil || vmOpt.EndedAt == nil || vmOpt.ExternalRunnerID != 777 {
		t.Fatalf("scanRunnerVM with optional = (%+v, %v)", vmOpt, err)
	}
	vmBare, err := scanRunnerVM(fakeRowW38{scanFn: makeVMScanFn(false)})
	if err != nil || vmBare.ClaimedAt != nil || vmBare.EndedAt != nil || vmBare.ExternalRunnerID != 0 {
		t.Fatalf("scanRunnerVM bare = (%+v, %v)", vmBare, err)
	}

	if list, err := scanRunnerVMs(&fakeRowsW38{}, "test"); err != nil || len(list) != 0 {
		t.Fatalf("scanRunnerVMs empty = (%d, %v)", len(list), err)
	}
	twoRows := &fakeRowsW38{rows: []func(dest ...any) error{makeVMScanFn(false), makeVMScanFn(true)}}
	if list, err := scanRunnerVMs(twoRows, "test"); err != nil || len(list) != 2 {
		t.Fatalf("scanRunnerVMs two = (%d, %v)", len(list), err)
	}
	badScanRows := &fakeRowsW38{rows: []func(dest ...any) error{func(...any) error { return errors.New("scan fail") }}}
	if _, err := scanRunnerVMs(badScanRows, "test"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("scanRunnerVMs scan err = %v", err)
	}
	iterErrRows := &fakeRowsW38{err: errors.New("stream closed")}
	if _, err := scanRunnerVMs(iterErrRows, "test"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("scanRunnerVMs rows err = %v", err)
	}

	goodBoot := RunnerVMBootstrapEvidence{
		ReservationID:       resID,
		InstanceID:          "vm-instance-01",
		CommitSHA:           commit,
		GuestOS:             "linux",
		GuestArchitecture:   "amd64",
		ServiceAccount:      "runner",
		RunnerBinarySHA256:  sha64,
		AgentBinarySHA256:   sha64,
		ReadinessSHA256:     sha64,
		JITConfigSHA256:     sha64,
		JITConfigExpiresAt:  now.Add(10 * time.Minute),
		EvidenceID:          evID,
		StartedAt:           now.Add(-30 * time.Second),
		CompletedAt:         now.Add(-5 * time.Second),
		PreparedAt:          now.Add(-5 * time.Second),
		PostBootIdleTimeout: DefaultPostBootIdleTimeout,
	}
	if !validRunnerVMBootstrapEvidence(goodBoot, now) {
		t.Fatalf("validRunnerVMBootstrapEvidence good = false")
	}
	winBoot := goodBoot
	winBoot.GuestOS = "windows"
	winBoot.GuestArchitecture = "arm64"
	winBoot.PostBootIdleTimeout = 0
	if !validRunnerVMBootstrapEvidence(winBoot, now) {
		t.Fatalf("validRunnerVMBootstrapEvidence win/arm64 = false")
	}
	badBoot := goodBoot
	badBoot.GuestOS = "plan9"
	if validRunnerVMBootstrapEvidence(badBoot, now) {
		t.Fatalf("validRunnerVMBootstrapEvidence plan9 = true")
	}

	if err := validateVMSafety(now, "clone", RunnerVMSafetyEvidence{}); err != nil {
		t.Errorf("validateVMSafety clone = %v", err)
	}
	goodDestroyProof := RunnerVMSafetyEvidence{
		EvidenceID:           evID,
		ObservedAt:           now.Add(-2 * time.Second),
		Drained:              true,
		NoActiveJob:          true,
		RunnerDeregistered:   true,
		ApprovalID:           approvalID,
		ExpectedConfigDigest: commit,
	}
	if err := validateVMSafety(now, "stop", goodDestroyProof); err != nil {
		t.Errorf("validateVMSafety stop = %v", err)
	}
	if err := validateVMSafety(now, "destroy", goodDestroyProof); err != nil {
		t.Errorf("validateVMSafety destroy = %v", err)
	}
	badDestroyProof := goodDestroyProof
	badDestroyProof.ExpectedConfigDigest = "bad"
	if err := validateVMSafety(now, "destroy", badDestroyProof); !errors.Is(err, ErrDenied) {
		t.Errorf("validateVMSafety bad destroy = %v", err)
	}
	for kind, wantFrom := range map[string]string{"clone": "reserved", "start": "stopped", "stop": "draining", "destroy": "stopped"} {
		if from, pending, ok := runnerVMOperationStates(kind, wantFrom); !ok || from != wantFrom || pending == "" {
			t.Errorf("runnerVMOperationStates(%q, %q) = (%q, %q, %v)", kind, wantFrom, from, pending, ok)
		}
	}
	if _, _, ok := runnerVMOperationStates("bogus", "reserved"); ok {
		t.Errorf("runnerVMOperationStates bogus ok")
	}

	nilStore := &Store{}
	withPool := &Store{pool: new(pgxpool.Pool)}
	if err := nilStore.RecordRunnerVMBootstrapEvidence(ctx, "actor", goodBoot); !errors.Is(err, ErrInvalid) {
		t.Errorf("RecordRunnerVMBootstrapEvidence = %v", err)
	}
	if _, _, err := nilStore.ReserveRunnerVM(ctx, "actor", goodIn, DefaultUnclaimedLease); !errors.Is(err, ErrInvalid) {
		t.Errorf("ReserveRunnerVM nil pool = %v", err)
	}
	if _, _, err := withPool.ReserveRunnerVM(ctx, "actor", goodIn, 5*time.Second); !errors.Is(err, ErrInvalid) {
		t.Errorf("ReserveRunnerVM short lease = %v", err)
	}
	if _, err := nilStore.GetRunnerVM(ctx, resID); !errors.Is(err, ErrInvalid) {
		t.Errorf("GetRunnerVM = %v", err)
	}
	if _, err := nilStore.ListActiveRunnerInstances(ctx, "azure", "ukwest"); !errors.Is(err, ErrInvalid) {
		t.Errorf("ListActiveRunnerInstances = %v", err)
	}
	if _, err := nilStore.CountActiveRunnerVMs(ctx, "azure", "ukwest"); !errors.Is(err, ErrInvalid) {
		t.Errorf("CountActiveRunnerVMs = %v", err)
	}
	if _, err := nilStore.CountActiveRunnerVMsForScaleSet(ctx, 1); !errors.Is(err, ErrInvalid) {
		t.Errorf("CountActiveRunnerVMsForScaleSet = %v", err)
	}
	if _, err := nilStore.CountActiveRunnerVMsForRepoScaleSet(ctx, "", 1); !errors.Is(err, ErrInvalid) {
		t.Errorf("CountActiveRunnerVMsForRepoScaleSet empty repo = %v", err)
	}
	if _, err := nilStore.CountActiveRunnerVMsForRepoScaleSet(ctx, "bsikar/ra8-ci", 1); !errors.Is(err, ErrInvalid) {
		t.Errorf("CountActiveRunnerVMsForRepoScaleSet nil pool = %v", err)
	}
	if _, err := nilStore.CountActiveRunnerVMsForRepoScaleSetProvider(ctx, "bsikar/ra8-ci", 1, "azure"); !errors.Is(err, ErrInvalid) {
		t.Errorf("CountActiveRunnerVMsForRepoScaleSetProvider = %v", err)
	}
	if _, err := nilStore.ListActiveUnclaimedWorkflowRefs(ctx, "bsikar/ra8-ci", 1); !errors.Is(err, ErrInvalid) {
		t.Errorf("ListActiveUnclaimedWorkflowRefs = %v", err)
	}
	if _, err := nilStore.ListActiveUnclaimedRunnerVMs(ctx, "bsikar/ra8-ci", 1); !errors.Is(err, ErrInvalid) {
		t.Errorf("ListActiveUnclaimedRunnerVMs = %v", err)
	}
	if _, err := nilStore.GetRunnerVMByJob(ctx, 1, "job-1"); !errors.Is(err, ErrInvalid) {
		t.Errorf("GetRunnerVMByJob = %v", err)
	}
	if _, err := nilStore.GetRunnerVMByRepoJob(ctx, "", 1, "job-1"); !errors.Is(err, ErrInvalid) {
		t.Errorf("GetRunnerVMByRepoJob empty repo = %v", err)
	}
	if _, err := nilStore.GetRunnerVMByRepoJob(ctx, "bsikar/ra8-ci", 1, "job-1"); !errors.Is(err, ErrInvalid) {
		t.Errorf("GetRunnerVMByRepoJob nil pool = %v", err)
	}
	if _, err := nilStore.GetActiveRunnerVMByRepoJob(ctx, "bsikar/ra8-ci", 1, "job-1"); !errors.Is(err, ErrInvalid) {
		t.Errorf("GetActiveRunnerVMByRepoJob = %v", err)
	}
	if _, err := nilStore.GetRunnerVMByExternalRunner(ctx, 1, 9, "ra8-runner-01"); !errors.Is(err, ErrInvalid) {
		t.Errorf("GetRunnerVMByExternalRunner = %v", err)
	}
	if _, err := nilStore.GetRunnerVMByRepoExternalRunner(ctx, "", 1, 9, "ra8-runner-01"); !errors.Is(err, ErrInvalid) {
		t.Errorf("GetRunnerVMByRepoExternalRunner empty repo = %v", err)
	}
	if _, err := nilStore.GetRunnerVMByRepoExternalRunner(ctx, "bsikar/ra8-ci", 1, 9, "ra8-runner-01"); !errors.Is(err, ErrInvalid) {
		t.Errorf("GetRunnerVMByRepoExternalRunner nil pool = %v", err)
	}

	if err := nilStore.RecordRunnerVMRegistrationIntent(ctx, "actor", resID, 1, "ra8-runner-01"); !errors.Is(err, ErrInvalid) {
		t.Errorf("RecordRunnerVMRegistrationIntent = %v", err)
	}
	if err := nilStore.RecordRunnerVMMintedRegistration(ctx, "actor", resID, 1, "ra8-runner-01", 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("RecordRunnerVMMintedRegistration bad id = %v", err)
	}
	if err := nilStore.RecordRunnerVMMintedRegistration(ctx, "actor", resID, 1, "ra8-runner-01", 9); !errors.Is(err, ErrInvalid) {
		t.Errorf("RecordRunnerVMMintedRegistration nil pool = %v", err)
	}
	if _, err := nilStore.MarkRunnerVMRegistered(ctx, "actor", resID, 1, 0, "ra8-runner-01"); !errors.Is(err, ErrInvalid) {
		t.Errorf("MarkRunnerVMRegistered bad runnerID = %v", err)
	}
	if _, err := nilStore.MarkRunnerVMRegistered(ctx, "actor", resID, 1, 9, "ra8-runner-01"); !errors.Is(err, ErrInvalid) {
		t.Errorf("MarkRunnerVMRegistered nil pool = %v", err)
	}
	if _, err := nilStore.MarkRunnerVMDraining(ctx, "actor", resID, 1); !errors.Is(err, ErrInvalid) {
		t.Errorf("MarkRunnerVMDraining = %v", err)
	}
	if _, _, err := nilStore.ExpireUnclaimedRunnerVM(ctx, "actor", resID); !errors.Is(err, ErrInvalid) {
		t.Errorf("ExpireUnclaimedRunnerVM = %v", err)
	}
	if _, err := nilStore.MarkRunnerVMClaimed(ctx, "actor", resID); !errors.Is(err, ErrInvalid) {
		t.Errorf("MarkRunnerVMClaimed = %v", err)
	}
	if _, err := nilStore.ListExpiredUnclaimedRunnerVMs(ctx, 1, now, 10); !errors.Is(err, ErrInvalid) {
		t.Errorf("ListExpiredUnclaimedRunnerVMs = %v", err)
	}
	if _, err := nilStore.ListExpiredUnclaimedRunnerVMsForRepo(ctx, "", 1, now, 10); !errors.Is(err, ErrInvalid) {
		t.Errorf("ListExpiredUnclaimedRunnerVMsForRepo empty repo = %v", err)
	}
	if _, err := nilStore.ListExpiredUnclaimedRunnerVMsForRepo(ctx, "bsikar/ra8-ci", 1, now, 10); !errors.Is(err, ErrInvalid) {
		t.Errorf("ListExpiredUnclaimedRunnerVMsForRepo nil pool = %v", err)
	}
	if _, err := nilStore.ListUnresolvedRunnerVMs(ctx, 1, 10); !errors.Is(err, ErrInvalid) {
		t.Errorf("ListUnresolvedRunnerVMs = %v", err)
	}
	if _, err := nilStore.ListUnresolvedRunnerVMsForRepo(ctx, "", 1, 10); !errors.Is(err, ErrInvalid) {
		t.Errorf("ListUnresolvedRunnerVMsForRepo empty repo = %v", err)
	}
	if _, err := nilStore.ListUnresolvedRunnerVMsForRepo(ctx, "bsikar/ra8-ci", 1, 10); !errors.Is(err, ErrInvalid) {
		t.Errorf("ListUnresolvedRunnerVMsForRepo nil pool = %v", err)
	}

	if _, err := nilStore.ListActiveRegisteredRunnerVMs(ctx, 1, now, 10); !errors.Is(err, ErrInvalid) {
		t.Errorf("ListActiveRegisteredRunnerVMs = %v", err)
	}
	if _, err := nilStore.ListActiveRegisteredRunnerVMsForRepo(ctx, "", 1, now, 10); !errors.Is(err, ErrInvalid) {
		t.Errorf("ListActiveRegisteredRunnerVMsForRepo empty repo = %v", err)
	}
	if _, err := nilStore.ListActiveRegisteredRunnerVMsForRepo(ctx, "bsikar/ra8-ci", 1, now, 10); !errors.Is(err, ErrInvalid) {
		t.Errorf("ListActiveRegisteredRunnerVMsForRepo nil pool = %v", err)
	}
	if _, err := nilStore.ReleaseOrphanedRegisteredRunnerVM(ctx, "actor", resID, 1); !errors.Is(err, ErrInvalid) {
		t.Errorf("ReleaseOrphanedRegisteredRunnerVM = %v", err)
	}
	if _, err := nilStore.ListLiveBoardLeasesByHolder(ctx, "holder-1"); !errors.Is(err, ErrInvalid) {
		t.Errorf("ListLiveBoardLeasesByHolder = %v", err)
	}
	if _, err := nilStore.ReleaseUnclaimedRunnerVM(ctx, "actor", resID); !errors.Is(err, ErrInvalid) {
		t.Errorf("ReleaseUnclaimedRunnerVM = %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				if !validRunnerVMInput(goodIn) {
					t.Errorf("race validRunnerVMInput false")
					return
				}
				if _, err := scanRunnerVM(fakeRowW38{scanFn: makeVMScanFn(i%2 == 0)}); err != nil {
					t.Errorf("race scanRunnerVM: %v", err)
					return
				}
				if got := ReservationRunID(resID); len(got) != 16 {
					t.Errorf("race ReservationRunID = %q", got)
					return
				}
				if !UnclaimedGuestExists(RunnerVM{State: "cloning"}) || UnclaimedGuestExists(RunnerVM{State: "reserved"}) {
					t.Errorf("race UnclaimedGuestExists mismatch")
					return
				}
				_ = UnclaimedLeaseHolders(RunnerVM{ID: resID, ExternalRunnerName: "ra8-runner-01"})
				_, _ = orphanRegisteredRelease(RunnerVM{State: "released"}, 1)
				_, _ = unclaimedRelease(RunnerVM{State: "released"})
			}
		}()
	}
	wg.Wait()
}

func FuzzStoreRunnerVMInputAndResolutionW38(f *testing.F) {
	f.Add("azure", "vm-1", "tmpl-1", "ukwest", "clone", "succeeded", "provider_task_id", "stopped", true, false)
	f.Add("proxmox", "101", "101", "pve1", "destroy", "failed", "terraform_state", "", false, true)
	f.Add("bad!", "", "t", "", "start", "bogus", "terraform_preflight", "running", true, false)

	now := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	evID, err := NewID()
	if err != nil {
		f.Fatalf("NewID: %v", err)
	}
	planSHA := strings.Repeat("a", 64)
	stateIDSHA := strings.Repeat("b", 64)
	reconSHA := strings.Repeat("c", 64)
	applyAt := now.Add(-time.Second)

	f.Fuzz(func(t *testing.T, provider, instID, tmplID, loc, kind, outcome, source, status string, hasVM, vmAbsent bool) {
		in := validRunnerVMInputW38()
		in.Provider = provider
		in.InstanceID = instID
		in.TemplateID = tmplID
		in.Location = loc
		if validRunnerVMInput(in) && instID == tmplID {
			t.Fatalf("validRunnerVMInput accepted identical instance and template IDs: %q", instID)
		}
		op := RunnerVMOperation{
			Kind:                    kind,
			ProviderKind:            ProviderKindTerraform,
			PlanSHA256:              planSHA,
			StateIdentitySHA256:     stateIDSHA,
			TerraformApplyStartedAt: &applyAt,
		}
		proof := RunnerVMResolution{
			Outcome:              outcome,
			EvidenceID:           evID,
			Source:               source,
			ObservedAt:           now,
			PostStateVerified:    true,
			PlanSHA256:           planSHA,
			StateIdentitySHA256:  stateIDSHA,
			ReconciliationSHA256: reconSHA,
			TerraformStateHasVM:  hasVM,
			TerraformVMAbsent:    vmAbsent,
			TerraformVMStatus:    status,
		}
		if err := validateVMResolution(now, op, proof); err == nil {
			if outcome != "succeeded" && outcome != "failed" {
				t.Fatalf("validateVMResolution accepted invalid outcome %q", outcome)
			}
		}
		_ = validTerraformObservedState(kind, outcome, hasVM, vmAbsent, status)
		_, _, _ = runnerVMOperationStates(kind, status)
	})
}
