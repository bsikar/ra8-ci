// SPDX-License-Identifier: MIT

package scaler

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type stubUnclaimedLedger struct {
	Ledger
	expiredFn func(context.Context, int64, time.Time, int) ([]store.RunnerVM, error)
	getVMFn   func(context.Context, string) (store.RunnerVM, error)
}

func (l *stubUnclaimedLedger) ListExpiredUnclaimedRunnerVMs(ctx context.Context, scaleSetID int64, now time.Time, limit int) ([]store.RunnerVM, error) {
	return l.expiredFn(ctx, scaleSetID, now, limit)
}

func (l *stubUnclaimedLedger) GetRunnerVM(ctx context.Context, id string) (store.RunnerVM, error) {
	return l.getVMFn(ctx, id)
}

type recordingUnclaimedRevoker struct {
	calls      []string
	failOnStep string
	failErr    error
}

func (r *recordingUnclaimedRevoker) record(step string, vm store.RunnerVM) error {
	r.calls = append(r.calls, step+":"+vm.ID)
	if r.failOnStep == step {
		return r.failErr
	}
	return nil
}

func (r *recordingUnclaimedRevoker) RevokeRegistration(_ context.Context, vm store.RunnerVM) error {
	return r.record(StepRevokeRegistration, vm)
}

func (r *recordingUnclaimedRevoker) DestroyGuest(_ context.Context, vm store.RunnerVM) error {
	return r.record(stepDestroyGuest, vm)
}

func (r *recordingUnclaimedRevoker) ReleaseLease(_ context.Context, vm store.RunnerVM) error {
	return r.record(stepReleaseLease, vm)
}

func (r *recordingUnclaimedRevoker) AbandonAttempt(_ context.Context, vm store.RunnerVM) error {
	return r.record(StepAbandonAttempt, vm)
}

func newUnclaimedPassTestHandler(ledger Ledger) *Handler {
	return &Handler{
		config: Options{
			Actor:             "controller",
			ScaleSetID:        7,
			MaxReconcileBatch: 16,
		},
		ledger: ledger,
	}
}

func TestHandlerReapUnclaimedRunsFullSequence(t *testing.T) {
	candidate := store.RunnerVM{
		ID:                "0195a3f1-7b4d-7000-8000-000000000001",
		State:             "registered",
		UnclaimedDeadline: time.Now().UTC().Add(-time.Minute),
		RunnerVMInput: store.RunnerVMInput{
			ScaleSetID: 7,
			InstanceID: "9020",
		},
	}
	var gotLimit int
	ledger := &stubUnclaimedLedger{
		expiredFn: func(_ context.Context, scaleSetID int64, _ time.Time, limit int) ([]store.RunnerVM, error) {
			if scaleSetID != 7 {
				t.Fatalf("scaleSetID = %d, want 7", scaleSetID)
			}
			gotLimit = limit
			return []store.RunnerVM{candidate}, nil
		},
		getVMFn: func(_ context.Context, id string) (store.RunnerVM, error) {
			if id != candidate.ID {
				t.Fatalf("GetRunnerVM id = %q, want %q", id, candidate.ID)
			}
			return candidate, nil
		},
	}
	revoker := &recordingUnclaimedRevoker{}
	h := newUnclaimedPassTestHandler(ledger)

	report, err := h.ReapUnclaimed(context.Background(), revoker)
	if err != nil {
		t.Fatalf("ReapUnclaimed() error = %v", err)
	}
	if gotLimit != 16 {
		t.Fatalf("ListExpiredUnclaimedRunnerVMs limit = %d, want 16", gotLimit)
	}
	if report.Scanned != 1 || report.Reaped != 1 || report.Claimed != 0 || report.Partial != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
	wantCalls := []string{
		StepRevokeRegistration + ":" + candidate.ID,
		stepDestroyGuest + ":" + candidate.ID,
		stepReleaseLease + ":" + candidate.ID,
		StepAbandonAttempt + ":" + candidate.ID,
	}
	if !slices.Equal(revoker.calls, wantCalls) {
		t.Fatalf("revoker calls = %v, want %v", revoker.calls, wantCalls)
	}
}

func TestHandlerReapUnclaimedSkipsClaimedDuringPass(t *testing.T) {
	now := time.Now().UTC()
	candidate := store.RunnerVM{
		ID:                "0195a3f1-7b4d-7000-8000-000000000002",
		State:             "registered",
		UnclaimedDeadline: now.Add(-time.Minute),
		RunnerVMInput:     store.RunnerVMInput{ScaleSetID: 7, InstanceID: "9021"},
	}
	claimed := candidate
	claimed.ClaimedAt = &now

	ledger := &stubUnclaimedLedger{
		expiredFn: func(context.Context, int64, time.Time, int) ([]store.RunnerVM, error) {
			return []store.RunnerVM{candidate}, nil
		},
		getVMFn: func(context.Context, string) (store.RunnerVM, error) {
			return claimed, nil
		},
	}
	revoker := &recordingUnclaimedRevoker{}
	h := newUnclaimedPassTestHandler(ledger)

	report, err := h.ReapUnclaimed(context.Background(), revoker)
	if err != nil {
		t.Fatalf("ReapUnclaimed() error = %v", err)
	}
	if report.Scanned != 1 || report.Claimed != 1 || report.Reaped != 0 || report.Partial != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if len(revoker.calls) != 0 {
		t.Fatalf("revoker should not run on claimed VM, got %v", revoker.calls)
	}
}

func TestHandlerReapUnclaimedPartialFailureStopsAtFailingStep(t *testing.T) {
	candidate := store.RunnerVM{
		ID:                "0195a3f1-7b4d-7000-8000-000000000003",
		State:             "registered",
		UnclaimedDeadline: time.Now().UTC().Add(-time.Minute),
		RunnerVMInput:     store.RunnerVMInput{ScaleSetID: 7, InstanceID: "9022"},
	}
	ledger := &stubUnclaimedLedger{
		expiredFn: func(context.Context, int64, time.Time, int) ([]store.RunnerVM, error) {
			return []store.RunnerVM{candidate}, nil
		},
		getVMFn: func(context.Context, string) (store.RunnerVM, error) {
			return candidate, nil
		},
	}
	revoker := &recordingUnclaimedRevoker{
		failOnStep: stepDestroyGuest,
		failErr:    errors.New("hypervisor unreachable"),
	}
	h := newUnclaimedPassTestHandler(ledger)

	report, err := h.ReapUnclaimed(context.Background(), revoker)
	if !errors.Is(err, ErrUnclaimedIncomplete) || !strings.Contains(err.Error(), "hypervisor unreachable") {
		t.Fatalf("ReapUnclaimed() error = %v, want ErrUnclaimedIncomplete wrapping hypervisor error", err)
	}
	if report.Scanned != 1 || report.Partial != 1 || report.Reaped != 0 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if report.Steps[StepRevokeRegistration] != 1 || report.Steps[stepDestroyGuest] != 0 {
		t.Fatalf("unexpected step counts: %+v", report.Steps)
	}
	wantCalls := []string{
		StepRevokeRegistration + ":" + candidate.ID,
		stepDestroyGuest + ":" + candidate.ID,
	}
	if !slices.Equal(revoker.calls, wantCalls) {
		t.Fatalf("revoker calls = %v, want %v", revoker.calls, wantCalls)
	}
}

func TestHandlerUnclaimedReaperRejectsInvalidInputs(t *testing.T) {
	var nilHandler *Handler
	if _, err := nilHandler.UnclaimedReaper(&recordingUnclaimedRevoker{}); err == nil {
		t.Fatal("nil handler unexpectedly succeeded")
	}

	h := newUnclaimedPassTestHandler(&stubUnclaimedLedger{})
	if _, err := h.ReapUnclaimed(context.Background(), nil); err == nil {
		t.Fatal("nil revoker unexpectedly succeeded")
	}
	if _, err := h.ReapUnclaimed(nil, &recordingUnclaimedRevoker{}); err == nil {
		t.Fatal("nil context unexpectedly succeeded")
	}
}
