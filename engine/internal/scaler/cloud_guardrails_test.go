// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type stubCloudGuardLedger struct {
	stubLedger
	existing  map[string]store.RunnerVM
	guardFn   func(context.Context, string, store.RunnerVMInput, time.Duration, store.CloudGuardrailOptions) (store.RunnerVM, bool, error)
	summaryFn func(context.Context, time.Time) (store.CloudSpendSummary, error)
	lastGuard store.CloudGuardrailOptions
	attempts  int
}

func (l *stubCloudGuardLedger) GetRunnerVMByJob(_ context.Context, _ int64, jobID string) (store.RunnerVM, error) {
	if vm, ok := l.existing[jobID]; ok {
		return vm, nil
	}
	return store.RunnerVM{}, store.ErrNotFound
}

func (l *stubCloudGuardLedger) ReserveRunnerVMWithGuardrails(
	ctx context.Context,
	actor string,
	in store.RunnerVMInput,
	lease time.Duration,
	guard store.CloudGuardrailOptions,
) (store.RunnerVM, bool, error) {
	l.attempts++
	l.lastGuard = guard
	return l.guardFn(ctx, actor, in, lease, guard)
}

func (l *stubCloudGuardLedger) CloudSpendSummary(ctx context.Context, now time.Time) (store.CloudSpendSummary, error) {
	if l.summaryFn != nil {
		return l.summaryFn(ctx, now)
	}
	return store.CloudSpendSummary{}, nil
}

func newCloudGuardTestHandler(ledger Ledger, opts Options) *Handler {
	opts.Actor = "controller"
	opts.ScaleSetID = 1
	opts.Provider = "azure"
	opts.InstanceIDs = []string{"az-01", "az-02"}
	opts.InstanceNames = map[string]string{"az-01": "ra8-az-01", "az-02": "ra8-az-02"}
	opts.Location = "centralus"
	opts.Scope = "sub-1"
	opts.Storage = "ephemeral"
	opts.TemplateID = "img-1"
	opts.TemplateName = "tpl-linux"
	opts.TemplateDigest = strings.Repeat("b", 40)
	return &Handler{
		config:   opts,
		ledger:   ledger,
		metadata: stubMetadata{},
	}
}

func TestNewHandlerRejectsInvalidCloudGuardrailOptions(t *testing.T) {
	approvalID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	base := Options{
		Actor:             "controller",
		ScaleSetID:        1,
		Provider:          "azure",
		InstanceIDs:       []string{"az-01"},
		InstanceNames:     map[string]string{"az-01": "ra8-az-01"},
		Location:          "centralus",
		Scope:             "sub-1",
		Storage:           "ephemeral",
		TemplateID:        "img-1",
		TemplateName:      "tpl-linux",
		TemplateDigest:    strings.Repeat("b", 40),
		CleanupApprovalID: approvalID,
	}
	ledger := &stubCloudGuardLedger{}
	prov := &lifecycleStubProvider{}
	obs := &stubRunnerObserver{}
	adm := stubAdmission{}

	bad := base
	bad.DailySpendCapUSD = -5
	if _, err := NewHandler(bad, ledger, prov, stubMetadata{}, stubBootstrapper{}, obs, adm); err == nil {
		t.Fatal("NewHandler accepted negative DailySpendCapUSD")
	}

	bad2 := base
	bad2.MaxCloudVMs = 2000
	if _, err := NewHandler(bad2, ledger, prov, stubMetadata{}, stubBootstrapper{}, obs, adm); err == nil {
		t.Fatal("NewHandler accepted out-of-range MaxCloudVMs")
	}

	good := base
	good.MaxCloudVMs = 4
	good.HourlyCostUSD = 0.19
	good.DailySpendCapUSD = 25
	good.MonthlySpendCapUSD = 180
	if _, err := NewHandler(good, ledger, prov, stubMetadata{}, stubBootstrapper{}, obs, adm); err != nil {
		t.Fatalf("NewHandler rejected valid cloud guardrails: %v", err)
	}
}

func TestScalerReservationBlocksOnCloudSpendCapAndLogsEvent(t *testing.T) {
	var events []map[string]any
	ledger := &stubCloudGuardLedger{
		guardFn: func(context.Context, string, store.RunnerVMInput, time.Duration, store.CloudGuardrailOptions) (store.RunnerVM, bool, error) {
			return store.RunnerVM{}, false, fmt.Errorf("%w: spend_24h_usd=26.1000 daily_spend_cap_usd=25.00", store.ErrCloudSpendCapReached)
		},
	}
	h := newCloudGuardTestHandler(ledger, Options{
		MaxCloudVMs:             4,
		HourlyCostUSD:           0.19,
		DailySpendCapUSD:        25.0,
		MonthlySpendCapUSD:      180.0,
		OnCloudGuardrailBlocked: func(ev map[string]any) { events = append(events, ev) },
	})

	_, err := h.reservation(context.Background(), sampleCapacityTestJob())
	if !errors.Is(err, store.ErrCloudSpendCapReached) {
		t.Fatalf("reservation() err = %v, want store.ErrCloudSpendCapReached", err)
	}
	if ledger.attempts != 1 {
		t.Fatalf("attempts = %d, want 1 (must stop after cap hit)", ledger.attempts)
	}
	if ledger.lastGuard.MaxCloudVMs != 4 || ledger.lastGuard.HourlyCostUSD != 0.19 ||
		ledger.lastGuard.DailySpendCapUSD != 25.0 || ledger.lastGuard.MonthlySpendCapUSD != 180.0 {
		t.Fatalf("unexpected guardrail options forwarded: %+v", ledger.lastGuard)
	}
	if len(events) != 1 || events[0]["event"] != "cloud_guardrail_blocked" || events[0]["reason"] != "spend_cap_reached" {
		t.Fatalf("unexpected guardrail log events: %+v", events)
	}
}

func TestScalerReservationBlocksOnMaxCloudVMsAndLogsEvent(t *testing.T) {
	var events []map[string]any
	ledger := &stubCloudGuardLedger{
		guardFn: func(context.Context, string, store.RunnerVMInput, time.Duration, store.CloudGuardrailOptions) (store.RunnerVM, bool, error) {
			return store.RunnerVM{}, false, fmt.Errorf("%w: active_cloud_vms=4 max_cloud_vms=4", store.ErrCapacityReached)
		},
	}
	h := newCloudGuardTestHandler(ledger, Options{
		MaxCloudVMs:             4,
		OnCloudGuardrailBlocked: func(ev map[string]any) { events = append(events, ev) },
	})

	_, err := h.reservation(context.Background(), sampleCapacityTestJob())
	if !errors.Is(err, store.ErrCapacityReached) {
		t.Fatalf("reservation() err = %v, want store.ErrCapacityReached", err)
	}
	if ledger.attempts != 1 {
		t.Fatalf("attempts = %d, want 1", ledger.attempts)
	}
	if len(events) != 1 || events[0]["reason"] != "max_cloud_vms_reached" {
		t.Fatalf("unexpected guardrail log events: %+v", events)
	}
}

func TestScalerCloudCapsFailClosedWithoutCloudGuardrailLedger(t *testing.T) {
	h := newCloudGuardTestHandler(&stubLedger{
		reserveFn: func(context.Context, string, store.RunnerVMInput, time.Duration) (store.RunnerVM, bool, error) {
			t.Fatal("ReserveRunnerVM must not be called when cloud caps lack CloudGuardrailLedger")
			return store.RunnerVM{}, false, nil
		},
	}, Options{MaxCloudVMs: 2})

	if _, err := h.reservation(context.Background(), sampleCapacityTestJob()); err == nil {
		t.Fatal("expected fail-closed error when ledger does not implement CloudGuardrailLedger")
	}
}

func TestScalerExistingReservationReplayNotBlockedBySpendCap(t *testing.T) {
	job := sampleCapacityTestJob()
	existing := store.RunnerVM{
		ID: "0195a3f1-7b4d-7000-8000-000000000077",
		RunnerVMInput: store.RunnerVMInput{
			ScaleSetID: 1, JobID: job.JobID, RunnerRequestID: job.RunnerRequestID,
			WorkflowRunID: job.WorkflowRunID, WorkflowAttempt: 1,
			Repository: "example/firmware", WorkflowRef: job.WorkflowRef, CommitSHA: strings.Repeat("a", 40),
			Provider: "azure", InstanceID: "az-01", Location: "centralus", Scope: "sub-1", Storage: "ephemeral",
			Name: "ra8-az-01", TemplateID: "img-1", TemplateName: "tpl-linux", TemplateDigest: strings.Repeat("b", 40),
		},
	}
	ledger := &stubCloudGuardLedger{
		existing: map[string]store.RunnerVM{job.JobID: existing},
		guardFn: func(context.Context, string, store.RunnerVMInput, time.Duration, store.CloudGuardrailOptions) (store.RunnerVM, bool, error) {
			t.Fatal("ReserveRunnerVMWithGuardrails must not be called on replay")
			return store.RunnerVM{}, false, nil
		},
	}
	h := newCloudGuardTestHandler(ledger, Options{DailySpendCapUSD: 1.0})
	got, err := h.reservation(context.Background(), job)
	if err != nil || got.ID != existing.ID {
		t.Fatalf("replay reservation() = (%+v, %v), want %s", got, err, existing.ID)
	}
}

type stubBootstrapper struct{}

func (stubBootstrapper) Prepare(context.Context, store.RunnerVM) (BootstrapReceipt, error) {
	return BootstrapReceipt{}, nil
}

type stubRunnerObserver struct{}

func (stubRunnerObserver) Registered(context.Context, store.RunnerVM, github.Job) (RunnerObservation, error) {
	return RunnerObservation{}, nil
}

func (stubRunnerObserver) DrainAndDeregister(context.Context, store.RunnerVM, github.Job) (RunnerObservation, error) {
	return RunnerObservation{}, nil
}

type stubAdmission struct{}

func (stubAdmission) Allow(context.Context, github.Job) error { return nil }
