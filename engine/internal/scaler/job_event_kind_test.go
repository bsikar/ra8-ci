// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"strings"
	"testing"
	"time"

	ghscaleset "github.com/actions/scaleset"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func TestRunnerlessCancellationMatchesZeroFinishTimeAndRunnerlessCancellations(t *testing.T) {
	start := time.Date(2026, 12, 4, 3, 6, 14, 0, time.UTC)
	finish := time.Date(2026, 12, 4, 3, 20, 19, 0, time.UTC)

	cases := []struct {
		name string
		job  github.Job
		want bool
	}{
		{
			name: "unassigned canceled with zero times",
			job: github.Job{
				Kind:   ghscaleset.MessageTypeJobCompleted,
				Result: "canceled",
			},
			want: true,
		},
		{
			name: "stale runner canceled with start time but zero finish time",
			job: github.Job{
				Kind:       ghscaleset.MessageTypeJobCompleted,
				Result:     "canceled",
				RunnerID:   26,
				RunnerName: "runner-9027",
				StartTime:  start,
			},
			want: true,
		},
		{
			name: "runnerless canceled with non-zero finish time",
			job: github.Job{
				Kind:       ghscaleset.MessageTypeJobCompleted,
				Result:     "canceled",
				FinishTime: finish,
			},
			want: true,
		},
		{
			name: "canceled on runner with non-zero finish time requires drain",
			job: github.Job{
				Kind:       ghscaleset.MessageTypeJobCompleted,
				Result:     "canceled",
				RunnerID:   26,
				RunnerName: "runner-9027",
				StartTime:  start,
				FinishTime: finish,
			},
			want: false,
		},
		{
			name: "failed with zero finish time is rejected",
			job: github.Job{
				Kind:   ghscaleset.MessageTypeJobCompleted,
				Result: "failed",
			},
			want: false,
		},
		{
			name: "assigned event is not a cancellation",
			job: github.Job{
				Kind:   ghscaleset.MessageTypeJobAssigned,
				Result: "canceled",
			},
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := runnerlessCancellation(tc.job); got != tc.want {
				t.Fatalf("runnerlessCancellation() = %v, want %v", got, tc.want)
			}
		})
	}

	h := newCapacityTestHandler(nil)
	staleCancel := github.Job{
		Kind:          ghscaleset.MessageTypeJobCompleted,
		JobID:         "89db1081-0752-5869-b3e9-b609e685dd2e",
		Result:        "canceled",
		RunnerID:      26,
		RunnerName:    "runner-9027",
		WorkflowRunID: 47256629671,
		Owner:         "example",
		Repository:    "emulator",
		StartTime:     start,
	}
	if err := h.completed(context.Background(), staleCancel); err != nil {
		t.Fatalf("completed(zero-FinishTime canceled) error = %v", err)
	}
}

type allowAllAdmission struct{}

func (allowAllAdmission) Allow(context.Context, github.Job) error { return nil }

func TestHandlerProcessSkipsAssignedWithSameMessageRunnerlessCancellation(t *testing.T) {
	reserveCalls := 0
	h := newCapacityTestHandler(func(context.Context, string, store.RunnerVMInput, time.Duration) (store.RunnerVM, bool, error) {
		reserveCalls++
		return store.RunnerVM{}, false, nil
	})
	h.admission = allowAllAdmission{}

	jobID := "7c8aae0b-8480-58ab-a9e3-10e610f3a7d"
	msg := github.Message{
		ScaleSetID: 1,
		Assigned: []github.Job{{
			Kind:            ghscaleset.MessageTypeJobAssigned,
			JobID:           jobID,
			RunnerRequestID: 11,
			WorkflowRunID:   99,
			Owner:           "example",
			Repository:      "emulator",
			WorkflowRef:     "example/emulator/.github/workflows/ci.yml@refs/heads/main",
		}},
		Completed: []github.Job{{
			Kind:            ghscaleset.MessageTypeJobCompleted,
			JobID:           jobID,
			RunnerRequestID: 11,
			WorkflowRunID:   99,
			Owner:           "example",
			Repository:      "emulator",
			WorkflowRef:     "example/emulator/.github/workflows/ci.yml@refs/heads/main",
			Result:          "canceled",
			FinishTime:      time.Now().UTC(),
		}},
	}
	if err := h.Process(context.Background(), msg); err != nil {
		t.Fatalf("Process() error = %v", err)
	}
	if reserveCalls != 0 {
		t.Fatalf("ReserveRunnerVM calls = %d, want 0", reserveCalls)
	}
}

type crossJobLedger struct {
	Ledger
	vm store.RunnerVM
}

func (l *crossJobLedger) GetRunnerVMByJob(_ context.Context, scaleSetID int64, jobID string) (store.RunnerVM, error) {
	if l.vm.ScaleSetID == scaleSetID && l.vm.JobID == jobID {
		return l.vm, nil
	}
	return store.RunnerVM{}, store.ErrNotFound
}

func (l *crossJobLedger) GetRunnerVMByExternalRunner(_ context.Context, scaleSetID, externalRunnerID int64, externalRunnerName string) (store.RunnerVM, error) {
	if l.vm.ScaleSetID == scaleSetID && l.vm.ExternalRunnerID == externalRunnerID && l.vm.ExternalRunnerName == externalRunnerName {
		return l.vm, nil
	}
	return store.RunnerVM{}, store.ErrNotFound
}

func (l *crossJobLedger) MarkRunnerVMRegistered(_ context.Context, _ string, _ string, generation, runnerID int64, runnerName string) (store.RunnerVM, error) {
	l.vm.State = "registered"
	l.vm.Generation = generation + 1
	l.vm.ExternalRunnerID = runnerID
	l.vm.ExternalRunnerName = runnerName
	return l.vm, nil
}

func (l *crossJobLedger) MarkRunnerVMClaimed(_ context.Context, _ string, _ string) (store.RunnerVM, error) {
	now := time.Now().UTC()
	l.vm.ClaimedAt = &now
	return l.vm, nil
}

func (l *crossJobLedger) ExpireUnclaimedRunnerVM(_ context.Context, _ string, id string) (store.RunnerVM, bool, error) {
	if l.vm.ID != id {
		return store.RunnerVM{}, false, store.ErrNotFound
	}
	if !store.UnclaimedReservation(l.vm) {
		return l.vm, false, nil
	}
	l.vm.UnclaimedDeadline = time.Now().UTC().Add(-time.Second)
	return l.vm, true, nil
}

func (l *crossJobLedger) MarkRunnerVMDraining(_ context.Context, _ string, _ string, generation int64) (store.RunnerVM, error) {
	l.vm.State = "draining"
	l.vm.CleanupRequested = true
	l.vm.Generation = generation + 1
	return l.vm, nil
}

func (l *crossJobLedger) BeginRunnerVMOperation(_ context.Context, _ string, _ string, generation int64, kind string, _ store.RunnerVMSafetyEvidence) (store.RunnerVMOperation, error) {
	opID, _ := store.NewID()
	return store.RunnerVMOperation{
		ID:         opID,
		RunnerVMID: l.vm.ID,
		Kind:       kind,
		Generation: generation,
		Status:     "unresolved",
	}, nil
}

func (l *crossJobLedger) RecordRunnerVMProviderTaskID(context.Context, string, string, int64, string, string) error {
	return nil
}

func (l *crossJobLedger) ResolveRunnerVMOperation(_ context.Context, _ string, _ string, generation int64, _ string, res store.RunnerVMResolution) (store.RunnerVM, error) {
	if res.Outcome == "succeeded" {
		switch {
		case l.vm.State == "draining":
			l.vm.State = "stopped"
		case l.vm.State == "stopped":
			l.vm.State = "released"
		}
		l.vm.Generation = generation + 1
	}
	_ = res
	return l.vm, nil
}

type stubRunnerAdmin struct {
	exists map[int]github.RunnerIdentity
}

func (a *stubRunnerAdmin) RunnerByID(_ context.Context, id int) (github.RunnerIdentity, bool, error) {
	r, ok := a.exists[id]
	return r, ok, nil
}

func (a *stubRunnerAdmin) RemoveRunner(_ context.Context, id int) error {
	delete(a.exists, id)
	return nil
}

type stubDrainProvider struct {
	Provisioner
	stopped   bool
	destroyed bool
}

func (p *stubDrainProvider) Get(_ context.Context, id scaleset.Identity) (scaleset.VM, error) {
	return scaleset.VM{
		Identity:     id,
		Status:       "stopped",
		ConfigDigest: strings.Repeat("c", 40),
	}, nil
}

func (p *stubDrainProvider) Stop(_ context.Context, _ scaleset.Action, id scaleset.Identity, _ scaleset.IdleProof) (scaleset.Result, error) {
	p.stopped = true
	return scaleset.Result{ProviderTaskID: "stop-1"}, nil
}

func (p *stubDrainProvider) Destroy(_ context.Context, _ scaleset.Action, id scaleset.Identity, _ scaleset.DestroyProof) (scaleset.Result, error) {
	p.destroyed = true
	return scaleset.Result{ProviderTaskID: "destroy-1"}, nil
}

func TestCrossJobJITDispatchResolvesByExternalRunnerAndRejectsForeignRepoOrRunner(t *testing.T) {
	vmID, _ := store.NewID()
	approvalID, _ := store.NewID()
	ledger := &crossJobLedger{
		vm: store.RunnerVM{
			ID:                 vmID,
			State:              "running",
			Generation:         3,
			ExternalRunnerID:   7586,
			ExternalRunnerName: "runner-370",
			RunnerVMInput: store.RunnerVMInput{
				ScaleSetID:     1,
				JobID:          "actions:100",
				WorkflowRunID:  1000,
				Repository:     "example/firmware",
				WorkflowRef:    "example/firmware/.github/workflows/ci.yml@refs/pull/1/merge",
				CommitSHA:      strings.Repeat("a", 40),
				Provider:       "proxmox",
				InstanceID:     "370",
				Location:       "node",
				Scope:          "disposable",
				Storage:        "storage",
				Name:           "isolated-worker-1",
				TemplateID:     "371",
				TemplateName:   "guest-template",
				TemplateDigest: strings.Repeat("b", 40),
			},
		},
	}
	admin := &stubRunnerAdmin{exists: map[int]github.RunnerIdentity{7586: {ID: 7586, Name: "runner-370"}}}
	obs, err := NewGitHubRunnerObserver(1, map[string]string{"370": "isolated-worker-1"}, nil, admin)
	if err != nil {
		t.Fatalf("NewGitHubRunnerObserver() error = %v", err)
	}
	prov := &stubDrainProvider{}
	h := &Handler{
		config: Options{
			Actor:             "controller",
			ScaleSetID:        1,
			Provider:          "proxmox",
			InstanceIDs:       []string{"370"},
			InstanceNames:     map[string]string{"370": "isolated-worker-1"},
			RunnerNames:       map[string]string{"370": "runner-370"},
			Location:          "node",
			Scope:             "disposable",
			Storage:           "storage",
			TemplateID:        "371",
			TemplateName:      "guest-template",
			TemplateDigest:    strings.Repeat("b", 40),
			CleanupApprovalID: approvalID,
		},
		ledger:    ledger,
		vms:       prov,
		metadata:  stubMetadata{},
		runners:   obs,
		admission: allowAllAdmission{},
	}

	foreignRepoJob := github.Job{
		Kind:          ghscaleset.MessageTypeJobStarted,
		JobID:         "actions:200",
		WorkflowRunID: 1000,
		Owner:         "evil",
		Repository:    "firmware",
		WorkflowRef:   "evil/firmware/.github/workflows/ci.yml@refs/pull/1/merge",
		RunnerID:      7586,
		RunnerName:    "runner-370",
	}
	if err := h.started(context.Background(), foreignRepoJob); err == nil {
		t.Fatal("foreign repository started event unexpectedly succeeded")
	}

	foreignRunnerCompleted := github.Job{
		Kind:          ghscaleset.MessageTypeJobCompleted,
		JobID:         "actions:200",
		WorkflowRunID: 1000,
		Owner:         "example",
		Repository:    "firmware",
		WorkflowRef:   "example/firmware/.github/workflows/ci.yml@refs/pull/1/merge",
		RunnerID:      9999,
		RunnerName:    "runner-999",
		Result:        "succeeded",
		FinishTime:    time.Now().UTC(),
	}
	if _, err := obs.DrainAndDeregister(context.Background(), store.RunnerVM{
		ID: vmID, State: "draining", CleanupRequested: true,
		ExternalRunnerID: 7586, ExternalRunnerName: "runner-370",
		RunnerVMInput: ledger.vm.RunnerVMInput,
	}, foreignRunnerCompleted); err == nil {
		t.Fatal("DrainAndDeregister accepted foreign runner identity")
	}

	crossJob := github.Job{
		Kind:          ghscaleset.MessageTypeJobStarted,
		JobID:         "actions:200",
		WorkflowRunID: 1000,
		Owner:         "example",
		Repository:    "firmware",
		WorkflowRef:   "example/firmware/.github/workflows/ci.yml@refs/pull/1/merge",
		RunnerID:      7586,
		RunnerName:    "runner-370",
	}
	if err := h.started(context.Background(), crossJob); err != nil {
		t.Fatalf("started(cross-job) error = %v", err)
	}
	if ledger.vm.State != "registered" || ledger.vm.ClaimedAt == nil {
		t.Fatalf("unexpected VM state after cross-job started: state=%q claimed=%v", ledger.vm.State, ledger.vm.ClaimedAt)
	}

	crossCompleted := crossJob
	crossCompleted.Kind = ghscaleset.MessageTypeJobCompleted
	crossCompleted.Result = "succeeded"
	crossCompleted.FinishTime = time.Now().UTC()
	if err := h.completed(context.Background(), crossCompleted); err != nil {
		t.Fatalf("completed(cross-job) error = %v", err)
	}
	if !prov.stopped || !prov.destroyed || ledger.vm.State != "released" {
		t.Fatalf("cross-job completed drain state: stopped=%v destroyed=%v state=%q", prov.stopped, prov.destroyed, ledger.vm.State)
	}
}

type actionsIDMetadata struct {
	actionsJobID int64
	err          error
}

func (m actionsIDMetadata) Resolve(_ context.Context, job github.Job) (Metadata, error) {
	if m.err != nil {
		return Metadata{}, m.err
	}
	return Metadata{
		JobID:           job.JobID,
		WorkflowRunID:   job.WorkflowRunID,
		WorkflowAttempt: 1,
		Repository:      job.Owner + "/" + job.Repository,
		CommitSHA:       strings.Repeat("a", 40),
		ActionsJobID:    m.actionsJobID,
	}, nil
}

func TestHandlerCompletedRunnerlessCancelExpiresDirectUnclaimedVMAndWakesReaper(t *testing.T) {
	ledger := &crossJobLedger{
		vm: store.RunnerVM{
			ID:                "0195a3f1-7b4d-7000-8000-000000000777",
			State:             "running",
			UnclaimedDeadline: time.Now().UTC().Add(30 * time.Minute),
			RunnerVMInput: store.RunnerVMInput{
				ScaleSetID: 7,
				JobID:      "actions:147510001",
				Repository: "example/firmware",
			},
		},
	}
	woke := 0
	h := &Handler{
		config: Options{
			Actor:              "controller",
			ScaleSetID:         7,
			OnUnclaimedExpired: func() { woke++ },
		},
		ledger:   ledger,
		metadata: actionsIDMetadata{actionsJobID: 147510001},
	}

	cancel := github.Job{
		Kind:          ghscaleset.MessageTypeJobCompleted,
		JobID:         "2dba2a19-de5c-5032-81e9-0e8ea7ba09ba",
		Result:        "canceled",
		WorkflowRunID: 48078521489,
		Owner:         "example",
		Repository:    "firmware",
		WorkflowRef:   "example/firmware/.github/workflows/ci.yml@refs/heads/dev",
		FinishTime:    time.Now().UTC(),
	}
	if err := h.completed(context.Background(), cancel); err != nil {
		t.Fatalf("completed(runnerless cancel) error = %v", err)
	}
	if woke != 1 {
		t.Fatalf("OnUnclaimedExpired calls = %d, want 1", woke)
	}
	if !store.UnclaimedExpired(ledger.vm, time.Now().UTC()) {
		t.Fatalf("vm UnclaimedDeadline = %s, want expired", ledger.vm.UnclaimedDeadline)
	}

	// Claimed reservation must not be expired or wake reaper.
	now := time.Now().UTC()
	ledger.vm.ClaimedAt = &now
	if err := h.completed(context.Background(), cancel); err != nil {
		t.Fatalf("completed(claimed cancel) error = %v", err)
	}
	if woke != 1 {
		t.Fatalf("OnUnclaimedExpired calls after claimed = %d, want 1", woke)
	}
}

func TestHandlerCompletedRunnerlessCancelIgnoresUnindexedMetadataLookup(t *testing.T) {
	woke := 0
	h := &Handler{
		config: Options{
			Actor:              "controller",
			ScaleSetID:         7,
			OnUnclaimedExpired: func() { woke++ },
		},
		ledger:   &stubLedger{},
		metadata: actionsIDMetadata{err: context.DeadlineExceeded},
	}
	cancel := github.Job{
		Kind:          ghscaleset.MessageTypeJobCompleted,
		JobID:         "2dba2a19-de5c-5032-81e9-0e8ea7ba09ba",
		Result:        "canceled",
		WorkflowRunID: 48078521489,
		Owner:         "example",
		Repository:    "firmware",
		WorkflowRef:   "example/firmware/.github/workflows/ci.yml@refs/heads/dev",
	}
	if err := h.completed(context.Background(), cancel); err != nil {
		t.Fatalf("completed(runnerless cancel with unindexed job) error = %v, want nil", err)
	}
	if woke != 0 {
		t.Fatalf("OnUnclaimedExpired calls = %d, want 0", woke)
	}
}
