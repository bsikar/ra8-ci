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

type multiVMDirectLedger struct {
	vms        []*store.RunnerVM
	ops        map[string]store.RunnerVMOperation
	nextRunner int64
}

func newMultiVMDirectLedger() *multiVMDirectLedger {
	return &multiVMDirectLedger{
		ops:        make(map[string]store.RunnerVMOperation),
		nextRunner: 7640,
	}
}

func (l *multiVMDirectLedger) GetRunnerVMByJob(_ context.Context, scaleSetID int64, jobID string) (store.RunnerVM, error) {
	var fallback *store.RunnerVM
	for i := len(l.vms) - 1; i >= 0; i-- {
		vm := l.vms[i]
		if vm.ScaleSetID != scaleSetID || vm.JobID != jobID {
			continue
		}
		if vm.State != "released" {
			return *vm, nil
		}
		if fallback == nil {
			fallback = vm
		}
	}
	if fallback != nil {
		return *fallback, nil
	}
	return store.RunnerVM{}, store.ErrNotFound
}

func (l *multiVMDirectLedger) GetRunnerVMByExternalRunner(_ context.Context, scaleSetID, externalRunnerID int64, externalRunnerName string) (store.RunnerVM, error) {
	for i := len(l.vms) - 1; i >= 0; i-- {
		vm := l.vms[i]
		if vm.ScaleSetID == scaleSetID && vm.ExternalRunnerID == externalRunnerID && vm.ExternalRunnerName == externalRunnerName {
			return *vm, nil
		}
	}
	return store.RunnerVM{}, store.ErrNotFound
}

func (l *multiVMDirectLedger) GetRunnerVM(_ context.Context, id string) (store.RunnerVM, error) {
	for _, vm := range l.vms {
		if vm.ID == id {
			return *vm, nil
		}
	}
	return store.RunnerVM{}, store.ErrNotFound
}

func (l *multiVMDirectLedger) GetRunnerVMOperation(_ context.Context, id string) (store.RunnerVMOperation, error) {
	op, ok := l.ops[id]
	if !ok {
		return store.RunnerVMOperation{}, store.ErrNotFound
	}
	return op, nil
}

func (l *multiVMDirectLedger) ReserveRunnerVM(_ context.Context, _ string, in store.RunnerVMInput, _ time.Duration) (store.RunnerVM, bool, error) {
	for _, vm := range l.vms {
		if vm.ScaleSetID == in.ScaleSetID && vm.JobID == in.JobID && vm.State != "released" {
			if vm.RunnerVMInput != in {
				return store.RunnerVM{}, false, store.ErrConflict
			}
			return *vm, false, nil
		}
		if vm.Provider == in.Provider && vm.Location == in.Location && vm.InstanceID == in.InstanceID && vm.State != "released" {
			return store.RunnerVM{}, false, store.ErrConflict
		}
	}
	id, err := store.NewID()
	if err != nil {
		return store.RunnerVM{}, false, err
	}
	opID, err := store.NewID()
	if err != nil {
		return store.RunnerVM{}, false, err
	}
	vm := &store.RunnerVM{
		ID:                  id,
		RunnerVMInput:       in,
		CreationOperationID: opID,
		State:               "reserved",
		Generation:          1,
		UnclaimedDeadline:   time.Now().UTC().Add(30 * time.Minute),
	}
	l.vms = append(l.vms, vm)
	return *vm, true, nil
}

func (l *multiVMDirectLedger) BeginRunnerVMOperation(_ context.Context, _ string, reservationID string, generation int64, kind string, _ store.RunnerVMSafetyEvidence) (store.RunnerVMOperation, error) {
	for _, vm := range l.vms {
		if vm.ID != reservationID || vm.Generation != generation {
			continue
		}
		opID, err := store.NewID()
		if err != nil {
			return store.RunnerVMOperation{}, err
		}
		op := store.RunnerVMOperation{
			ID:           opID,
			RunnerVMID:   vm.ID,
			Kind:         kind,
			Generation:   generation + 1,
			Status:       "unresolved",
			ProviderKind: store.ProviderKindDirect,
		}
		vm.Generation++
		l.ops[opID] = op
		return op, nil
	}
	return store.RunnerVMOperation{}, store.ErrConflict
}

func (l *multiVMDirectLedger) RecordRunnerVMProviderTaskID(context.Context, string, string, int64, string, string) error {
	return nil
}

func (l *multiVMDirectLedger) ResolveRunnerVMOperation(_ context.Context, _ string, reservationID string, generation int64, opID string, res store.RunnerVMResolution) (store.RunnerVM, error) {
	for _, vm := range l.vms {
		if vm.ID != reservationID || vm.Generation != generation {
			continue
		}
		op := l.ops[opID]
		if res.Outcome == "succeeded" {
			switch op.Kind {
			case "clone":
				vm.State = "stopped"
			case "start":
				vm.State = "running"
			case "stop":
				vm.State = "stopped"
			case "destroy":
				vm.State = "released"
			}
		}
		vm.Generation++
		op.Status = res.Outcome
		l.ops[opID] = op
		return *vm, nil
	}
	return store.RunnerVM{}, store.ErrConflict
}

func (l *multiVMDirectLedger) RecordRunnerVMBootstrapEvidence(context.Context, string, store.RunnerVMBootstrapEvidence) error {
	return nil
}

func (l *multiVMDirectLedger) MarkRunnerVMRegistered(_ context.Context, _ string, reservationID string, generation, runnerID int64, runnerName string) (store.RunnerVM, error) {
	for _, vm := range l.vms {
		if vm.ID == reservationID && vm.Generation == generation {
			vm.State = "registered"
			vm.Generation++
			vm.ExternalRunnerID = runnerID
			vm.ExternalRunnerName = runnerName
			return *vm, nil
		}
	}
	return store.RunnerVM{}, store.ErrConflict
}

func (l *multiVMDirectLedger) MarkRunnerVMClaimed(_ context.Context, _ string, reservationID string) (store.RunnerVM, error) {
	for _, vm := range l.vms {
		if vm.ID == reservationID {
			now := time.Now().UTC()
			vm.ClaimedAt = &now
			return *vm, nil
		}
	}
	return store.RunnerVM{}, store.ErrNotFound
}

func (l *multiVMDirectLedger) MarkRunnerVMDraining(_ context.Context, _ string, reservationID string, generation int64) (store.RunnerVM, error) {
	for _, vm := range l.vms {
		if vm.ID == reservationID && vm.Generation == generation {
			vm.State = "draining"
			vm.CleanupRequested = true
			vm.Generation++
			return *vm, nil
		}
	}
	return store.RunnerVM{}, store.ErrConflict
}

func (l *multiVMDirectLedger) ListUnresolvedRunnerVMs(context.Context, int64, int) ([]store.RunnerVM, error) {
	return nil, nil
}

func (l *multiVMDirectLedger) ExpireUnclaimedRunnerVM(_ context.Context, _ string, reservationID string) (store.RunnerVM, bool, error) {
	for _, vm := range l.vms {
		if vm.ID != reservationID {
			continue
		}
		if !store.UnclaimedReservation(*vm) {
			return *vm, false, nil
		}
		vm.UnclaimedDeadline = time.Now().UTC().Add(-time.Second)
		return *vm, true, nil
	}
	return store.RunnerVM{}, false, store.ErrNotFound
}

func (l *multiVMDirectLedger) ListExpiredUnclaimedRunnerVMs(context.Context, int64, time.Time, int) ([]store.RunnerVM, error) {
	return nil, nil
}

type directMetadataResolver map[string]int64

func (m directMetadataResolver) Resolve(_ context.Context, job github.Job) (Metadata, error) {
	return Metadata{
		JobID:           job.JobID,
		ActionsJobID:    m[job.DisplayName],
		WorkflowRunID:   job.WorkflowRunID,
		WorkflowAttempt: 1,
		Repository:      job.Owner + "/" + job.Repository,
		CommitSHA:       strings.Repeat("a", 40),
	}, nil
}

type lifecycleStubProvider struct {
	statuses map[string]string
}

func (p *lifecycleStubProvider) Get(_ context.Context, id scaleset.Identity) (scaleset.VM, error) {
	st := p.statuses[id.ReservationID]
	if st == "" {
		st = "stopped"
	}
	return scaleset.VM{
		Identity:     id,
		Status:       st,
		ConfigDigest: strings.Repeat("c", 40),
	}, nil
}

func (p *lifecycleStubProvider) Clone(_ context.Context, _ scaleset.Action, spec scaleset.CloneSpec) (scaleset.Result, error) {
	p.statuses[spec.Target.ReservationID] = "stopped"
	return scaleset.Result{ProviderTaskID: "clone-task"}, nil
}

func (p *lifecycleStubProvider) Start(_ context.Context, _ scaleset.Action, id scaleset.Identity) (scaleset.Result, error) {
	p.statuses[id.ReservationID] = "running"
	return scaleset.Result{ProviderTaskID: "start-task"}, nil
}

func (p *lifecycleStubProvider) Stop(_ context.Context, _ scaleset.Action, id scaleset.Identity, _ scaleset.IdleProof) (scaleset.Result, error) {
	p.statuses[id.ReservationID] = "stopped"
	return scaleset.Result{ProviderTaskID: "stop-task"}, nil
}

func (p *lifecycleStubProvider) Destroy(_ context.Context, _ scaleset.Action, id scaleset.Identity, _ scaleset.DestroyProof) (scaleset.Result, error) {
	delete(p.statuses, id.ReservationID)
	return scaleset.Result{ProviderTaskID: "destroy-task"}, nil
}

func (p *lifecycleStubProvider) Reconcile(context.Context, string, scaleset.Identity, string, string) (scaleset.Result, error) {
	return scaleset.Result{}, nil
}

type mintingStubBootstrapper struct {
	ledger *multiVMDirectLedger
	admin  *stubRunnerAdmin
}

func (b *mintingStubBootstrapper) Prepare(_ context.Context, vm store.RunnerVM) (BootstrapReceipt, error) {
	evID, err := store.NewID()
	if err != nil {
		return BootstrapReceipt{}, err
	}
	b.ledger.nextRunner++
	runnerID := b.ledger.nextRunner
	runnerName := "runner-" + vm.InstanceID
	for _, item := range b.ledger.vms {
		if item.ID == vm.ID {
			item.ExternalRunnerID = runnerID
			item.ExternalRunnerName = runnerName
		}
	}
	b.admin.exists[int(runnerID)] = github.RunnerIdentity{ID: int(runnerID), Name: runnerName}
	now := time.Now().UTC()
	return BootstrapReceipt{
		ReservationID:      vm.ID,
		InstanceID:         vm.InstanceID,
		CommitSHA:          vm.CommitSHA,
		GuestOS:            "linux",
		GuestArchitecture:  "amd64",
		ServiceAccount:     "ra8ci",
		RunnerBinarySHA256: strings.Repeat("1", 64),
		AgentBinarySHA256:  strings.Repeat("2", 64),
		ReadinessSHA256:    strings.Repeat("3", 64),
		JITConfigSHA256:    strings.Repeat("4", 64),
		JITConfigExpiresAt: now.Add(55 * time.Minute),
		EvidenceID:         evID,
		PreparedAt:         now,
	}, nil
}

func TestReassignedDirectJobLaunchesFreshVMAfterCrossJobRelease(t *testing.T) {
	ledger := newMultiVMDirectLedger()
	admin := &stubRunnerAdmin{exists: make(map[int]github.RunnerIdentity)}
	obs, err := NewGitHubRunnerObserver(3, map[string]string{"9025": "ra8-lab-ci-9025"}, map[string]string{"9025": "runner-9025"}, admin)
	if err != nil {
		t.Fatalf("NewGitHubRunnerObserver() error = %v", err)
	}
	approvalID, err := store.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	prov := &lifecycleStubProvider{statuses: make(map[string]string)}
	h := &Handler{
		config: Options{
			Actor:             "controller",
			ScaleSetID:        3,
			Provider:          "proxmox",
			InstanceIDs:       []string{"9025"},
			InstanceNames:     map[string]string{"9025": "ra8-lab-ci-9025"},
			RunnerNames:       map[string]string{"9025": "runner-9025"},
			Location:          "pve1",
			Scope:             "ra8-tf-lab",
			Storage:           "ra8-tf-lab",
			TemplateID:        "9001",
			TemplateName:      "ra8-lab-debian-template",
			TemplateDigest:    strings.Repeat("b", 40),
			CleanupApprovalID: approvalID,
		},
		ledger:    ledger,
		vms:       prov,
		metadata:  directMetadataResolver{"eil-fpb-ra8e1": 145974147427, "eil-fpb-ra4t1": 145974147463},
		bootstrap: &mintingStubBootstrapper{ledger: ledger, admin: admin},
		runners:   obs,
		admission: allowAllAdmission{},
	}

	ctx := context.Background()
	ref := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4322/merge"

	// 1. Initial direct assignment reserves VM 9025 under actions:145974147427.
	if err := h.Process(ctx, github.Message{
		ScaleSetID: 3,
		Assigned: []github.Job{{
			Kind:          ghscaleset.MessageTypeJobAssigned,
			JobID:         "f84a6ef5-48ec-5ccf-950f-3e058c962685",
			WorkflowRunID: 47615359993,
			Owner:         "bsikar",
			Repository:    "ra8-firmware",
			WorkflowRef:   ref,
			DisplayName:   "eil-fpb-ra8e1",
			EventName:     "pull_request",
		}},
	}); err != nil {
		t.Fatalf("initial JobAssigned Process() error = %v", err)
	}
	if len(ledger.vms) != 1 || ledger.vms[0].JobID != "actions:145974147427" || ledger.vms[0].State != "running" {
		t.Fatalf("unexpected initial reservation state: %+v", ledger.vms)
	}
	firstRunnerID := int(ledger.vms[0].ExternalRunnerID)

	// 2. While booting, GitHub sends a runnerless cancellation for f84a6ef5, and
	// runner-9025 instead picks up and completes eil-fpb-ra4t1.
	if err := h.Process(ctx, github.Message{
		ScaleSetID: 3,
		Completed: []github.Job{{
			Kind:          ghscaleset.MessageTypeJobCompleted,
			JobID:         "f84a6ef5-48ec-5ccf-950f-3e058c962685",
			WorkflowRunID: 47615359993,
			Owner:         "bsikar",
			Repository:    "ra8-firmware",
			WorkflowRef:   ref,
			DisplayName:   "eil-fpb-ra8e1",
			EventName:     "pull_request",
			Result:        "canceled",
		}},
	}); err != nil {
		t.Fatalf("runnerless cancel Process() error = %v", err)
	}
	if err := h.Process(ctx, github.Message{
		ScaleSetID: 3,
		Started: []github.Job{{
			Kind:          ghscaleset.MessageTypeJobStarted,
			JobID:         "2db76a2c-ae89-596c-82ff-7ad604c09c9b",
			WorkflowRunID: 47615359993,
			Owner:         "bsikar",
			Repository:    "ra8-firmware",
			WorkflowRef:   ref,
			DisplayName:   "eil-fpb-ra4t1",
			EventName:     "pull_request",
			RunnerID:      firstRunnerID,
			RunnerName:    "runner-9025",
		}},
		Completed: []github.Job{{
			Kind:          ghscaleset.MessageTypeJobCompleted,
			JobID:         "2db76a2c-ae89-596c-82ff-7ad604c09c9b",
			WorkflowRunID: 47615359993,
			Owner:         "bsikar",
			Repository:    "ra8-firmware",
			WorkflowRef:   ref,
			DisplayName:   "eil-fpb-ra4t1",
			EventName:     "pull_request",
			RunnerID:      firstRunnerID,
			RunnerName:    "runner-9025",
			Result:        "succeeded",
			FinishTime:    time.Now().UTC(),
		}},
	}); err != nil {
		t.Fatalf("cross-job Started/Completed Process() error = %v", err)
	}
	if ledger.vms[0].State != "released" || !ledger.vms[0].CleanupRequested {
		t.Fatalf("first VM was not released after cross-job completion: %+v", ledger.vms[0])
	}

	// 3. GitHub re-issues eil-fpb-ra8e1 with a new scale-set assignment UUID.
	// It must reserve and start a fresh VM instead of matching released actions:145974147427.
	reissuedID := "27ac3352-8ecc-5a22-a7e8-cbdc4988b129"
	if err := h.Process(ctx, github.Message{
		ScaleSetID: 3,
		Assigned: []github.Job{{
			Kind:          ghscaleset.MessageTypeJobAssigned,
			JobID:         reissuedID,
			WorkflowRunID: 47615359993,
			Owner:         "bsikar",
			Repository:    "ra8-firmware",
			WorkflowRef:   ref,
			DisplayName:   "eil-fpb-ra8e1",
			EventName:     "pull_request",
		}},
	}); err != nil {
		t.Fatalf("re-issued JobAssigned Process() error = %v", err)
	}
	if len(ledger.vms) != 2 {
		t.Fatalf("reservations = %d, want 2 (re-issued direct job was dropped)", len(ledger.vms))
	}
	second := ledger.vms[1]
	if second.JobID != reissuedID || second.State != "running" || second.ExternalRunnerID == 0 {
		t.Fatalf("unexpected second reservation: %+v", second)
	}

	// 4. Replaying the same re-issued assignment is idempotent and does not launch a third VM.
	if err := h.Process(ctx, github.Message{
		ScaleSetID: 3,
		Assigned: []github.Job{{
			Kind:          ghscaleset.MessageTypeJobAssigned,
			JobID:         reissuedID,
			WorkflowRunID: 47615359993,
			Owner:         "bsikar",
			Repository:    "ra8-firmware",
			WorkflowRef:   ref,
			DisplayName:   "eil-fpb-ra8e1",
			EventName:     "pull_request",
		}},
	}); err != nil {
		t.Fatalf("replayed re-issued JobAssigned error = %v", err)
	}
	if len(ledger.vms) != 2 {
		t.Fatalf("replayed re-issued JobAssigned created %d reservations, want 2", len(ledger.vms))
	}

	// 5. The second VM runs eil-fpb-ra8e1 to completion cleanly.
	if err := h.Process(ctx, github.Message{
		ScaleSetID: 3,
		Started: []github.Job{{
			Kind:          ghscaleset.MessageTypeJobStarted,
			JobID:         reissuedID,
			WorkflowRunID: 47615359993,
			Owner:         "bsikar",
			Repository:    "ra8-firmware",
			WorkflowRef:   ref,
			DisplayName:   "eil-fpb-ra8e1",
			EventName:     "pull_request",
			RunnerID:      int(second.ExternalRunnerID),
			RunnerName:    second.ExternalRunnerName,
		}},
		Completed: []github.Job{{
			Kind:          ghscaleset.MessageTypeJobCompleted,
			JobID:         reissuedID,
			WorkflowRunID: 47615359993,
			Owner:         "bsikar",
			Repository:    "ra8-firmware",
			WorkflowRef:   ref,
			DisplayName:   "eil-fpb-ra8e1",
			EventName:     "pull_request",
			RunnerID:      int(second.ExternalRunnerID),
			RunnerName:    second.ExternalRunnerName,
			Result:        "succeeded",
			FinishTime:    time.Now().UTC(),
		}},
	}); err != nil {
		t.Fatalf("second VM Started/Completed error = %v", err)
	}
	if ledger.vms[1].State != "released" {
		t.Fatalf("second VM state = %q, want released", ledger.vms[1].State)
	}
}

func TestCanonicalDirectJobCoalescesOnlyUnclaimedActiveReservations(t *testing.T) {
	ctx := context.Background()
	ref := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4322/merge"
	now := time.Now().UTC()

	cases := []struct {
		name     string
		existing store.RunnerVM
		wantID   string
	}{
		{
			name:     "unclaimed running reservation coalesces",
			existing: store.RunnerVM{State: "running", RunnerVMInput: store.RunnerVMInput{ScaleSetID: 3, JobID: "actions:145974147427"}},
			wantID:   "actions:145974147427",
		},
		{
			name:     "registered reservation claimed by cross-job keeps new assignment id",
			existing: store.RunnerVM{State: "registered", ClaimedAt: &now, RunnerVMInput: store.RunnerVMInput{ScaleSetID: 3, JobID: "actions:145974147427"}},
			wantID:   "27ac3352-8ecc-5a22-a7e8-cbdc4988b129",
		},
		{
			name:     "unclaimed-released reservation keeps new assignment id",
			existing: store.RunnerVM{State: "released", RunnerVMInput: store.RunnerVMInput{ScaleSetID: 3, JobID: "actions:145974147427"}},
			wantID:   "27ac3352-8ecc-5a22-a7e8-cbdc4988b129",
		},
		{
			name:     "draining reservation keeps new assignment id",
			existing: store.RunnerVM{State: "draining", CleanupRequested: true, RunnerVMInput: store.RunnerVMInput{ScaleSetID: 3, JobID: "actions:145974147427"}},
			wantID:   "27ac3352-8ecc-5a22-a7e8-cbdc4988b129",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ledger := &crossJobLedger{vm: tc.existing}
			h := &Handler{
				config:   Options{ScaleSetID: 3},
				ledger:   ledger,
				metadata: directMetadataResolver{"eil-fpb-ra8e1": 145974147427},
			}
			got, err := h.canonicalDirectJob(ctx, github.Job{
				Kind:          ghscaleset.MessageTypeJobAssigned,
				JobID:         "27ac3352-8ecc-5a22-a7e8-cbdc4988b129",
				WorkflowRunID: 47615359993,
				Owner:         "bsikar",
				Repository:    "ra8-firmware",
				WorkflowRef:   ref,
				DisplayName:   "eil-fpb-ra8e1",
				EventName:     "pull_request",
			})
			if err != nil {
				t.Fatalf("canonicalDirectJob() error = %v", err)
			}
			if got.JobID != tc.wantID {
				t.Fatalf("canonicalDirectJob().JobID = %q, want %q", got.JobID, tc.wantID)
			}
		})
	}
}
