// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

type orphanRegisteredTestLedger struct {
	trackingLedger
	releasedIDs []string
}

func (l *orphanRegisteredTestLedger) ListActiveRegisteredRunnerVMs(_ context.Context, scaleSetID int64, olderThan time.Time, _ int) ([]store.RunnerVM, error) {
	var out []store.RunnerVM
	for _, vm := range l.vms {
		if vm.ScaleSetID == scaleSetID && vm.State == "registered" && !vm.UnknownOutcome && !vm.CleanupRequested &&
			vm.ClaimedAt != nil && !vm.UpdatedAt.After(olderThan) {
			out = append(out, *vm)
		}
	}
	return out, nil
}

func (l *orphanRegisteredTestLedger) ListActiveRegisteredRunnerVMsForRepo(_ context.Context, repository string, scaleSetID int64, olderThan time.Time, _ int) ([]store.RunnerVM, error) {
	var out []store.RunnerVM
	for _, vm := range l.vms {
		if vm.Repository == repository && vm.ScaleSetID == scaleSetID && vm.State == "registered" && !vm.UnknownOutcome && !vm.CleanupRequested &&
			vm.ClaimedAt != nil && !vm.UpdatedAt.After(olderThan) {
			out = append(out, *vm)
		}
	}
	return out, nil
}

func (l *orphanRegisteredTestLedger) ReleaseOrphanedRegisteredRunnerVM(_ context.Context, _ string, reservationID string, generation int64) (store.RunnerVM, error) {
	for _, vm := range l.vms {
		if vm.ID != reservationID {
			continue
		}
		if vm.State == "released" {
			return *vm, nil
		}
		if vm.State != "registered" || vm.Generation != generation || vm.ClaimedAt == nil || vm.UnknownOutcome || vm.CleanupRequested {
			return store.RunnerVM{}, store.ErrConflict
		}
		now := time.Now().UTC()
		vm.State = "released"
		vm.Generation++
		vm.EndedAt = &now
		l.releasedIDs = append(l.releasedIDs, vm.ID)
		return *vm, nil
	}
	return store.RunnerVM{}, store.ErrNotFound
}

type orphanTestProvider struct {
	lifecycleStubProvider
	getErrs map[string]error
}

func (p *orphanTestProvider) Get(ctx context.Context, id scaleset.Identity) (scaleset.VM, error) {
	if err, ok := p.getErrs[id.ReservationID]; ok {
		return scaleset.VM{}, err
	}
	return p.lifecycleStubProvider.Get(ctx, id)
}

func TestReconcileReleasesOrphanedRegisteredOnlyWhenBothAbsent(t *testing.T) {
	ctx := context.Background()
	old := time.Now().UTC().Add(-20 * time.Minute)
	freshTime := time.Now().UTC().Add(-1 * time.Minute)

	ledger := &orphanRegisteredTestLedger{
		trackingLedger: trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()},
	}
	admin := &stubRunnerAdmin{
		exists: map[int]github.RunnerIdentity{
			263: {ID: 263, Name: "runner-9025"},
		},
	}
	obs, err := NewGitHubRunnerObserver(3,
		map[string]string{"9020": "ra8-lab-ci-9020", "9025": "ra8-lab-ci-9025"},
		map[string]string{"9020": "runner-9020", "9025": "runner-9025"},
		admin,
	)
	if err != nil {
		t.Fatalf("NewGitHubRunnerObserver() error = %v", err)
	}
	approvalID, err := store.NewID()
	if err != nil {
		t.Fatalf("NewID() error = %v", err)
	}
	prov := &orphanTestProvider{
		lifecycleStubProvider: lifecycleStubProvider{statuses: map[string]string{}},
		getErrs: map[string]error{
			"0195a3f1-7b4d-7000-8000-000000004001": scaleset.ErrNotFound,
			"0195a3f1-7b4d-7000-8000-000000004002": scaleset.ErrNotFound,
			"0195a3f1-7b4d-7000-8000-000000004004": errors.New("transient provider timeout"),
		},
	}
	h, err := NewHandler(Options{
		Actor:                       "controller",
		Repository:                  "bsikar/ra8-emulator",
		ScaleSetID:                  3,
		Provider:                    "proxmox",
		InstanceIDs:                 []string{"9020", "9025"},
		InstanceNames:               map[string]string{"9020": "ra8-lab-ci-9020", "9025": "ra8-lab-ci-9025"},
		RunnerNames:                 map[string]string{"9020": "runner-9020", "9025": "runner-9025"},
		Location:                    "pve1",
		Scope:                       "ra8-tf-lab",
		Storage:                     "ra8-tf-lab",
		TemplateID:                  "9001",
		TemplateName:                "ra8-lab-debian-template",
		TemplateDigest:              strings.Repeat("b", 40),
		CleanupApprovalID:           approvalID,
		OrphanRegisteredGracePeriod: 5 * time.Minute,
	}, ledger, prov, directMetadataResolver{}, &mintingStubBootstrapper{ledger: &ledger.multiVMDirectLedger, admin: admin}, obs, allowAllAdmission{})
	if err != nil {
		t.Fatalf("NewHandler() error = %v", err)
	}

	makeVM := func(id, instanceID, name, runnerName string, runnerID int64, updatedAt time.Time) *store.RunnerVM {
		return &store.RunnerVM{
			ID:                 id,
			State:              "registered",
			Generation:         4,
			ExternalRunnerID:   runnerID,
			ExternalRunnerName: runnerName,
			ClaimedAt:          &updatedAt,
			UpdatedAt:          updatedAt,
			RunnerVMInput: store.RunnerVMInput{
				ScaleSetID: 3, JobID: "job-" + id, WorkflowRunID: 100,
				Repository: "bsikar/ra8-emulator", WorkflowRef: "bsikar/ra8-emulator/.github/workflows/ci.yml@refs/heads/dev",
				CommitSHA: strings.Repeat("a", 40), Provider: "proxmox", InstanceID: instanceID,
				Location: "pve1", Scope: "ra8-tf-lab", Storage: "ra8-tf-lab", Name: name,
				TemplateID: "9001", TemplateName: "ra8-lab-debian-template", TemplateDigest: strings.Repeat("b", 40),
			},
		}
	}

	// 4001: old, runner absent, VM ErrNotFound -> MUST release.
	orphan := makeVM("0195a3f1-7b4d-7000-8000-000000004001", "9020", "ra8-lab-ci-9020", "runner-9020", 262, old)
	// 4002: old, runner STILL exists in GitHub -> MUST NOT release.
	liveRunner := makeVM("0195a3f1-7b4d-7000-8000-000000004002", "9025", "ra8-lab-ci-9025", "runner-9025", 263, old)
	// 4003: old, runner absent, VM STILL exists on provider -> MUST be driven
	// through fenced draining -> stop -> destroy (NOT direct ReleaseOrphanedRegisteredRunnerVM).
	liveVM := makeVM("0195a3f1-7b4d-7000-8000-000000004003", "9020", "ra8-lab-ci-9020", "runner-9020", 264, old)
	prov.statuses[liveVM.ID] = "running"
	// 4004: old, runner absent, provider returns transient error -> MUST NOT release or fail Reconcile.
	transientErrVM := makeVM("0195a3f1-7b4d-7000-8000-000000004004", "9020", "ra8-lab-ci-9020", "runner-9020", 265, old)
	// 4005: too fresh (< grace period) -> MUST NOT release.
	recentVM := makeVM("0195a3f1-7b4d-7000-8000-000000004005", "9020", "ra8-lab-ci-9020", "runner-9020", 266, freshTime)
	prov.getErrs[recentVM.ID] = scaleset.ErrNotFound

	ledger.vms = append(ledger.vms, orphan, liveRunner, liveVM, transientErrVM, recentVM)

	if err := h.Reconcile(ctx, github.Statistics{}); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if len(ledger.releasedIDs) != 1 || ledger.releasedIDs[0] != orphan.ID {
		t.Fatalf("releasedIDs = %v, want [%s]", ledger.releasedIDs, orphan.ID)
	}
	if orphan.State != "released" {
		t.Fatalf("orphan state = %q, want released", orphan.State)
	}
	if liveVM.State != "released" || !liveVM.CleanupRequested {
		t.Fatalf("liveVM state = %q cleanup=%v, want released+cleanup_requested after stop+destroy", liveVM.State, liveVM.CleanupRequested)
	}
	if status := prov.statuses[liveVM.ID]; status != "" {
		t.Fatalf("liveVM provider status = %q, want empty (destroyed)", status)
	}
	for _, kept := range []*store.RunnerVM{liveRunner, transientErrVM, recentVM} {
		if kept.State != "registered" {
			t.Fatalf("reservation %s state = %q, want registered", kept.ID, kept.State)
		}
	}
}
