// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func newCrossProviderTestHandler(t *testing.T, provider string, ledger *multiVMDirectLedger) *Handler {
	t.Helper()
	approvalID, err := store.NewID()
	if err != nil {
		t.Fatalf("NewID: %v", err)
	}
	var opts Options
	if provider == "azure" {
		opts = Options{
			Actor:             "test-azure",
			ScaleSetID:        3,
			Repository:        "bsikar/ra8-emulator",
			Provider:          "azure",
			Location:          "azure",
			Scope:             "rg-ra8ci-runners",
			Storage:           "NvmeDisk",
			TemplateID:        "ra8ci_gallery/ra8ci-linux-ubuntu2404/0.1.0",
			TemplateName:      "ra8ci-linux-ubuntu2404",
			TemplateDigest:    strings.Repeat("b", 40),
			CleanupApprovalID: approvalID,
			InstanceIDs:       []string{"az-emu-1"},
			InstanceNames:     map[string]string{"az-emu-1": "ra8-azemu-az-emu-1"},
		}
	} else {
		opts = Options{
			Actor:             "test-proxmox",
			ScaleSetID:        3,
			Repository:        "bsikar/ra8-emulator",
			Provider:          "proxmox",
			Location:          "pve1",
			Scope:             "ra8-tf-lab",
			Storage:           "ra8-tf-lab",
			TemplateID:        "9001",
			TemplateName:      "ra8-lab-debian-template",
			TemplateDigest:    strings.Repeat("d", 40),
			CleanupApprovalID: approvalID,
			InstanceIDs:       []string{"9023"},
			InstanceNames:     map[string]string{"9023": "ra8-lab-ci-9023"},
		}
	}
	admin := &stubRunnerAdmin{exists: make(map[int]github.RunnerIdentity)}
	obs, err := NewGitHubRunnerObserver(3, opts.InstanceNames, opts.RunnerNames, admin)
	if err != nil {
		t.Fatalf("NewGitHubRunnerObserver: %v", err)
	}
	h, err := NewHandler(
		opts,
		ledger,
		&lifecycleStubProvider{statuses: map[string]string{}},
		directMetadataResolver{"lint": 149620074624},
		&mintingStubBootstrapper{ledger: ledger, admin: admin},
		obs,
		allowAllAdmission{},
	)
	if err != nil {
		t.Fatalf("NewHandler(%s): %v", provider, err)
	}
	return h
}

func TestCrossProviderFailoverCoexistence(t *testing.T) {
	ctx := context.Background()
	ledger := newMultiVMDirectLedger()
	proxmoxHandler := newCrossProviderTestHandler(t, "proxmox", ledger)
	azureHandler := newCrossProviderTestHandler(t, "azure", ledger)

	job := github.Job{
		Kind:          "JobAssigned",
		JobID:         "76fdf392-b6c9-599b-840c-fe7d5e3b53a3",
		WorkflowRunID: 48677712639,
		Owner:         "bsikar",
		Repository:    "ra8-emulator",
		WorkflowRef:   "bsikar/ra8-emulator/.github/workflows/ci.yml@refs/pull/2277/merge",
		DisplayName:   "lint",
	}

	// Proxmox fallback reserves and boots a VM for the job.
	if err := proxmoxHandler.Process(ctx, github.Message{
		ScaleSetID: 3,
		Assigned:   []github.Job{job},
	}); err != nil {
		t.Fatalf("proxmox assigned: %v", err)
	}
	if len(ledger.vms) != 1 || ledger.vms[0].Provider != "proxmox" {
		t.Fatalf("expected 1 proxmox reservation, got %+v", ledger.vms)
	}

	// After switching back to Azure, replaying JobAssigned for the same job must not crash.
	if err := azureHandler.Process(ctx, github.Message{
		ScaleSetID: 3,
		Assigned:   []github.Job{job},
	}); err != nil {
		t.Fatalf("azure replayed assigned across providers failed: %v", err)
	}

	// Tampered immutable job identity must still be rejected even across providers.
	tampered := job
	tampered.WorkflowRunID = 99999999
	if err := azureHandler.Process(ctx, github.Message{
		ScaleSetID: 3,
		Assigned:   []github.Job{tampered},
	}); err == nil {
		t.Fatal("expected tampered cross-provider JobAssigned to be rejected")
	}

	// JobStarted and JobCompleted for the proxmox-owned reservation must not crash Azure.
	started := job
	started.Kind = "JobStarted"
	started.RunnerID = int(ledger.vms[0].ExternalRunnerID)
	started.RunnerName = ledger.vms[0].ExternalRunnerName
	if err := azureHandler.Process(ctx, github.Message{
		ScaleSetID: 3,
		Started:    []github.Job{started},
	}); err != nil {
		t.Fatalf("azure started across providers failed: %v", err)
	}

	completed := started
	completed.Kind = "JobCompleted"
	completed.Result = "succeeded"
	completed.FinishTime = time.Now().UTC()
	if err := azureHandler.Process(ctx, github.Message{
		ScaleSetID: 3,
		Completed:  []github.Job{completed},
	}); err != nil {
		t.Fatalf("azure completed across providers failed: %v", err)
	}

	// Reconcile on Azure must skip unresolved proxmox reservations cleanly.
	ledger.vms[0].UnknownOutcome = true
	ledger.vms[0].CurrentOperationID = "op-foreign"
	if err := azureHandler.Reconcile(ctx, github.Statistics{}); err != nil {
		t.Fatalf("azure Reconcile with foreign proxmox reservation failed: %v", err)
	}
}

func TestUnclaimedReaperSkipsForeignProvider(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 11, 1, 0, 0, 0, time.UTC)
	foreignVM := store.RunnerVM{
		ID: "01960000-0000-7000-8000-000000000001",
		RunnerVMInput: store.RunnerVMInput{
			ScaleSetID: 3,
			Repository: "bsikar/ra8-emulator",
			Provider:   "proxmox",
			InstanceID: "9023",
			Name:       "ra8-lab-ci-9023",
		},
		State:             "running",
		UnclaimedDeadline: now.Add(-time.Minute),
	}
	queue := &stubUnclaimedLedger{
		expiredFn: func(context.Context, int64, time.Time, int) ([]store.RunnerVM, error) {
			return []store.RunnerVM{foreignVM}, nil
		},
		getVMFn: func(_ context.Context, id string) (store.RunnerVM, error) {
			if id == foreignVM.ID {
				return foreignVM, nil
			}
			return store.RunnerVM{}, store.ErrNotFound
		},
	}
	revoker := &recordingUnclaimedRevoker{}
	reaper, err := NewUnclaimedReaper(UnclaimedReaperConfig{
		Repository: "bsikar/ra8-emulator",
		Provider:   "azure",
		ScaleSetID: 3,
		Now:        func() time.Time { return now },
	}, queue, revoker)
	if err != nil {
		t.Fatalf("NewUnclaimedReaper: %v", err)
	}
	report, err := reaper.Reap(ctx)
	if err != nil {
		t.Fatalf("Reap with foreign provider failed: %v", err)
	}
	if report.Scanned != 0 || report.Reaped != 0 || report.Partial != 0 {
		t.Fatalf("unexpected report for foreign-provider reservation: %+v", report)
	}
}

func TestCrossProviderOverflowAfterReleasedUnclaimedPrimary(t *testing.T) {
	ctx := context.Background()
	ledger := newMultiVMDirectLedger()
	approvalID, err := store.NewID()
	if err != nil {
		t.Fatalf("NewID: %v", err)
	}
	// Seed a released unclaimed primary (azure) reservation plus an unrelated active
	// proxmox VM occupying the first overflow slot (9023) to exercise ErrConflict fallback.
	ledger.vms = append(ledger.vms,
		&store.RunnerVM{
			ID: "01960000-0000-7000-8000-000000000101",
			RunnerVMInput: store.RunnerVMInput{
				ScaleSetID:      3,
				JobID:           "job-overflow-after-release",
				WorkflowRunID:   48677712639,
				WorkflowAttempt: 1,
				Repository:      "bsikar/ra8-emulator",
				WorkflowRef:     "bsikar/ra8-emulator/.github/workflows/ci.yml@refs/pull/2277/merge",
				CommitSHA:       strings.Repeat("a", 40),
				Provider:        "azure",
				InstanceID:      "az-emu-1",
				Location:        "azure",
				Scope:           "rg-ra8ci-runners",
				Storage:         "NvmeDisk",
				Name:            "ra8-azemu-az-emu-1",
				TemplateID:      "ra8ci_gallery/ra8ci-linux-ubuntu2404/0.1.0",
				TemplateName:    "ra8ci-linux-ubuntu2404",
				TemplateDigest:  strings.Repeat("b", 40),
			},
			State: "released",
		},
		&store.RunnerVM{
			ID: "01960000-0000-7000-8000-000000000102",
			RunnerVMInput: store.RunnerVMInput{
				ScaleSetID: 3,
				JobID:      "other-busy-job",
				Repository: "bsikar/ra8-emulator",
				Provider:   "proxmox",
				Location:   "pve1",
				InstanceID: "9023",
				Name:       "ra8-lab-ci-9023",
			},
			State: "running",
		},
	)

	opts := Options{
		Actor:             "test-proxmox",
		ScaleSetID:        3,
		Repository:        "bsikar/ra8-emulator",
		Provider:          "proxmox",
		Location:          "pve1",
		Scope:             "ra8-tf-lab",
		Storage:           "ra8-tf-lab",
		TemplateID:        "9001",
		TemplateName:      "ra8-lab-debian-template",
		TemplateDigest:    strings.Repeat("d", 40),
		CleanupApprovalID: approvalID,
		InstanceIDs:       []string{"9023", "9024"},
		InstanceNames: map[string]string{
			"9023": "ra8-lab-ci-9023",
			"9024": "ra8-lab-ci-9024",
		},
	}
	admin := &stubRunnerAdmin{exists: make(map[int]github.RunnerIdentity)}
	obs, err := NewGitHubRunnerObserver(3, opts.InstanceNames, opts.RunnerNames, admin)
	if err != nil {
		t.Fatalf("NewGitHubRunnerObserver: %v", err)
	}
	proxmoxHandler, err := NewHandler(
		opts,
		ledger,
		&lifecycleStubProvider{statuses: map[string]string{}},
		directMetadataResolver{"lint": 149620074624},
		&mintingStubBootstrapper{ledger: ledger, admin: admin},
		obs,
		allowAllAdmission{},
	)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	job := github.Job{
		Kind:          "JobAssigned",
		JobID:         "job-overflow-after-release",
		WorkflowRunID: 48677712639,
		Owner:         "bsikar",
		Repository:    "ra8-emulator",
		WorkflowRef:   "bsikar/ra8-emulator/.github/workflows/ci.yml@refs/pull/2277/merge",
		DisplayName:   "lint",
	}
	if err := proxmoxHandler.Process(ctx, github.Message{
		ScaleSetID: 3,
		Assigned:   []github.Job{job},
	}); err != nil {
		t.Fatalf("proxmox overflow after released unclaimed primary failed: %v", err)
	}
	if len(ledger.vms) != 3 {
		t.Fatalf("expected 3 rows (historical released azure + busy 9023 + new proxmox 9024), got %d", len(ledger.vms))
	}
	overflowVM := ledger.vms[2]
	if overflowVM.Provider != "proxmox" || overflowVM.InstanceID != "9024" || overflowVM.JobID != job.JobID {
		t.Fatalf("unexpected overflow VM: %+v", overflowVM)
	}

	// A claimed+released foreign row must NOT be revived on overflow.
	claimedAt := time.Now().UTC().Add(-2 * time.Minute)
	claimedJob := job
	claimedJob.JobID = "job-already-completed-on-azure"
	ledger.vms = append(ledger.vms, &store.RunnerVM{
		ID: "01960000-0000-7000-8000-000000000103",
		RunnerVMInput: store.RunnerVMInput{
			ScaleSetID:      3,
			JobID:           claimedJob.JobID,
			WorkflowRunID:   claimedJob.WorkflowRunID,
			WorkflowAttempt: 1,
			Repository:      "bsikar/ra8-emulator",
			WorkflowRef:     claimedJob.WorkflowRef,
			CommitSHA:       strings.Repeat("a", 40),
			Provider:        "azure",
			InstanceID:      "az-emu-1",
		},
		State:     "released",
		ClaimedAt: &claimedAt,
	})
	if err := proxmoxHandler.Process(ctx, github.Message{
		ScaleSetID: 3,
		Assigned:   []github.Job{claimedJob},
	}); err != nil {
		t.Fatalf("proxmox replay of completed azure job failed: %v", err)
	}
	if len(ledger.vms) != 4 {
		t.Fatalf("claimed+released foreign job must not create a new overflow reservation, got %d rows", len(ledger.vms))
	}
}
