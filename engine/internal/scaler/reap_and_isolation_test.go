// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	ghscaleset "github.com/actions/scaleset"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type trackingLedger struct {
	multiVMDirectLedger
	bootstrapEvidence  []store.RunnerVMBootstrapEvidence
	unresolvedCalls    []string
	expiredRepoCalls   []string
	expiredVMs         []store.RunnerVM
	unclaimedRefErr    error
	unclaimedRefFilter bool
}

func (l *trackingLedger) ListActiveUnclaimedWorkflowRefs(_ context.Context, repository string, scaleSetID int64) ([]string, error) {
	if l.unclaimedRefErr != nil {
		return nil, l.unclaimedRefErr
	}
	seen := make(map[string]bool)
	var refs []string
	for _, vm := range l.vms {
		if vm.ScaleSetID != scaleSetID || vm.State == "released" || vm.ClaimedAt != nil || vm.WorkflowRef == "" {
			continue
		}
		if repository != "" && vm.Repository != repository {
			continue
		}
		if !seen[vm.WorkflowRef] {
			seen[vm.WorkflowRef] = true
			refs = append(refs, vm.WorkflowRef)
		}
	}
	return refs, nil
}

func (l *trackingLedger) RecordRunnerVMBootstrapEvidence(_ context.Context, _ string, ev store.RunnerVMBootstrapEvidence) error {
	l.bootstrapEvidence = append(l.bootstrapEvidence, ev)
	for _, vm := range l.vms {
		if vm.ID == ev.ReservationID && vm.ClaimedAt == nil && ev.PostBootIdleTimeout > 0 {
			tight := time.Now().UTC().Add(ev.PostBootIdleTimeout)
			if tight.Before(vm.UnclaimedDeadline) {
				vm.UnclaimedDeadline = tight
			}
		}
	}
	return nil
}

func (l *trackingLedger) GetRunnerVMByRepoJob(_ context.Context, repository string, scaleSetID int64, jobID string) (store.RunnerVM, error) {
	for _, vm := range l.vms {
		if vm.Repository == repository && vm.ScaleSetID == scaleSetID && vm.JobID == jobID {
			return *vm, nil
		}
	}
	return store.RunnerVM{}, store.ErrNotFound
}

func (l *trackingLedger) GetRunnerVMByRepoExternalRunner(_ context.Context, repository string, scaleSetID, externalRunnerID int64, externalRunnerName string) (store.RunnerVM, error) {
	for i := len(l.vms) - 1; i >= 0; i-- {
		vm := l.vms[i]
		if vm.Repository == repository && vm.ScaleSetID == scaleSetID &&
			vm.ExternalRunnerID == externalRunnerID && vm.ExternalRunnerName == externalRunnerName {
			return *vm, nil
		}
	}
	return store.RunnerVM{}, store.ErrNotFound
}

func (l *trackingLedger) ListUnresolvedRunnerVMsForRepo(_ context.Context, repository string, scaleSetID int64, _ int) ([]store.RunnerVM, error) {
	l.unresolvedCalls = append(l.unresolvedCalls, repository)
	var out []store.RunnerVM
	for _, vm := range l.vms {
		if vm.Repository == repository && vm.ScaleSetID == scaleSetID && vm.UnknownOutcome {
			out = append(out, *vm)
		}
	}
	return out, nil
}

func (l *trackingLedger) ListExpiredUnclaimedRunnerVMsForRepo(_ context.Context, repository string, scaleSetID int64, now time.Time, _ int) ([]store.RunnerVM, error) {
	l.expiredRepoCalls = append(l.expiredRepoCalls, repository)
	var out []store.RunnerVM
	for _, vm := range l.expiredVMs {
		if vm.Repository == repository && vm.ScaleSetID == scaleSetID && store.UnclaimedExpired(*vmToPtr(vm), now) {
			out = append(out, vm)
		}
	}
	return out, nil
}

func vmToPtr(vm store.RunnerVM) *store.RunnerVM { return &vm }

var _ RepoScopedLedger = (*trackingLedger)(nil)
var _ RepoExpiredUnclaimedLister = (*trackingLedger)(nil)
var _ UnclaimedWorkflowRefLister = (*trackingLedger)(nil)

func newTrackingTestHandler(t *testing.T, ledger *trackingLedger, repo string, hilRefs []string, woke *int) (*Handler, *stubRunnerAdmin, *lifecycleStubProvider) {
	t.Helper()
	admin := &stubRunnerAdmin{exists: make(map[int]github.RunnerIdentity)}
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
	prov := &lifecycleStubProvider{statuses: make(map[string]string)}
	h, err := NewHandler(Options{
		Actor:                  "controller",
		Repository:             repo,
		ScaleSetID:             3,
		Provider:               "proxmox",
		InstanceIDs:            []string{"9020", "9025"},
		InstanceNames:          map[string]string{"9020": "ra8-lab-ci-9020", "9025": "ra8-lab-ci-9025"},
		RunnerNames:            map[string]string{"9020": "runner-9020", "9025": "runner-9025"},
		Location:               "pve1",
		Scope:                  "ra8-tf-lab",
		Storage:                "ra8-tf-lab",
		TemplateID:             "9001",
		TemplateName:           "ra8-lab-debian-template",
		TemplateDigest:         strings.Repeat("b", 40),
		CleanupApprovalID:      approvalID,
		HILAllowedWorkflowRefs: hilRefs,
		OnUnclaimedExpired: func() {
			if woke != nil {
				*woke++
			}
		},
	}, ledger, prov, directMetadataResolver{"eil-fpb-ra8e1": 148187275720, "build-cross": 148187275999}, &mintingStubBootstrapper{ledger: &ledger.multiVMDirectLedger, admin: admin}, obs, allowAllAdmission{})
	if err != nil {
		t.Fatalf("NewHandler() error = %v", err)
	}
	return h, admin, prov
}

func TestHandlerCompletedStolenCloningVMExpiresImmediatelyAndWakesReaper(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	t.Run("runner-bound cancellation with no stealing VM in ledger", func(t *testing.T) {
		ledger := &trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}
		woke := 0
		h, _, prov := newTrackingTestHandler(t, ledger, "bsikar/ra8-firmware", nil, &woke)

		cloningVM := &store.RunnerVM{
			ID:                "0195a3f1-7b4d-7000-8000-000000001001",
			State:             "stopped",
			Generation:        2,
			UnclaimedDeadline: now.Add(30 * time.Minute),
			RunnerVMInput: store.RunnerVMInput{
				ScaleSetID:      3,
				JobID:           "actions:148187275720",
				WorkflowRunID:   48187275720,
				WorkflowAttempt: 1,
				Repository:      "bsikar/ra8-firmware",
				WorkflowRef:     "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
				CommitSHA:       strings.Repeat("a", 40),
				Provider:        "proxmox",
				InstanceID:      "9020",
				Location:        "pve1",
				Scope:           "ra8-tf-lab",
				Storage:         "ra8-tf-lab",
				Name:            "ra8-lab-ci-9020",
				TemplateID:      "9001",
				TemplateName:    "ra8-lab-debian-template",
				TemplateDigest:  strings.Repeat("b", 40),
			},
		}
		ledger.vms = append(ledger.vms, cloningVM)
		prov.statuses[cloningVM.ID] = "stopped"

		stolenCancel := github.Job{
			Kind:          ghscaleset.MessageTypeJobCompleted,
			JobID:         "3a5b7c9d-1111-4000-8000-000000000001",
			WorkflowRunID: 48187275720,
			Owner:         "bsikar",
			Repository:    "ra8-firmware",
			WorkflowRef:   "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
			DisplayName:   "eil-fpb-ra8e1",
			EventName:     "push",
			RunnerID:      9999,
			RunnerName:    "runner-stealer",
			StartTime:     now.Add(-5 * time.Second),
			FinishTime:    now,
			Result:        "canceled",
		}
		if err := h.Process(ctx, github.Message{ScaleSetID: 3, Completed: []github.Job{stolenCancel}}); err != nil {
			t.Fatalf("Process(stolen cancel) error = %v", err)
		}
		if woke != 1 {
			t.Fatalf("OnUnclaimedExpired calls = %d, want 1", woke)
		}
		if !store.UnclaimedExpired(*cloningVM, time.Now().UTC()) {
			t.Fatalf("cloningVM UnclaimedDeadline = %s, want expired", cloningVM.UnclaimedDeadline)
		}

		// Replayed JobAssigned after immediate expiration must not start/boot the expired VM.
		if err := h.assigned(ctx, github.Job{
			Kind:          ghscaleset.MessageTypeJobAssigned,
			JobID:         cloningVM.JobID,
			WorkflowRunID: 48187275720,
			Owner:         "bsikar",
			Repository:    "ra8-firmware",
			WorkflowRef:   "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
			DisplayName:   "eil-fpb-ra8e1",
			EventName:     "push",
		}); err != nil {
			t.Fatalf("replayed assigned() on expired VM error = %v", err)
		}
		if cloningVM.State != "stopped" {
			t.Fatalf("replayed assigned() mutated expired VM state to %q, want stopped", cloningVM.State)
		}
	})

	t.Run("stealing runner in ledger drains stealer AND expires cloning VM", func(t *testing.T) {
		ledger := &trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}
		woke := 0
		h, admin, prov := newTrackingTestHandler(t, ledger, "bsikar/ra8-firmware", nil, &woke)

		cloningVM := &store.RunnerVM{
			ID:                "0195a3f1-7b4d-7000-8000-000000001002",
			State:             "stopped",
			Generation:        2,
			UnclaimedDeadline: now.Add(30 * time.Minute),
			RunnerVMInput: store.RunnerVMInput{
				ScaleSetID: 3, JobID: "actions:148187275720", WorkflowRunID: 48187275720,
				Repository: "bsikar/ra8-firmware", WorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
				CommitSHA: strings.Repeat("a", 40), Provider: "proxmox", InstanceID: "9020",
				Location: "pve1", Scope: "ra8-tf-lab", Storage: "ra8-tf-lab", Name: "ra8-lab-ci-9020",
				TemplateID: "9001", TemplateName: "ra8-lab-debian-template", TemplateDigest: strings.Repeat("b", 40),
			},
		}
		stealerVM := &store.RunnerVM{
			ID:                 "0195a3f1-7b4d-7000-8000-000000001003",
			State:              "registered",
			Generation:         4,
			ExternalRunnerID:   7586,
			ExternalRunnerName: "runner-9025",
			UnclaimedDeadline:  now.Add(2 * time.Minute),
			ClaimedAt:          &now,
			RunnerVMInput: store.RunnerVMInput{
				ScaleSetID: 3, JobID: "actions:999000", WorkflowRunID: 48187275700,
				Repository: "bsikar/ra8-firmware", WorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
				CommitSHA: strings.Repeat("a", 40), Provider: "proxmox", InstanceID: "9025",
				Location: "pve1", Scope: "ra8-tf-lab", Storage: "ra8-tf-lab", Name: "ra8-lab-ci-9025",
				TemplateID: "9001", TemplateName: "ra8-lab-debian-template", TemplateDigest: strings.Repeat("b", 40),
			},
		}
		ledger.vms = append(ledger.vms, cloningVM, stealerVM)
		prov.statuses[cloningVM.ID] = "stopped"
		prov.statuses[stealerVM.ID] = "running"
		admin.exists[7586] = github.RunnerIdentity{ID: 7586, Name: "runner-9025"}

		stolenCancel := github.Job{
			Kind:          ghscaleset.MessageTypeJobCompleted,
			JobID:         "3a5b7c9d-1111-4000-8000-000000000002",
			WorkflowRunID: 48187275720,
			Owner:         "bsikar",
			Repository:    "ra8-firmware",
			WorkflowRef:   "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
			DisplayName:   "eil-fpb-ra8e1",
			EventName:     "push",
			RunnerID:      7586,
			RunnerName:    "runner-9025",
			StartTime:     now.Add(-2 * time.Second),
			FinishTime:    now,
			Result:        "canceled",
		}
		if err := h.Process(ctx, github.Message{ScaleSetID: 3, Completed: []github.Job{stolenCancel}}); err != nil {
			t.Fatalf("Process(stolen cancel with stealer) error = %v", err)
		}
		if woke != 1 {
			t.Fatalf("OnUnclaimedExpired calls = %d, want 1", woke)
		}
		if !store.UnclaimedExpired(*cloningVM, time.Now().UTC()) {
			t.Fatalf("cloningVM UnclaimedDeadline = %s, want expired", cloningVM.UnclaimedDeadline)
		}
		if stealerVM.State != "released" {
			t.Fatalf("stealerVM state = %q, want released", stealerVM.State)
		}
	})
}

func TestHandlerCompletedStolenClaimedVMDoesNotDrainWrongRunner(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	ledger := &trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}
	woke := 0
	h, _, prov := newTrackingTestHandler(t, ledger, "bsikar/ra8-firmware", nil, &woke)

	claimedOtherJobVM := &store.RunnerVM{
		ID:                 "0195a3f1-7b4d-7000-8000-000000001004",
		State:              "registered",
		Generation:         3,
		ExternalRunnerID:   9020,
		ExternalRunnerName: "runner-9020",
		UnclaimedDeadline:  now.Add(2 * time.Minute),
		ClaimedAt:          &now,
		RunnerVMInput: store.RunnerVMInput{
			ScaleSetID:      3,
			JobID:           "actions:148187275721",
			WorkflowRunID:   48187275720,
			WorkflowAttempt: 1,
			Repository:      "bsikar/ra8-firmware",
			WorkflowRef:     "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
			CommitSHA:       strings.Repeat("a", 40),
			Provider:        "proxmox",
			InstanceID:      "9020",
			Location:        "pve1",
			Scope:           "ra8-tf-lab",
			Storage:         "ra8-tf-lab",
			Name:            "ra8-lab-ci-9020",
			TemplateID:      "9001",
			TemplateName:    "ra8-lab-debian-template",
			TemplateDigest:  strings.Repeat("b", 40),
		},
	}
	ledger.vms = append(ledger.vms, claimedOtherJobVM)
	prov.statuses[claimedOtherJobVM.ID] = "running"

	stolenCompleted := github.Job{
		Kind:          ghscaleset.MessageTypeJobCompleted,
		JobID:         claimedOtherJobVM.JobID,
		WorkflowRunID: 48187275720,
		Owner:         "bsikar",
		Repository:    "ra8-firmware",
		WorkflowRef:   "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
		DisplayName:   "eil-fpb-ra8e1",
		EventName:     "pull_request",
		RunnerID:      9998,
		RunnerName:    "runner-stealer-released",
		StartTime:     now.Add(-5 * time.Second),
		FinishTime:    now,
		Result:        "succeeded",
	}
	if err := h.Process(ctx, github.Message{ScaleSetID: 3, Completed: []github.Job{stolenCompleted}}); err != nil {
		t.Fatalf("Process(stolen completed against claimed VM) error = %v", err)
	}
	if woke != 0 {
		t.Fatalf("OnUnclaimedExpired calls = %d, want 0", woke)
	}
	if claimedOtherJobVM.State != "registered" || claimedOtherJobVM.CleanupRequested {
		t.Fatalf("claimedOtherJobVM mutated to state=%q cleanup=%v, want registered/false", claimedOtherJobVM.State, claimedOtherJobVM.CleanupRequested)
	}
}

func TestHandlerBootstrapTightensPostBootIdleTimeout(t *testing.T) {
	ctx := context.Background()
	ledger := &trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}
	h, _, _ := newTrackingTestHandler(t, ledger, "bsikar/ra8-firmware", nil, nil)

	if got := h.config.postBootIdleTimeout(); store.DefaultPostBootIdleTimeout != 2*time.Minute || got != 2*time.Minute {
		t.Fatalf("default postBootIdleTimeout = %s, want 2m", got)
	}

	job := github.Job{
		Kind:            ghscaleset.MessageTypeJobAssigned,
		JobID:           "job-boot-idle",
		RunnerRequestID: 44,
		WorkflowRunID:   5001,
		Owner:           "bsikar",
		Repository:      "ra8-firmware",
		WorkflowRef:     "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
		DisplayName:     "test-suites",
		EventName:       "push",
	}
	if err := h.Process(ctx, github.Message{ScaleSetID: 3, Assigned: []github.Job{job}}); err != nil {
		t.Fatalf("Process(assigned) error = %v", err)
	}
	if len(ledger.bootstrapEvidence) != 1 {
		t.Fatalf("bootstrapEvidence len = %d, want 1", len(ledger.bootstrapEvidence))
	}
	if got := ledger.bootstrapEvidence[0].PostBootIdleTimeout; got != 2*time.Minute {
		t.Fatalf("PostBootIdleTimeout = %s, want 2m", got)
	}
	if len(ledger.vms) != 1 {
		t.Fatalf("vms len = %d, want 1", len(ledger.vms))
	}
	remaining := time.Until(ledger.vms[0].UnclaimedDeadline)
	if remaining > 2*time.Minute+time.Second || remaining <= 0 {
		t.Fatalf("post-boot remaining UnclaimedDeadline = %s, want <= 2m", remaining)
	}

	// Invalid post-boot idle timeout is rejected by NewHandler.
	badOpts := h.config
	badOpts.PostBootIdleTimeout = 5 * time.Second
	if _, err := NewHandler(badOpts, ledger, h.vms, h.metadata, h.bootstrap, h.runners, h.admission); err == nil {
		t.Fatal("NewHandler accepted PostBootIdleTimeout below MinPostBootIdleTimeout")
	}
}

func TestHandlerIsolatesDevRunnerFromMainHILJobs(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	mainRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	devRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev"

	ledger := &trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}
	woke := 0
	h, _, _ := newTrackingTestHandler(t, ledger, "bsikar/ra8-firmware", []string{mainRef}, &woke)

	devVM := &store.RunnerVM{
		ID:                 "0195a3f1-7b4d-7000-8000-000000002001",
		State:              "running",
		Generation:         3,
		ExternalRunnerID:   7586,
		ExternalRunnerName: "runner-9025",
		UnclaimedDeadline:  now.Add(2 * time.Minute),
		RunnerVMInput: store.RunnerVMInput{
			ScaleSetID: 3, JobID: "actions:148187275001", WorkflowRunID: 48187275001,
			Repository: "bsikar/ra8-firmware", WorkflowRef: devRef,
			CommitSHA: strings.Repeat("a", 40), Provider: "proxmox", InstanceID: "9025",
			Location: "pve1", Scope: "ra8-tf-lab", Storage: "ra8-tf-lab", Name: "ra8-lab-ci-9025",
			TemplateID: "9001", TemplateName: "ra8-lab-debian-template", TemplateDigest: strings.Repeat("b", 40),
		},
	}
	ledger.vms = append(ledger.vms, devVM)

	mainCrossClaim := github.Job{
		Kind:          ghscaleset.MessageTypeJobStarted,
		JobID:         "main-build-cross-1",
		WorkflowRunID: 48226704809,
		Owner:         "bsikar",
		Repository:    "ra8-firmware",
		WorkflowRef:   mainRef,
		DisplayName:   "build-cross",
		EventName:     "push",
		RunnerID:      7586,
		RunnerName:    "runner-9025",
	}

	err := h.started(ctx, mainCrossClaim)
	if !errors.Is(err, github.ErrJobRejected) {
		t.Fatalf("started(dev runner claiming main build-cross) = %v, want errors.Is(_, github.ErrJobRejected)", err)
	}
	if devVM.ClaimedAt != nil {
		t.Fatal("devVM must not be claimed by main job")
	}
	if !store.UnclaimedExpired(*devVM, time.Now().UTC()) || woke != 1 {
		t.Fatalf("devVM should be expired immediately after cross-claim attempt: deadline=%s woke=%d", devVM.UnclaimedDeadline, woke)
	}

	// Handler.Process must reject without crashing the controller loop.
	if err := h.Process(ctx, github.Message{ScaleSetID: 3, Started: []github.Job{mainCrossClaim}}); err != nil {
		t.Fatalf("Process(cross-branch started) error = %v, want nil (logged job_rejected)", err)
	}
}

func TestHandlerAndReaperScopeScaleSetByRepository(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	ledger := &trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}
	h, _, _ := newTrackingTestHandler(t, ledger, "bsikar/ra8-firmware", nil, nil)

	fwUnresolved := &store.RunnerVM{
		ID: "0195a3f1-7b4d-7000-8000-000000003001", State: "cloning", UnknownOutcome: true,
		RunnerVMInput: store.RunnerVMInput{
			ScaleSetID: 3, JobID: "shared-job-1", WorkflowRunID: 100,
			Repository: "bsikar/ra8-firmware", WorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main",
			CommitSHA: strings.Repeat("a", 40), Provider: "proxmox", InstanceID: "9020",
			Location: "pve1", Scope: "ra8-tf-lab", Storage: "ra8-tf-lab", Name: "ra8-lab-ci-9020",
			TemplateID: "9001", TemplateName: "ra8-lab-debian-template", TemplateDigest: strings.Repeat("b", 40),
		},
	}
	emuUnresolved := &store.RunnerVM{
		ID: "0195a3f1-7b4d-7000-8000-000000003002", State: "cloning", UnknownOutcome: true,
		RunnerVMInput: store.RunnerVMInput{
			ScaleSetID: 3, JobID: "shared-job-1", WorkflowRunID: 200,
			Repository: "bsikar/ra8-emulator", WorkflowRef: "bsikar/ra8-emulator/.github/workflows/ci.yml@refs/heads/main",
			CommitSHA: strings.Repeat("c", 40), Provider: "proxmox", InstanceID: "9025",
			Location: "pve1", Scope: "ra8-tf-lab", Storage: "ra8-tf-lab", Name: "ra8-lab-ci-9025",
			TemplateID: "9001", TemplateName: "ra8-lab-debian-template", TemplateDigest: strings.Repeat("b", 40),
		},
	}
	// Mark fw as having no CurrentOperationID so Reconcile no-ops cleanly; we assert which repo was queried.
	fwUnresolved.UnknownOutcome = false
	ledger.vms = append(ledger.vms, fwUnresolved, emuUnresolved)

	if err := h.Reconcile(ctx, github.Statistics{}); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if len(ledger.unresolvedCalls) != 1 || ledger.unresolvedCalls[0] != "bsikar/ra8-firmware" {
		t.Fatalf("ListUnresolvedRunnerVMsForRepo calls = %v, want [bsikar/ra8-firmware]", ledger.unresolvedCalls)
	}

	// Foreign repository job on the same scale_set_id is rejected without reserving a VM.
	before := len(ledger.vms)
	foreignMsg := github.Message{
		ScaleSetID: 3,
		Assigned: []github.Job{{
			Kind:            ghscaleset.MessageTypeJobAssigned,
			JobID:           "emu-job",
			RunnerRequestID: 10,
			WorkflowRunID:   300,
			Owner:           "bsikar",
			Repository:      "ra8-emulator",
			WorkflowRef:     "bsikar/ra8-emulator/.github/workflows/ci.yml@refs/heads/main",
			DisplayName:     "suites",
			EventName:       "push",
		}},
	}
	if err := h.Process(ctx, foreignMsg); err != nil {
		t.Fatalf("Process(foreign repo) error = %v", err)
	}
	if len(ledger.vms) != before {
		t.Fatalf("foreign repo reserved %d VMs, want 0", len(ledger.vms)-before)
	}

	// Reaper queries only bsikar/ra8-firmware and skips bsikar/ra8-emulator.
	fwExpired := *fwUnresolved
	fwExpired.ID = "0195a3f1-7b4d-7000-8000-000000003003"
	fwExpired.State = "reserved"
	fwExpired.UnclaimedDeadline = now.Add(-time.Minute)
	emuExpired := *emuUnresolved
	emuExpired.ID = "0195a3f1-7b4d-7000-8000-000000003004"
	emuExpired.State = "reserved"
	emuExpired.UnknownOutcome = false
	emuExpired.UnclaimedDeadline = now.Add(-time.Minute)
	ledger.expiredVMs = []store.RunnerVM{fwExpired, emuExpired}
	ledger.vms = append(ledger.vms, &fwExpired, &emuExpired)

	revoker := &recordingUnclaimedRevoker{}
	report, err := h.ReapUnclaimed(ctx, revoker)
	if err != nil {
		t.Fatalf("ReapUnclaimed() error = %v", err)
	}
	if report.Scanned != 1 || report.Reaped != 1 {
		t.Fatalf("unexpected reap report: %+v", report)
	}
	if len(ledger.expiredRepoCalls) != 1 || ledger.expiredRepoCalls[0] != "bsikar/ra8-firmware" {
		t.Fatalf("ListExpiredUnclaimedRunnerVMsForRepo calls = %v, want [bsikar/ra8-firmware]", ledger.expiredRepoCalls)
	}
}

func TestHandlerAllowsUnprivilegedCrossPRDispatchWhileIsolatingHIL(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	mainRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	relRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/release"
	prARef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4359/merge"
	prBRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4368/merge"

	t.Run("unprivileged PR runner claims and completes another PR job", func(t *testing.T) {
		ledger := &trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}
		woke := 0
		h, admin, prov := newTrackingTestHandler(t, ledger, "bsikar/ra8-firmware", []string{mainRef}, &woke)

		prVM := &store.RunnerVM{
			ID:                 "0195a3f1-7b4d-7000-8000-000000005001",
			State:              "running",
			Generation:         3,
			ExternalRunnerID:   8461,
			ExternalRunnerName: "runner-9025",
			UnclaimedDeadline:  now.Add(5 * time.Minute),
			RunnerVMInput: store.RunnerVMInput{
				ScaleSetID: 3, JobID: "actions:150000001", WorkflowRunID: 488000001,
				Repository: "bsikar/ra8-firmware", WorkflowRef: prARef,
				CommitSHA: strings.Repeat("a", 40), Provider: "proxmox", InstanceID: "9025",
				Location: "pve1", Scope: "ra8-tf-lab", Storage: "ra8-tf-lab", Name: "ra8-lab-ci-9025",
				TemplateID: "9001", TemplateName: "ra8-lab-debian-template", TemplateDigest: strings.Repeat("b", 40),
			},
		}
		ledger.vms = append(ledger.vms, prVM)
		prov.statuses[prVM.ID] = "running"
		admin.exists[8461] = github.RunnerIdentity{ID: 8461, Name: "runner-9025"}

		startedJob := github.Job{
			Kind:          ghscaleset.MessageTypeJobStarted,
			JobID:         "pr-b-job-1",
			WorkflowRunID: 488000002,
			Owner:         "bsikar",
			Repository:    "ra8-firmware",
			WorkflowRef:   prBRef,
			DisplayName:   "test-suites",
			EventName:     "pull_request",
			RunnerID:      8461,
			RunnerName:    "runner-9025",
		}
		if err := h.started(ctx, startedJob); err != nil {
			t.Fatalf("started(unprivileged PR->PR) error = %v", err)
		}
		if prVM.State != "registered" || prVM.ClaimedAt == nil || woke != 0 {
			t.Fatalf("prVM after cross-PR start: state=%q claimed=%v woke=%d, want registered/non-nil/0", prVM.State, prVM.ClaimedAt, woke)
		}

		completedJob := startedJob
		completedJob.Kind = ghscaleset.MessageTypeJobCompleted
		completedJob.StartTime = now.Add(-10 * time.Second)
		completedJob.FinishTime = now
		completedJob.Result = "succeeded"
		if err := h.Process(ctx, github.Message{ScaleSetID: 3, Completed: []github.Job{completedJob}}); err != nil {
			t.Fatalf("Process(cross-PR completed) error = %v", err)
		}
		if prVM.State != "released" {
			t.Fatalf("prVM state after cross-PR completion = %q, want released", prVM.State)
		}
	})

	t.Run("main HIL runner rejects unprivileged PR job", func(t *testing.T) {
		ledger := &trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}
		woke := 0
		h, _, _ := newTrackingTestHandler(t, ledger, "bsikar/ra8-firmware", []string{mainRef, relRef}, &woke)

		mainVM := &store.RunnerVM{
			ID:                 "0195a3f1-7b4d-7000-8000-000000005002",
			State:              "running",
			Generation:         3,
			ExternalRunnerID:   8462,
			ExternalRunnerName: "runner-9025",
			UnclaimedDeadline:  now.Add(5 * time.Minute),
			RunnerVMInput: store.RunnerVMInput{
				ScaleSetID: 3, JobID: "actions:150000002", WorkflowRunID: 488000003,
				Repository: "bsikar/ra8-firmware", WorkflowRef: mainRef,
				CommitSHA: strings.Repeat("a", 40), Provider: "proxmox", InstanceID: "9025",
				Location: "pve1", Scope: "ra8-tf-lab", Storage: "ra8-tf-lab", Name: "ra8-lab-ci-9025",
				TemplateID: "9001", TemplateName: "ra8-lab-debian-template", TemplateDigest: strings.Repeat("b", 40),
			},
		}
		ledger.vms = append(ledger.vms, mainVM)

		prClaim := github.Job{
			Kind:          ghscaleset.MessageTypeJobStarted,
			JobID:         "pr-claim-main",
			WorkflowRunID: 488000004,
			Owner:         "bsikar",
			Repository:    "ra8-firmware",
			WorkflowRef:   prBRef,
			DisplayName:   "test-suites",
			EventName:     "pull_request",
			RunnerID:      8462,
			RunnerName:    "runner-9025",
		}
		if err := h.started(ctx, prClaim); !errors.Is(err, github.ErrJobRejected) {
			t.Fatalf("started(main HIL runner claiming PR job) = %v, want ErrJobRejected", err)
		}
		if mainVM.ClaimedAt != nil || !store.UnclaimedExpired(*mainVM, time.Now().UTC()) || woke != 1 {
			t.Fatalf("mainVM should stay unclaimed and expire immediately: claimed=%v deadline=%s woke=%d", mainVM.ClaimedAt, mainVM.UnclaimedDeadline, woke)
		}
	})

	t.Run("distinct HIL refs stay isolated from each other", func(t *testing.T) {
		ledger := &trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}
		woke := 0
		h, _, _ := newTrackingTestHandler(t, ledger, "bsikar/ra8-firmware", []string{mainRef, relRef}, &woke)

		mainVM := &store.RunnerVM{
			ID:                 "0195a3f1-7b4d-7000-8000-000000005003",
			State:              "running",
			Generation:         3,
			ExternalRunnerID:   8463,
			ExternalRunnerName: "runner-9025",
			UnclaimedDeadline:  now.Add(5 * time.Minute),
			RunnerVMInput: store.RunnerVMInput{
				ScaleSetID: 3, JobID: "actions:150000003", WorkflowRunID: 488000005,
				Repository: "bsikar/ra8-firmware", WorkflowRef: mainRef,
				CommitSHA: strings.Repeat("a", 40), Provider: "proxmox", InstanceID: "9025",
				Location: "pve1", Scope: "ra8-tf-lab", Storage: "ra8-tf-lab", Name: "ra8-lab-ci-9025",
				TemplateID: "9001", TemplateName: "ra8-lab-debian-template", TemplateDigest: strings.Repeat("b", 40),
			},
		}
		ledger.vms = append(ledger.vms, mainVM)

		relClaim := github.Job{
			Kind:          ghscaleset.MessageTypeJobStarted,
			JobID:         "rel-claim-main",
			WorkflowRunID: 488000006,
			Owner:         "bsikar",
			Repository:    "ra8-firmware",
			WorkflowRef:   relRef,
			DisplayName:   "build-cross",
			EventName:     "push",
			RunnerID:      8463,
			RunnerName:    "runner-9025",
		}
		if err := h.started(ctx, relClaim); !errors.Is(err, github.ErrJobRejected) {
			t.Fatalf("started(main HIL runner claiming release HIL job) = %v, want ErrJobRejected", err)
		}
		if mainVM.ClaimedAt != nil || woke != 1 {
			t.Fatalf("mainVM should stay unclaimed and wake reaper: claimed=%v woke=%d", mainVM.ClaimedAt, woke)
		}
	})
}

func TestHandlerDefersConflictingHILBranchDispatch(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	mainRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	relRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/release"
	devRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev"
	prRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/99/merge"

	makeVM := func(id, jobID, ref string, claimed *time.Time, state string) *store.RunnerVM {
		return &store.RunnerVM{
			ID:                id,
			State:             state,
			Generation:        2,
			ClaimedAt:         claimed,
			UnclaimedDeadline: now.Add(5 * time.Minute),
			RunnerVMInput: store.RunnerVMInput{
				ScaleSetID: 3, JobID: jobID, WorkflowRunID: 700001,
				Repository: "bsikar/ra8-firmware", WorkflowRef: ref,
				CommitSHA: strings.Repeat("a", 40), Provider: "proxmox", InstanceID: "9020",
				Location: "pve1", Scope: "ra8-tf-lab", Storage: "ra8-tf-lab", Name: "ra8-lab-ci-9020",
				TemplateID: "9001", TemplateName: "ra8-lab-debian-template", TemplateDigest: strings.Repeat("b", 40),
			},
		}
	}
	makeAssigned := func(jobID string, runID int64, ref string) github.Job {
		return github.Job{
			Kind:            ghscaleset.MessageTypeJobAssigned,
			JobID:           jobID,
			RunnerRequestID: runID,
			WorkflowRunID:   runID,
			Owner:           "bsikar",
			Repository:      "ra8-firmware",
			WorkflowRef:     ref,
			DisplayName:     "test-suites",
			EventName:       "push",
		}
	}

	t.Run("defers dev when main runner is unclaimed", func(t *testing.T) {
		ledger := &trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}
		ledger.vms = append(ledger.vms, makeVM("0195a3f1-7b4d-7000-8000-000000006001", "main-1", mainRef, nil, "running"))
		h, _, _ := newTrackingTestHandler(t, ledger, "bsikar/ra8-firmware", []string{mainRef, relRef}, nil)

		_, err := h.reservation(ctx, makeAssigned("dev-1", 700002, devRef))
		if !errors.Is(err, ErrHILBranchConflict) || !errors.Is(err, store.ErrCapacityReached) {
			t.Fatalf("reservation(dev while main unclaimed) = %v, want ErrHILBranchConflict / ErrCapacityReached", err)
		}
	})

	t.Run("defers main when dev runner is unclaimed", func(t *testing.T) {
		ledger := &trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}
		ledger.vms = append(ledger.vms, makeVM("0195a3f1-7b4d-7000-8000-000000006002", "dev-1", devRef, nil, "running"))
		h, _, _ := newTrackingTestHandler(t, ledger, "bsikar/ra8-firmware", []string{mainRef, relRef}, nil)

		_, err := h.reservation(ctx, makeAssigned("main-1", 700003, mainRef))
		if !errors.Is(err, ErrHILBranchConflict) {
			t.Fatalf("reservation(main while dev unclaimed) = %v, want ErrHILBranchConflict", err)
		}
	})

	t.Run("defers distinct HIL ref when main runner is unclaimed", func(t *testing.T) {
		ledger := &trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}
		ledger.vms = append(ledger.vms, makeVM("0195a3f1-7b4d-7000-8000-000000006003", "main-1", mainRef, nil, "running"))
		h, _, _ := newTrackingTestHandler(t, ledger, "bsikar/ra8-firmware", []string{mainRef, relRef}, nil)

		_, err := h.reservation(ctx, makeAssigned("rel-1", 700004, relRef))
		if !errors.Is(err, ErrHILBranchConflict) {
			t.Fatalf("reservation(release while main unclaimed) = %v, want ErrHILBranchConflict", err)
		}
	})

	t.Run("allows same HIL ref, PR-to-dev, and claimed or released opposite domain", func(t *testing.T) {
		ledger := &trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}
		claimedAt := now
		ledger.vms = append(ledger.vms,
			makeVM("0195a3f1-7b4d-7000-8000-000000006004", "main-claimed", mainRef, &claimedAt, "registered"),
			makeVM("0195a3f1-7b4d-7000-8000-000000006005", "dev-released", devRef, nil, "released"),
		)
		h, _, _ := newTrackingTestHandler(t, ledger, "bsikar/ra8-firmware", []string{mainRef, relRef}, nil)

		if err := h.checkBranchDispatchAdmission(ctx, "bsikar/ra8-firmware", makeAssigned("dev-2", 700005, devRef)); err != nil {
			t.Fatalf("expected dev allowed when main is claimed and prior dev is released, got %v", err)
		}
		ledger.vms = append(ledger.vms, makeVM("0195a3f1-7b4d-7000-8000-000000006006", "dev-unclaimed", devRef, nil, "running"))
		if err := h.checkBranchDispatchAdmission(ctx, "bsikar/ra8-firmware", makeAssigned("pr-1", 700006, prRef)); err != nil {
			t.Fatalf("expected unprivileged PR allowed alongside unclaimed dev, got %v", err)
		}
		ledger.vms = append(ledger.vms, makeVM("0195a3f1-7b4d-7000-8000-000000006007", "main-unclaimed", mainRef, nil, "running"))
		ledger.vms = ledger.vms[:len(ledger.vms)-2]
		ledger.vms = append(ledger.vms, makeVM("0195a3f1-7b4d-7000-8000-000000006007", "main-unclaimed", mainRef, nil, "running"))
		if err := h.checkBranchDispatchAdmission(ctx, "bsikar/ra8-firmware", makeAssigned("main-2", 700007, mainRef)); err != nil {
			t.Fatalf("expected same HIL ref allowed alongside unclaimed main, got %v", err)
		}
	})

	t.Run("fails closed on lister error and skips check when non-HIL", func(t *testing.T) {
		ledger := &trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger(), unclaimedRefErr: errors.New("db down")}
		hHIL, _, _ := newTrackingTestHandler(t, ledger, "bsikar/ra8-firmware", []string{mainRef}, nil)
		if _, err := hHIL.reservation(ctx, makeAssigned("dev-3", 700008, devRef)); err == nil {
			t.Fatal("expected error when ListActiveUnclaimedWorkflowRefs fails")
		}
		hNonHIL, _, _ := newTrackingTestHandler(t, ledger, "bsikar/ra8-firmware", nil, nil)
		if err := hNonHIL.checkBranchDispatchAdmission(ctx, "bsikar/ra8-firmware", makeAssigned("dev-4", 700009, devRef)); err != nil {
			t.Fatalf("expected non-HIL handler to skip branch check, got %v", err)
		}
	})
}
