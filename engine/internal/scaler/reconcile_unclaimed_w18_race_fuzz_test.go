// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

type w18RegistrationRevoker struct {
	mu      sync.Mutex
	removed bool
	err     error
	calls   int
	lastRef github.RunnerRef
}

func (r *w18RegistrationRevoker) Revoke(_ context.Context, ref github.RunnerRef) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	r.lastRef = ref
	return r.removed, r.err
}

type w18GuestDestroyer struct {
	mu    sync.Mutex
	calls int
	err   error
}

func (d *w18GuestDestroyer) DestroyUnclaimedGuest(_ context.Context, _ store.RunnerVM) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls++
	return d.err
}

type w18LeaseReleaser struct {
	mu    sync.Mutex
	calls int
	err   error
}

func (l *w18LeaseReleaser) ReleaseReservationLease(_ context.Context, _ store.RunnerVM) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls++
	return l.err
}

type w18ReservationCloser struct {
	mu       sync.Mutex
	returned store.RunnerVM
	err      error
}

func (c *w18ReservationCloser) ReleaseUnclaimedRunnerVM(_ context.Context, _, _ string) (store.RunnerVM, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.returned, c.err
}

type w18UnclaimedLedger struct {
	Ledger
	mu     sync.Mutex
	vm     store.RunnerVM
	getErr error
	ops    []string
}

func (l *w18UnclaimedLedger) GetRunnerVM(_ context.Context, _ string) (store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.getErr != nil {
		return store.RunnerVM{}, l.getErr
	}
	return l.vm, nil
}

func (l *w18UnclaimedLedger) MarkRunnerVMDraining(_ context.Context, _ string, _ string, _ int64) (store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.vm.CleanupRequested = true
	if l.vm.State == "running" {
		l.vm.State = "draining"
	}
	return l.vm, nil
}

func (l *w18UnclaimedLedger) BeginRunnerVMOperation(_ context.Context, _ string, _ string, _ int64, kind string, _ store.RunnerVMSafetyEvidence) (store.RunnerVMOperation, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ops = append(l.ops, kind)
	return store.RunnerVMOperation{
		ID:         "0195f800-0000-7000-8000-0000000000aa",
		RunnerVMID: l.vm.ID,
		Kind:       kind,
		Status:     "in_progress",
	}, nil
}

func (l *w18UnclaimedLedger) RecordRunnerVMProviderTaskID(_ context.Context, _, _ string, _ int64, _, _ string) error {
	return nil
}

func (l *w18UnclaimedLedger) ResolveRunnerVMOperation(_ context.Context, _, _ string, _ int64, _ string, res store.RunnerVMResolution) (store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if res.Outcome == "succeeded" {
		switch l.ops[len(l.ops)-1] {
		case "stop":
			l.vm.State = "stopped"
		case "destroy":
			l.vm.State = "released"
		}
	}
	l.vm.Generation++
	return l.vm, nil
}

type w18UnclaimedProvider struct {
	scaleset.Provider
	mu      sync.Mutex
	vm      scaleset.VM
	getErr  error
	stopErr error
	destErr error
	stopCnt int
	destCnt int
}

func (p *w18UnclaimedProvider) Get(_ context.Context, _ scaleset.Identity) (scaleset.VM, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.getErr != nil {
		return scaleset.VM{}, p.getErr
	}
	return p.vm, nil
}

func (p *w18UnclaimedProvider) Stop(_ context.Context, _ scaleset.Action, _ scaleset.Identity, _ scaleset.IdleProof) (scaleset.Result, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopCnt++
	if p.stopErr != nil {
		return scaleset.Result{}, p.stopErr
	}
	p.vm.Status = "stopped"
	vmCopy := p.vm
	return scaleset.Result{VM: &vmCopy, ProviderTaskID: "task-stop"}, nil
}

func (p *w18UnclaimedProvider) Destroy(_ context.Context, _ scaleset.Action, _ scaleset.Identity, _ scaleset.DestroyProof) (scaleset.Result, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.destCnt++
	if p.destErr != nil {
		return scaleset.Result{}, p.destErr
	}
	return scaleset.Result{ProviderTaskID: "task-destroy"}, nil
}

type w18RunnerAdmin struct {
	mu        sync.Mutex
	runners   map[int]github.RunnerIdentity
	lookupErr error
	removeErr error
}

func (a *w18RunnerAdmin) RunnerByID(_ context.Context, id int) (github.RunnerIdentity, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lookupErr != nil {
		return github.RunnerIdentity{}, false, a.lookupErr
	}
	r, ok := a.runners[id]
	return r, ok, nil
}

func (a *w18RunnerAdmin) RemoveRunner(_ context.Context, id int) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.removeErr != nil {
		return a.removeErr
	}
	delete(a.runners, id)
	return nil
}

func TestW18ReconcileObservedGuestsAndReleasedReservation(t *testing.T) {
	reservations := []store.RunnerVM{
		{ID: "r-unassigned", InstanceID: ""},
		{ID: "r-match", InstanceID: "vm-101", Location: "pve1", Scope: "ci", Name: "runner-101"},
		{ID: "r-drift", InstanceID: "vm-102", Location: "pve1", Scope: "ci", Name: "runner-102"},
		{ID: "r-absent", InstanceID: "vm-103", Location: "pve1", Scope: "ci", Name: "runner-103"},
	}
	observed := []scaleset.VM{
		{Identity: scaleset.Identity{InstanceID: "vm-101", Location: "pve1", Scope: "ci", Name: "runner-101"}, Status: "running"},
		{Identity: scaleset.Identity{InstanceID: "vm-102", Location: "pve1", Scope: "ci", Name: "runner-other"}, Status: "stopped"},
		{Identity: scaleset.Identity{InstanceID: "vm-199", Location: "pve1", Scope: "ci", Name: "rogue-199"}, Status: "running"},
	}
	report, err := reconcileObservedGuests(observed, reservations)
	if err != nil {
		t.Fatalf("reconcileObservedGuests: %v", err)
	}
	if report.Clean() || report.Accounted != 1 || report.Unassigned != 1 || report.Absent != 1 ||
		len(report.Drifted) != 1 || len(report.Unaccounted) != 1 || report.Unaccounted[0].Identity.InstanceID != "vm-199" {
		t.Fatalf("unexpected guestReconciliation: %+v", report)
	}

	cleanReport, err := reconcileObservedGuests(observed[:1], reservations[:2])
	if err != nil || !cleanReport.Clean() || cleanReport.Accounted != 1 || cleanReport.Unassigned != 1 {
		t.Fatalf("expected clean report, got %+v, %v", cleanReport, err)
	}

	// Duplicate reservation claims, unusable observed guest ID, duplicate observed guest ID
	if _, err := reconcileObservedGuests(nil, []store.RunnerVM{{ID: "a", InstanceID: "vm-1"}, {ID: "b", InstanceID: "vm-1"}}); !errors.Is(err, errGuestSetAmbiguous) {
		t.Fatalf("duplicate reservation expected errGuestSetAmbiguous, got %v", err)
	}
	if _, err := reconcileObservedGuests([]scaleset.VM{{Identity: scaleset.Identity{InstanceID: ""}}}, nil); !errors.Is(err, errGuestSetUnusable) {
		t.Fatalf("missing observed ID expected errGuestSetUnusable, got %v", err)
	}
	if _, err := reconcileObservedGuests([]scaleset.VM{
		{Identity: scaleset.Identity{InstanceID: "vm-5"}},
		{Identity: scaleset.Identity{InstanceID: "vm-5"}},
	}, nil); !errors.Is(err, errGuestSetAmbiguous) {
		t.Fatalf("duplicate observed ID expected errGuestSetAmbiguous, got %v", err)
	}

	// checkReleasedReservation
	if err := checkReleasedReservation("", store.RunnerVM{}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("empty asked expected ErrInvalid, got %v", err)
	}
	if err := checkReleasedReservation("r1", store.RunnerVM{ID: "r2", State: "released"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("mismatched ID expected ErrConflict, got %v", err)
	}
	if err := checkReleasedReservation("r1", store.RunnerVM{ID: "r1", State: "stopped"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("non-released state expected ErrConflict, got %v", err)
	}
	if err := checkReleasedReservation("r1", store.RunnerVM{ID: "r1", State: "released"}); err != nil {
		t.Fatalf("valid released check failed: %v", err)
	}
}

func TestW18UnclaimedRevocationAndDestroyerLifecycle(t *testing.T) {
	reg := &w18RegistrationRevoker{}
	dest := &w18GuestDestroyer{}
	lease := &w18LeaseReleaser{}
	closer := &w18ReservationCloser{returned: store.RunnerVM{ID: "0195f800-0000-7000-8000-000000000001", State: "released"}}

	if _, err := NewUnclaimedRevocation("", reg, dest, lease, closer); err == nil {
		t.Fatal("empty actor should fail")
	}
	if _, err := NewUnclaimedRevocation("reaper", nil, dest, lease, closer); err == nil {
		t.Fatal("nil dependency should fail")
	}
	rev, err := NewUnclaimedRevocation("reaper", reg, dest, lease, closer)
	if err != nil {
		t.Fatalf("NewUnclaimedRevocation: %v", err)
	}

	// runnerRef bounds
	if _, err := runnerRef(store.RunnerVM{ID: "r1", ExternalRunnerID: -1}); err == nil {
		t.Fatal("negative runner ID should fail runnerRef")
	}
	if _, err := runnerRef(store.RunnerVM{ID: "r1", ExternalRunnerID: math.MaxInt32 + 1}); err == nil {
		t.Fatal("overflow runner ID should fail runnerRef")
	}

	vmReserved := store.RunnerVM{
		ID:                 "0195f800-0000-7000-8000-000000000001",
		InstanceID:         "vm-201",
		State:              "reserved",
		ExternalRunnerID:   55,
		ExternalRunnerName: "runner-vm-201",
	}
	if err := rev.RevokeRegistration(context.Background(), vmReserved); err != nil {
		t.Fatalf("RevokeRegistration: %v", err)
	}
	// Reserved state has no cloned guest -> DestroyGuest skips destroyer.
	if err := rev.DestroyGuest(context.Background(), vmReserved); err != nil || dest.calls != 0 {
		t.Fatalf("reserved DestroyGuest should no-op: err=%v calls=%d", err, dest.calls)
	}
	vmRunning := vmReserved
	vmRunning.State = "running"
	if err := rev.DestroyGuest(context.Background(), vmRunning); err != nil || dest.calls != 1 {
		t.Fatalf("running DestroyGuest should call destroyer: err=%v calls=%d", err, dest.calls)
	}
	if err := rev.ReleaseLease(context.Background(), vmRunning); err != nil || lease.calls != 1 {
		t.Fatalf("ReleaseLease: err=%v calls=%d", err, lease.calls)
	}
	if err := rev.AbandonAttempt(context.Background(), vmRunning); err != nil {
		t.Fatalf("AbandonAttempt: %v", err)
	}

	// UnclaimedDestroyer guards & end-to-end stop + destroy
	if _, err := NewUnclaimedDestroyer(nil, reg); err == nil {
		t.Fatal("nil handler should fail NewUnclaimedDestroyer")
	}
	claimedTime := time.Now().UTC()
	if done, err := unclaimedDestroyable(store.RunnerVM{State: "released"}); err != nil || !done {
		t.Fatalf("released unclaimedDestroyable = %v, %v", done, err)
	}
	if _, err := unclaimedDestroyable(store.RunnerVM{ID: "r1", State: "running", ClaimedAt: &claimedTime}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("claimed unclaimedDestroyable expected ErrConflict, got %v", err)
	}
	if _, err := unclaimedDestroyable(store.RunnerVM{ID: "r1", State: "running", UnknownOutcome: true}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("unknownOutcome unclaimedDestroyable expected ErrConflict, got %v", err)
	}
	if done, err := unclaimedDestroyable(store.RunnerVM{ID: "r1", State: "reserved"}); err != nil || !done {
		t.Fatalf("reserved unclaimedDestroyable = %v, %v", done, err)
	}
	if claimedAt(store.RunnerVM{}) != "an unknown time" {
		t.Fatal("claimedAt nil mismatch")
	}
	if _, err := unclaimedSafety(store.RunnerVM{ID: "r1", ClaimedAt: &claimedTime}, time.Now()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("claimed unclaimedSafety expected ErrConflict, got %v", err)
	}
	if _, err := unclaimedSafety(store.RunnerVM{ID: "r1"}, time.Time{}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("zero time unclaimedSafety expected ErrInvalid, got %v", err)
	}

	resID := "0195f800-0000-7000-8000-000000000002"
	approvalID := "0195f800-0000-7000-8000-000000000099"
	digest := strings.Repeat("a", 40)
	ledger := &w18UnclaimedLedger{
		vm: store.RunnerVM{
			ID:                 resID,
			ScaleSetID:         7,
			Provider:           "proxmox",
			InstanceID:         "vm-202",
			Name:               "runner-202",
			Location:           "pve1",
			Scope:              "ci",
			Storage:            "nvme",
			State:              "running",
			Generation:         1,
			ExternalRunnerID:   77,
			ExternalRunnerName: "runner-vm-202",
		},
	}
	prov := &w18UnclaimedProvider{
		vm: scaleset.VM{
			Identity:     scaleset.Identity{InstanceID: "vm-202", Location: "pve1", Scope: "ci", Name: "runner-202"},
			Status:       "running",
			ConfigDigest: digest,
		},
	}
	h := &Handler{
		config: Options{
			Actor:             "reaper",
			ScaleSetID:        7,
			Provider:          "proxmox",
			InstanceIDs:       []string{"vm-202"},
			InstanceNames:     map[string]string{"vm-202": "runner-202"},
			Location:          "pve1",
			Scope:             "ci",
			Storage:           "nvme",
			CleanupApprovalID: approvalID,
		},
		ledger: ledger,
		vms:    prov,
	}
	destroyer, err := h.UnclaimedDestroyer(reg)
	if err != nil {
		t.Fatalf("h.UnclaimedDestroyer: %v", err)
	}

	// If forge says registration was still live (removed=true), abort with ErrUnclaimedIncomplete.
	reg.removed = true
	if err := destroyer.DestroyUnclaimedGuest(context.Background(), ledger.vm); !errors.Is(err, ErrUnclaimedIncomplete) {
		t.Fatalf("live registration expected ErrUnclaimedIncomplete, got %v", err)
	}

	// Now registration is gone -> MarkRunnerVMDraining -> stop -> destroy!
	reg.removed = false
	if err := destroyer.DestroyUnclaimedGuest(context.Background(), ledger.vm); err != nil {
		t.Fatalf("DestroyUnclaimedGuest full path: %v", err)
	}
	if prov.stopCnt != 1 || prov.destCnt != 1 || ledger.vm.State != "released" {
		t.Fatalf("unexpected destroyer end state: stop=%d dest=%d state=%q", prov.stopCnt, prov.destCnt, ledger.vm.State)
	}
}

func TestW18GitHubRunnerObserverRegisteredAndBranchDedupeConcurrency(t *testing.T) {
	admin := &w18RunnerAdmin{
		runners: map[int]github.RunnerIdentity{
			91: {ID: 91, Name: "gh-runner-301"},
		},
	}
	obs, err := NewGitHubRunnerObserver(12, map[string]string{"vm-301": "node-301"}, map[string]string{"vm-301": "gh-runner-301"}, admin)
	if err != nil {
		t.Fatalf("NewGitHubRunnerObserver: %v", err)
	}

	vm := store.RunnerVM{
		ID:              "0195f800-0000-7000-8000-000000000031",
		ScaleSetID:      12,
		InstanceID:      "vm-301",
		Name:            "node-301",
		State:           "running",
		Generation:      2,
		JobID:           "job-301",
		RunnerRequestID: 500,
		WorkflowRunID:   800,
		Repository:      "acme/fw",
		WorkflowRef:     "acme/fw/.github/workflows/ci.yml@refs/heads/main",
	}
	job := github.Job{
		Kind:            "JobStarted",
		JobID:           "job-301",
		RunnerRequestID: 500,
		WorkflowRunID:   800,
		Owner:           "acme",
		Repository:      "fw",
		WorkflowRef:     "acme/fw/.github/workflows/ci.yml@refs/heads/main",
		RunnerID:        91,
		RunnerName:      "gh-runner-301",
	}

	// Mismatched event kind & wrong runner name rejected
	badJob := job
	badJob.Kind = "JobAssigned"
	if _, err := obs.Registered(context.Background(), vm, badJob); err == nil {
		t.Fatal("non-started event should fail Registered")
	}
	badJob = job
	badJob.RunnerName = "wrong-runner"
	if _, err := obs.Registered(context.Background(), vm, badJob); err == nil {
		t.Fatal("mismatched runner name should fail Registered")
	}

	// Concurrent Registered & RunnerExists under -race
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, rErr := obs.Registered(context.Background(), vm, job)
			if rErr != nil || got.RunnerID != 91 || got.RunnerName != "gh-runner-301" || !store.ValidID(got.EvidenceID) {
				t.Errorf("concurrent Registered: %+v, %v", got, rErr)
			}
			exists, eErr := obs.RunnerExists(context.Background(), 91)
			if eErr != nil || !exists {
				t.Errorf("concurrent RunnerExists: %v, %v", exists, eErr)
			}
		}()
	}
	wg.Wait()

	// Branch isolation dedupe concurrency & HILBranchConflictError formatting
	var nilConflict *HILBranchConflictError
	if nilConflict.Error() != ErrHILBranchConflict.Error() {
		t.Fatal("nil HILBranchConflictError.Error mismatch")
	}
	noVMID := &HILBranchConflictError{ConflictingRef: "refs/heads/dev", JobWorkflowRef: "refs/heads/main"}
	if !strings.Contains(noVMID.Error(), "refs/heads/dev") {
		t.Fatalf("unexpected noVMID error: %q", noVMID.Error())
	}

	dedupeCtx := WithBranchIsolationEventDedupe(context.Background())
	// Idempotent re-wrap returns same state.
	dedupeCtx = WithBranchIsolationEventDedupe(dedupeCtx)
	var staleFirstCount, deferredFirstCount int
	var mu sync.Mutex
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			alreadyStale := markBranchIsolationStaleAlerted(dedupeCtx, "vm-stale-1")
			alreadyDeferred := MarkBranchIsolationDeferredEmitted(dedupeCtx)
			mu.Lock()
			if !alreadyStale {
				staleFirstCount++
			}
			if !alreadyDeferred {
				deferredFirstCount++
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	if staleFirstCount != 1 || deferredFirstCount != 1 {
		t.Fatalf("expected exactly 1 first-emitter each, got stale=%d deferred=%d", staleFirstCount, deferredFirstCount)
	}
	if unclaimedReservationAge(store.RunnerVM{}, time.Now()) != 0 {
		t.Fatal("zero timestamps should have 0 age")
	}
	now := time.Now().UTC()
	if unclaimedReservationAge(store.RunnerVM{UpdatedAt: now.Add(-10 * time.Second)}, now) != 10*time.Second {
		t.Fatal("UpdatedAt fallback age mismatch")
	}
	if unclaimedReservationAge(store.RunnerVM{CreatedAt: now.Add(time.Minute)}, now) != 0 {
		t.Fatal("future CreatedAt must clamp to 0 age")
	}
}

func FuzzGuestReconcileAndBranchDedupeW18(f *testing.F) {
	f.Add("vm-101", "pve1", "ci", "runner-101", "acme/fw/.github/workflows/ci.yml@refs/heads/main", int64(42))
	f.Add("", "pve1", "ci", "runner-bad", "plain-ref", int64(-5))
	f.Add("vm-202", "westus", "rg", "r-202", "repo@v1.0.0", int64(math.MaxInt32+10))

	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, id, loc, scope, name, wfRef string, extID int64) {
		obs := []scaleset.VM{{Identity: scaleset.Identity{InstanceID: id, Location: loc, Scope: scope, Name: name}, Status: "running"}}
		res := []store.RunnerVM{{ID: "r-fuzz", InstanceID: id, Location: loc, Scope: scope, Name: name}}
		rep, err := reconcileObservedGuests(obs, res)
		if err == nil && !rep.Clean() {
			t.Fatalf("identical observed/recorded guest reported non-clean: %+v", rep)
		}
		_ = checkReleasedReservation(id, store.RunnerVM{ID: id, State: name})
		_ = workflowRefBranch(wfRef)
		_, _ = unclaimedReservationStale(store.RunnerVM{CreatedAt: now.Add(-time.Minute)}, now, time.Duration(extID)*time.Second)
		_, _ = runnerRef(store.RunnerVM{ID: "r-fuzz", ExternalRunnerID: extID, ExternalRunnerName: name})
	})
}
