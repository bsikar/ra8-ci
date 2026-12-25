// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

// DefaultBranchIsolationMaxAge bounds how long an unclaimed runner reservation
// may block conflicting HIL privilege domains when no explicit UnclaimedLease
// is configured or a row carries no UnclaimedDeadline. Matches
// store.DefaultUnclaimedLease (30m).
const DefaultBranchIsolationMaxAge = store.DefaultUnclaimedLease

// UnclaimedRunnerVMLister is an optional extension of Ledger that returns
// active, unclaimed runner reservation rows (with deadlines, timestamps, and
// unknown_outcome flags) so HIL branch isolation can bound blocking by claim
// deadline and emit enriched diagnostic telemetry.
type UnclaimedRunnerVMLister interface {
	ListActiveUnclaimedRunnerVMs(ctx context.Context, repository string, scaleSetID int64) ([]store.RunnerVM, error)
}

var _ UnclaimedRunnerVMLister = (*store.Store)(nil)

// HILBranchConflictError wraps ErrHILBranchConflict with metadata about the
// blocking unclaimed reservation so callers can enrich
// branch_isolation_deferred logs with vmid, unknown_outcome, and age_seconds.
type HILBranchConflictError struct {
	VMID           string
	InstanceID     string
	ConflictingRef string
	JobWorkflowRef string
	Repository     string
	ScaleSetID     int64
	State          string
	UnknownOutcome bool
	AgeSeconds     int64
}

func (e *HILBranchConflictError) Error() string {
	if e == nil {
		return ErrHILBranchConflict.Error()
	}
	if e.VMID != "" {
		return fmt.Errorf("%w: active unclaimed runner %s for %q (unknown_outcome=%t, age_seconds=%d) conflicts with job on %q",
			ErrHILBranchConflict, e.VMID, e.ConflictingRef, e.UnknownOutcome, e.AgeSeconds, e.JobWorkflowRef).Error()
	}
	return fmt.Errorf("%w: active unclaimed runner for %q conflicts with job on %q",
		ErrHILBranchConflict, e.ConflictingRef, e.JobWorkflowRef).Error()
}

func (e *HILBranchConflictError) Unwrap() error {
	return ErrHILBranchConflict
}

// workflowRefBranch extracts the human-readable branch name from a GitHub
// workflow_ref (for example ".../.github/workflows/ci.yml@refs/heads/main" ->
// "main"), falling back to the ref after "@" or the raw workflowRef.
func workflowRefBranch(workflowRef string) string {
	if _, branch, ok := strings.Cut(workflowRef, "@refs/heads/"); ok && branch != "" {
		return branch
	}
	if _, ref, ok := strings.Cut(workflowRef, "@"); ok && ref != "" {
		return ref
	}
	return workflowRef
}

// unclaimedReservationAge returns the non-negative age of an unclaimed
// reservation relative to now, preferring CreatedAt and falling back to
// UpdatedAt when CreatedAt is zero.
func unclaimedReservationAge(vm store.RunnerVM, now time.Time) time.Duration {
	refTime := vm.CreatedAt
	if refTime.IsZero() {
		refTime = vm.UpdatedAt
	}
	if refTime.IsZero() {
		return 0
	}
	age := now.Sub(refTime)
	if age < 0 {
		return 0
	}
	return age
}

// unclaimedReservationStale reports whether an unclaimed reservation has
// exceeded its claim deadline (UnclaimedDeadline <= now) or its maximum allowed
// age (age >= maxAge). Fresh in-flight reservations — including active
// unknown_outcome=true provisioning operations within deadline — return false
// so legitimate HIL branch isolation is preserved.
func unclaimedReservationStale(vm store.RunnerVM, now time.Time, maxAge time.Duration) (bool, time.Duration) {
	age := unclaimedReservationAge(vm, now)
	if maxAge <= 0 {
		maxAge = DefaultBranchIsolationMaxAge
	}
	if !vm.UnclaimedDeadline.IsZero() && !vm.UnclaimedDeadline.After(now) {
		return true, age
	}
	if (!vm.CreatedAt.IsZero() || !vm.UpdatedAt.IsZero()) && age >= maxAge {
		return true, age
	}
	return false, age
}

type branchIsolationDedupeKey struct{}

type branchIsolationDedupeState struct {
	mu              sync.Mutex
	alertedStale    map[string]struct{}
	deferredEmitted bool
}

// WithBranchIsolationEventDedupe attaches a per-dispatch dedupe tracker so a
// hybrid controller pre-check and an inner scaler.Handler check do not emit
// duplicate branch_isolation_stale_reservation or branch_isolation_deferred
// events for the same dispatch attempt.
func WithBranchIsolationEventDedupe(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Value(branchIsolationDedupeKey{}).(*branchIsolationDedupeState); ok {
		return ctx
	}
	return context.WithValue(ctx, branchIsolationDedupeKey{}, &branchIsolationDedupeState{
		alertedStale: make(map[string]struct{}),
	})
}

func markBranchIsolationStaleAlerted(ctx context.Context, key string) bool {
	if ctx == nil {
		return false
	}
	state, ok := ctx.Value(branchIsolationDedupeKey{}).(*branchIsolationDedupeState)
	if !ok || state == nil {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if _, exists := state.alertedStale[key]; exists {
		return true
	}
	state.alertedStale[key] = struct{}{}
	return false
}

// MarkBranchIsolationDeferredEmitted records that a branch_isolation_deferred
// event was emitted for the current dispatch attempt, returning true if it had
// already been emitted.
func MarkBranchIsolationDeferredEmitted(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	state, ok := ctx.Value(branchIsolationDedupeKey{}).(*branchIsolationDedupeState)
	if !ok || state == nil {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.deferredEmitted {
		return true
	}
	state.deferredEmitted = true
	return false
}

// BranchIsolationCheckConfig configures bounded HIL branch-isolation checks
// over active unclaimed runner reservations.
type BranchIsolationCheckConfig struct {
	AllowedWorkflowRefs []string
	Repository          string
	ScaleSetID          int64
	MaxAge              time.Duration
	Now                 func() time.Time
	EmitEvent           func(map[string]any)
	// OnStaleReapable is invoked for stale conflicting rows whose
	// UnknownOutcome is false so callers can wake the unclaimed reaper. Stale
	// unknown_outcome=true rows require provider reconciliation and cannot be
	// directly released by the unclaimed reaper, so OnStaleReapable is not
	// called for them.
	OnStaleReapable func(store.RunnerVM)
}

// CheckBatchBranchIsolation checks whether job conflicts in HIL privilege
// domain with any job already accepted in the same acquisition batch.
func CheckBatchBranchIsolation(allowedRefs []string, job github.Job, batch []github.Job) error {
	if len(allowedRefs) == 0 || job.WorkflowRef == "" || len(batch) == 0 {
		return nil
	}
	for _, existing := range batch {
		if existing.WorkflowRef == "" {
			continue
		}
		if HILDomainsConflict(allowedRefs, existing.WorkflowRef, job.WorkflowRef) {
			return &HILBranchConflictError{
				ConflictingRef: existing.WorkflowRef,
				JobWorkflowRef: job.WorkflowRef,
			}
		}
	}
	return nil
}

// CheckBranchIsolation enforces HIL privilege-domain isolation across active
// unclaimed runner reservations while bounding blocking by each row's claim
// deadline and MaxAge.
//
// Fresh conflicting unclaimed rows return *HILBranchConflictError (wrapping
// ErrHILBranchConflict and store.ErrCapacityReached).
//
// Stale conflicting unclaimed rows past their claim deadline or MaxAge
// (including stuck reserved rows and unknown_outcome=true ghost rows) emit a
// distinct alertable "branch_isolation_stale_reservation" event and are skipped
// so they cannot permanently deadlock conflicting branches.
func CheckBranchIsolation(
	ctx context.Context,
	lister UnclaimedRunnerVMLister,
	cfg BranchIsolationCheckConfig,
	job github.Job,
) error {
	if len(cfg.AllowedWorkflowRefs) == 0 || job.WorkflowRef == "" || lister == nil {
		return nil
	}
	vms, err := lister.ListActiveUnclaimedRunnerVMs(ctx, cfg.Repository, cfg.ScaleSetID)
	if err != nil {
		return fmt.Errorf("check active unclaimed runner VMs: %w", err)
	}
	now := time.Now().UTC()
	if cfg.Now != nil {
		now = cfg.Now().UTC()
	}
	maxAge := cfg.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultBranchIsolationMaxAge
	}
	for _, vm := range vms {
		if vm.State == "released" || vm.ClaimedAt != nil || vm.WorkflowRef == "" {
			continue
		}
		if !HILDomainsConflict(cfg.AllowedWorkflowRefs, vm.WorkflowRef, job.WorkflowRef) {
			continue
		}
		stale, age := unclaimedReservationStale(vm, now, maxAge)
		ageSeconds := int64(age / time.Second)
		vmid := vm.ID
		if vmid == "" {
			vmid = vm.InstanceID
		}
		repo := vm.Repository
		if repo == "" {
			repo = cfg.Repository
		}
		scaleSetID := vm.ScaleSetID
		if scaleSetID == 0 {
			scaleSetID = cfg.ScaleSetID
		}
		if stale {
			alertKey := vmid
			if alertKey == "" {
				alertKey = vm.WorkflowRef
			}
			if !markBranchIsolationStaleAlerted(ctx, alertKey) {
				payload := map[string]any{
					"event":            "branch_isolation_stale_reservation",
					"vmid":             vmid,
					"unknown_outcome":  vm.UnknownOutcome,
					"age_seconds":      ageSeconds,
					"repository":       repo,
					"scale_set_id":     scaleSetID,
					"branch":           workflowRefBranch(vm.WorkflowRef),
					"workflow_ref":     vm.WorkflowRef,
					"job_workflow_ref": job.WorkflowRef,
				}
				if job.JobID != "" {
					payload["job_id"] = job.JobID
				}
				if vm.InstanceID != "" {
					payload["instance_id"] = vm.InstanceID
				}
				if vm.State != "" {
					payload["state"] = vm.State
				}
				if vm.Provider != "" {
					payload["provider"] = vm.Provider
				}
				if !vm.UnclaimedDeadline.IsZero() {
					payload["unclaimed_deadline"] = vm.UnclaimedDeadline.UTC().Format(time.RFC3339)
				}
				emitBranchIsolationPayload(cfg.EmitEvent, payload)
				if !vm.UnknownOutcome && cfg.OnStaleReapable != nil {
					cfg.OnStaleReapable(vm)
				}
			}
			continue
		}
		return &HILBranchConflictError{
			VMID:           vmid,
			InstanceID:     vm.InstanceID,
			ConflictingRef: vm.WorkflowRef,
			JobWorkflowRef: job.WorkflowRef,
			Repository:     repo,
			ScaleSetID:     scaleSetID,
			State:          vm.State,
			UnknownOutcome: vm.UnknownOutcome,
			AgeSeconds:     ageSeconds,
		}
	}
	return nil
}

// BranchIsolationDeferredPayload constructs a structured
// branch_isolation_deferred event payload enriched with vmid, unknown_outcome,
// and age_seconds from err when err wraps *HILBranchConflictError.
func BranchIsolationDeferredPayload(job github.Job, err error) map[string]any {
	payload := map[string]any{
		"event":           "branch_isolation_deferred",
		"job_id":          job.JobID,
		"workflow_ref":    job.WorkflowRef,
		"vmid":            "",
		"unknown_outcome": false,
		"age_seconds":     int64(0),
	}
	if err != nil {
		payload["reason"] = err.Error()
	}
	var conflictErr *HILBranchConflictError
	if errors.As(err, &conflictErr) && conflictErr != nil {
		payload["vmid"] = conflictErr.VMID
		payload["unknown_outcome"] = conflictErr.UnknownOutcome
		payload["age_seconds"] = conflictErr.AgeSeconds
		if conflictErr.ConflictingRef != "" {
			payload["conflicting_ref"] = conflictErr.ConflictingRef
		}
		if conflictErr.InstanceID != "" {
			payload["instance_id"] = conflictErr.InstanceID
		}
		if conflictErr.State != "" {
			payload["state"] = conflictErr.State
		}
		if conflictErr.Repository != "" {
			payload["repository"] = conflictErr.Repository
		}
		if conflictErr.ScaleSetID > 0 {
			payload["scale_set_id"] = conflictErr.ScaleSetID
		}
	}
	return payload
}

func emitBranchIsolationPayload(emit func(map[string]any), payload map[string]any) {
	if emit != nil {
		emit(payload)
		return
	}
	if line, err := json.Marshal(payload); err == nil {
		_, _ = os.Stderr.Write(append(line, '\n'))
	}
}
