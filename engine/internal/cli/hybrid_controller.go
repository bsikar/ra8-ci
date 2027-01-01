// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/scaler"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

type overflowTier struct {
	provider       string
	priority       int
	slots          int
	handler        github.Handler
	availableSlots func(ctx context.Context) (int, error)
	eligible       func(job github.Job) bool
	parallel       bool
	mu             sync.Mutex
	pending        int
}

func (t *overflowTier) run(ctx context.Context, msg github.Message) error {
	if !t.parallel {
		t.mu.Lock()
		defer t.mu.Unlock()
	}
	err := t.handler.Process(ctx, msg)
	if isTierCapacityError(err) {
		return store.ErrCapacityReached
	}
	return err
}

func (t *overflowTier) runLifecycle(ctx context.Context, msg github.Message) error {
	if !t.parallel {
		t.mu.Lock()
		defer t.mu.Unlock()
	}
	return t.handler.Process(ctx, msg)
}

func isTierCapacityError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, store.ErrCapacityReached) ||
		errors.Is(err, store.ErrCloudSpendCapReached) ||
		errors.Is(err, labsupply.ErrQuotaExhausted) ||
		errors.Is(err, labsupply.ErrBudgetExhausted) ||
		errors.Is(err, scaleset.ErrBillingDisabled) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "no approved disposable instance is free") ||
		strings.Contains(lower, "no hyperv host can currently accept") ||
		strings.Contains(lower, "all configured hyperv hosts are unavailable")
}

// hybridControllerHandler routes assigned jobs across an ordered priority
// chain of providers: primary first (for example Azure), then each configured
// overflow tier in priority order (for example Proxmox, then Hyper-V).
type hybridControllerHandler struct {
	mu                     *sync.RWMutex
	routeMu                sync.Mutex
	pendingPrimary         int
	primaryProvider        string
	primary                github.Handler
	primaryAvailableSlots  func(ctx context.Context) (int, error)
	primaryEligibleForJob  func(ctx context.Context, job github.Job) (bool, string)
	overflowTiers          []*overflowTier
	lookupExistingProvider func(ctx context.Context, job github.Job) (string, bool, error)
	reapFailedReservation  func(ctx context.Context, provider string, job github.Job) error
	hilAllowedRefs         []string
	checkBranchConflict    func(ctx context.Context, job github.Job) error
	pendingWorkflowRefs    map[string]int
	pendingWorkflowStarted map[string]time.Time
	now                    func() time.Time
	encodeEvent            func(any)
}

func (h *hybridControllerHandler) tiersLocked() []*overflowTier {
	return h.overflowTiers
}

func (h *hybridControllerHandler) tiers() []*overflowTier {
	h.routeMu.Lock()
	defer h.routeMu.Unlock()
	return h.tiersLocked()
}

func (h *hybridControllerHandler) Process(ctx context.Context, message github.Message) error {
	h.mu.RLock()
	defer h.mu.RUnlock()

	if len(message.Assigned) > 0 {
		for _, job := range message.Assigned {
			single := message
			single.Assigned = []github.Job{job}
			single.Started = nil
			single.Completed = nil
			if err := h.processAssigned(ctx, single, job); err != nil {
				return err
			}
		}
	}

	if len(message.Started) > 0 || len(message.Completed) > 0 {
		lifecycle := message
		lifecycle.Assigned = nil
		if err := h.primary.Process(ctx, lifecycle); err != nil {
			return err
		}
		for idx, tier := range h.tiers() {
			if err := tier.runLifecycle(ctx, lifecycle); err != nil {
				if errors.Is(err, scaleset.ErrBillingDisabled) {
					if h.encodeEvent != nil {
						h.encodeEvent(map[string]any{
							"event":    "overflow_billing_disabled",
							"provider": tier.provider,
							"tier":     idx + 1,
							"error":    err.Error(),
						})
					}
					continue
				}
				return err
			}
		}
	}
	return nil
}

func (h *hybridControllerHandler) processAssigned(ctx context.Context, msg github.Message, job github.Job) error {
	tiers := h.tiers()
	if h.lookupExistingProvider != nil {
		prov, found, err := h.lookupExistingProvider(ctx, job)
		if err != nil {
			return err
		}
		if found {
			if prov == h.primaryProvider {
				return h.primary.Process(ctx, msg)
			}
			for _, tier := range tiers {
				if tier.provider == prov {
					return tier.run(ctx, msg)
				}
			}
			return h.primary.Process(ctx, msg)
		}
	}

	ctx = scaler.WithBranchIsolationEventDedupe(ctx)
	releaseBranch, err := h.acquireBranchDispatch(ctx, job)
	if err != nil {
		return err
	}
	defer releaseBranch()

	lastFrom := h.primaryProvider
	lastReason := ""
	attemptedTier := false
	primaryEligible := true
	if h.primaryEligibleForJob != nil {
		var skipReason string
		primaryEligible, skipReason = h.primaryEligibleForJob(ctx, job)
		if !primaryEligible && skipReason != "" {
			lastReason = skipReason
		}
	}
	if primaryEligible && h.tryAcquirePrimary(ctx) {
		var releaseOnce sync.Once
		releasePrimary := func() {
			releaseOnce.Do(h.releasePrimaryPending)
		}
		err := h.primary.Process(scaler.WithOnReserved(ctx, releasePrimary), msg)
		releasePrimary()
		if errors.Is(err, scaler.ErrHILBranchConflict) {
			h.emitBranchIsolationDeferred(ctx, job, err)
			return err
		}
		if err == nil || !isTierCapacityError(err) {
			return err
		}
		attemptedTier = true
		lastReason = err.Error()
	}

	for idx, tier := range tiers {
		if tier.eligible != nil && !tier.eligible(job) {
			continue
		}
		if !h.tryAcquireTier(ctx, idx, tier) {
			continue
		}
		var releaseOnce sync.Once
		releaseTier := func() {
			releaseOnce.Do(func() {
				h.releaseTierPending(tier)
			})
		}
		if attemptedTier {
			if reapErr := h.reapStaleReservationBeforeOverflow(ctx, lastFrom, tier.provider, idx+1, job, lastReason); reapErr != nil {
				releaseTier()
				return reapErr
			}
		}
		ev := map[string]any{
			"event":  "overflow_dispatch",
			"from":   lastFrom,
			"to":     tier.provider,
			"tier":   idx + 1,
			"job_id": job.JobID,
		}
		if lastReason != "" {
			ev["reason"] = lastReason
		}
		if h.encodeEvent != nil {
			h.encodeEvent(ev)
		}
		err := tier.run(scaler.WithOnReserved(ctx, releaseTier), msg)
		releaseTier()
		if errors.Is(err, scaler.ErrHILBranchConflict) {
			h.emitBranchIsolationDeferred(ctx, job, err)
			return err
		}
		if err == nil || !isTierCapacityError(err) {
			return err
		}
		attemptedTier = true
		lastFrom = tier.provider
		lastReason = err.Error()
	}
	return store.ErrCapacityReached
}

func (h *hybridControllerHandler) reapStaleReservationBeforeOverflow(
	ctx context.Context,
	fromProvider string,
	toProvider string,
	tierNum int,
	job github.Job,
	reason string,
) error {
	if h.lookupExistingProvider == nil {
		return nil
	}
	prov, found, err := h.lookupExistingProvider(ctx, job)
	if err != nil {
		return fmt.Errorf("check existing reservation before overflow from %s to %s for job %s: %w", fromProvider, toProvider, job.JobID, err)
	}
	if !found {
		return nil
	}
	if prov == fromProvider && h.reapFailedReservation != nil {
		reapErr := h.reapFailedReservation(ctx, prov, job)
		if h.encodeEvent != nil {
			ev := map[string]any{
				"event":    "overflow_reap_failed_reservation",
				"provider": prov,
				"to":       toProvider,
				"tier":     tierNum,
				"job_id":   job.JobID,
			}
			if reapErr != nil {
				ev["error"] = reapErr.Error()
			}
			h.encodeEvent(ev)
		}
		if reapErr != nil {
			return fmt.Errorf("reap failed %s reservation for job %s before overflow to %s: %w", prov, job.JobID, toProvider, reapErr)
		}
		prov, found, err = h.lookupExistingProvider(ctx, job)
		if err != nil {
			return fmt.Errorf("re-check existing reservation after reap before overflow from %s to %s for job %s: %w", fromProvider, toProvider, job.JobID, err)
		}
		if !found {
			return nil
		}
	}
	if prov != toProvider {
		if h.encodeEvent != nil {
			ev := map[string]any{
				"event":             "overflow_dispatch_skipped_existing_reservation",
				"from":              fromProvider,
				"to":                toProvider,
				"tier":              tierNum,
				"job_id":            job.JobID,
				"existing_provider": prov,
			}
			if reason != "" {
				ev["reason"] = reason
			}
			h.encodeEvent(ev)
		}
		return fmt.Errorf("overflow dispatch from %s to %s skipped for job %s: existing reservation on %s", fromProvider, toProvider, job.JobID, prov)
	}
	return nil
}

func (h *hybridControllerHandler) currentTime() time.Time {
	if h.now != nil {
		return h.now().UTC()
	}
	return time.Now().UTC()
}

func (h *hybridControllerHandler) emitBranchIsolationDeferred(ctx context.Context, job github.Job, err error) {
	if h.encodeEvent == nil || !errors.Is(err, scaler.ErrHILBranchConflict) {
		return
	}
	if scaler.MarkBranchIsolationDeferredEmitted(ctx) {
		return
	}
	h.encodeEvent(scaler.BranchIsolationDeferredPayload(job, err))
}

func (h *hybridControllerHandler) pendingRefAgeSecondsLocked(ref string) int64 {
	started, ok := h.pendingWorkflowStarted[ref]
	if !ok || started.IsZero() {
		return 0
	}
	age := h.currentTime().Sub(started)
	if age < 0 {
		return 0
	}
	return int64(age / time.Second)
}

// CheckPendingBranchConflict reports whether an in-flight dispatch currently
// holds a conflicting HIL privilege domain before its reservation is committed.
func (h *hybridControllerHandler) CheckPendingBranchConflict(job github.Job) error {
	if h == nil || len(h.hilAllowedRefs) == 0 || job.WorkflowRef == "" {
		return nil
	}
	h.routeMu.Lock()
	defer h.routeMu.Unlock()
	for ref, count := range h.pendingWorkflowRefs {
		if count > 0 && scaler.HILDomainsConflict(h.hilAllowedRefs, ref, job.WorkflowRef) {
			return &scaler.HILBranchConflictError{
				ConflictingRef: ref,
				JobWorkflowRef: job.WorkflowRef,
				UnknownOutcome: false,
				AgeSeconds:     h.pendingRefAgeSecondsLocked(ref),
			}
		}
	}
	return nil
}

func (h *hybridControllerHandler) acquireBranchDispatch(ctx context.Context, job github.Job) (func(), error) {
	if (len(h.hilAllowedRefs) == 0 && h.checkBranchConflict == nil) || job.WorkflowRef == "" {
		return func() {}, nil
	}
	if len(h.hilAllowedRefs) > 0 {
		h.routeMu.Lock()
		for ref, count := range h.pendingWorkflowRefs {
			if count > 0 && scaler.HILDomainsConflict(h.hilAllowedRefs, ref, job.WorkflowRef) {
				ageSeconds := h.pendingRefAgeSecondsLocked(ref)
				h.routeMu.Unlock()
				conflictErr := &scaler.HILBranchConflictError{
					ConflictingRef: ref,
					JobWorkflowRef: job.WorkflowRef,
					UnknownOutcome: false,
					AgeSeconds:     ageSeconds,
				}
				h.emitBranchIsolationDeferred(ctx, job, conflictErr)
				return nil, conflictErr
			}
		}
		h.routeMu.Unlock()
	}
	if h.checkBranchConflict != nil {
		if err := h.checkBranchConflict(ctx, job); err != nil {
			h.emitBranchIsolationDeferred(ctx, job, err)
			return nil, err
		}
	}
	if len(h.hilAllowedRefs) == 0 {
		return func() {}, nil
	}
	h.routeMu.Lock()
	for ref, count := range h.pendingWorkflowRefs {
		if count > 0 && scaler.HILDomainsConflict(h.hilAllowedRefs, ref, job.WorkflowRef) {
			ageSeconds := h.pendingRefAgeSecondsLocked(ref)
			h.routeMu.Unlock()
			conflictErr := &scaler.HILBranchConflictError{
				ConflictingRef: ref,
				JobWorkflowRef: job.WorkflowRef,
				UnknownOutcome: false,
				AgeSeconds:     ageSeconds,
			}
			h.emitBranchIsolationDeferred(ctx, job, conflictErr)
			return nil, conflictErr
		}
	}
	if h.pendingWorkflowRefs == nil {
		h.pendingWorkflowRefs = make(map[string]int)
	}
	if h.pendingWorkflowStarted == nil {
		h.pendingWorkflowStarted = make(map[string]time.Time)
	}
	if h.pendingWorkflowRefs[job.WorkflowRef] == 0 {
		h.pendingWorkflowStarted[job.WorkflowRef] = h.currentTime()
	}
	h.pendingWorkflowRefs[job.WorkflowRef]++
	h.routeMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			h.routeMu.Lock()
			if h.pendingWorkflowRefs[job.WorkflowRef] <= 1 {
				delete(h.pendingWorkflowRefs, job.WorkflowRef)
				delete(h.pendingWorkflowStarted, job.WorkflowRef)
			} else {
				h.pendingWorkflowRefs[job.WorkflowRef]--
			}
			h.routeMu.Unlock()
		})
	}, nil
}

func (h *hybridControllerHandler) tryAcquirePrimary(ctx context.Context) bool {
	h.routeMu.Lock()
	defer h.routeMu.Unlock()

	primaryAvail := 0
	if h.primaryAvailableSlots != nil {
		avail, err := h.primaryAvailableSlots(ctx)
		if err == nil {
			primaryAvail = avail
		} else if h.encodeEvent != nil {
			h.encodeEvent(map[string]any{
				"event":    "primary_slots_probe_error",
				"provider": h.primaryProvider,
				"error":    err.Error(),
			})
		}
	}
	if primaryAvail-h.pendingPrimary > 0 {
		h.pendingPrimary++
		return true
	}
	return false
}

func (h *hybridControllerHandler) tryAcquireTier(ctx context.Context, idx int, tier *overflowTier) bool {
	h.routeMu.Lock()
	defer h.routeMu.Unlock()

	avail := 0
	if tier.availableSlots != nil {
		n, err := tier.availableSlots(ctx)
		if err == nil {
			avail = n
		} else if h.encodeEvent != nil {
			h.encodeEvent(map[string]any{
				"event":    "overflow_slots_probe_error",
				"provider": tier.provider,
				"tier":     idx + 1,
				"error":    err.Error(),
			})
		}
	}
	if avail-tier.pending > 0 {
		tier.pending++
		return true
	}
	return false
}

func (h *hybridControllerHandler) releasePrimaryPending() {
	h.routeMu.Lock()
	if h.pendingPrimary > 0 {
		h.pendingPrimary--
	}
	h.routeMu.Unlock()
}

func (h *hybridControllerHandler) releaseTierPending(tier *overflowTier) {
	h.routeMu.Lock()
	if tier.pending > 0 {
		tier.pending--
	}
	h.routeMu.Unlock()
}

func (h *hybridControllerHandler) Reconcile(ctx context.Context, stats github.Statistics) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.primary.Reconcile(ctx, stats); err != nil {
		return err
	}
	for idx, tier := range h.tiers() {
		if err := tier.handler.Reconcile(ctx, stats); err != nil && h.encodeEvent != nil {
			h.encodeEvent(map[string]any{
				"event":    "overflow_reconcile_error",
				"provider": tier.provider,
				"tier":     idx + 1,
				"error":    err.Error(),
			})
		}
	}
	return nil
}

func mergeUnclaimedReports(a, b scaler.UnclaimedReport) scaler.UnclaimedReport {
	out := scaler.UnclaimedReport{
		Scanned: a.Scanned + b.Scanned,
		Claimed: a.Claimed + b.Claimed,
		Reaped:  a.Reaped + b.Reaped,
		Partial: a.Partial + b.Partial,
	}
	if len(a.Steps) > 0 || len(b.Steps) > 0 {
		out.Steps = make(map[string]int, len(a.Steps)+len(b.Steps))
		for k, v := range a.Steps {
			out.Steps[k] += v
		}
		for k, v := range b.Steps {
			out.Steps[k] += v
		}
	}
	return out
}

func providerSupportsParallel(provider string) bool {
	return provider == "azure" || provider == "gcp" || provider == "proxmox" || provider == "hyperv"
}

func boundPrimaryAvailableSlots(
	primaryCap int,
	countActive func(context.Context) (int, error),
	base func(context.Context) (int, error),
) func(context.Context) (int, error) {
	if primaryCap <= 0 || countActive == nil || base == nil {
		return base
	}
	return func(ctx context.Context) (int, error) {
		active, err := countActive(ctx)
		if err != nil {
			return 0, err
		}
		dbFree := max(0, primaryCap-active)
		if dbFree == 0 {
			return 0, nil
		}
		avail, err := base(ctx)
		if err != nil {
			return 0, err
		}
		return min(dbFree, max(0, avail)), nil
	}
}

type hilJobMatcher struct {
	allowedRefs     []string
	allowedJobNames []string
}

func hilJobMatcherFromCfg(provider string, cfg *controllerHILArtifactUploadCfg) hilJobMatcher {
	if cfg == nil || isRemoteCloudProvider(provider) {
		return hilJobMatcher{}
	}
	return hilJobMatcher{
		allowedRefs:     append([]string(nil), cfg.AllowedWorkflowRefs...),
		allowedJobNames: append([]string(nil), cfg.AllowedJobNames...),
	}
}

func (m hilJobMatcher) active() bool {
	return len(m.allowedRefs) > 0
}

func (m hilJobMatcher) matches(job github.Job) bool {
	ref := strings.TrimSpace(job.WorkflowRef)
	if len(m.allowedRefs) == 0 || ref == "" || !slices.Contains(m.allowedRefs, ref) {
		return false
	}
	if len(m.allowedJobNames) == 0 {
		return true
	}
	name := strings.TrimSpace(job.DisplayName)
	return name != "" && slices.Contains(m.allowedJobNames, name)
}

func mergeHILJobMatchers(matchers ...hilJobMatcher) ([]string, hilJobMatcher) {
	var refs []string
	var jobNames []string
	hasWildcardJobs := false
	for _, m := range matchers {
		if !m.active() {
			continue
		}
		for _, r := range m.allowedRefs {
			if !slices.Contains(refs, r) {
				refs = append(refs, r)
			}
		}
		if len(m.allowedJobNames) == 0 {
			hasWildcardJobs = true
		} else {
			for _, n := range m.allowedJobNames {
				if !slices.Contains(jobNames, n) {
					jobNames = append(jobNames, n)
				}
			}
		}
	}
	if hasWildcardJobs {
		jobNames = nil
	}
	return refs, hilJobMatcher{
		allowedRefs:     refs,
		allowedJobNames: jobNames,
	}
}

// hilPrimaryEligibilityProbe routes HIL-producing jobs away from cloud or
// non-HIL primaries so they dispatch directly to on-prem HIL-capable tiers.
func hilPrimaryEligibilityProbe(primaryProvider string, primaryHIL, fleetHIL hilJobMatcher) func(context.Context, github.Job) (bool, string) {
	if !fleetHIL.active() {
		return nil
	}
	primaryIsCloud := isRemoteCloudProvider(primaryProvider)
	return func(_ context.Context, job github.Job) (bool, string) {
		if !fleetHIL.matches(job) {
			return true, ""
		}
		if primaryIsCloud || !primaryHIL.matches(job) {
			return false, "hil_requires_onprem"
		}
		return true, ""
	}
}

func combinePrimaryEligibilityProbes(probes ...func(context.Context, github.Job) (bool, string)) func(context.Context, github.Job) (bool, string) {
	var active []func(context.Context, github.Job) (bool, string)
	for _, p := range probes {
		if p != nil {
			active = append(active, p)
		}
	}
	if len(active) == 0 {
		return nil
	}
	if len(active) == 1 {
		return active[0]
	}
	return func(ctx context.Context, job github.Job) (bool, string) {
		for _, p := range active {
			ok, reason := p(ctx, job)
			if !ok {
				return false, reason
			}
		}
		return true, ""
	}
}

// buildOverflowJobEligibility enforces both HIL branch isolation and the
// RFC 0002 section 1.4 security boundary: workflow_dispatch (untrusted
// --test-only candidate overrides) must never overflow from cloud tiers onto
// home-lab non-cloud providers (Proxmox / Hyper-V).
func buildOverflowJobEligibility(provider string, blockedHILRefs []string, restrictDispatchToCloud bool) func(github.Job) bool {
	blocked := append([]string(nil), blockedHILRefs...)
	isNonCloud := !store.IsCloudProvider(strings.ToLower(strings.TrimSpace(provider)))
	return func(job github.Job) bool {
		if len(blocked) > 0 && job.WorkflowRef != "" && slices.Contains(blocked, job.WorkflowRef) {
			return false
		}
		if restrictDispatchToCloud && isNonCloud && strings.EqualFold(strings.TrimSpace(job.EventName), "workflow_dispatch") {
			return false
		}
		return true
	}
}

// buildOverflowJobEligibilityWithHIL enforces on-prem-only HIL routing (never
// dispatching HIL jobs to cloud or non-HIL tiers, while routing HIL-authorized
// jobs on trusted refs directly to on-prem HIL-capable tiers even on
// workflow_dispatch). Non-HIL jobs retain the cloud workflow_dispatch guard.
func buildOverflowJobEligibilityWithHIL(provider string, fleetHIL, tierHIL hilJobMatcher, restrictDispatchToCloud bool) func(github.Job) bool {
	isRemoteCloud := isRemoteCloudProvider(provider)
	isNonCloud := !store.IsCloudProvider(strings.ToLower(strings.TrimSpace(provider)))
	return func(job github.Job) bool {
		if fleetHIL.matches(job) {
			if isRemoteCloud || !tierHIL.matches(job) {
				return false
			}
			return true
		}
		if restrictDispatchToCloud && isNonCloud && strings.EqualFold(strings.TrimSpace(job.EventName), "workflow_dispatch") {
			return false
		}
		return true
	}
}
