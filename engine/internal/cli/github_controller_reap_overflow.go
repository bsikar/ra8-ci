// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/envnames"
	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/scaler"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
)

func parseMaxConcurrentVMs() (int, error) {
	raw := strings.TrimSpace(envnames.Get("MAX_CONCURRENT_VMS"))
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > 1000 {
		return 0, fmt.Errorf("RA8_CI_MAX_CONCURRENT_VMS must be an integer between 0 and 1000, got %q", raw)
	}
	return n, nil
}

func effectiveScaleSetCapacity(maxRunners, globalCap, totalActive, myActive int) int {
	return min(maxRunners, max(myActive, max(0, globalCap-max(0, totalActive-myActive))))
}

type activeRunnerVMCounter interface {
	CountActiveRunnerVMs(ctx context.Context, provider, location string) (int, error)
	CountActiveRunnerVMsForInstances(ctx context.Context, provider, location string, instanceIDs []string) (int, error)
	CountActiveRunnerVMsForRepoScaleSetProvider(ctx context.Context, repository string, scaleSetID int64, provider string) (int, error)
}

var _ activeRunnerVMCounter = (*store.Store)(nil)

func countAvailableOverflowSlotsForRepo(
	ctx context.Context,
	ovStack *controllerStack,
	ovCfg controllerConfig,
	ovCap int,
	st *store.Store,
	ovProv, ovLoc, repoSlug string,
	scaleSetID int64,
	maxPerRepo int,
) (int, error) {
	var counter activeRunnerVMCounter
	if st != nil {
		counter = st
	}
	return countAvailableOverflowSlotsForRepoWithCounter(ctx, ovStack, ovCfg, ovCap, counter, ovProv, ovLoc, repoSlug, scaleSetID, maxPerRepo)
}

func countAvailableOverflowSlotsForRepoWithCounter(
	ctx context.Context,
	ovStack *controllerStack,
	ovCfg controllerConfig,
	ovCap int,
	counter activeRunnerVMCounter,
	ovProv, ovLoc, repoSlug string,
	scaleSetID int64,
	maxPerRepo int,
) (int, error) {
	free, err := countAvailableOverflowSlotsWithCounter(ctx, ovStack, ovCfg, ovCap, counter, ovProv, ovLoc)
	if err != nil || free <= 0 || maxPerRepo <= 0 || counter == nil || repoSlug == "" || scaleSetID <= 0 {
		return free, err
	}
	repoActive, err := counter.CountActiveRunnerVMsForRepoScaleSetProvider(ctx, repoSlug, scaleSetID, ovProv)
	if err != nil {
		return 0, err
	}
	repoFree := max(0, maxPerRepo-repoActive)
	return min(free, repoFree), nil
}

func countAvailableOverflowSlots(
	ctx context.Context,
	ovStack *controllerStack,
	ovCfg controllerConfig,
	ovCap int,
	st *store.Store,
	ovProv, ovLoc string,
) (int, error) {
	var counter activeRunnerVMCounter
	if st != nil {
		counter = st
	}
	return countAvailableOverflowSlotsWithCounter(ctx, ovStack, ovCfg, ovCap, counter, ovProv, ovLoc)
}

func countAvailableOverflowSlotsWithCounter(
	ctx context.Context,
	ovStack *controllerStack,
	ovCfg controllerConfig,
	ovCap int,
	counter activeRunnerVMCounter,
	ovProv, ovLoc string,
) (int, error) {
	if ovCap <= 0 {
		return 0, nil
	}
	if ovStack != nil && ovStack.checkBudget != nil {
		snap, bErr := ovStack.checkBudget(ctx)
		if bErr != nil {
			return 0, bErr
		}
		if snap.LimitReached {
			return 0, nil
		}
	}
	dbFree := ovCap
	if counter != nil {
		var (
			active int
			err    error
		)
		if len(ovCfg.topology.InstanceIDs) > 0 {
			active, err = counter.CountActiveRunnerVMsForInstances(ctx, ovProv, ovLoc, ovCfg.topology.InstanceIDs)
		} else {
			active, err = counter.CountActiveRunnerVMs(ctx, ovProv, ovLoc)
		}
		if err != nil {
			return 0, err
		}
		dbFree = max(0, ovCap-active)
		if dbFree == 0 {
			return 0, nil
		}
	}
	if ovStack != nil && ovStack.availableSlots != nil {
		avail, err := ovStack.availableSlots(ctx)
		if err != nil {
			return 0, err
		}
		return min(dbFree, max(0, avail)), nil
	}
	if ovStack != nil && ovStack.client != nil && len(ovCfg.topology.InstanceIDs) > 0 {
		occupied, err := ovStack.client.OccupiedInstances(ctx)
		if err == nil {
			busy := make(map[string]struct{}, len(occupied))
			for _, id := range occupied {
				busy[id] = struct{}{}
			}
			free := 0
			for _, id := range ovCfg.topology.InstanceIDs {
				if _, used := busy[id]; !used {
					free++
				}
			}
			return min(dbFree, free), nil
		}
	}
	return dbFree, nil
}

func isOnlyContextCanceled(err error) bool {
	if err == nil {
		return false
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		for _, item := range multi.Unwrap() {
			if item != nil && !isOnlyContextCanceled(item) {
				return false
			}
		}
		return true
	}
	return errors.Is(err, context.Canceled)
}

const (
	defaultReapInterval    = 2 * time.Minute
	minReapInterval        = 10 * time.Second
	maxReapInterval        = 24 * time.Hour
	defaultReapPassTimeout = 20 * time.Minute
)

// serializedControllerHandler serializes scaler lifecycle callbacks against
// periodic unclaimed-runner reaping so message handling and reaping never
// race on Terraform state, provider calls, or reservation rows.
type serializedControllerHandler struct {
	mu              *sync.RWMutex
	parallelProcess bool
	inner           github.Handler
}

func (h *serializedControllerHandler) Process(ctx context.Context, message github.Message) error {
	if h.parallelProcess {
		h.mu.RLock()
		defer h.mu.RUnlock()
	} else {
		h.mu.Lock()
		defer h.mu.Unlock()
	}
	return h.inner.Process(ctx, message)
}

func (h *serializedControllerHandler) Reconcile(ctx context.Context, stats github.Statistics) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.inner.Reconcile(ctx, stats)
}

type controllerRunner interface {
	Run(context.Context) error
}

func newControllerUnclaimedReaper(actor string, session *github.Session, handler *scaler.Handler, st *store.Store, ownedRunnerNames ...string) (*scaler.UnclaimedReaper, error) {
	if session == nil || handler == nil || st == nil {
		return nil, errors.New("controller unclaimed reaper requires session, handler, and store")
	}
	revoker, err := github.NewRegistrationRevoker(session, github.WithOwnedRunnerNames(ownedRunnerNames...))
	if err != nil {
		return nil, err
	}
	destroyer, err := handler.UnclaimedDestroyer(revoker)
	if err != nil {
		return nil, err
	}
	leaseGuard, err := scaler.NewUnclaimedLeaseGuard(st)
	if err != nil {
		return nil, err
	}
	revocation, err := scaler.NewUnclaimedRevocation(actor, revoker, destroyer, leaseGuard, st)
	if err != nil {
		return nil, err
	}
	return handler.UnclaimedReaper(revocation)
}

func runControllerWithReap(
	ctx context.Context,
	runner controllerRunner,
	mu *sync.RWMutex,
	interval time.Duration,
	passTimeout time.Duration,
	wake <-chan struct{},
	reap func(context.Context) (scaler.UnclaimedReport, error),
	onReport func(scaler.UnclaimedReport, error),
) error {
	if ctx == nil || runner == nil {
		return errors.New("controller runner requires a context and runner")
	}
	var (
		reapCancel context.CancelFunc
		reapWG     sync.WaitGroup
	)
	if interval > 0 && mu != nil && reap != nil {
		var reapCtx context.Context
		reapCtx, reapCancel = context.WithCancel(ctx)
		reapWG.Add(1)
		go func() {
			defer reapWG.Done()
			runPeriodicUnclaimedReap(reapCtx, mu, interval, passTimeout, wake, reap, onReport)
		}()
	}
	runErr := runner.Run(ctx)
	if reapCancel != nil {
		reapCancel()
		reapWG.Wait()
	}
	return runErr
}

func runOneUnclaimedReapPass(
	ctx context.Context,
	mu *sync.RWMutex,
	passTimeout time.Duration,
	reap func(context.Context) (scaler.UnclaimedReport, error),
	onReport func(scaler.UnclaimedReport, error),
) {
	if ctx.Err() != nil {
		return
	}
	mu.Lock()
	if ctx.Err() != nil {
		mu.Unlock()
		return
	}
	passCtx := ctx
	var cancel context.CancelFunc
	if passTimeout > 0 {
		passCtx, cancel = context.WithTimeout(ctx, passTimeout)
	}
	report, err := reap(passCtx)
	if cancel != nil {
		cancel()
	}
	mu.Unlock()
	if onReport != nil {
		onReport(report, err)
	}
}

func runPeriodicUnclaimedReap(
	ctx context.Context,
	mu *sync.RWMutex,
	interval time.Duration,
	passTimeout time.Duration,
	wake <-chan struct{},
	reap func(context.Context) (scaler.UnclaimedReport, error),
	onReport func(scaler.UnclaimedReport, error),
) {
	if ctx == nil || mu == nil || interval <= 0 || reap == nil {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runOneUnclaimedReapPass(ctx, mu, passTimeout, reap, onReport)
		case _, ok := <-wake:
			if !ok {
				wake = nil
				continue
			}
			runOneUnclaimedReapPass(ctx, mu, passTimeout, reap, onReport)
		}
	}
}

func formatReapUnclaimedEvent(scaleSetID int, report scaler.UnclaimedReport, err error) (map[string]any, bool) {
	if err == nil && report.Scanned == 0 && report.Reaped == 0 && report.Claimed == 0 && report.Partial == 0 {
		return nil, false
	}
	event := map[string]any{
		"status":       "reap_unclaimed",
		"scale_set_id": scaleSetID,
		"scanned":      report.Scanned,
		"reaped":       report.Reaped,
		"claimed":      report.Claimed,
		"partial":      report.Partial,
	}
	if len(report.Steps) > 0 {
		event["steps"] = report.Steps
	}
	if err != nil {
		event["error"] = err.Error()
	}
	return event, true
}

func parseReapInterval() (time.Duration, error) {
	raw := strings.TrimSpace(envnames.Get("REAP_INTERVAL"))
	if raw == "" {
		return defaultReapInterval, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("RA8_CI_REAP_INTERVAL must be 0 or a duration between %s and %s, got %q", minReapInterval, maxReapInterval, raw)
	}
	if d == 0 {
		return 0, nil
	}
	if d < minReapInterval || d > maxReapInterval {
		return 0, fmt.Errorf("RA8_CI_REAP_INTERVAL must be 0 or between %s and %s, got %q", minReapInterval, maxReapInterval, raw)
	}
	return d, nil
}

const defaultOverflowBudgetCheckTimeout = 30 * time.Second

type overflowBudgetCheck struct {
	provider string
	check    func(context.Context) (labsupply.BudgetSnapshot, error)
}

func startOverflowBudgetRefresher(
	ctx context.Context,
	wg *sync.WaitGroup,
	interval time.Duration,
	checks []overflowBudgetCheck,
	encodeEvent func(any),
) {
	active := make([]overflowBudgetCheck, 0, len(checks))
	for _, entry := range checks {
		if entry.check != nil {
			active = append(active, entry)
		}
	}
	if len(active) == 0 {
		return
	}
	if interval <= 0 {
		interval = defaultBudgetCheckInterval
	}
	failures := make([]int, len(active))
	limitAlerted := make([]bool, len(active))
	refreshAll := func() {
		for i, entry := range active {
			if ctx.Err() != nil {
				return
			}
			callCtx, cancel := context.WithTimeout(ctx, defaultOverflowBudgetCheckTimeout)
			snap, err := entry.check(callCtx)
			cancel()
			if err != nil {
				if ctx.Err() != nil && errors.Is(err, context.Canceled) {
					return
				}
				failures[i]++
				if encodeEvent != nil {
					encodeEvent(map[string]any{
						"event":                "overflow_budget_refresh_error",
						"provider":             entry.provider,
						"consecutive_failures": failures[i],
						"error":                err.Error(),
					})
				}
				continue
			}
			if failures[i] > 0 {
				if encodeEvent != nil {
					encodeEvent(map[string]any{
						"event":                "overflow_budget_recovered",
						"provider":             entry.provider,
						"consecutive_failures": failures[i],
					})
				}
				failures[i] = 0
			}
			if snap.LimitReached && !limitAlerted[i] {
				limitAlerted[i] = true
				if encodeEvent != nil {
					encodeEvent(map[string]any{
						"event":    "overflow_budget_limit_reached",
						"provider": entry.provider,
						"reason":   snap.LimitReason,
						"snapshot": snap,
					})
				}
			} else if !snap.LimitReached {
				limitAlerted[i] = false
			}
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		refreshAll()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				refreshAll()
			}
		}
	}()
}

func maxBranchIsolationAge(leaseSeconds ...int) time.Duration {
	var maxAge time.Duration
	for _, secs := range leaseSeconds {
		if d := time.Duration(secs) * time.Second; d > maxAge {
			maxAge = d
		}
	}
	if maxAge <= 0 {
		return scaler.DefaultBranchIsolationMaxAge
	}
	return maxAge
}

func newControllerAcquireGate(
	lister scaler.UnclaimedRunnerVMLister,
	hilAllowedRefs []string,
	repoSlug string,
	scaleSetID int64,
	maxAge time.Duration,
	now func() time.Time,
	pendingCheck func(github.Job) error,
	encodeEvent func(any),
	wakeReaper func(),
) github.AcquireGateFunc {
	if len(hilAllowedRefs) == 0 {
		return nil
	}
	allowedRefs := append([]string(nil), hilAllowedRefs...)
	var dbCheck func(context.Context, github.Job) error
	if lister != nil {
		dbCheck = newHybridBranchConflictChecker(lister, allowedRefs, repoSlug, scaleSetID, maxAge, now, encodeEvent, wakeReaper)
	}
	return func(callCtx context.Context, job github.Job, batch []github.Job) error {
		if job.WorkflowRef == "" {
			return nil
		}
		if err := scaler.CheckBatchBranchIsolation(allowedRefs, job, batch); err != nil {
			if encodeEvent != nil {
				encodeEvent(scaler.BranchIsolationDeferredPayload(job, err))
			}
			return err
		}
		if pendingCheck != nil {
			if err := pendingCheck(job); err != nil {
				if encodeEvent != nil {
					encodeEvent(scaler.BranchIsolationDeferredPayload(job, err))
				}
				return err
			}
		}
		if dbCheck != nil {
			if err := dbCheck(callCtx, job); err != nil {
				if errors.Is(err, scaler.ErrHILBranchConflict) && encodeEvent != nil {
					encodeEvent(scaler.BranchIsolationDeferredPayload(job, err))
				}
				return err
			}
		}
		return nil
	}
}

func newHybridBranchConflictChecker(
	lister scaler.UnclaimedRunnerVMLister,
	hilAllowedRefs []string,
	repoSlug string,
	scaleSetID int64,
	maxAge time.Duration,
	now func() time.Time,
	encodeEvent func(any),
	wakeReaper func(),
) func(context.Context, github.Job) error {
	if len(hilAllowedRefs) == 0 || lister == nil {
		return nil
	}
	allowedRefs := append([]string(nil), hilAllowedRefs...)
	var emit func(map[string]any)
	if encodeEvent != nil {
		emit = func(ev map[string]any) { encodeEvent(ev) }
	}
	var onStaleReapable func(store.RunnerVM)
	if wakeReaper != nil {
		onStaleReapable = func(store.RunnerVM) { wakeReaper() }
	}
	return func(callCtx context.Context, job github.Job) error {
		return scaler.CheckBranchIsolation(callCtx, lister, scaler.BranchIsolationCheckConfig{
			AllowedWorkflowRefs: allowedRefs,
			Repository:          repoSlug,
			ScaleSetID:          scaleSetID,
			MaxAge:              maxAge,
			Now:                 now,
			EmitEvent:           emit,
			OnStaleReapable:     onStaleReapable,
		}, job)
	}
}
