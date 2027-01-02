// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/scaler"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
)

type recordingHandler struct {
	assigned  []string
	started   []string
	completed []string
	reconcile int
	err       error
}

func (r *recordingHandler) Process(_ context.Context, msg github.Message) error {
	for _, j := range msg.Assigned {
		r.assigned = append(r.assigned, j.JobID)
	}
	for _, j := range msg.Started {
		r.started = append(r.started, j.JobID)
	}
	for _, j := range msg.Completed {
		r.completed = append(r.completed, j.JobID)
	}
	return r.err
}

func (r *recordingHandler) Reconcile(context.Context, github.Statistics) error {
	r.reconcile++
	return r.err
}

func TestHybridControllerRoutesPrimaryThenOverflowThenDefers(t *testing.T) {
	var mu sync.RWMutex
	primary := &recordingHandler{}
	overflow := &recordingHandler{}
	var primarySlots atomic.Int32
	var overflowSlots atomic.Int32
	primarySlots.Store(1)
	overflowSlots.Store(1)
	var events []map[string]any

	h := &hybridControllerHandler{
		mu:              &mu,
		primaryProvider: "azure",
		primary:         primary,
		primaryAvailableSlots: func(context.Context) (int, error) {
			return int(primarySlots.Load()), nil
		},
		overflowTiers: []*overflowTier{{
			provider: "proxmox",
			priority: 1,
			handler:  overflow,
			availableSlots: func(context.Context) (int, error) {
				return int(overflowSlots.Load()), nil
			},
		}},
		encodeEvent: func(v any) {
			if m, ok := v.(map[string]any); ok {
				events = append(events, m)
			}
		},
	}

	ctx := context.Background()

	// 1. Primary has a free slot -> routes to Azure.
	if err := h.Process(ctx, github.Message{
		ScaleSetID: 5,
		Assigned:   []github.Job{{JobID: "job-1"}},
	}); err != nil {
		t.Fatalf("primary dispatch failed: %v", err)
	}
	if len(primary.assigned) != 1 || primary.assigned[0] != "job-1" || len(overflow.assigned) != 0 {
		t.Fatalf("expected job-1 on primary, got primary=%v overflow=%v", primary.assigned, overflow.assigned)
	}

	// 2. Primary full (0 slots), overflow has 1 slot -> bursts to Proxmox.
	primarySlots.Store(0)
	if err := h.Process(ctx, github.Message{
		ScaleSetID: 5,
		Assigned:   []github.Job{{JobID: "job-2"}},
	}); err != nil {
		t.Fatalf("overflow dispatch failed: %v", err)
	}
	if len(overflow.assigned) != 1 || overflow.assigned[0] != "job-2" {
		t.Fatalf("expected job-2 on overflow, got primary=%v overflow=%v", primary.assigned, overflow.assigned)
	}
	if len(events) != 1 || events[0]["event"] != "overflow_dispatch" || events[0]["to"] != "proxmox" {
		t.Fatalf("expected overflow_dispatch event, got %+v", events)
	}

	// 3. Both primary and overflow full -> returns ErrCapacityReached (defers cleanly).
	overflowSlots.Store(0)
	err := h.Process(ctx, github.Message{
		ScaleSetID: 5,
		Assigned:   []github.Job{{JobID: "job-3"}},
	})
	if !errors.Is(err, store.ErrCapacityReached) {
		t.Fatalf("expected ErrCapacityReached when both full, got %v", err)
	}

	// 4. Started/Completed fan out to both handlers cleanly, and Reconcile hits both.
	if err := h.Process(ctx, github.Message{
		ScaleSetID: 5,
		Started:    []github.Job{{JobID: "job-2"}},
		Completed:  []github.Job{{JobID: "job-1"}},
	}); err != nil {
		t.Fatalf("lifecycle fan-out failed: %v", err)
	}
	if len(primary.started) != 1 || len(overflow.started) != 1 || len(primary.completed) != 1 || len(overflow.completed) != 1 {
		t.Fatalf("unexpected lifecycle fan-out: primary=%+v overflow=%+v", primary, overflow)
	}
	if err := h.Reconcile(ctx, github.Statistics{}); err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	if primary.reconcile != 1 || overflow.reconcile != 1 {
		t.Fatalf("expected Reconcile on both handlers, got primary=%d overflow=%d", primary.reconcile, overflow.reconcile)
	}

	// 5. Merge unclaimed reports combines counts and steps.
	merged := mergeUnclaimedReports(
		scaler.UnclaimedReport{Scanned: 2, Reaped: 1, Steps: map[string]int{"destroy_guest": 1}},
		scaler.UnclaimedReport{Scanned: 3, Claimed: 1, Reaped: 2, Steps: map[string]int{"destroy_guest": 2, "release_lease": 2}},
	)
	if merged.Scanned != 5 || merged.Claimed != 1 || merged.Reaped != 3 || merged.Steps["destroy_guest"] != 3 || merged.Steps["release_lease"] != 2 {
		t.Fatalf("unexpected merged report: %+v", merged)
	}
}

func TestHybridControllerThreeTierPriorityChain(t *testing.T) {
	var mu sync.RWMutex
	azureH := &recordingHandler{}
	proxmoxH := &recordingHandler{}
	hypervH := &recordingHandler{}
	var azSlots, pveSlots, hvSlots atomic.Int32
	azSlots.Store(1)
	pveSlots.Store(1)
	hvSlots.Store(2)
	var events []map[string]any
	existing := map[string]string{}

	h := &hybridControllerHandler{
		mu:              &mu,
		primaryProvider: "azure",
		primary:         azureH,
		primaryAvailableSlots: func(context.Context) (int, error) {
			return int(azSlots.Load()), nil
		},
		overflowTiers: []*overflowTier{
			{
				provider: "proxmox",
				priority: 1,
				handler:  proxmoxH,
				availableSlots: func(context.Context) (int, error) {
					return int(pveSlots.Load()), nil
				},
			},
			{
				provider: "hyperv",
				priority: 2,
				handler:  hypervH,
				parallel: true,
				eligible: func(job github.Job) bool {
					return job.WorkflowRef != "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
				},
				availableSlots: func(context.Context) (int, error) {
					return int(hvSlots.Load()), nil
				},
			},
		},
		lookupExistingProvider: func(_ context.Context, job github.Job) (string, bool, error) {
			prov, ok := existing[job.JobID]
			return prov, ok, nil
		},
		encodeEvent: func(v any) {
			if m, ok := v.(map[string]any); ok {
				events = append(events, m)
			}
		},
	}

	ctx := context.Background()

	// Tier 1 (Azure) wins when available.
	if err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{{JobID: "j1"}}}); err != nil {
		t.Fatalf("tier 1 dispatch: %v", err)
	}
	if len(azureH.assigned) != 1 || azureH.assigned[0] != "j1" {
		t.Fatalf("expected j1 on azure, got az=%v pve=%v hv=%v", azureH.assigned, proxmoxH.assigned, hypervH.assigned)
	}

	// Tier 1 full -> Tier 2 (Proxmox) wins before Hyper-V.
	azSlots.Store(0)
	if err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{{JobID: "j2"}}}); err != nil {
		t.Fatalf("tier 2 dispatch: %v", err)
	}
	if len(proxmoxH.assigned) != 1 || proxmoxH.assigned[0] != "j2" || len(hypervH.assigned) != 0 {
		t.Fatalf("expected j2 on proxmox, got az=%v pve=%v hv=%v", azureH.assigned, proxmoxH.assigned, hypervH.assigned)
	}

	// Tier 1 + Tier 2 full -> Tier 3 (Hyper-V) picks up non-HIL PR job.
	pveSlots.Store(0)
	if err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{{
		JobID:       "j3",
		WorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
	}}}); err != nil {
		t.Fatalf("tier 3 dispatch: %v", err)
	}
	if len(hypervH.assigned) != 1 || hypervH.assigned[0] != "j3" {
		t.Fatalf("expected j3 on hyperv, got az=%v pve=%v hv=%v", azureH.assigned, proxmoxH.assigned, hypervH.assigned)
	}

	// Privileged HIL job (refs/heads/main) skips non-HIL Hyper-V tier and defers cleanly.
	err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{{
		JobID:       "j-hil",
		WorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main",
	}}})
	if !errors.Is(err, store.ErrCapacityReached) {
		t.Fatalf("expected HIL job to defer when only non-HIL tier 3 has slots, got %v", err)
	}
	if len(hypervH.assigned) != 1 {
		t.Fatalf("HIL job must never dispatch to non-HIL hyperv tier: %v", hypervH.assigned)
	}

	// Tier 2 races with capacity error -> cascades automatically to Tier 3 (Hyper-V).
	pveSlots.Store(1)
	proxmoxH.err = errors.New("no approved disposable instance is free")
	if err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{{JobID: "j4"}}}); err != nil {
		t.Fatalf("cascade from proxmox to hyperv failed: %v", err)
	}
	proxmoxH.err = nil
	if len(hypervH.assigned) != 2 || hypervH.assigned[1] != "j4" {
		t.Fatalf("expected j4 to cascade to hyperv, got %v", hypervH.assigned)
	}

	// Existing reservation lookup routes replay directly to Hyper-V even when Azure has slots.
	azSlots.Store(1)
	existing["j3"] = "hyperv"
	if err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{{JobID: "j3"}}}); err != nil {
		t.Fatalf("existing hyperv route failed: %v", err)
	}
	if len(hypervH.assigned) != 3 || hypervH.assigned[2] != "j3" {
		t.Fatalf("expected replay of j3 on hyperv, got %v", hypervH.assigned)
	}

	// Tier 3 draining (0 slots) while Tier 1 & Tier 2 full -> defers cleanly.
	azSlots.Store(0)
	pveSlots.Store(0)
	hvSlots.Store(0)
	if err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{{JobID: "j5"}}}); !errors.Is(err, store.ErrCapacityReached) {
		t.Fatalf("expected ErrCapacityReached when tier 3 draining, got %v", err)
	}

	// Lifecycle and Reconcile hit all 3 tiers cleanly; tier 2 reconcile error does not skip tier 3.
	if err := h.Process(ctx, github.Message{
		ScaleSetID: 5,
		Started:    []github.Job{{JobID: "j3"}},
		Completed:  []github.Job{{JobID: "j1"}},
	}); err != nil {
		t.Fatalf("3-tier lifecycle fan-out: %v", err)
	}
	if len(azureH.started) != 1 || len(proxmoxH.started) != 1 || len(hypervH.started) != 1 ||
		len(azureH.completed) != 1 || len(proxmoxH.completed) != 1 || len(hypervH.completed) != 1 {
		t.Fatalf("incomplete 3-tier lifecycle fan-out: az=%+v pve=%+v hv=%+v", azureH, proxmoxH, hypervH)
	}
	proxmoxH.err = errors.New("transient pve error")
	if err := h.Reconcile(ctx, github.Statistics{}); err != nil {
		t.Fatalf("3-tier reconcile: %v", err)
	}
	if azureH.reconcile != 1 || proxmoxH.reconcile != 1 || hypervH.reconcile != 1 {
		t.Fatalf("expected all 3 tiers reconciled, got az=%d pve=%d hv=%d",
			azureH.reconcile, proxmoxH.reconcile, hypervH.reconcile)
	}
}

func TestCountAvailableOverflowSlotsRespectsDriverAvailableSlotsAndCap(t *testing.T) {
	ctx := context.Background()
	draining := false
	probeErr := error(nil)
	availCount := 4
	stack := &controllerStack{
		availableSlots: func(context.Context) (int, error) {
			if probeErr != nil {
				return 0, probeErr
			}
			if draining {
				return 0, nil
			}
			return availCount, nil
		},
	}
	// Respects ovCap even if driver reports higher available slots.
	got, err := countAvailableOverflowSlots(ctx, stack, controllerConfig{}, 2, nil, "hyperv", "hyperv-win")
	if err != nil || got != 2 {
		t.Fatalf("capped avail = (%d, %v), want (2, nil)", got, err)
	}
	// Draining host reports 0.
	draining = true
	got, err = countAvailableOverflowSlots(ctx, stack, controllerConfig{}, 2, nil, "hyperv", "hyperv-win")
	if err != nil || got != 0 {
		t.Fatalf("draining avail = (%d, %v), want (0, nil)", got, err)
	}
	// Probe error fails closed instead of falling back to ovCap.
	draining = false
	probeErr = errors.New("host unreachable")
	got, err = countAvailableOverflowSlots(ctx, stack, controllerConfig{}, 2, nil, "hyperv", "hyperv-win")
	if err == nil || got != 0 {
		t.Fatalf("probe error = (%d, %v), want (0, err)", got, err)
	}
}

type concurrentTierHandler struct {
	mu        sync.Mutex
	active    int
	maxActive int
	assigned  []string
	slots     *atomic.Int32
	enterCh   chan struct{}
	releaseCh <-chan struct{}
	notifyRes bool
}

func (c *concurrentTierHandler) Process(ctx context.Context, msg github.Message) error {
	if c.slots != nil {
		c.slots.Add(-1)
	}
	if c.notifyRes {
		// Mirror scaler.Handler committing ReserveRunnerVM and releasing the
		// pre-reservation pending counter immediately.
		scaler.NotifySlotReserved(ctx)
	}
	c.mu.Lock()
	c.active++
	if c.active > c.maxActive {
		c.maxActive = c.active
	}
	for _, j := range msg.Assigned {
		c.assigned = append(c.assigned, j.JobID)
	}
	c.mu.Unlock()

	if c.enterCh != nil {
		c.enterCh <- struct{}{}
	}
	if c.releaseCh != nil {
		<-c.releaseCh
	}

	c.mu.Lock()
	c.active--
	c.mu.Unlock()
	return nil
}

func (c *concurrentTierHandler) Reconcile(context.Context, github.Statistics) error { return nil }

func TestHybridControllerReleasesPendingOnReservationNoDoubleCount(t *testing.T) {
	var mu sync.RWMutex
	var azureSlots, proxmoxSlots, hypervSlots atomic.Int32
	azureSlots.Store(2)
	proxmoxSlots.Store(2)
	hypervSlots.Store(2)

	releaseAll := make(chan struct{})
	entered := make(chan struct{}, 6)

	azRec := &concurrentTierHandler{slots: &azureSlots, enterCh: entered, releaseCh: releaseAll, notifyRes: true}
	pveRec := &concurrentTierHandler{slots: &proxmoxSlots, enterCh: entered, releaseCh: releaseAll, notifyRes: true}
	hvRec := &concurrentTierHandler{slots: &hypervSlots, enterCh: entered, releaseCh: releaseAll, notifyRes: true}

	h := &hybridControllerHandler{
		mu:              &mu,
		primaryProvider: "azure",
		primary:         azRec,
		primaryAvailableSlots: func(context.Context) (int, error) {
			return int(azureSlots.Load()), nil
		},
		overflowTiers: []*overflowTier{
			{
				provider: "proxmox",
				priority: 10,
				slots:    2,
				handler:  pveRec,
				parallel: true,
				availableSlots: func(context.Context) (int, error) {
					return int(proxmoxSlots.Load()), nil
				},
			},
			{
				provider: "hyperv",
				priority: 20,
				slots:    2,
				handler:  hvRec,
				parallel: true,
				availableSlots: func(context.Context) (int, error) {
					return int(hypervSlots.Load()), nil
				},
			},
		},
	}

	// Dispatch jobs sequentially into concurrent goroutines, waiting for each to
	// reserve its slot while still blocked in provisioning. Without the
	// reservation hook, job 2 would see azureSlots=1 and pendingPrimary=1 (1-1=0)
	// and spill prematurely to Proxmox, and job 4 would spill prematurely to Hyper-V.
	var wg sync.WaitGroup
	errs := make([]error, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = h.Process(context.Background(), github.Message{
				ScaleSetID: 5,
				Assigned:   []github.Job{{JobID: "burst-job-" + string(rune('1'+idx))}},
			})
		}(i)
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			close(releaseAll)
			t.Fatalf("timed out waiting for job %d to enter handler", i+1)
		}
	}

	close(releaseAll)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("burst job %d failed: %v", i+1, err)
		}
	}
	if len(azRec.assigned) != 2 || len(pveRec.assigned) != 2 || len(hvRec.assigned) != 2 {
		t.Fatalf("expected strict 2/2/2 fill without double-counting, got az=%v pve=%v hv=%v",
			azRec.assigned, pveRec.assigned, hvRec.assigned)
	}
	if pveRec.maxActive != 2 {
		t.Fatalf("expected parallel Proxmox execution (maxActive=2), got %d", pveRec.maxActive)
	}
	if h.pendingPrimary != 0 || h.overflowTiers[0].pending != 0 || h.overflowTiers[1].pending != 0 {
		t.Fatalf("pending counters leaked: primary=%d pve=%d hv=%d",
			h.pendingPrimary, h.overflowTiers[0].pending, h.overflowTiers[1].pending)
	}
}

func TestHybridControllerPendingReleasedOnErrorBeforeReservation(t *testing.T) {
	var mu sync.RWMutex
	failOnce := true
	var pveMu sync.Mutex
	pveH := &recordingHandler{}

	h := &hybridControllerHandler{
		mu:              &mu,
		primaryProvider: "azure",
		primary:         &recordingHandler{},
		primaryAvailableSlots: func(context.Context) (int, error) {
			return 0, nil
		},
		overflowTiers: []*overflowTier{
			{
				provider: "proxmox",
				priority: 10,
				slots:    1,
				parallel: true,
				handler: githubHandlerFunc(func(ctx context.Context, msg github.Message) error {
					pveMu.Lock()
					defer pveMu.Unlock()
					if failOnce {
						failOnce = false
						return errors.New("transient admission failure")
					}
					return pveH.Process(ctx, msg)
				}),
				availableSlots: func(context.Context) (int, error) {
					return 1, nil
				},
			},
		},
	}

	if err := h.Process(context.Background(), github.Message{
		ScaleSetID: 5,
		Assigned:   []github.Job{{JobID: "j-fail"}},
	}); err == nil {
		t.Fatal("expected first dispatch to fail")
	}
	if h.overflowTiers[0].pending != 0 {
		t.Fatalf("pending leaked after error: got %d, want 0", h.overflowTiers[0].pending)
	}
	if err := h.Process(context.Background(), github.Message{
		ScaleSetID: 5,
		Assigned:   []github.Job{{JobID: "j-ok"}},
	}); err != nil {
		t.Fatalf("second dispatch failed after prior error: %v", err)
	}
	if len(pveH.assigned) != 1 || pveH.assigned[0] != "j-ok" {
		t.Fatalf("expected j-ok on proxmox, got %v", pveH.assigned)
	}
}

type githubHandlerFunc func(context.Context, github.Message) error

func (f githubHandlerFunc) Process(ctx context.Context, msg github.Message) error { return f(ctx, msg) }
func (f githubHandlerFunc) Reconcile(context.Context, github.Statistics) error    { return nil }

func TestHybridControllerFourTierWithGCPPriorityChain(t *testing.T) {
	if !providerSupportsParallel("gcp") {
		t.Fatal("expected providerSupportsParallel(\"gcp\") = true")
	}

	var mu sync.RWMutex
	azureH := &recordingHandler{}
	gcpH := &recordingHandler{}
	proxmoxH := &recordingHandler{}
	hypervH := &recordingHandler{}
	var azSlots, gcpSlots, pveSlots, hvSlots atomic.Int32
	azSlots.Store(1)
	gcpSlots.Store(1)
	pveSlots.Store(1)
	hvSlots.Store(1)

	h := &hybridControllerHandler{
		mu:              &mu,
		primaryProvider: "azure",
		primary:         azureH,
		primaryAvailableSlots: func(context.Context) (int, error) {
			return int(azSlots.Load()), nil
		},
		overflowTiers: []*overflowTier{
			{
				provider: "gcp",
				priority: 5,
				parallel: providerSupportsParallel("gcp"),
				handler:  gcpH,
				availableSlots: func(context.Context) (int, error) {
					return int(gcpSlots.Load()), nil
				},
			},
			{
				provider: "proxmox",
				priority: 10,
				parallel: providerSupportsParallel("proxmox"),
				handler:  proxmoxH,
				availableSlots: func(context.Context) (int, error) {
					return int(pveSlots.Load()), nil
				},
			},
			{
				provider: "hyperv",
				priority: 20,
				parallel: providerSupportsParallel("hyperv"),
				handler:  hypervH,
				availableSlots: func(context.Context) (int, error) {
					return int(hvSlots.Load()), nil
				},
			},
		},
	}

	ctx := context.Background()
	// Priority 0: Azure primary handles first job.
	if err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{{JobID: "j1"}}}); err != nil {
		t.Fatalf("azure dispatch: %v", err)
	}
	if len(azureH.assigned) != 1 || azureH.assigned[0] != "j1" {
		t.Fatalf("expected j1 on azure, got az=%v gcp=%v pve=%v hv=%v", azureH.assigned, gcpH.assigned, proxmoxH.assigned, hypervH.assigned)
	}

	// Azure full -> GCP Spot (Priority 5) handles next job before Proxmox/Hyper-V.
	azSlots.Store(0)
	if err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{{JobID: "j2"}}}); err != nil {
		t.Fatalf("gcp dispatch: %v", err)
	}
	if len(gcpH.assigned) != 1 || gcpH.assigned[0] != "j2" || len(proxmoxH.assigned) != 0 {
		t.Fatalf("expected j2 on gcp, got az=%v gcp=%v pve=%v hv=%v", azureH.assigned, gcpH.assigned, proxmoxH.assigned, hypervH.assigned)
	}

	// GCP hits billing/budget exhaustion -> cascades automatically to Proxmox (Priority 10).
	gcpH.err = labsupply.ErrBudgetExhausted
	if err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{{JobID: "j3"}}}); err != nil {
		t.Fatalf("gcp->proxmox cascade: %v", err)
	}
	gcpH.err = nil
	if len(proxmoxH.assigned) != 1 || proxmoxH.assigned[0] != "j3" {
		t.Fatalf("expected j3 cascaded to proxmox, got pve=%v hv=%v", proxmoxH.assigned, hypervH.assigned)
	}

	// GCP & Proxmox full -> cascades to Hyper-V (Priority 20).
	gcpSlots.Store(0)
	pveSlots.Store(0)
	if err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{{JobID: "j4"}}}); err != nil {
		t.Fatalf("hyperv cascade: %v", err)
	}
	if len(hypervH.assigned) != 1 || hypervH.assigned[0] != "j4" {
		t.Fatalf("expected j4 on hyperv, got hv=%v", hypervH.assigned)
	}
}

type funcGHHandler struct {
	process func(context.Context, github.Message) error
}

func (f *funcGHHandler) Process(ctx context.Context, msg github.Message) error {
	return f.process(ctx, msg)
}

func (f *funcGHHandler) Reconcile(context.Context, github.Statistics) error {
	return nil
}

func TestHybridControllerDefersConflictingHILBranchWithoutOverflowing(t *testing.T) {
	ctx := context.Background()
	mainRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	devRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev"

	var primaryCalls, overflowCalls int
	var events []map[string]any
	var mu sync.RWMutex
	h := &hybridControllerHandler{
		mu:              &mu,
		primaryProvider: "azure",
		primary: &funcGHHandler{process: func(context.Context, github.Message) error {
			primaryCalls++
			return scaler.ErrHILBranchConflict
		}},
		overflowTiers: []*overflowTier{
			{
				provider: "hyperv",
				priority: 10,
				slots:    1,
				handler: &funcGHHandler{process: func(context.Context, github.Message) error {
					overflowCalls++
					return nil
				}},
				availableSlots: func(context.Context) (int, error) { return 1, nil },
			},
		},
		hilAllowedRefs:        []string{mainRef},
		primaryAvailableSlots: func(context.Context) (int, error) { return 2, nil },
		encodeEvent: func(ev any) {
			if m, ok := ev.(map[string]any); ok {
				events = append(events, m)
			}
		},
	}

	err := h.Process(ctx, github.Message{
		ScaleSetID: 5,
		Assigned:   []github.Job{{JobID: "dev-1", WorkflowRef: devRef}},
	})
	if !errors.Is(err, scaler.ErrHILBranchConflict) || !errors.Is(err, store.ErrCapacityReached) {
		t.Fatalf("Process err = %v, want ErrHILBranchConflict / ErrCapacityReached", err)
	}
	if primaryCalls != 1 || overflowCalls != 0 {
		t.Fatalf("calls primary=%d overflow=%d, want 1/0 (must not overflow to non-HIL tier)", primaryCalls, overflowCalls)
	}

	// Concurrent in-flight dispatch: main blocks dev before either hits a tier.
	startedMain := make(chan struct{})
	releaseMain := make(chan struct{})
	h.primary = &funcGHHandler{process: func(context.Context, github.Message) error {
		close(startedMain)
		<-releaseMain
		return nil
	}}
	mainDone := make(chan error, 1)
	go func() {
		mainDone <- h.Process(ctx, github.Message{
			ScaleSetID: 5,
			Assigned:   []github.Job{{JobID: "main-1", WorkflowRef: mainRef}},
		})
	}()
	<-startedMain
	devErr := h.Process(ctx, github.Message{
		ScaleSetID: 5,
		Assigned:   []github.Job{{JobID: "dev-2", WorkflowRef: devRef}},
	})
	if !errors.Is(devErr, scaler.ErrHILBranchConflict) {
		t.Fatalf("concurrent dev while main pending err = %v, want ErrHILBranchConflict", devErr)
	}
	if overflowCalls != 0 {
		t.Fatalf("hyperv overflow called %d times during main pending dispatch, want 0", overflowCalls)
	}
	close(releaseMain)
	if err := <-mainDone; err != nil {
		t.Fatalf("main Process err = %v, want nil", err)
	}
}

func TestHybridControllerReapsFailedPrimaryReservationBeforeOverflow(t *testing.T) {
	ctx := context.Background()
	job := github.Job{JobID: "job-alloc-fail"}

	t.Run("reaps failed primary reservation then dispatches overflow", func(t *testing.T) {
		var mu sync.RWMutex
		var events []map[string]any
		var order []string
		reserved := map[string]string{}

		h := &hybridControllerHandler{
			mu:              &mu,
			primaryProvider: "azure",
			primary: &funcGHHandler{process: func(_ context.Context, msg github.Message) error {
				order = append(order, "primary")
				reserved[msg.Assigned[0].JobID] = "azure"
				return store.ErrCapacityReached
			}},
			primaryAvailableSlots: func(context.Context) (int, error) { return 1, nil },
			overflowTiers: []*overflowTier{{
				provider: "gcp",
				priority: 1,
				slots:    1,
				handler: &funcGHHandler{process: func(_ context.Context, msg github.Message) error {
					order = append(order, "gcp")
					if prov, ok := reserved[msg.Assigned[0].JobID]; ok && prov != "gcp" {
						return nil // simulates scaler.Handler silently ignoring foreign reservation
					}
					reserved[msg.Assigned[0].JobID] = "gcp"
					return nil
				}},
				availableSlots: func(context.Context) (int, error) { return 1, nil },
			}},
			lookupExistingProvider: func(_ context.Context, j github.Job) (string, bool, error) {
				prov, ok := reserved[j.JobID]
				return prov, ok, nil
			},
			reapFailedReservation: func(_ context.Context, prov string, j github.Job) error {
				order = append(order, "reap:"+prov)
				delete(reserved, j.JobID)
				return nil
			},
			encodeEvent: func(v any) {
				if m, ok := v.(map[string]any); ok {
					events = append(events, m)
				}
			},
		}

		if err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{job}}); err != nil {
			t.Fatalf("Process err = %v, want nil", err)
		}
		if got := reserved[job.JobID]; got != "gcp" {
			t.Fatalf("reserved provider = %q, want gcp (order=%v)", got, order)
		}
		if len(order) != 3 || order[0] != "primary" || order[1] != "reap:azure" || order[2] != "gcp" {
			t.Fatalf("call order = %v, want [primary reap:azure gcp]", order)
		}
		if len(events) < 2 || events[0]["event"] != "overflow_reap_failed_reservation" || events[1]["event"] != "overflow_dispatch" {
			t.Fatalf("unexpected events: %+v", events)
		}
	})

	t.Run("fails explicitly instead of silently dropping when reservation remains", func(t *testing.T) {
		var mu sync.RWMutex
		var events []map[string]any
		overflowCalls := 0
		reserved := map[string]string{}

		h := &hybridControllerHandler{
			mu:              &mu,
			primaryProvider: "azure",
			primary: &funcGHHandler{process: func(_ context.Context, msg github.Message) error {
				reserved[msg.Assigned[0].JobID] = "azure"
				return store.ErrCapacityReached
			}},
			primaryAvailableSlots: func(context.Context) (int, error) { return 1, nil },
			overflowTiers: []*overflowTier{{
				provider: "gcp",
				priority: 1,
				slots:    1,
				handler: &funcGHHandler{process: func(_ context.Context, msg github.Message) error {
					overflowCalls++
					return nil
				}},
				availableSlots: func(context.Context) (int, error) { return 1, nil },
			}},
			lookupExistingProvider: func(_ context.Context, j github.Job) (string, bool, error) {
				prov, ok := reserved[j.JobID]
				return prov, ok, nil
			},
			reapFailedReservation: func(_ context.Context, _ string, _ github.Job) error {
				// Simulates a reservation row that still exists after reap/expire.
				return nil
			},
			encodeEvent: func(v any) {
				if m, ok := v.(map[string]any); ok {
					events = append(events, m)
				}
			},
		}

		err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{job}})
		if err == nil {
			t.Fatal("Process err = nil, want explicit error when stale primary reservation remains")
		}
		if overflowCalls != 0 {
			t.Fatalf("overflowCalls = %d, want 0 (must not invoke tier.run with stale foreign reservation)", overflowCalls)
		}
		foundSkipped := false
		for _, ev := range events {
			if ev["event"] == "overflow_dispatch_skipped_existing_reservation" && ev["existing_provider"] == "azure" && ev["to"] == "gcp" {
				foundSkipped = true
			}
		}
		if !foundSkipped {
			t.Fatalf("expected overflow_dispatch_skipped_existing_reservation event, got %+v", events)
		}
	})
}

type fakeActiveRunnerVMCounter struct {
	mu   sync.RWMutex
	rows []store.RunnerVM
}

func (f *fakeActiveRunnerVMCounter) CountActiveRunnerVMs(_ context.Context, provider, location string) (int, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	n := 0
	for _, row := range f.rows {
		if row.Provider == provider && row.Location == location && row.State != "released" {
			n++
		}
	}
	return n, nil
}

func (f *fakeActiveRunnerVMCounter) CountActiveRunnerVMsForInstances(_ context.Context, provider, location string, instanceIDs []string) (int, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	allowed := make(map[string]struct{}, len(instanceIDs))
	for _, id := range instanceIDs {
		allowed[id] = struct{}{}
	}
	n := 0
	for _, row := range f.rows {
		if row.Provider != provider || row.Location != location || row.State == "released" {
			continue
		}
		if _, ok := allowed[row.InstanceID]; ok {
			n++
		}
	}
	return n, nil
}

func (f *fakeActiveRunnerVMCounter) CountActiveRunnerVMsForRepoScaleSetProvider(_ context.Context, repository string, scaleSetID int64, provider string) (int, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	n := 0
	for _, row := range f.rows {
		if row.Repository == repository && row.ScaleSetID == scaleSetID && row.Provider == provider && row.State != "released" {
			n++
		}
	}
	return n, nil
}

func TestCountAvailableOverflowSlotsScopedToAllowedVMIDs(t *testing.T) {
	ctx := context.Background()
	counter := &fakeActiveRunnerVMCounter{
		rows: []store.RunnerVM{
			{
				State: "running",
				RunnerVMInput: store.RunnerVMInput{
					Repository: "bsikar/ra8-firmware",
					ScaleSetID: 5,
					Provider:   "proxmox",
					Location:   "pve1",
					InstanceID: "9025",
				},
			},
		},
	}

	winCfg := controllerConfig{Provider: "proxmox"}
	winCfg.topology.Location = "pve1"
	winCfg.topology.InstanceIDs = []string{"9021"}

	linuxCfg := controllerConfig{Provider: "proxmox"}
	linuxCfg.topology.Location = "pve1"
	linuxCfg.topology.InstanceIDs = []string{"9020", "9022", "9025", "9026"}

	// Active scale_set_id=5 VM on VMID 9025 must NOT starve scale_set_id=4 overflow on allowed_vmids=[9021].
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			free, err := countAvailableOverflowSlotsForRepoWithCounter(
				ctx, nil, winCfg, 1, counter, "proxmox", "pve1", "bsikar/ra8-emulator", 4, 1,
			)
			if err != nil || free != 1 {
				t.Errorf("windows overflow free = (%d, %v), want (1, nil)", free, err)
			}
			linuxFree, err := countAvailableOverflowSlotsForRepoWithCounter(
				ctx, nil, linuxCfg, 4, counter, "proxmox", "pve1", "bsikar/ra8-firmware", 5, 4,
			)
			if err != nil || linuxFree != 3 {
				t.Errorf("linux overflow free = (%d, %v), want (3, nil)", linuxFree, err)
			}
		}()
	}
	wg.Wait()

	// Once VMID 9021 itself is occupied, scale_set_id=4 reports 0 free slots.
	counter.mu.Lock()
	counter.rows = append(counter.rows, store.RunnerVM{
		State: "running",
		RunnerVMInput: store.RunnerVMInput{
			Repository: "bsikar/ra8-emulator",
			ScaleSetID: 4,
			Provider:   "proxmox",
			Location:   "pve1",
			InstanceID: "9021",
		},
	})
	counter.mu.Unlock()

	free, err := countAvailableOverflowSlotsForRepoWithCounter(
		ctx, nil, winCfg, 1, counter, "proxmox", "pve1", "bsikar/ra8-emulator", 4, 1,
	)
	if err != nil || free != 0 {
		t.Fatalf("windows overflow free after 9021 occupied = (%d, %v), want (0, nil)", free, err)
	}

	// Empty topology InstanceIDs preserves fallback to provider/location-wide counting.
	fallbackFree, err := countAvailableOverflowSlotsWithCounter(ctx, nil, controllerConfig{}, 2, counter, "proxmox", "pve1")
	if err != nil || fallbackFree != 0 {
		t.Fatalf("fallback overflow free = (%d, %v), want (0, nil)", fallbackFree, err)
	}
}
