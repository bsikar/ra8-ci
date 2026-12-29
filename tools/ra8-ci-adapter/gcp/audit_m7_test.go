// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/scaleset"
	"google.golang.org/api/compute/v1"
)

type hookComputeAPI struct {
	*fakeComputeAPI
	onListInstances func(zone string)
}

func (h *hookComputeAPI) ListInstances(ctx context.Context, project, zone, filter string) ([]*compute.Instance, error) {
	if h.onListInstances != nil {
		h.onListInstances(zone)
	}
	return h.fakeComputeAPI.ListInstances(ctx, project, zone, filter)
}

func TestAvailableSlotsNoDoubleCountNewlyCommittedAndPendingVMs(t *testing.T) {
	ctx := context.Background()
	fake := newFakeComputeAPI()
	fake.images["img-1"] = &compute.Image{
		Id: 1, Name: "img-1", Status: "READY",
		SelfLink: "https://www.googleapis.com/compute/v1/projects/ra8-ci-burst-example/global/images/img-1",
	}
	hook := &hookComputeAPI{fakeComputeAPI: fake}

	cfgRaw := `{
		"project_id": "ra8-ci-burst-example",
		"zones": ["us-central1-a"],
		"machine_type": "e2-standard-4",
		"source_image": "img-1",
		"user_name": "ra8ci",
		"guest_os": "linux",
		"max_concurrent_vms": 2,
		"max_total_vcpus": 8,
		"allowed_slots": ["gcp-1", "gcp-2"]
	}`
	topo, err := (Driver{}).ResolveConfig(json.RawMessage(cfgRaw))
	if err != nil {
		t.Fatalf("ResolveConfig: %v", err)
	}
	pcfg := topo.ProviderParsed.(*ProviderConfig)
	billing := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: true}}
	client, err := New(*pcfg, topo, hook, billing, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	prof1 := topo.Profiles["gcp-1"]
	// Scenario A: VM is committed into activeLocalVMs AFTER AvailableSlots captured snapGen,
	// and IS already returned in the live ListInstances result. Must count once, not twice.
	var once sync.Once
	hook.onListInstances = func(zone string) {
		once.Do(func() {
			fake.mu.Lock()
			if fake.instances[zone] == nil {
				fake.instances[zone] = make(map[string]*compute.Instance)
			}
			fake.instances[zone][prof1.Name] = &compute.Instance{
				Name:        prof1.Name,
				Zone:        zone,
				Status:      "RUNNING",
				MachineType: "zones/" + zone + "/machineTypes/e2-standard-4",
				Labels: map[string]string{
					labelManagedBy: labelManagedByVal,
					labelScaleSet:  sanitizeLabelValue(client.targetScaleSet()),
				},
			}
			fake.mu.Unlock()
			client.commitPendingZone(0, prof1.Name, zone)
		})
	}
	avail, err := client.AvailableSlots(ctx)
	if err != nil {
		t.Fatalf("AvailableSlots (committed+measured): %v", err)
	}
	if avail != 1 {
		t.Fatalf("AvailableSlots = %d, want 1 (must not double-count newly committed VM)", avail)
	}

	// Scenario B: A second VM is committed after snapGen and NOT yet visible in ListInstances.
	prof2 := topo.Profiles["gcp-2"]
	var once2 sync.Once
	hook.onListInstances = func(zone string) {
		once2.Do(func() {
			client.commitPendingZone(0, prof2.Name, zone)
		})
	}
	avail, err = client.AvailableSlots(ctx)
	if err != nil {
		t.Fatalf("AvailableSlots (committed+unmeasured): %v", err)
	}
	if avail != 0 {
		t.Fatalf("AvailableSlots = %d, want 0 (live vm-1 + unmeasured committed vm-2)", avail)
	}

	// Scenario C: Pending VM that is already visible in ListInstances must not be double-counted.
	hook.onListInstances = nil
	client.clearVMZone(prof2.Name)
	client.mu.Lock()
	client.pendingTokens[99] = pendingVMUsage{vmName: prof1.Name, zone: "us-central1-a", vcpus: 4}
	client.mu.Unlock()
	avail, err = client.AvailableSlots(ctx)
	if err != nil {
		t.Fatalf("AvailableSlots (pending+measured): %v", err)
	}
	if avail != 1 {
		t.Fatalf("AvailableSlots = %d, want 1 (must not double-count pending VM already in live snapshot)", avail)
	}
}

func TestReconcileCloneAndStartErrNotFoundFinalizesBudgetLedger(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	ledgerPath := filepath.Join(dir, "gcp-budget-ledger.json")
	computeAPI := newFakeComputeAPI()
	computeAPI.images["img-1"] = &compute.Image{
		Id: 1, Name: "img-1", Status: "READY",
		SelfLink: "https://www.googleapis.com/compute/v1/projects/ra8-ci-burst-example/global/images/img-1",
	}
	billingAPI := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: true}}
	rawCfg := `{
		"project_id": "ra8-ci-burst-example",
		"zones": ["us-central1-a"],
		"machine_type": "e2-standard-4",
		"source_image": "img-1",
		"user_name": "ra8ci",
		"guest_os": "linux",
		"allowed_slots": ["gcp-1"],
		"budget": {
			"require_billing_enabled": true,
			"local_ledger_file": "` + filepath.ToSlash(ledgerPath) + `"
		}
	}`
	client, topo, baseNow := newTestClientAndTopo(t, rawCfg, computeAPI, billingAPI)
	now := baseNow
	client.now = func() time.Time { return now }

	prof := topo.Profiles["gcp-1"]
	id := scaleset.Identity{
		InstanceID:          "gcp-1",
		Name:                prof.Name,
		ReservationID:       "res-m7-reconcile",
		CreationOperationID: "op-m7-create",
		RunID:               "run-m7",
	}

	readLedger := func() budgetLedger {
		t.Helper()
		raw, err := os.ReadFile(ledgerPath)
		if err != nil {
			t.Fatalf("read ledger: %v", err)
		}
		var l budgetLedger
		if err := json.Unmarshal(raw, &l); err != nil {
			t.Fatalf("unmarshal ledger: %v", err)
		}
		return l
	}

	for _, kind := range []string{"clone", "start"} {
		if err := client.budget.RecordVMStart(id.Name, id.ReservationID, "us-central1-a", "e2-standard-4", now); err != nil {
			t.Fatalf("RecordVMStart(%s): %v", kind, err)
		}
		client.setVMZone(id.Name, "us-central1-a")
		now = now.Add(30 * time.Minute)

		_, err := client.Reconcile(ctx, "op-m7-"+kind, id, kind, "")
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("Reconcile(%s) err = %v, want ErrNotFound", kind, err)
		}
		l := readLedger()
		if _, leaked := l.ActiveVMs[id.Name]; leaked {
			t.Fatalf("Reconcile(%s) leaked ActiveVMs entry for %q", kind, id.Name)
		}
		if l.PeriodSpendUSD <= 0 {
			t.Fatalf("Reconcile(%s) expected accrued period spend > 0, got %v", kind, l.PeriodSpendUSD)
		}
		if _, cached := client.getVMZone(id.Name); cached {
			t.Fatalf("Reconcile(%s) did not clear cached VM zone", kind)
		}
	}
}

type blockingBillingAPI struct {
	entered chan struct{}
	release chan struct{}
	info    ProjectBillingInfo
	err     error
}

func (b *blockingBillingAPI) GetProjectBillingInfo(ctx context.Context, projectID string) (ProjectBillingInfo, error) {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	select {
	case <-b.release:
	case <-ctx.Done():
		return ProjectBillingInfo{}, ctx.Err()
	}
	if b.err != nil {
		return ProjectBillingInfo{}, b.err
	}
	out := b.info
	if out.ProjectID == "" {
		out.ProjectID = projectID
	}
	return out, nil
}

func TestCheckBudgetDoesNotHoldLocksAcrossBillingAPICall(t *testing.T) {
	dir := t.TempDir()
	ledgerFile := filepath.Join(dir, "gcp-budget-ledger.json")
	cfg := mustResolveGCPConfig(t, `{
		"project_id": "ra8-ci-burst-example",
		"machine_type": "e2-standard-4",
		"source_image": "img-1",
		"user_name": "ra8ci",
		"guest_os": "linux",
		"allowed_slots": ["gcp-1"],
		"budget": {
			"require_billing_enabled": true,
			"poll_interval_seconds": 60,
			"local_ledger_file": "`+filepath.ToSlash(ledgerFile)+`"
		}
	}`)
	api := &blockingBillingAPI{
		entered: make(chan struct{}, 1),
		release: make(chan struct{}),
		info:    ProjectBillingInfo{BillingEnabled: true},
	}
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	tracker := newBudgetTracker(cfg, api, func() time.Time { return now })

	done := make(chan error, 1)
	go func() {
		_, err := tracker.CheckBudget(context.Background())
		done <- err
	}()

	select {
	case <-api.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for GetProjectBillingInfo to start")
	}

	// While GetProjectBillingInfo is blocked on I/O, ledger mutations and MarkBillingDisabled
	// must proceed without waiting on the billing network call.
	mutDone := make(chan error, 1)
	go func() {
		if err := tracker.RecordVMStart("vm-1", "res-1", "us-central1-a", "e2-standard-4", now); err != nil {
			mutDone <- err
			return
		}
		if err := tracker.RecordVMEnd("vm-1", "e2-standard-4", now, now.Add(15*time.Minute)); err != nil {
			mutDone <- err
			return
		}
		tracker.MarkBillingDisabled(now)
		mutDone <- nil
	}()

	select {
	case err := <-mutDone:
		if err != nil {
			t.Fatalf("concurrent ledger mutations failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		close(api.release)
		t.Fatal("ledger mutations deadlocked while CheckBudget was blocked in BillingAPI")
	}

	close(api.release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("CheckBudget returned unexpected error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("CheckBudget did not finish after API release")
	}

	// Stale inflight poll response (BillingEnabled=true) must not clobber MarkBillingDisabled.
	snap, err := tracker.CheckBudget(context.Background())
	if err != nil || !snap.LimitReached {
		t.Fatalf("CheckBudget after MarkBillingDisabled = (%+v, %v), want LimitReached=true", snap, err)
	}
}

func TestCheckBudgetSurfacesPersistentBillingAPIErrors(t *testing.T) {
	dir := t.TempDir()
	ledgerFile := filepath.Join(dir, "gcp-budget-ledger.json")
	cfg := mustResolveGCPConfig(t, `{
		"project_id": "ra8-ci-burst-example",
		"machine_type": "e2-standard-4",
		"source_image": "img-1",
		"user_name": "ra8ci",
		"guest_os": "linux",
		"allowed_slots": ["gcp-1"],
		"budget": {
			"require_billing_enabled": true,
			"poll_interval_seconds": 60,
			"local_ledger_file": "`+filepath.ToSlash(ledgerFile)+`"
		}
	}`)
	api := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: true}}
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	tracker := newBudgetTracker(cfg, api, func() time.Time { return now })

	if _, err := tracker.CheckBudget(context.Background()); err != nil {
		t.Fatalf("initial CheckBudget: %v", err)
	}

	// 1st and 2nd transient failures within staleness window use cached state.
	api.err = errors.New("billing backend unavailable")
	now = now.Add(70 * time.Second)
	if _, err := tracker.CheckBudget(context.Background()); err != nil {
		t.Fatalf("1st transient failure should not fail hard: %v", err)
	}
	now = now.Add(70 * time.Second)
	if _, err := tracker.CheckBudget(context.Background()); err != nil {
		t.Fatalf("2nd transient failure should not fail hard: %v", err)
	}

	// 3rd consecutive failure must surface the persistent billing API error.
	now = now.Add(10 * time.Second)
	if _, err := tracker.CheckBudget(context.Background()); err == nil {
		t.Fatal("3rd consecutive billing API failure must not be swallowed")
	}

	// Recovery resets consecutive failure counter.
	api.err = nil
	now = now.Add(70 * time.Second)
	if _, err := tracker.CheckBudget(context.Background()); err != nil {
		t.Fatalf("recovered CheckBudget: %v", err)
	}

	// Single failure once cached billing status is stale (>= 3*pollInterval) must also fail.
	api.err = errors.New("billing still unreachable")
	now = now.Add(3 * time.Minute)
	if _, err := tracker.CheckBudget(context.Background()); err == nil {
		t.Fatal("stale cached billing status with API failure must not be swallowed")
	}
}
