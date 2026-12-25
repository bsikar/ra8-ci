// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/googleapi"
)

const w35GCPConfig = `{
	"project_id": "ra8-ci-burst-example",
	"machine_type": "c3d-standard-8",
	"guest_os": "linux",
	"source_image": "projects/ra8-ci-burst-example/global/images/img-1",
	"network": "default",
	"subnetwork": "projects/ra8-ci-burst-example/regions/us-central1/subnetworks/ci-sub",
	"zones": ["us-central1-a", "us-central1-b"],
	"scale_set": "ra8ci-linux-gcp",
	"user_name": "ra8ci",
	"allowed_slots": ["gcp-linux-1", "gcp-linux-2", "gcp-linux-3", "gcp-linux-4"],
	"max_concurrent_vms": 4,
	"max_total_vcpus": 32
}`

func TestGCPAdapterW35LifecycleErrorDoorsReapAndReconcile(t *testing.T) {
	ctx := context.Background()
	computeAPI := newFakeComputeAPI()
	billingAPI := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: true}}
	c, topo, now := newTestClientAndTopo(t, w35GCPConfig, computeAPI, billingAPI)

	slot := topo.InstanceIDs[0]
	prof := topo.Profiles[slot]
	id := scaleset.Identity{
		InstanceID:          slot,
		Location:            topo.Location,
		Scope:               topo.Scope,
		Storage:             topo.Storage,
		Name:                prof.Name,
		ReservationID:       "11111111-1111-4111-8111-111111111111",
		CreationOperationID: "22222222-2222-4222-8222-222222222222",
		RunID:               "run-w35",
	}
	act := scaleset.Action{ID: "33333333-3333-4333-8333-333333333333"}
	badAct := scaleset.Action{ID: ""}
	badID := scaleset.Identity{InstanceID: slot, Name: "wrong"}

	if _, err := c.Start(ctx, badAct, id); err == nil {
		t.Fatal("expected Start bad action error")
	}
	if _, err := c.Start(ctx, act, badID); err == nil {
		t.Fatal("expected Start bad identity error")
	}
	if _, err := c.Start(ctx, act, id); err == nil {
		t.Fatal("expected Start missing VM error")
	}

	goodIdle := scaleset.IdleProof{
		InstanceID:    id.InstanceID,
		ReservationID: id.ReservationID,
		EvidenceID:    "44444444-4444-4444-8444-444444444444",
		ObservedAt:    now,
		Drained:       true,
		NoActiveJob:   true,
	}
	if _, err := c.Stop(ctx, badAct, id, goodIdle); err == nil {
		t.Fatal("expected Stop bad action error")
	}
	if _, err := c.Stop(ctx, act, badID, goodIdle); err == nil {
		t.Fatal("expected Stop bad identity error")
	}
	badIdle := goodIdle
	badIdle.Drained = false
	if _, err := c.Stop(ctx, act, id, badIdle); err == nil {
		t.Fatal("expected Stop drained=false error")
	}
	if res, err := c.Stop(ctx, act, id, goodIdle); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Stop missing VM = (%+v, %v)", res, err)
	}

	goodDestroy := scaleset.DestroyProof{
		IdleProof:            goodIdle,
		ApprovalID:           "55555555-5555-4555-8555-555555555555",
		ExpectedConfigDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		RunnerDeregistered:   true,
		StateReconciled:      true,
	}
	if _, err := c.Destroy(ctx, badAct, id, goodDestroy); err == nil {
		t.Fatal("expected Destroy bad action error")
	}
	if _, err := c.Destroy(ctx, act, badID, goodDestroy); err == nil {
		t.Fatal("expected Destroy bad identity error")
	}
	badDestroy := goodDestroy
	badDestroy.StateReconciled = false
	if _, err := c.Destroy(ctx, act, id, badDestroy); err == nil {
		t.Fatal("expected Destroy state_reconciled=false error")
	}
	computeAPI.disks["us-central1-a"] = map[string]*compute.Disk{
		prof.Name: {Name: prof.Name},
	}
	if res, err := c.Destroy(ctx, act, id, goodDestroy); err != nil {
		t.Fatalf("Destroy missing VM with leftover disk: %v", err)
	} else if !res.AlreadySatisfied {
		t.Fatalf("Destroy unexpected result: %+v", res)
	}

	if _, err := c.Reconcile(ctx, "bad", id, "start", ""); err == nil {
		t.Fatal("expected Reconcile bad opID error")
	}
	if _, err := c.Reconcile(ctx, act.ID, badID, "start", ""); err == nil {
		t.Fatal("expected Reconcile bad identity error")
	}
	if _, err := c.Reconcile(ctx, act.ID, id, "bogus", ""); err == nil {
		t.Fatal("expected Reconcile unknown kind error")
	}
	for _, kind := range []string{"clone", "start", "stop", "destroy"} {
		_, _ = c.Reconcile(ctx, act.ID, id, kind, "")
	}

	if _, err := c.ResolveGuestSSH(ctx, "", labsupply.RunnerProfile{}); err == nil {
		t.Fatal("expected ResolveGuestSSH empty instance error")
	}
	if _, err := c.ResolveGuestSSH(ctx, id.InstanceID, prof); err == nil {
		t.Fatal("expected ResolveGuestSSH missing VM error")
	}

	computeAPI.instances["us-central1-a"] = map[string]*compute.Instance{
		"gcp-orphan-old": {
			Name:              "gcp-orphan-old",
			Status:            "RUNNING",
			CreationTimestamp: now.Add(-30 * time.Minute).Format(time.RFC3339),
			Labels: map[string]string{
				"managed-by":     "ra8-ci",
				"ra8ci-provider": "gcp",
				"scale-set":      "ra8ci-linux-gcp",
			},
			Disks: []*compute.AttachedDisk{{Source: "projects/p/zones/us-central1-a/disks/gcp-orphan-old-boot"}},
		},
		"gcp-fresh": {
			Name:              "gcp-fresh",
			Status:            "RUNNING",
			CreationTimestamp: now.Add(-2 * time.Minute).Format(time.RFC3339),
			Labels: map[string]string{
				"managed-by":     "ra8-ci",
				"ra8ci-provider": "gcp",
				"scale-set":      "ra8ci-linux-gcp",
			},
		},
		"unmanaged-box": {
			Name:              "unmanaged-box",
			Status:            "RUNNING",
			CreationTimestamp: now.Add(-2 * time.Hour).Format(time.RFC3339),
		},
	}
	reaped, err := c.ReapOrphans(ctx, 10*time.Minute)
	if err != nil {
		t.Fatalf("ReapOrphans: %v", err)
	}
	if reaped.InstancesDeleted != 1 {
		t.Fatalf("ReapOrphans = %+v, want 1 deleted", reaped)
	}

	for _, err := range []error{
		nil,
		errors.New("plain"),
		&googleapi.Error{Code: http.StatusForbidden, Message: "BILLING_NOT_ACTIVE: billing disabled"},
		&googleapi.Error{Code: http.StatusTooManyRequests, Message: "QUOTA_EXCEEDED"},
		&googleapi.Error{Code: http.StatusServiceUnavailable, Message: "ZONE_RESOURCE_POOL_EXHAUSTED"},
		&googleapi.Error{Code: http.StatusNotFound, Message: "not found"},
	} {
		_ = isBillingDisabledError(err)
		_ = isQuotaOrStockoutError(err)
		_ = isNotFoundError(err)
		_ = classifyGCPError(err)
	}
	if script := buildLinuxStartupScript("ra8ci"); script == "" {
		t.Fatal("expected non-empty linux startup script")
	}
}

func TestGCPAdapterW35BudgetAndConcurrencyRace(t *testing.T) {
	ctx := context.Background()
	computeAPI := newFakeComputeAPI()
	billingAPI := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: true}}
	c, _, now := newTestClientAndTopo(t, w35GCPConfig, computeAPI, billingAPI)

	cfg := c.cfg
	cfg.Budget = &BudgetConfig{
		BudgetName:            "ra8ci-gcp-budget",
		BudgetLimitUSD:        100,
		MaxSpendUSD:           90,
		DailySpendLimitUSD:    20,
		LocalLedgerFile:       t.TempDir() + "/gcp-ledger.json",
		MachineHourlyRatesUSD: map[string]float64{"c3d-standard-8": 0.12},
	}
	tr := newBudgetTracker(cfg, billingAPI, func() time.Time { return now })

	if err := tr.RecordVMStart("gcp-vm-1", "res-1", "us-central1-a", "c3d-standard-8", now.Add(-20*time.Minute)); err != nil {
		t.Fatalf("RecordVMStart: %v", err)
	}
	if err := tr.FinalizeIfTrackedForReservation("gcp-vm-1", "wrong-res", now); err != nil {
		t.Fatalf("FinalizeIfTrackedForReservation: %v", err)
	}
	if err := tr.RecordVMEnd("gcp-vm-1", "c3d-standard-8", now.Add(-20*time.Minute), now); err != nil {
		t.Fatalf("RecordVMEnd: %v", err)
	}
	if snap, err := tr.CheckBudget(ctx); err != nil || snap.LimitReached {
		t.Fatalf("CheckBudget = (%+v, %v)", snap, err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for i := 0; i < 12; i++ {
				_, _ = tr.CheckBudget(ctx)
				_, _ = c.AvailableSlots(ctx)
				_, _ = c.OccupiedInstances(ctx)
				_ = tr.hourlyRateUSD("c3d-standard-8")
				_, _ = evaluateBudgetCaps(*cfg.Budget, 100, float64(idx*10+i), 4, float64(idx*8))
			}
		}(g)
	}
	wg.Wait()
}

func FuzzGCPParsersAndSanitizersW35(f *testing.F) {
	f.Add("projects/p/global/images/img-1", "projects/p/regions/us-central1/subnetworks/s", "c3d-standard-8")
	f.Add("projects/p/global/images/family/debian", "default", "n2d-highcpu-16")
	f.Add("", "", "")
	f.Add("bad/path/../x", "projects/p/zones/z/disks/d1", "UPPER_Case-123!!!")
	f.Fuzz(func(t *testing.T, img, sub, mach string) {
		_, _, _ = parseSourceImageRef(&ProviderConfig{ProjectID: "proj", SourceImage: img})
		_, _, _ = parseSubnetRef(sub, "proj", "us-central1")
		_, _ = inferMachineResources(mach)
		_ = sanitizeLabelValue(mach)
		_ = resourceNameFromPath(sub)
		_ = instanceCreatedAt(&compute.Instance{CreationTimestamp: img})
	})
}
