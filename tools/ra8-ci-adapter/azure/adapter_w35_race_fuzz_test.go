// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func TestAzureAdapterW35ValidationDoorsAndErrorClassification(t *testing.T) {
	ctx := context.Background()
	c, _, _ := openTestClient(t, "linux", nil)
	now := c.now()
	id := makeIdentity(c, c.topology.InstanceIDs[0], "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222")
	act := scaleset.Action{ID: "33333333-3333-4333-8333-333333333333"}
	badAct := scaleset.Action{ID: "not-a-uuid"}
	badID := scaleset.Identity{InstanceID: "az-linux-1", Name: "bad"}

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
	staleIdle := goodIdle
	staleIdle.ObservedAt = now.Add(-2 * time.Hour)
	if _, err := c.Stop(ctx, act, id, staleIdle); err == nil {
		t.Fatal("expected Stop stale idle proof error")
	}
	if res, err := c.Stop(ctx, act, id, goodIdle); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Stop missing VM = (%+v, %v)", res, err)
	}

	goodDestroy := scaleset.DestroyProof{
		IdleProof:            goodIdle,
		ApprovalID:           "55555555-5555-4555-8555-555555555555",
		ExpectedConfigDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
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
	badDestroy.RunnerDeregistered = false
	if _, err := c.Destroy(ctx, act, id, badDestroy); err == nil {
		t.Fatal("expected Destroy deregistered=false error")
	}
	if res, err := c.Destroy(ctx, act, id, goodDestroy); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Destroy missing VM cleanup = (%+v, %v)", res, err)
	}

	if _, err := c.Reconcile(ctx, "not-a-uuid", id, "start", ""); err == nil {
		t.Fatal("expected Reconcile bad opID error")
	}
	if _, err := c.Reconcile(ctx, act.ID, badID, "start", ""); err == nil {
		t.Fatal("expected Reconcile bad identity error")
	}
	if _, err := c.Reconcile(ctx, act.ID, id, "unknown-kind", ""); err == nil {
		t.Fatal("expected Reconcile unknown kind error")
	}
	for _, kind := range []string{"clone", "start", "stop", "destroy"} {
		_, _ = c.Reconcile(ctx, act.ID, id, kind, "")
	}

	if _, err := c.ResolveGuestSSH(ctx, "", labsupply.RunnerProfile{}); err == nil {
		t.Fatal("expected ResolveGuestSSH empty instance error")
	}
	if _, err := c.ResolveGuestSSH(ctx, id.InstanceID, c.topology.Profiles[id.InstanceID]); err == nil {
		t.Fatal("expected ResolveGuestSSH missing VM error")
	}

	for _, err := range []error{
		nil,
		errors.New("plain error"),
		&azcore.ResponseError{StatusCode: http.StatusTooManyRequests, ErrorCode: "TooManyRequests"},
		&azcore.ResponseError{StatusCode: http.StatusConflict, ErrorCode: "AllocationFailed"},
		&azcore.ResponseError{StatusCode: http.StatusBadRequest, ErrorCode: "SkuNotAvailable"},
		&azcore.ResponseError{StatusCode: http.StatusBadRequest, ErrorCode: "OperationNotAllowed"},
		&azcore.ResponseError{StatusCode: http.StatusNotFound, ErrorCode: "ResourceNotFound"},
	} {
		_ = isAllocationStockoutError(err)
		_ = isQuotaOrRateLimitError(err)
		_ = classifyAzureError(err)
	}
}

func TestAzureAdapterW35BudgetTrackerAndConcurrencyRace(t *testing.T) {
	ctx := context.Background()
	c, _, _ := openTestClient(t, "linux", nil)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	cfg := c.cfg
	cfg.Budget = &BudgetConfig{
		BudgetName:         "ra8ci-budget",
		BudgetLimitUSD:     200,
		MaxSpendUSD:        180,
		DailySpendLimitUSD: 25,
		LocalLedgerFile:    t.TempDir() + "/ledger.json",
		SKUHourlyRatesUSD:  map[string]float64{"Standard_D4alds_v7": 0.25},
	}
	api := &fakeBudgetAPI{
		info: AzureBudgetInfo{
			Name:         "ra8ci-budget",
			LimitUSD:     200,
			CurrentSpend: 12.5,
			Unit:         "USD",
			PeriodStart:  time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			PeriodEnd:    time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC),
		},
	}
	tr := newBudgetTracker(cfg, api, func() time.Time { return now })

	if err := tr.RecordVMStart("vm-w35-1", "res-w35-1", "eastus", "Standard_D4alds_v7", now.Add(-15*time.Minute)); err != nil {
		t.Fatalf("RecordVMStart: %v", err)
	}
	if err := tr.FinalizeIfTrackedForReservation("vm-w35-1", "other-res", now); err != nil {
		t.Fatalf("FinalizeIfTrackedForReservation mismatch: %v", err)
	}
	if err := tr.RecordVMEnd("vm-w35-1", "Standard_D4alds_v7", now.Add(-15*time.Minute), now); err != nil {
		t.Fatalf("RecordVMEnd: %v", err)
	}
	if err := tr.FinalizeIfTracked("vm-w35-unknown", now); err != nil {
		t.Fatalf("FinalizeIfTracked unknown: %v", err)
	}
	snap, err := tr.CheckBudget(ctx)
	if err != nil || snap.LimitReached {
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
				_ = tr.hourlyRateForSize("Standard_D4alds_v7")
				_, _ = evaluateBudgetCaps(*cfg.Budget, 200, float64(idx*20+i), 5, float64(idx*10))
			}
		}(g)
	}
	wg.Wait()
}

func FuzzAzureParseDateAndCIDRW35(f *testing.F) {
	f.Add("2026-12-15T00:00:00Z", "198.51.100.4/32", "Standard_D4alds_v7")
	f.Add("2026-12-15", "203.0.113.10", "Standard_D2ads_v5")
	f.Add("", "not-a-cidr", "")
	f.Add("invalid", "127.0.0.1/32", "Standard_F8s_v2")
	f.Fuzz(func(t *testing.T, dateRaw, cidrRaw, sizeRaw string) {
		_ = parseAzureDate(dateRaw)
		_, _ = validatePublicIPv4CIDR(cidrRaw)
		_ = inferVCPUs(sizeRaw, 4)
		_, _ = decodeARMConsumptionBudget([]byte(dateRaw), "fallback")
	})
}
