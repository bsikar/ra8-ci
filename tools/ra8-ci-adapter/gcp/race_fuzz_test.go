// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/scaleset"
	"google.golang.org/api/googleapi"
)

func TestGCPErrorClassificationAndBoundaryHelpers(t *testing.T) {
	if !isNotFoundError(&googleapi.Error{Code: http.StatusNotFound}) {
		t.Fatal("expected 404 to classify as not-found")
	}
	if !isQuotaOrStockoutError(&googleapi.Error{Code: http.StatusForbidden, Message: "QUOTA_EXCEEDED"}) {
		t.Fatal("expected QUOTA_EXCEEDED to classify as quota/stockout")
	}
	if !isBillingDisabledError(&googleapi.Error{Code: http.StatusForbidden, Errors: []googleapi.ErrorItem{{Reason: "billingNotActive"}}}) {
		t.Fatal("expected billingNotEnabled to classify as billing disabled")
	}
	if got := resourceNameFromPath("projects/p/zones/z/disks/d-1/"); got != "d-1" {
		t.Fatalf("resourceNameFromPath = %q, want d-1", got)
	}
	if got := resourceNameFromPath("   "); got != "" {
		t.Fatalf("resourceNameFromPath blank = %q", got)
	}
	if timestampOlderThan(time.Time{}, time.Now(), time.Hour) {
		t.Fatal("zero timestamp must fail closed (not stale)")
	}
	if !parseTimestamp("not-a-date").IsZero() {
		t.Fatal("invalid timestamp should parse to zero time")
	}
	t0 := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	if d := overlapDuration(t0, t0.Add(2*time.Hour), t0.Add(time.Hour), t0.Add(3*time.Hour)); d != time.Hour {
		t.Fatalf("overlapDuration = %v, want 1h", d)
	}
	if d := overlapDuration(t0.Add(time.Hour), t0, t0, t0.Add(time.Hour)); d != 0 {
		t.Fatalf("inverted overlapDuration = %v, want 0", d)
	}
	longID := deriveTemplateID(imageRef{Project: "p", Name: strings.Repeat("x", 140), IsFamily: true})
	if !scaleset.ValidInstanceID(longID) {
		t.Fatalf("deriveTemplateID long fallback invalid: %q", longID)
	}
}

func boolPtr(v bool) *bool { return &v }

func TestGCPBudgetTrackerConcurrentAccessAndRollover(t *testing.T) {
	ledgerPath := filepath.Join(t.TempDir(), "gcp-budget-race.json")
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	billingAPI := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: true}}
	cfg := ProviderConfig{
		ProjectID:   "ra8-ci-burst-example",
		MachineType: "c3d-standard-8",
		Budget: &BudgetConfig{
			RequireBillingEnabled: boolPtr(true),
			BudgetLimitUSD:        200.0,
			MaxSpendUSD:           150.0,
			DailySpendLimitUSD:    50.0,
			LocalLedgerFile:       ledgerPath,
		},
	}
	tr := newBudgetTracker(cfg, billingAPI, func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	})

	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			vm := fmt.Sprintf("vm-race-%d", idx)
			res := fmt.Sprintf("res-race-%d", idx)
			clockMu.Lock()
			start := now
			clockMu.Unlock()
			_ = tr.RecordVMStart(vm, res, "us-central1-a", "c3d-standard-8", start)
			_, _ = tr.CheckBillingAndBudget(ctx, false)
			clockMu.Lock()
			now = now.Add(time.Minute)
			end := now
			clockMu.Unlock()
			if idx%2 == 0 {
				_ = tr.RecordVMEnd(vm, "c3d-standard-8", start, end)
			} else {
				_ = tr.FinalizeIfTrackedForReservation(vm, res, end)
			}
		}(i)
	}
	wg.Wait()
	tr.MarkBillingDisabled(now)
	snap, err := tr.CheckBillingAndBudget(ctx, false)
	if err != nil || !snap.LimitReached {
		t.Fatalf("CheckBillingAndBudget after MarkBillingDisabled = (%+v, %v), want LimitReached=true", snap, err)
	}
}

func TestGCPClientConcurrentLifecycleAndCancellation(t *testing.T) {
	computeAPI := newFakeComputeAPI()
	billingAPI := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: true}}
	raw := `{
		"project_id": "ra8-ci-burst-example",
		"machine_type": "c3d-standard-8",
		"source_image": "img-1",
		"subnetwork": "ci-sub",
		"network_tags": ["ra8ci-runner"],
		"service_account_email": "ra8-ci-runner@ra8-ci-burst-example.iam.gserviceaccount.com",
		"user_name": "ra8ci",
		"guest_os": "linux",
		"startup_script": "#!/bin/bash\necho ready\n",
		"allowed_slots": ["gcp-1", "gcp-2", "gcp-3"]
	}`
	c, topo, now := newTestClientAndTopo(t, raw, computeAPI, billingAPI)
	ctx := context.Background()
	tpl, err := c.GetTemplate(ctx, topo.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	pubKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey ra8ci@test"

	if err := c.ClearInheritedProtection(ctx, scaleset.Identity{InstanceID: "bad", Name: "bad"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ClearInheritedProtection invalid = %v, want ErrInvalid", err)
	}

	var wg sync.WaitGroup
	for i, slot := range []string{"gcp-1", "gcp-2", "gcp-3"} {
		wg.Add(1)
		go func(idx int, s string) {
			defer wg.Done()
			resID := fmt.Sprintf("00000000-0000-4000-8000-00000000010%d", idx)
			opClone := fmt.Sprintf("00000000-0000-4000-8000-00000000020%d", idx)
			opStop := fmt.Sprintf("00000000-0000-4000-8000-00000000030%d", idx)
			_ = c.sshKeys.Set(resID, pubKey)
			id := scaleset.Identity{
				InstanceID: s, Name: topo.Profiles[s].Name,
				ReservationID: resID, CreationOperationID: opClone, RunID: fmt.Sprintf("run-%d", idx),
			}
			_, _ = c.AvailableSlots(ctx)
			_, _ = c.OccupiedInstances(ctx)
			cloneRes, err := c.Clone(ctx, scaleset.Action{ID: opClone}, scaleset.CloneSpec{
				Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
			})
			if err != nil {
				t.Errorf("Clone(%s): %v", s, err)
				return
			}
			_, _ = c.Get(ctx, id)
			_, _ = c.Reconcile(ctx, opClone, id, "clone", cloneRes.ProviderTaskID)
			idle := scaleset.IdleProof{
				InstanceID: s, ReservationID: resID, EvidenceID: opStop,
				ObservedAt: now, Drained: true, NoActiveJob: true,
			}
			stopRes, err := c.Stop(ctx, scaleset.Action{ID: opStop}, id, idle)
			if err != nil {
				t.Errorf("Stop(%s): %v", s, err)
				return
			}
			if _, err := c.Destroy(ctx, scaleset.Action{ID: opStop}, id, scaleset.DestroyProof{
				IdleProof: idle, ApprovalID: opStop, ExpectedConfigDigest: stopRes.VM.ConfigDigest,
				RunnerDeregistered: true, StateReconciled: true,
			}); err != nil {
				t.Errorf("Destroy(%s): %v", s, err)
			}
		}(i, slot)
	}
	wg.Wait()
	if _, err := c.ReapOrphans(ctx, time.Hour); err != nil {
		t.Fatalf("ReapOrphans: %v", err)
	}
}

func FuzzGCPParsersAndSanitizers(f *testing.F) {
	f.Add("c3d-standard-8", "RA8_Runner_01!", "projects/p/global/networks/n", "projects/p/regions/us-central1/subnetworks/s", "2026-12-24T00:00:00Z")
	f.Add("e2-highmem-16", "123-starts-digit", "default", "ci-sub", "bad-ts")
	f.Add("", "", "bad/network/path", "projects/p/regions/wrong/subnetworks/s", "")

	f.Fuzz(func(t *testing.T, machine, rawName, netRaw, subRaw, ts string) {
		cores, mem := inferMachineResources(machine)
		if cores <= 0 || mem <= 0 {
			t.Fatalf("inferMachineResources(%q) = (%d, %d)", machine, cores, mem)
		}
		vmName := sanitizeVMName(rawName)
		if len(vmName) == 0 || len(vmName) > 63 || vmName[0] < 'a' || vmName[0] > 'z' {
			t.Fatalf("sanitizeVMName(%q) invalid: %q", rawName, vmName)
		}
		lbl := sanitizeLabelValue(rawName)
		if len(lbl) > 63 {
			t.Fatalf("sanitizeLabelValue(%q) too long: %d", rawName, len(lbl))
		}
		_, _, _ = parseNetworkRef("proj-1", netRaw)
		_, _, _ = parseSubnetRef("proj-1", "us-central1", subRaw)
		_ = resourceNameFromPath(subRaw)
		_ = parseTimestamp(ts)
	})
}

func FuzzResolveConfigGCP(f *testing.F) {
	f.Add(`{}`)
	f.Add(`{"project_id":"bad!"}`)
	f.Add(`not-json`)
	f.Add(`{"project_id":"p1"} trailing`)

	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = (Driver{}).ResolveConfig(json.RawMessage(raw))
	})
}
