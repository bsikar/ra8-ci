// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func TestAzureParsersIPValidationAndBudgetHelpers(t *testing.T) {
	if cidr, err := validatePublicIPv4CIDR("198.51.100.42\n"); err != nil || cidr != "198.51.100.42/32" {
		t.Fatalf("validatePublicIPv4CIDR public = (%q, %v)", cidr, err)
	}
	nonPublic := []string{
		"",
		"2001:db8::1",
		"not-an-ip",
		net.IPv4(127, 0, 0, 1).String(),
		net.IPv4(10, 1, 2, 3).String(),
		net.IPv4(100, 64, 1, 2).String(),
		net.IPv4(172, 16, 0, 5).String(),
		net.IPv4(192, 168, 1, 5).String(),
		net.IPv4(0, 1, 2, 3).String(),
		net.IPv4(240, 0, 0, 1).String(),
	}
	for _, raw := range nonPublic {
		if _, err := validatePublicIPv4CIDR(raw); !errors.Is(err, ErrInvalid) {
			t.Fatalf("validatePublicIPv4CIDR(%q) = %v, want ErrInvalid", raw, err)
		}
	}
	if _, err := decodeARMConsumptionBudget([]byte("{bad"), "fallback"); !errors.Is(err, ErrProtocol) {
		t.Fatalf("decodeARMConsumptionBudget bad JSON = %v, want ErrProtocol", err)
	}
	info, err := decodeARMConsumptionBudget([]byte(`{"properties":{"amount":200,"timePeriod":{"startDate":"2026-12-01","endDate":"2026-12-31"}}}`), "fallback")
	if err != nil || info.Name != "fallback" || info.LimitUSD != 200 {
		t.Fatalf("decodeARMConsumptionBudget = (%+v, %v)", info, err)
	}
	if got := resourceNameFromID("/subscriptions/s/resourceGroups/rg/providers/vm/vm-1/"); got != "vm-1" {
		t.Fatalf("resourceNameFromID = %q", got)
	}
	if got := resourceNameFromID("  "); got != "" {
		t.Fatalf("resourceNameFromID blank = %q", got)
	}
}

func TestAzureBudgetAndNSGSyncerConcurrentRace(t *testing.T) {
	ledgerPath := filepath.Join(t.TempDir(), "azure-budget-race.json")
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	tr := newBudgetTracker(ProviderConfig{
		GuestOS: "linux",
		Cores:   4,
		Budget: &BudgetConfig{
			BudgetLimitUSD:     200.0,
			MaxSpendUSD:        180.0,
			DailySpendLimitUSD: 40.0,
			LocalLedgerFile:    ledgerPath,
		},
	}, nil, func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	})

	ipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("198.51.100.77\n"))
	}))
	defer ipSrv.Close()
	syncer := newNSGSyncer()
	syncer.httpClient = ipSrv.Client()
	syncer.lookupURLs = []string{ipSrv.URL}

	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			vm := fmt.Sprintf("az-vm-%d", idx)
			res := fmt.Sprintf("az-res-%d", idx)
			clockMu.Lock()
			start := now
			clockMu.Unlock()
			_ = tr.RecordVMStart(vm, res, "centralus", "Standard_D4alds_v7", start)
			_, _ = tr.CheckBudget(ctx)
			if cidr, err := syncer.detectPublicIPv4CIDR(ctx); err != nil || cidr != "198.51.100.77/32" {
				t.Errorf("detectPublicIPv4CIDR = (%q, %v)", cidr, err)
			}
			clockMu.Lock()
			now = now.Add(time.Minute)
			end := now
			clockMu.Unlock()
			if idx%2 == 0 {
				_ = tr.RecordVMEnd(vm, "Standard_D4alds_v7", start, end)
			} else {
				_ = tr.FinalizeIfTrackedForReservation(vm, res, end)
			}
		}(i)
	}
	wg.Wait()
}

func TestAzureClientConcurrentLifecycle(t *testing.T) {
	c, _, _ := openTestClient(t, "linux", nil)
	ctx := context.Background()
	tpl, err := c.GetTemplate(ctx, c.topology.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	pubKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForUnitTest ra8@ci"
	if err := c.ClearInheritedProtection(ctx, scaleset.Identity{InstanceID: "bad", Name: "bad"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ClearInheritedProtection invalid = %v, want ErrInvalid", err)
	}

	var wg sync.WaitGroup
	for i, slot := range []string{"az-1", "az-2"} {
		wg.Add(1)
		go func(idx int, s string) {
			defer wg.Done()
			resID := fmt.Sprintf("00000000-0000-4000-8000-00000000040%d", idx)
			opClone := fmt.Sprintf("00000000-0000-4000-8000-00000000050%d", idx)
			opStart := fmt.Sprintf("00000000-0000-4000-8000-00000000060%d", idx)
			opStop := fmt.Sprintf("00000000-0000-4000-8000-00000000070%d", idx)
			_ = c.sshKeys.Set(resID, pubKey)
			id := makeIdentity(c, s, resID, opClone)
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
			if _, err := c.Start(ctx, scaleset.Action{ID: opStart}, id); err != nil {
				t.Errorf("Start(%s): %v", s, err)
				return
			}
			idle := scaleset.IdleProof{
				InstanceID: s, ReservationID: resID, EvidenceID: opStop,
				ObservedAt: c.now(), Drained: true, NoActiveJob: true,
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

func FuzzAzureParsersAndIPValidation(f *testing.F) {
	f.Add("198.51.100.42", "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/subnets/s", "2026-12-01T00:00:00Z", "Standard_D4alds_v7", "RA8_VM")
	f.Add("2001:db8::1", "bad-subnet", "2026-12-01", "Standard_Unknown", "!!!")
	f.Add("", "", "", "", strings.Repeat("z", 90))

	f.Fuzz(func(t *testing.T, ipRaw, subnetRaw, dateRaw, sku, rawName string) {
		cidr, err := validatePublicIPv4CIDR(ipRaw)
		if err == nil && !strings.HasSuffix(cidr, "/32") {
			t.Fatalf("validatePublicIPv4CIDR(%q) missing /32: %q", ipRaw, cidr)
		}
		_, _ = parseSubnetID(subnetRaw)
		_ = parseAzureDate(dateRaw)
		_, _ = decodeARMConsumptionBudget([]byte(ipRaw), "fallback")
		_ = resourceNameFromID(subnetRaw)
		if vcpus := inferVCPUs(sku, 4); vcpus <= 0 {
			t.Fatalf("inferVCPUs(%q) = %d, want > 0", sku, vcpus)
		}
		name := sanitizeVMName(rawName)
		if len(name) == 0 || len(name) > 64 {
			t.Fatalf("sanitizeVMName(%q) invalid len %d: %q", rawName, len(name), name)
		}
	})
}

func FuzzResolveConfigAzure(f *testing.F) {
	f.Add(`{}`)
	f.Add(`{"subscription_id":"bad"}`)
	f.Add(`not-json`)
	f.Add(`{"subscription_id":"s"} trailing`)

	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = (Driver{}).ResolveConfig(json.RawMessage(raw))
	})
}
