// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func strPtr(v string) *string { return &v }

func TestAzureBudgetRolloversAndHourlyRates(t *testing.T) {
	ledgerPath := filepath.Join(t.TempDir(), "azure-rollover.json")
	now := time.Date(2026, 12, 31, 23, 30, 0, 0, time.UTC)
	tr := newBudgetTracker(ProviderConfig{
		GuestOS: "windows",
		Cores:   4,
		Budget: &BudgetConfig{
			BudgetLimitUSD:     200.0,
			MaxSpendUSD:        180.0,
			DailySpendLimitUSD: 50.0,
			LocalLedgerFile:    ledgerPath,
			SKUHourlyRatesUSD:  map[string]float64{"Standard_Custom_4": 0.42},
		},
	}, nil, func() time.Time { return now })

	if r := tr.hourlyRateForSize("standard_custom_4"); r != 0.42 {
		t.Fatalf("case-insensitive custom SKU rate = %v, want 0.42", r)
	}
	if r := tr.hourlyRateForSize("Standard_D4alds_v7"); r <= 0 {
		t.Fatalf("windows default SKU rate = %v, want > 0", r)
	}
	if r := tr.hourlyRateForSize("Standard_BrandNew_8"); r <= 0 {
		t.Fatalf("fallback vCPU rate = %v, want > 0", r)
	}

	_ = tr.RecordVMStart("vm-roll", "res-roll", "centralus", "Standard_Custom_4", now)
	_ = tr.RecordVMEnd("vm-roll", "Standard_Custom_4", now, now.Add(20*time.Minute))
	// Advance across day AND month boundary (2026-12-31 -> 2027-01-01).
	now = time.Date(2027, 1, 1, 1, 0, 0, 0, time.UTC)
	snap, err := tr.CheckBudget(context.Background())
	if err != nil {
		t.Fatalf("CheckBudget post-rollover: %v", err)
	}
	if snap.DailySpendUSD != 0 || snap.LocalTrackedUSD != 0 {
		t.Fatalf("expected day+month rollover reset to 0, got daily=%v period=%v", snap.DailySpendUSD, snap.LocalTrackedUSD)
	}
}

func TestAzureReconcileAllKindsAndCleanupLeftovers(t *testing.T) {
	c, backend, _ := openTestClient(t, "linux", nil)
	ctx := context.Background()
	tpl, err := c.GetTemplate(ctx, c.topology.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	id := makeIdentity(c, "az-1", testResID1, testOpID1)
	_ = c.sshKeys.Set(id.ReservationID, testSSHPubKey)

	if _, err := c.Reconcile(ctx, "bad op!", id, "clone", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Reconcile bad op = %v, want ErrInvalid", err)
	}
	if _, err := c.Reconcile(ctx, testOpID1, id, "unknown-kind", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Reconcile unknown kind = %v, want ErrInvalid", err)
	}
	if _, err := c.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatalf("Clone: %v", err)
	}
	if res, err := c.Reconcile(ctx, testOpID2, id, "start", ""); err != nil || res.VM.Status != "running" {
		t.Fatalf("Reconcile(start) = (%+v, %v)", res, err)
	}
	if res, err := c.Reconcile(ctx, testOpID3, id, "stop", ""); err != nil || res.VM.Status != "stopped" {
		t.Fatalf("Reconcile(stop) = (%+v, %v)", res, err)
	}
	if _, err := c.Reconcile(ctx, testOpID3, id, "destroy", ""); !errors.Is(err, ErrSettling) {
		t.Fatalf("Reconcile(destroy present) = %v, want ErrSettling", err)
	}
	// Remove VM and seed orphan NIC + PIP + Disk to verify Reconcile(destroy) cleans leftovers.
	for k := range backend.vms {
		delete(backend.vms, k)
	}
	rg := c.cfg.Regions[0].ResourceGroup
	mTags := map[string]*string{tagManagedBy: strPtr("ra8-ci")}
	backend.nics[resKey(rg, id.Name+"-nic")] = armnetwork.Interface{Name: strPtr(id.Name + "-nic"), Tags: mTags}
	backend.pips[resKey(rg, id.Name+"-pip")] = armnetwork.PublicIPAddress{Name: strPtr(id.Name + "-pip"), Tags: mTags}
	backend.disks[resKey(rg, id.Name+"-osdisk")] = armcompute.Disk{Name: strPtr(id.Name + "-osdisk"), Tags: mTags}
	if res, err := c.Reconcile(ctx, testOpID3, id, "destroy", ""); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Reconcile(destroy leftovers) = (%+v, %v)", res, err)
	}
	if len(backend.nics) != 0 || len(backend.pips) != 0 || len(backend.disks) != 0 {
		t.Fatalf("expected leftovers cleaned: nics=%d pips=%d disks=%d", len(backend.nics), len(backend.pips), len(backend.disks))
	}
}

func TestAzureErrorClassificationCredentialsAndSupplier(t *testing.T) {
	if !errors.Is(classifyAzureError(&azcore.ResponseError{StatusCode: http.StatusNotFound}), ErrNotFound) {
		t.Fatal("expected 404 -> ErrNotFound")
	}
	if !errors.Is(classifyAzureError(&azcore.ResponseError{StatusCode: http.StatusForbidden}), ErrDenied) {
		t.Fatal("expected 403 -> ErrDenied")
	}
	if !errors.Is(classifyAzureError(&azcore.ResponseError{StatusCode: http.StatusConflict}), ErrConflict) {
		t.Fatal("expected 409 -> ErrConflict")
	}
	if !errors.Is(classifyAzureError(&azcore.ResponseError{StatusCode: http.StatusBadRequest}), ErrInvalid) {
		t.Fatal("expected 400 -> ErrInvalid")
	}
	if !errors.Is(classifyAzureError(&azcore.ResponseError{StatusCode: http.StatusTooManyRequests}), ErrUnavailable) {
		t.Fatal("expected 429 -> ErrUnavailable")
	}
	if !isAllocationStockoutError(&azcore.ResponseError{StatusCode: http.StatusConflict, ErrorCode: "AllocationFailed"}) {
		t.Fatal("expected AllocationFailed -> stockout")
	}
	if !isQuotaOrRateLimitError(&azcore.ResponseError{StatusCode: http.StatusTooManyRequests}) {
		t.Fatal("expected 429 -> quota/rate-limit")
	}
	if ignoreNotFound(&azcore.ResponseError{StatusCode: http.StatusNotFound}) != nil {
		t.Fatal("ignoreNotFound must swallow 404")
	}
	if ignoreNotFound(ErrProtocol) == nil {
		t.Fatal("ignoreNotFound must preserve non-404 errors")
	}
	if _, err := (Driver{}).NewController(context.Background(), labsupply.Runtime{}, labsupply.ResolvedTopology{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewController empty topology = %v, want ErrInvalid", err)
	}
	badCredPath := filepath.Join(t.TempDir(), "bad-sp.json")
	_ = os.WriteFile(badCredPath, []byte(`{"tenant_id":""}`), 0o600)
	if _, err := loadSPCredentials(badCredPath); err == nil {
		t.Fatal("expected error for incomplete SP credentials")
	}
}

func FuzzAzureClassifyGalleryAndNSGRule(f *testing.F) {
	f.Add("/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Compute/galleries/g/images/i/versions/1.0.0", "198.51.100.42/32", "AllocationFailed", 409)
	f.Add("bad-gallery-id", "not-cidr", "QuotaExceeded", 429)
	f.Add("", "", "", 500)

	f.Fuzz(func(t *testing.T, galleryID, cidr, errCode string, status int) {
		_, _ = parseGalleryImageID(galleryID)
		_ = validSSHPublicKey(galleryID)
		_ = classifyAzureError(&azcore.ResponseError{StatusCode: status, ErrorCode: errCode})
		proto := armnetwork.SecurityRuleProtocolTCP
		access := armnetwork.SecurityRuleAccessAllow
		dir := armnetwork.SecurityRuleDirectionInbound
		rule := &armnetwork.SecurityRule{
			Properties: &armnetwork.SecurityRulePropertiesFormat{
				Protocol:                 &proto,
				Access:                   &access,
				Direction:                &dir,
				SourceAddressPrefix:      strPtr(cidr),
				DestinationPortRange:     strPtr("22"),
				DestinationAddressPrefix: strPtr("*"),
				SourcePortRange:          strPtr("*"),
			},
		}
		_ = ruleMatchesLabSSHCIDR(*rule, cidr)
	})
}
