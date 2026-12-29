// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

type blockingBudgetAPI struct {
	started chan struct{}
	release chan struct{}
	info    AzureBudgetInfo
}

func (b *blockingBudgetAPI) GetBudget(ctx context.Context, _, _ string) (AzureBudgetInfo, error) {
	close(b.started)
	select {
	case <-b.release:
		return b.info, nil
	case <-ctx.Done():
		return AzureBudgetInfo{}, ctx.Err()
	}
}

func TestBudgetRolloverResetsAzureReportedAndPollDoesNotBlockWriters(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerPath := filepath.Join(dir, "students-ledger.json")
	cfg := ProviderConfig{
		SubscriptionID: testSubID,
		GuestOS:        "linux",
		Cores:          4,
		Budget: &BudgetConfig{
			BudgetName:          "ra8ci-students-100",
			BudgetLimitUSD:      100,
			MaxSpendUSD:         90,
			PollIntervalSeconds: 300,
			LocalLedgerFile:     ledgerPath,
		},
	}

	// Seed a ledger from Dec 2026 with $85 AzureReportedUSD, then roll over into Jan 2027.
	seed := budgetLedger{
		Version:          1,
		PeriodStart:      time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		PeriodEnd:        time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		PeriodSpendUSD:   82.0,
		AzureReportedUSD: 85.0,
		DailyDate:        "2026-12-31",
		DailySpendUSD:    5.0,
	}
	raw, _ := json.Marshal(seed)
	if err := os.WriteFile(ledgerPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	janNow := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	tr := newBudgetTracker(cfg, nil, func() time.Time { return janNow })
	snap, err := tr.CheckBudget(context.Background())
	if err != nil {
		t.Fatalf("CheckBudget(rollover) error = %v", err)
	}
	if snap.AzureReportedUSD != 0 || snap.LocalTrackedUSD != 0 {
		t.Fatalf("expected rolled-over period spend reset to 0, got azure=%v local=%v", snap.AzureReportedUSD, snap.LocalTrackedUSD)
	}

	// Verify CheckBudget does NOT hold t.mu or ledger flock while waiting on HTTP GetBudget.
	api := &blockingBudgetAPI{
		started: make(chan struct{}),
		release: make(chan struct{}),
		info: AzureBudgetInfo{
			Name:         "ra8ci-students-100",
			LimitUSD:     100,
			CurrentSpend: 12.5,
			Unit:         "USD",
			PeriodStart:  time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
			PeriodEnd:    time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC),
		},
	}
	tr2 := newBudgetTracker(cfg, api, func() time.Time { return janNow })
	pollDone := make(chan error, 1)
	go func() {
		_, err := tr2.CheckBudget(context.Background())
		pollDone <- err
	}()
	<-api.started

	// RecordVMStart MUST succeed immediately while GetBudget is blocked in flight!
	writeDone := make(chan error, 1)
	go func() {
		writeDone <- tr2.RecordVMStart("ra8-az-stu-01", testResID1, "northcentralus", "Standard_B4als_v2", janNow)
	}()
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("RecordVMStart while GetBudget blocked failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		close(api.release)
		t.Fatal("RecordVMStart deadlocked behind blocking GetBudget HTTP call")
	}
	close(api.release)
	if err := <-pollDone; err != nil {
		t.Fatalf("CheckBudget failed: %v", err)
	}
}

func TestNSGSyncSecondaryRegionCustomNSGIDAndSSHPort(t *testing.T) {
	var hits atomic.Int32
	ipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("198.51.100.10"))
	}))
	defer ipSrv.Close()

	customNSGID := "/subscriptions/" + testSubID + "/resourceGroups/rg-shared-net/providers/Microsoft.Network/networkSecurityGroups/nsg-custom-eu"
	client, backend, now := newAutoSyncTestClient(t, func(c *ProviderConfig) {
		c.SSHPort = 2222
		c.Regions[1].NSGID = customNSGID
	}, []string{ipSrv.URL})

	// Region 0 (centralus) already matches 198.51.100.10/32 on port 2222;
	// Region 1 (eastus2, custom NSGID in rg-shared-net) has a stale IP on port 22.
	backend.nsgRules["rg-ra8ci-runners-centralus/nsg-ra8ci-runners-centralus/AllowLabSSH"] = buildAllowLabSSHRuleForPort("198.51.100.10/32", "2222")
	backend.nsgRules["rg-shared-net/nsg-custom-eu/AllowLabSSH"] = buildAllowLabSSHRuleForPort("203.0.113.1/32", "22")

	// First call on primary region (unchanged) -> 1 HTTP call, 1 GET, 0 PUTs.
	if err := client.ensureLabSSHAccess(context.Background(), client.cfg.Regions[0]); err != nil {
		t.Fatalf("ensureLabSSHAccess(primary) error = %v", err)
	}
	if len(backend.putRuleCalls) != 0 {
		t.Fatalf("expected 0 PUTs for matching primary, got %v", backend.putRuleCalls)
	}

	// Second call 1 minute later (within cacheTTL) targeting secondary region MUST NOT
	// be skipped as a global cache hit; it must inspect and update the custom NSG + port 2222!
	*now = now.Add(time.Minute)
	if err := client.ensureLabSSHAccess(context.Background(), client.cfg.Regions[1]); err != nil {
		t.Fatalf("ensureLabSSHAccess(secondary) error = %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected IP lookup cache reuse (hits=1), got %d", hits.Load())
	}
	rule := backend.nsgRules["rg-shared-net/nsg-custom-eu/AllowLabSSH"]
	if !ruleMatchesLabSSHCIDRPort(rule, "198.51.100.10/32", "2222") {
		t.Fatalf("secondary custom NSGID rule not synced to 198.51.100.10/32:2222: %+v", rule.Properties)
	}
}

type failNICBackend struct {
	*fakeAzureBackend
	failNICName string
}

func (f *failNICBackend) DeleteNIC(ctx context.Context, rg, name string) error {
	if name == f.failNICName {
		return errors.New("transient nic delete error")
	}
	return f.fakeAzureBackend.DeleteNIC(ctx, rg, name)
}

func TestCleanupLeftoversContinuesAfterNICErrorAndJoinsErrors(t *testing.T) {
	topo, err := resolveProviderTopology(baseTestConfigJSON("linux"))
	if err != nil {
		t.Fatal(err)
	}
	base := newFakeAzureBackend()
	rg := "rg-ra8ci-runners-centralus"
	vmName := topo.Profiles["az-1"].Name
	tags := map[string]*string{
		tagManagedBy:     ptr(tagManagedByVal),
		tagReservationID: ptr(testResID1),
	}
	base.nics[resKey(rg, vmName+"-nic")] = armnetwork.Interface{Name: ptr(vmName + "-nic"), Tags: tags}
	base.pips[resKey(rg, vmName+"-pip")] = armnetwork.PublicIPAddress{Name: ptr(vmName + "-pip"), Tags: tags}
	base.disks[resKey(rg, vmName+"-osdisk")] = armcompute.Disk{Name: ptr(vmName + "-osdisk")}

	backend := &failNICBackend{fakeAzureBackend: base, failNICName: vmName + "-nic"}
	client, err := New(*topo.ProviderParsed.(*ProviderConfig), topo, backend, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	id := scaleset.Identity{
		InstanceID:    "az-1",
		Location:      topo.Location,
		Scope:         topo.Scope,
		Storage:       topo.Storage,
		Name:          vmName,
		ReservationID: testResID1,
	}
	err = client.cleanupLeftoversAcrossRegions(context.Background(), id)
	if err == nil {
		t.Fatal("expected joined error from failing NIC delete")
	}
	// Even though DeleteNIC failed, standalone PIP and managed OS disk MUST still be deleted!
	if len(base.pips) != 0 || len(base.disks) != 0 {
		t.Fatalf("expected PIP and disk cleaned up despite NIC error, got pips=%d disks=%d", len(base.pips), len(base.disks))
	}
}
