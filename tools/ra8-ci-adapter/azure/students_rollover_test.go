// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func TestStudentsSKURatesValidationAndZeroRateGuard(t *testing.T) {
	linuxCases := map[string]float64{
		"Standard_B2as_v2":  0.0752,
		"Standard_B4as_v2":  0.150,
		"Standard_B4als_v2": 0.133,
		"Standard_B4s_v2":   0.166,
		"Standard_F4s_v2":   0.194,
	}
	winCases := map[string]float64{
		"Standard_B2as_v2":  0.0844,
		"Standard_B4as_v2":  0.169,
		"Standard_B4als_v2": 0.152,
		"Standard_B4s_v2":   0.185,
		"Standard_F4s_v2":   0.378,
	}

	linuxTracker := newBudgetTracker(ProviderConfig{GuestOS: "linux", Cores: 4}, nil, nil)
	for sku, want := range linuxCases {
		if got := linuxTracker.hourlyRateForSize(sku); math.Abs(got-want) > 1e-6 {
			t.Errorf("linux hourlyRateForSize(%s) = %v, want %v", sku, got, want)
		}
		if got := linuxTracker.hourlyRateForSize(strings.ToLower(sku)); math.Abs(got-want) > 1e-6 {
			t.Errorf("linux hourlyRateForSize(lower %s) = %v, want %v", sku, got, want)
		}
	}

	winTracker := newBudgetTracker(ProviderConfig{GuestOS: "windows", Cores: 4}, nil, nil)
	for sku, want := range winCases {
		if got := winTracker.hourlyRateForSize(sku); math.Abs(got-want) > 1e-6 {
			t.Errorf("windows hourlyRateForSize(%s) = %v, want %v", sku, got, want)
		}
	}

	// Zero SKU rate must be rejected by config validation so VMs cannot be mispriced at $0/hr.
	var cfg ProviderConfig
	if err := json.Unmarshal(baseTestConfigJSON("linux"), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Budget = &BudgetConfig{
		BudgetName:        "ra8ci-students-100",
		BudgetLimitUSD:    100,
		MaxSpendUSD:       90,
		SKUHourlyRatesUSD: map[string]float64{"Standard_B4als_v2": 0},
	}
	if err := validateAndNormalizeConfig(&cfg); !errors.Is(err, ErrInvalid) {
		t.Fatalf("zero SKU rate validation err = %v, want ErrInvalid", err)
	}

	// Even if a pre-existing ledger JSON has hourly_rate_usd=0, inflight and finalization
	// must fall back to the SKU rate table rather than silently accruing $0.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerPath := filepath.Join(dir, "students-ledger.json")
	start := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	now := start.Add(time.Hour)
	seed := budgetLedger{
		Version:     1,
		PeriodStart: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		PeriodEnd:   time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		DailyDate:   "2026-12-15",
		ActiveVMs: map[string]activeVMUsage{
			"ra8-az-stu-01": {
				VMName:        "ra8-az-stu-01",
				Region:        "northcentralus",
				VMSize:        "Standard_B4als_v2",
				HourlyRateUSD: 0,
				StartedAt:     start,
			},
		},
	}
	raw, _ := json.Marshal(seed)
	if err := os.WriteFile(ledgerPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	tr := newBudgetTracker(ProviderConfig{
		GuestOS: "linux",
		Cores:   4,
		Budget: &BudgetConfig{
			BudgetName:      "ra8ci-students-100",
			BudgetLimitUSD:  100,
			MaxSpendUSD:     90,
			LocalLedgerFile: ledgerPath,
		},
	}, nil, func() time.Time { return now })
	snap, err := tr.CheckBudget(context.Background())
	if err != nil {
		t.Fatalf("CheckBudget() error = %v", err)
	}
	if math.Abs(snap.LocalTrackedUSD-0.133) > 1e-6 {
		t.Fatalf("LocalTrackedUSD for zero-rate ledger entry = %v, want 0.133", snap.LocalTrackedUSD)
	}
	if err := tr.RecordVMEnd("ra8-az-stu-01", "Standard_B4als_v2", start, now); err != nil {
		t.Fatalf("RecordVMEnd() error = %v", err)
	}
	snapAfter, err := tr.CheckBudget(context.Background())
	if err != nil {
		t.Fatalf("CheckBudget(after end) error = %v", err)
	}
	if math.Abs(snapAfter.LocalTrackedUSD-0.133) > 1e-6 {
		t.Fatalf("finalized LocalTrackedUSD = %v, want 0.133", snapAfter.LocalTrackedUSD)
	}
}

func TestStudentsExampleConfigResolvesAndEnforcesBudgetCaps(t *testing.T) {
	examplePath := filepath.Join("..", "..", "..", "infra", "azure", "configs", "controller-ra8-firmware-azure-students.example.json")
	raw, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatalf("read students example config: %v", err)
	}
	var wrapper struct {
		Provider       string          `json:"provider"`
		ProviderConfig json.RawMessage `json:"provider_config"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		t.Fatalf("unmarshal students example config: %v", err)
	}
	topo, err := Driver{}.ResolveConfig(wrapper.ProviderConfig)
	if err != nil {
		t.Fatalf("Driver.ResolveConfig(students example) error = %v", err)
	}
	cfg, ok := topo.ProviderParsed.(*ProviderConfig)
	if !ok || cfg == nil || cfg.Budget == nil {
		t.Fatalf("expected parsed ProviderConfig with Budget, got %#v", topo.ProviderParsed)
	}
	if cfg.Budget.BudgetName != "ra8ci-students-100" || cfg.Budget.BudgetLimitUSD != 100 || cfg.Budget.MaxSpendUSD != 90 {
		t.Fatalf("unexpected students budget settings: %+v", cfg.Budget)
	}
	allowedRegions := map[string]bool{"northcentralus": true, "denmarkeast": true, "swedencentral": true}
	for _, r := range cfg.Regions {
		if !allowedRegions[r.Location] {
			t.Errorf("students example region %q is outside policy-allowed regions", r.Location)
		}
	}
	for _, sku := range []string{"Standard_B2as_v2", "Standard_B4as_v2", "Standard_B4als_v2", "Standard_B4s_v2", "Standard_F4s_v2"} {
		if rate := cfg.Budget.SKUHourlyRatesUSD[sku]; rate <= 0 {
			t.Errorf("students example missing positive sku_hourly_rates_usd for %s", sku)
		}
	}

	// Verify $100 limit / $90 cap enforcement via budgetTracker.
	cfgCopy := *cfg
	budgetCopy := *cfg.Budget
	budgetCopy.LocalLedgerFile = filepath.Join(t.TempDir(), "students-budget-ledger.json")
	cfgCopy.Budget = &budgetCopy
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	api := &fakeBudgetAPI{
		info: AzureBudgetInfo{
			Name:         "ra8ci-students-100",
			LimitUSD:     100.0,
			CurrentSpend: 89.5,
			Unit:         "USD",
			PeriodStart:  time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			PeriodEnd:    time.Date(2027, 12, 31, 0, 0, 0, 0, time.UTC),
		},
	}
	tr := newBudgetTracker(cfgCopy, api, func() time.Time { return now })
	snapUnder, err := tr.CheckBudget(context.Background())
	if err != nil || snapUnder.LimitReached {
		t.Fatalf("at $89.50/$100 expected LimitReached=false, got %+v (err=%v)", snapUnder, err)
	}
	api.info.CurrentSpend = 90.0
	now = now.Add(10 * time.Minute)
	snapCap, err := tr.CheckBudget(context.Background())
	if err != nil || !snapCap.LimitReached {
		t.Fatalf("at $90.00/$100 expected LimitReached=true, got %+v (err=%v)", snapCap, err)
	}
}

type strictOrderNetworkBackend struct {
	*fakeAzureBackend
	deleteOrder          []string
	failPIPWhileAttached bool
	dropNICOnVMErrorRG   string
}

func (s *strictOrderNetworkBackend) CreateOrUpdateVM(ctx context.Context, rg, name string, params armcompute.VirtualMachine) (armcompute.VirtualMachine, string, error) {
	if s.dropNICOnVMErrorRG == rg {
		// Simulate Azure DeleteOption: Delete removing the NIC when CreateOrUpdateVM
		// fails with AllocationFailed, while leaving the Public IP and managed 32 GiB
		// OS disk behind.
		s.mu.Lock()
		delete(s.nics, resKey(rg, name+"-nic"))
		diskName := name + "-osdisk"
		diskID := "/subscriptions/" + testSubID + "/resourceGroups/" + rg + "/providers/Microsoft.Compute/disks/" + diskName
		s.disks[resKey(rg, diskName)] = armcompute.Disk{
			ID:   &diskID,
			Name: &diskName,
		}
		s.mu.Unlock()
	}
	return s.fakeAzureBackend.CreateOrUpdateVM(ctx, rg, name, params)
}

func (s *strictOrderNetworkBackend) DeleteNIC(ctx context.Context, rg, name string) error {
	s.mu.Lock()
	s.deleteOrder = append(s.deleteOrder, "nic:"+rg+"/"+name)
	s.mu.Unlock()
	return s.fakeAzureBackend.DeleteNIC(ctx, rg, name)
}

func (s *strictOrderNetworkBackend) DeletePublicIP(ctx context.Context, rg, name string) error {
	s.mu.Lock()
	if s.failPIPWhileAttached {
		for k, nic := range s.nics {
			if !strings.HasPrefix(k, rg+"/") || nic.Properties == nil {
				continue
			}
			for _, ipCfg := range nic.Properties.IPConfigurations {
				if ipCfg != nil && ipCfg.Properties != nil && ipCfg.Properties.PublicIPAddress != nil &&
					resourceNameFromID(ptrStr(ipCfg.Properties.PublicIPAddress.ID)) == name {
					s.mu.Unlock()
					return &azcore.ResponseError{
						StatusCode: http.StatusBadRequest,
						ErrorCode:  "PublicIPAddressCannotBeDeletedWhileAttached",
					}
				}
			}
		}
	}
	s.deleteOrder = append(s.deleteOrder, "pip:"+rg+"/"+name)
	s.mu.Unlock()
	return s.fakeAzureBackend.DeletePublicIP(ctx, rg, name)
}

func TestStudentsRegionPolicyAndAllocationFailoverCleansDanglingResources(t *testing.T) {
	cfg := ProviderConfig{
		SubscriptionID:            testSubID,
		TenantID:                  testTenantID,
		GalleryImageID:            testGalleryImageID,
		UserName:                  "ra8ci",
		GuestOS:                   "linux",
		MaxConcurrentVMs:          3,
		MaxTotalVCPUs:             12,
		CooldownSeconds:           30,
		AllocationCooldownSeconds: 120,
		NamePrefix:                "ra8-az-stu-",
		Regions: []RegionConfig{
			{
				Location:      "eastus",
				ResourceGroup: "rg-ra8ci-runners-eastus",
				SubnetID:      testSubnetID("eastus"),
				VMSize:        "Standard_D4alds_v7",
				MaxVCPUs:      4,
				PublicIP:      true,
			},
			{
				Location:      "northcentralus",
				ResourceGroup: "rg-ra8ci-runners-northcentralus",
				SubnetID:      testSubnetID("northcentralus"),
				VMSize:        "Standard_B4als_v2",
				MaxVCPUs:      4,
				OSDiskSizeGB:  32,
				PublicIP:      true,
			},
			{
				Location:      "swedencentral",
				ResourceGroup: "rg-ra8ci-runners-swedencentral",
				SubnetID:      testSubnetID("swedencentral"),
				VMSize:        "Standard_B4als_v2",
				MaxVCPUs:      4,
				OSDiskSizeGB:  32,
				PublicIP:      true,
			},
		},
		AllowedSlots: []string{"az-stu-01", "az-stu-02", "az-stu-03"},
		Labels:       map[string]string{"scale-set": "ra8-ci-linux"},
	}
	rawCfg, _ := json.Marshal(cfg)
	topo, err := resolveProviderTopology(rawCfg)
	if err != nil {
		t.Fatalf("resolveProviderTopology: %v", err)
	}
	base := newFakeAzureBackend()
	for _, loc := range []string{"eastus", "northcentralus", "swedencentral"} {
		base.subnets["rg-ra8ci-runners-"+loc+"/vnet-ra8ci-"+loc+"/snet-runners"] = true
	}
	// Region 1 (eastus) blocked by sys.regionrestriction (RequestDisallowedByAzure).
	base.createVMErrByRG["rg-ra8ci-runners-eastus"] = &azcore.ResponseError{
		StatusCode: http.StatusForbidden,
		ErrorCode:  "RequestDisallowedByAzure",
	}
	// Region 2 (northcentralus) hits AllocationFailed AND drops NIC via DeleteOption: Delete,
	// leaving PIP + 32 GiB managed OS disk dangling for cleanupPartialRegionResources.
	base.createVMErrByRG["rg-ra8ci-runners-northcentralus"] = &azcore.ResponseError{
		StatusCode: http.StatusConflict,
		ErrorCode:  "AllocationFailed",
	}
	backend := &strictOrderNetworkBackend{
		fakeAzureBackend:     base,
		failPIPWhileAttached: true,
		dropNICOnVMErrorRG:   "rg-ra8ci-runners-northcentralus",
	}

	keys := newReservationSSHKeyStore()
	if err := keys.Set(testResID1, testSSHPubKey); err != nil {
		t.Fatal(err)
	}
	client, err := New(*topo.ProviderParsed.(*ProviderConfig), topo, backend, backend, keys)
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	client.now = func() time.Time { return now }

	tpl, err := client.GetTemplate(context.Background(), topo.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	id := scaleset.Identity{
		InstanceID:          "az-stu-01",
		Location:            topo.Location,
		Scope:               topo.Scope,
		Storage:             topo.Storage,
		Name:                topo.Profiles["az-stu-01"].Name,
		ReservationID:       testResID1,
		CreationOperationID: testOpID1,
		RunID:               "run-stu-1",
	}
	res, err := client.Clone(context.Background(), scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target:         id,
		TemplateID:     topo.TemplateID,
		TemplateName:   topo.TemplateName,
		TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil {
		t.Fatalf("Clone() across policy+allocation failover failed: %v", err)
	}
	if res.VM == nil {
		t.Fatal("expected non-nil VM result")
	}

	// Verify both failed regions are in cooldown and left zero dangling NIC/PIP/disk.
	if !client.inCooldown("eastus", now.Add(60*time.Second)) {
		t.Fatal("expected eastus (RequestDisallowedByAzure) to receive allocation cooldown")
	}
	if !client.inCooldown("northcentralus", now.Add(60*time.Second)) {
		t.Fatal("expected northcentralus (AllocationFailed) to receive allocation cooldown")
	}
	for _, failedRG := range []string{"rg-ra8ci-runners-eastus", "rg-ra8ci-runners-northcentralus"} {
		if nics, _ := backend.ListNICs(context.Background(), failedRG); len(nics) != 0 {
			t.Errorf("leftover NICs in %s: %d", failedRG, len(nics))
		}
		if pips, _ := backend.ListPublicIPs(context.Background(), failedRG); len(pips) != 0 {
			t.Errorf("leftover PIPs in %s: %d", failedRG, len(pips))
		}
		if disks, _ := backend.ListDisks(context.Background(), failedRG); len(disks) != 0 {
			t.Errorf("leftover managed disks in %s: %d", failedRG, len(disks))
		}
	}
}

func TestCleanupLeftoversDeletesNICBeforePIPAndReapsUntaggedManagedDisksAndEvictedBudget(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerPath := filepath.Join(dir, "students-ledger.json")

	cfg := ProviderConfig{
		SubscriptionID:   testSubID,
		TenantID:         testTenantID,
		GalleryImageID:   testGalleryImageID,
		UserName:         "ra8ci",
		GuestOS:          "linux",
		MaxConcurrentVMs: 3,
		MaxTotalVCPUs:    12,
		NamePrefix:       "ra8-az-stu-",
		Regions: []RegionConfig{
			{
				Location:      "northcentralus",
				ResourceGroup: "rg-ra8ci-runners-northcentralus",
				SubnetID:      testSubnetID("northcentralus"),
				VMSize:        "Standard_B4als_v2",
				MaxVCPUs:      4,
				OSDiskSizeGB:  32,
				PublicIP:      true,
			},
		},
		AllowedSlots: []string{"az-stu-01", "az-stu-02", "az-stu-03"},
		Budget: &BudgetConfig{
			BudgetName:      "ra8ci-students-100",
			BudgetLimitUSD:  100,
			MaxSpendUSD:     90,
			LocalLedgerFile: ledgerPath,
		},
	}
	rawCfg, _ := json.Marshal(cfg)
	topo, err := resolveProviderTopology(rawCfg)
	if err != nil {
		t.Fatal(err)
	}

	base := newFakeAzureBackend()
	rg := "rg-ra8ci-runners-northcentralus"
	base.subnets[rg+"/vnet-ra8ci-northcentralus/snet-runners"] = true
	backend := &strictOrderNetworkBackend{
		fakeAzureBackend:     base,
		failPIPWhileAttached: true,
	}

	client, err := New(*topo.ProviderParsed.(*ProviderConfig), topo, backend, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	now := start.Add(2 * time.Hour)
	client.now = func() time.Time { return now }

	// Seed a dangling NIC attached to a PIP (simulating Spot eviction leaving NIC+PIP behind).
	vmName := topo.Profiles["az-stu-01"].Name
	pipID := "/subscriptions/" + testSubID + "/resourceGroups/" + rg + "/providers/Microsoft.Network/publicIPAddresses/" + vmName + "-pip"
	nicID := "/subscriptions/" + testSubID + "/resourceGroups/" + rg + "/providers/Microsoft.Network/networkInterfaces/" + vmName + "-nic"
	tags := map[string]*string{
		tagManagedBy:     ptr(tagManagedByVal),
		tagReservationID: ptr(testResID1),
		tagCreatedAt:     ptr(start.Format(time.RFC3339)),
	}
	backend.pips[resKey(rg, vmName+"-pip")] = armnetwork.PublicIPAddress{
		ID:   ptr(pipID),
		Name: ptr(vmName + "-pip"),
		Tags: tags,
	}
	backend.nics[resKey(rg, vmName+"-nic")] = armnetwork.Interface{
		ID:   ptr(nicID),
		Name: ptr(vmName + "-nic"),
		Tags: tags,
		Properties: &armnetwork.InterfacePropertiesFormat{
			IPConfigurations: []*armnetwork.InterfaceIPConfiguration{
				{
					Name: ptr("ipconfig1"),
					Properties: &armnetwork.InterfaceIPConfigurationPropertiesFormat{
						PublicIPAddress: &armnetwork.PublicIPAddress{ID: ptr(pipID)},
					},
				},
			},
		},
	}

	// Record the VM in budget ledger as active, then reconcile destroy (VM already gone/evicted).
	if err := client.budget.RecordVMStart(vmName, testResID1, "northcentralus", "Standard_B4als_v2", start); err != nil {
		t.Fatal(err)
	}
	id := scaleset.Identity{
		InstanceID:    "az-stu-01",
		Location:      topo.Location,
		Scope:         topo.Scope,
		Storage:       topo.Storage,
		Name:          vmName,
		ReservationID: testResID1,
	}
	if _, err := client.Reconcile(context.Background(), testOpID2, id, "destroy", ""); err != nil {
		t.Fatalf("Reconcile(destroy) failed (NIC must be deleted before PIP): %v", err)
	}
	if len(backend.nics) != 0 || len(backend.pips) != 0 {
		t.Fatalf("expected NIC and PIP cleaned up, got nics=%d pips=%d", len(backend.nics), len(backend.pips))
	}

	// Seed three unattached disks for ReapOrphans:
	// 1) Old untagged 32 GiB runner OS disk (must be reaped)
	// 2) Fresh untagged runner OS disk created 5m ago (must NOT be reaped)
	// 3) Old foreign-tagged disk managed-by=agy-other (must NEVER be reaped)
	oldTime := now.Add(-2 * time.Hour)
	freshTime := now.Add(-5 * time.Minute)
	oldDiskName := topo.Profiles["az-stu-02"].Name + "-osdisk"
	freshDiskName := topo.Profiles["az-stu-03"].Name + "-osdisk"
	foreignDiskName := "ra8-az-stu-foreign-osdisk"
	backend.disks[resKey(rg, oldDiskName)] = armcompute.Disk{
		Name:       ptr(oldDiskName),
		Properties: &armcompute.DiskProperties{TimeCreated: &oldTime},
	}
	backend.disks[resKey(rg, freshDiskName)] = armcompute.Disk{
		Name:       ptr(freshDiskName),
		Properties: &armcompute.DiskProperties{TimeCreated: &freshTime},
	}
	backend.disks[resKey(rg, foreignDiskName)] = armcompute.Disk{
		Name:       ptr(foreignDiskName),
		Tags:       map[string]*string{tagManagedBy: ptr("agy-other")},
		Properties: &armcompute.DiskProperties{TimeCreated: &oldTime},
	}

	// Seed a Spot-evicted VM still tracked in budget active_vms (absent from Azure ListVMs).
	evictedVMName := topo.Profiles["az-stu-02"].Name
	if err := client.budget.RecordVMStart(evictedVMName, testResID1, "northcentralus", "Standard_B4als_v2", start); err != nil {
		t.Fatal(err)
	}

	rep, err := client.ReapOrphans(context.Background(), 90*time.Minute)
	if err != nil {
		t.Fatalf("ReapOrphans() error = %v", err)
	}
	if rep.DisksDeleted != 1 {
		t.Fatalf("DisksDeleted = %d, want 1 (only old untagged runner OS disk); report=%+v", rep.DisksDeleted, rep)
	}
	if _, exists := backend.disks[resKey(rg, oldDiskName)]; exists {
		t.Fatal("old untagged runner OS disk was not reaped")
	}
	if _, exists := backend.disks[resKey(rg, freshDiskName)]; !exists {
		t.Fatal("fresh untagged runner OS disk was prematurely reaped")
	}
	if _, exists := backend.disks[resKey(rg, foreignDiskName)]; !exists {
		t.Fatal("foreign managed-by=agy-other disk was improperly reaped")
	}

	// Advance clock 10 hours: evicted VM was finalized at `now`, so local tracked spend
	// must stay frozen at 4h * $0.133 = $0.532 (2h for vmName + 2h for evictedVMName),
	// NOT keep growing as phantom spend!
	now = now.Add(10 * time.Hour)
	snap, err := client.CheckBudget(context.Background())
	if err != nil {
		t.Fatalf("CheckBudget() error = %v", err)
	}
	wantSpend := roundCents6(4.0 * 0.133)
	if math.Abs(snap.LocalTrackedUSD-wantSpend) > 1e-6 {
		t.Fatalf("LocalTrackedUSD after eviction finalization = %v, want %v (no phantom accrual)", snap.LocalTrackedUSD, wantSpend)
	}
}
