// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
	"github.com/bsikar/ra8-ci/engine/labsupply"
)

const (
	testSubID          = "00000000-0000-0000-0000-000000000001"
	testTenantID       = "00000000-0000-0000-0000-000000000003"
	testGalleryImageID = "/subscriptions/" + testSubID + "/resourceGroups/rg-ra8ci-images/providers/Microsoft.Compute/galleries/ra8ci_gallery/images/ra8ci-linux-ubuntu2404/versions/0.1.0"
	testWinImageID     = "/subscriptions/" + testSubID + "/resourceGroups/rg-ra8ci-images/providers/Microsoft.Compute/galleries/ra8ci_gallery/images/ra8ci-win-2025/versions/0.1.0"
	testResID1         = "01945000-0000-7000-8000-000000000001"
	testOpID1          = "01945000-0000-7000-8000-000000000002"
	testOpID2          = "01945000-0000-7000-8000-000000000003"
	testOpID3          = "01945000-0000-7000-8000-000000000004"
	testApprovalID     = "01945000-0000-7000-8000-000000000005"
	testEvidenceID     = "01945000-0000-7000-8000-000000000006"
	testSSHPubKey      = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestingOnly ra8ci-test"
)

func testSubnetID(region string) string {
	return fmt.Sprintf("/subscriptions/%s/resourceGroups/rg-ra8ci-runners-%s/providers/Microsoft.Network/virtualNetworks/vnet-ra8ci-%s/subnets/snet-runners",
		testSubID, region, region)
}

func baseTestConfigJSON(guestOS string) json.RawMessage {
	img := testGalleryImageID
	vmSize := "Standard_D4alds_v7"
	if guestOS == "windows" {
		img = testWinImageID
		vmSize = "Standard_D4ads_v7"
	}
	cfg := ProviderConfig{
		SubscriptionID:   testSubID,
		TenantID:         testTenantID,
		GalleryImageID:   img,
		UserName:         "ra8ci",
		GuestOS:          guestOS,
		MaxConcurrentVMs: 4,
		MaxTotalVCPUs:    16,
		CooldownSeconds:  60,
		Regions: []RegionConfig{
			{
				Location:             "centralus",
				ResourceGroup:        "rg-ra8ci-runners-centralus",
				SubnetID:             testSubnetID("centralus"),
				VMSize:               vmSize,
				MaxVCPUs:             4,
				EphemeralOSPlacement: "NvmeDisk",
				PublicIP:             true,
			},
			{
				Location:             "eastus2",
				ResourceGroup:        "rg-ra8ci-runners-eastus2",
				SubnetID:             testSubnetID("eastus2"),
				VMSize:               vmSize,
				MaxVCPUs:             4,
				EphemeralOSPlacement: "NvmeDisk",
				PublicIP:             true,
			},
		},
		AllowedSlots: []string{"az-1", "az-2"},
		Labels:       map[string]string{"scale-set": "ra8-azure-" + guestOS},
	}
	b, _ := json.Marshal(cfg)
	return b
}

type fakeAzureBackend struct {
	mu                    sync.Mutex
	vms                   map[string]armcompute.VirtualMachine
	disks                 map[string]armcompute.Disk
	nics                  map[string]armnetwork.Interface
	pips                  map[string]armnetwork.PublicIPAddress
	subnets               map[string]bool
	nsgRules              map[string]armnetwork.SecurityRule
	getRuleErrByRG        map[string]error
	putRuleErrByRG        map[string]error
	getRuleCalls          []string
	putRuleCalls          []string
	galleryVersions       map[string]armcompute.GalleryImageVersion
	createVMErrByRG       map[string]error
	createPIPErrByRG      map[string]error
	powerOffCount         int
	powerOffSkipShutdowns []bool
	deleteVMCount         int
	deleteDiskCount       int
	deleteNICCount        int
	deletePIPCount        int
	ipCounter             int
}

func newFakeAzureBackend() *fakeAzureBackend {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	stateSucceeded := armcompute.GalleryProvisioningStateSucceeded
	return &fakeAzureBackend{
		vms:   make(map[string]armcompute.VirtualMachine),
		disks: make(map[string]armcompute.Disk),
		nics:  make(map[string]armnetwork.Interface),
		pips:  make(map[string]armnetwork.PublicIPAddress),
		subnets: map[string]bool{
			"rg-ra8ci-runners-centralus/vnet-ra8ci-centralus/snet-runners": true,
			"rg-ra8ci-runners-eastus2/vnet-ra8ci-eastus2/snet-runners":     true,
		},
		galleryVersions: map[string]armcompute.GalleryImageVersion{
			"rg-ra8ci-images/ra8ci_gallery/ra8ci-linux-ubuntu2404/0.1.0": {
				ID:   ptr(testGalleryImageID),
				Name: ptr("0.1.0"),
				Properties: &armcompute.GalleryImageVersionProperties{
					ProvisioningState: &stateSucceeded,
					PublishingProfile: &armcompute.GalleryImageVersionPublishingProfile{
						PublishedDate: &now,
					},
				},
			},
			"rg-ra8ci-images/ra8ci_gallery/ra8ci-win-2025/0.1.0": {
				ID:   ptr(testWinImageID),
				Name: ptr("0.1.0"),
				Properties: &armcompute.GalleryImageVersionProperties{
					ProvisioningState: &stateSucceeded,
					PublishingProfile: &armcompute.GalleryImageVersionPublishingProfile{
						PublishedDate: &now,
					},
				},
			},
		},
		nsgRules:         defaultTestNSGRules("198.51.100.10/32"),
		getRuleErrByRG:   make(map[string]error),
		putRuleErrByRG:   make(map[string]error),
		createVMErrByRG:  make(map[string]error),
		createPIPErrByRG: make(map[string]error),
	}
}

func resKey(rg, name string) string { return rg + "/" + name }

func notFoundRespError(code string) error {
	return &azcore.ResponseError{StatusCode: http.StatusNotFound, ErrorCode: code}
}

func setVMPowerState(vm *armcompute.VirtualMachine, code string) {
	if vm.Properties == nil {
		vm.Properties = &armcompute.VirtualMachineProperties{}
	}
	vm.Properties.InstanceView = &armcompute.VirtualMachineInstanceView{
		Statuses: []*armcompute.InstanceViewStatus{
			{Code: ptr(code)},
		},
	}
}

func (f *fakeAzureBackend) GetVM(_ context.Context, rg, name string, _ bool) (armcompute.VirtualMachine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	vm, ok := f.vms[resKey(rg, name)]
	if !ok {
		return armcompute.VirtualMachine{}, notFoundRespError("ResourceNotFound")
	}
	return vm, nil
}

func (f *fakeAzureBackend) ListVMs(_ context.Context, rg string) ([]armcompute.VirtualMachine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	prefix := rg + "/"
	var out []armcompute.VirtualMachine
	for k, vm := range f.vms {
		if strings.HasPrefix(k, prefix) {
			out = append(out, vm)
		}
	}
	return out, nil
}

func (f *fakeAzureBackend) CreateOrUpdateVM(_ context.Context, rg, name string, params armcompute.VirtualMachine) (armcompute.VirtualMachine, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.createVMErrByRG[rg]; err != nil {
		return armcompute.VirtualMachine{}, "", err
	}
	id := fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Compute/virtualMachines/%s", testSubID, rg, name)
	params.ID = &id
	params.Name = &name
	if params.Properties == nil {
		params.Properties = &armcompute.VirtualMachineProperties{}
	}
	prov := "Succeeded"
	params.Properties.ProvisioningState = &prov
	setVMPowerState(&params, "PowerState/running")

	// Mark attached NIC as bound to VM, and create managed disk if non-ephemeral.
	if params.Properties.NetworkProfile != nil {
		for _, ref := range params.Properties.NetworkProfile.NetworkInterfaces {
			nicName := resourceNameFromID(ptrStr(ref.ID))
			if nic, ok := f.nics[resKey(rg, nicName)]; ok {
				if nic.Properties == nil {
					nic.Properties = &armnetwork.InterfacePropertiesFormat{}
				}
				nic.Properties.VirtualMachine = &armnetwork.SubResource{ID: &id}
				f.nics[resKey(rg, nicName)] = nic
			}
		}
	}
	if params.Properties.StorageProfile != nil && params.Properties.StorageProfile.OSDisk != nil {
		od := params.Properties.StorageProfile.OSDisk
		isEph := od.DiffDiskSettings != nil && od.DiffDiskSettings.Option != nil &&
			*od.DiffDiskSettings.Option == armcompute.DiffDiskOptionsLocal
		if !isEph {
			diskName := ptrStr(od.Name)
			diskID := fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Compute/disks/%s", testSubID, rg, diskName)
			f.disks[resKey(rg, diskName)] = armcompute.Disk{
				ID:        &diskID,
				Name:      &diskName,
				ManagedBy: &id,
				Tags:      params.Tags,
			}
		}
	}
	f.vms[resKey(rg, name)] = params
	return params, "az-create-" + rg + "-" + name, nil
}

func (f *fakeAzureBackend) StartVM(_ context.Context, rg, name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	vm, ok := f.vms[resKey(rg, name)]
	if !ok {
		return "", notFoundRespError("ResourceNotFound")
	}
	setVMPowerState(&vm, "PowerState/running")
	f.vms[resKey(rg, name)] = vm
	return "az-start-" + rg + "-" + name, nil
}

func (f *fakeAzureBackend) PowerOffVM(_ context.Context, rg, name string, skipShutdown bool) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	vm, ok := f.vms[resKey(rg, name)]
	if !ok {
		return "", notFoundRespError("ResourceNotFound")
	}
	f.powerOffCount++
	f.powerOffSkipShutdowns = append(f.powerOffSkipShutdowns, skipShutdown)
	setVMPowerState(&vm, "PowerState/stopped")
	f.vms[resKey(rg, name)] = vm
	return "az-stop-" + rg + "-" + name, nil
}

func (f *fakeAzureBackend) DeleteVM(_ context.Context, rg, name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	vm, ok := f.vms[resKey(rg, name)]
	if !ok {
		return "", notFoundRespError("ResourceNotFound")
	}
	f.deleteVMCount++
	delete(f.vms, resKey(rg, name))
	// Simulate Azure DeleteOption: Delete on NIC & Disk, or detach if not Delete.
	if vm.Properties != nil && vm.Properties.NetworkProfile != nil {
		for _, ref := range vm.Properties.NetworkProfile.NetworkInterfaces {
			nicName := resourceNameFromID(ptrStr(ref.ID))
			if nic, exists := f.nics[resKey(rg, nicName)]; exists {
				if nic.Properties != nil {
					nic.Properties.VirtualMachine = nil
					f.nics[resKey(rg, nicName)] = nic
				}
			}
		}
	}
	return "az-delete-" + rg + "-" + name, nil
}

func (f *fakeAzureBackend) ListDisks(_ context.Context, rg string) ([]armcompute.Disk, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	prefix := rg + "/"
	var out []armcompute.Disk
	for k, d := range f.disks {
		if strings.HasPrefix(k, prefix) {
			out = append(out, d)
		}
	}
	return out, nil
}

func (f *fakeAzureBackend) DeleteDisk(_ context.Context, rg, diskName string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.disks[resKey(rg, diskName)]; !ok {
		return notFoundRespError("ResourceNotFound")
	}
	f.deleteDiskCount++
	delete(f.disks, resKey(rg, diskName))
	return nil
}

func (f *fakeAzureBackend) GetGalleryImageVersion(_ context.Context, rg, gallery, image, version string) (armcompute.GalleryImageVersion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.galleryVersions[fmt.Sprintf("%s/%s/%s/%s", rg, gallery, image, version)]
	if !ok {
		return armcompute.GalleryImageVersion{}, notFoundRespError("ResourceNotFound")
	}
	return v, nil
}

func (f *fakeAzureBackend) ListGalleryImageVersions(_ context.Context, rg, gallery, image string) ([]armcompute.GalleryImageVersion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	prefix := fmt.Sprintf("%s/%s/%s/", rg, gallery, image)
	var out []armcompute.GalleryImageVersion
	for k, v := range f.galleryVersions {
		if strings.HasPrefix(k, prefix) {
			out = append(out, v)
		}
	}
	return out, nil
}

func (f *fakeAzureBackend) GetSubnet(_ context.Context, rg, vnet, subnet string) (armnetwork.Subnet, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := fmt.Sprintf("%s/%s/%s", rg, vnet, subnet)
	if !f.subnets[key] {
		return armnetwork.Subnet{}, notFoundRespError("ResourceNotFound")
	}
	return armnetwork.Subnet{Name: &subnet}, nil
}

func (f *fakeAzureBackend) CreateOrUpdateNIC(_ context.Context, rg, name string, params armnetwork.Interface) (armnetwork.Interface, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ipCounter++
	id := fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Network/networkInterfaces/%s", testSubID, rg, name)
	params.ID = &id
	params.Name = &name
	if params.Properties != nil && len(params.Properties.IPConfigurations) > 0 {
		privIP := fmt.Sprintf("10.241.0.%d", 10+f.ipCounter)
		params.Properties.IPConfigurations[0].Properties.PrivateIPAddress = &privIP
		if params.Properties.IPConfigurations[0].Properties.PublicIPAddress != nil {
			pipName := resourceNameFromID(ptrStr(params.Properties.IPConfigurations[0].Properties.PublicIPAddress.ID))
			if pip, ok := f.pips[resKey(rg, pipName)]; ok {
				if pip.Properties == nil {
					pip.Properties = &armnetwork.PublicIPAddressPropertiesFormat{}
				}
				ipCfgID := id + "/ipConfigurations/ipconfig1"
				pip.Properties.IPConfiguration = &armnetwork.IPConfiguration{ID: &ipCfgID}
				f.pips[resKey(rg, pipName)] = pip
			}
		}
	}
	f.nics[resKey(rg, name)] = params
	return params, nil
}

func (f *fakeAzureBackend) GetNIC(_ context.Context, rg, name string) (armnetwork.Interface, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	nic, ok := f.nics[resKey(rg, name)]
	if !ok {
		return armnetwork.Interface{}, notFoundRespError("ResourceNotFound")
	}
	return nic, nil
}

func (f *fakeAzureBackend) ListNICs(_ context.Context, rg string) ([]armnetwork.Interface, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	prefix := rg + "/"
	var out []armnetwork.Interface
	for k, n := range f.nics {
		if strings.HasPrefix(k, prefix) {
			out = append(out, n)
		}
	}
	return out, nil
}

func (f *fakeAzureBackend) DeleteNIC(_ context.Context, rg, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	nic, ok := f.nics[resKey(rg, name)]
	if !ok {
		return notFoundRespError("ResourceNotFound")
	}
	f.deleteNICCount++
	if nic.Properties != nil {
		for _, ipCfg := range nic.Properties.IPConfigurations {
			if ipCfg != nil && ipCfg.Properties != nil && ipCfg.Properties.PublicIPAddress != nil {
				pipName := resourceNameFromID(ptrStr(ipCfg.Properties.PublicIPAddress.ID))
				if pip, exists := f.pips[resKey(rg, pipName)]; exists && pip.Properties != nil {
					pip.Properties.IPConfiguration = nil
					f.pips[resKey(rg, pipName)] = pip
				}
			}
		}
	}
	delete(f.nics, resKey(rg, name))
	return nil
}

func (f *fakeAzureBackend) CreateOrUpdatePublicIP(_ context.Context, rg, name string, params armnetwork.PublicIPAddress) (armnetwork.PublicIPAddress, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.createPIPErrByRG[rg]; err != nil {
		return armnetwork.PublicIPAddress{}, err
	}
	f.ipCounter++
	id := fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Network/publicIPAddresses/%s", testSubID, rg, name)
	params.ID = &id
	params.Name = &name
	if params.Properties == nil {
		params.Properties = &armnetwork.PublicIPAddressPropertiesFormat{}
	}
	pubIP := fmt.Sprintf("20.55.10.%d", 10+f.ipCounter)
	params.Properties.IPAddress = &pubIP
	f.pips[resKey(rg, name)] = params
	return params, nil
}

func (f *fakeAzureBackend) GetPublicIP(_ context.Context, rg, name string) (armnetwork.PublicIPAddress, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	pip, ok := f.pips[resKey(rg, name)]
	if !ok {
		return armnetwork.PublicIPAddress{}, notFoundRespError("ResourceNotFound")
	}
	return pip, nil
}

func (f *fakeAzureBackend) ListPublicIPs(_ context.Context, rg string) ([]armnetwork.PublicIPAddress, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	prefix := rg + "/"
	var out []armnetwork.PublicIPAddress
	for k, p := range f.pips {
		if strings.HasPrefix(k, prefix) {
			out = append(out, p)
		}
	}
	return out, nil
}

func (f *fakeAzureBackend) DeletePublicIP(_ context.Context, rg, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.pips[resKey(rg, name)]; !ok {
		return notFoundRespError("ResourceNotFound")
	}
	f.deletePIPCount++
	delete(f.pips, resKey(rg, name))
	return nil
}

func defaultTestNSGRules(sshCIDR string) map[string]armnetwork.SecurityRule {
	out := make(map[string]armnetwork.SecurityRule)
	for _, region := range []string{"centralus", "eastus2"} {
		rg := "rg-ra8ci-runners-" + region
		nsg := "nsg-ra8ci-runners-" + region
		out[rg+"/"+nsg+"/AllowLabSSH"] = buildAllowLabSSHRule(sshCIDR)
		out[rg+"/"+nsg+"/DenyInternetInbound"] = armnetwork.SecurityRule{
			Name: ptr("DenyInternetInbound"),
			Properties: &armnetwork.SecurityRulePropertiesFormat{
				Access:                   ptr(armnetwork.SecurityRuleAccessDeny),
				Direction:                ptr(armnetwork.SecurityRuleDirectionInbound),
				Priority:                 ptr(int32(4000)),
				Protocol:                 ptr(armnetwork.SecurityRuleProtocolAsterisk),
				SourcePortRange:          ptr("*"),
				DestinationPortRange:     ptr("*"),
				SourceAddressPrefix:      ptr("Internet"),
				DestinationAddressPrefix: ptr("*"),
			},
		}
	}
	return out
}

func (f *fakeAzureBackend) GetSecurityRule(_ context.Context, rg, nsgName, ruleName string) (armnetwork.SecurityRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.getRuleCalls = append(f.getRuleCalls, rg+"/"+nsgName+"/"+ruleName)
	if err := f.getRuleErrByRG[rg]; err != nil {
		return armnetwork.SecurityRule{}, err
	}
	rule, ok := f.nsgRules[rg+"/"+nsgName+"/"+ruleName]
	if !ok {
		return armnetwork.SecurityRule{}, notFoundRespError("ResourceNotFound")
	}
	return rule, nil
}

func (f *fakeAzureBackend) CreateOrUpdateSecurityRule(_ context.Context, rg, nsgName, ruleName string, params armnetwork.SecurityRule) (armnetwork.SecurityRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.putRuleCalls = append(f.putRuleCalls, rg+"/"+nsgName+"/"+ruleName)
	if err := f.putRuleErrByRG[rg]; err != nil {
		return armnetwork.SecurityRule{}, err
	}
	id := fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Network/networkSecurityGroups/%s/securityRules/%s",
		testSubID, rg, nsgName, ruleName)
	params.ID = &id
	params.Name = &ruleName
	if f.nsgRules == nil {
		f.nsgRules = make(map[string]armnetwork.SecurityRule)
	}
	f.nsgRules[rg+"/"+nsgName+"/"+ruleName] = params
	return params, nil
}

func TestResolveConfigValidationAndTopology(t *testing.T) {
	if _, ok := labsupply.Lookup("azure"); !ok {
		t.Fatal("azure driver not registered on labsupply")
	}

	raw := baseTestConfigJSON("linux")
	topo, err := (Driver{}).ResolveConfig(raw)
	if err != nil {
		t.Fatalf("ResolveConfig(linux) error = %v", err)
	}
	if topo.Provider != "azure" || topo.GuestOS != "linux" || topo.Location != "azure-us" ||
		topo.Scope != testSubID || topo.Storage != "ephemeral" ||
		topo.TemplateID != "ra8ci_gallery/ra8ci-linux-ubuntu2404/0.1.0" ||
		topo.TemplateName != "ra8ci-linux-ubuntu2404" ||
		len(topo.InstanceIDs) != 2 {
		t.Fatalf("unexpected topology: %+v", topo)
	}

	// Reject unknown fields and trailing data.
	if _, err := (Driver{}).ResolveConfig(json.RawMessage(`{"unknown":1}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown field error = %v, want ErrInvalid", err)
	}
	if _, err := (Driver{}).ResolveConfig(append(raw, []byte(` {}`)...)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("trailing JSON error = %v, want ErrInvalid", err)
	}

	// Reject Spot VMs, disallowed usernames, invalid placement, subnet sub mismatch, empty slots.
	mutate := func(fn func(*ProviderConfig)) json.RawMessage {
		var c ProviderConfig
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		fn(&c)
		b, _ := json.Marshal(c)
		return b
	}
	cases := []struct {
		name string
		raw  json.RawMessage
	}{
		{"spot_prohibited", mutate(func(c *ProviderConfig) { c.UseSpot = true })},
		{"bad_sub", mutate(func(c *ProviderConfig) { c.SubscriptionID = "not-a-uuid" })},
		{"bad_user_admin", mutate(func(c *ProviderConfig) { c.UserName = "admin" })},
		{"bad_os", mutate(func(c *ProviderConfig) { c.GuestOS = "macos" })},
		{"bad_gallery_id", mutate(func(c *ProviderConfig) { c.GalleryImageID = "/bad" })},
		{"bad_placement", mutate(func(c *ProviderConfig) { c.Regions[0].EphemeralOSPlacement = "MagicDisk" })},
		{"dup_region", mutate(func(c *ProviderConfig) { c.Regions = append(c.Regions, c.Regions[0]) })},
		{"subnet_sub_mismatch", mutate(func(c *ProviderConfig) {
			c.Regions[0].SubnetID = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/subnets/s"
		})},
		{"vcpus_exceed_region_max", mutate(func(c *ProviderConfig) { c.Regions[0].MaxVCPUs = 2 })},
		{"empty_slots", mutate(func(c *ProviderConfig) { c.AllowedSlots = nil })},
		{"dup_slots", mutate(func(c *ProviderConfig) { c.AllowedSlots = []string{"az-1", "az-1"} })},
		{"relative_sp_file", mutate(func(c *ProviderConfig) { c.SPCredentialsFile = "relative/sp.json" })},
	}
	for _, tc := range cases {
		if _, err := (Driver{}).ResolveConfig(tc.raw); !errors.Is(err, ErrInvalid) {
			t.Errorf("case %s error = %v, want ErrInvalid", tc.name, err)
		}
	}
}

func TestSPCredentialsLoaderAndDriverGather(t *testing.T) {
	dir := t.TempDir()
	spPath := filepath.Join(dir, "azure-sp.json")
	if err := os.WriteFile(spPath, []byte(`{"appId":"00000000-0000-0000-0000-000000000004","password":"secret-value","tenant":"`+testTenantID+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	creds, err := loadSPCredentials(spPath)
	if err != nil || creds.ClientID == "" || creds.ClientSecret == "" || creds.TenantID != testTenantID {
		t.Fatalf("loadSPCredentials = (%+v, %v)", creds, err)
	}
	if err := os.Chmod(spPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSPCredentials(spPath); !errors.Is(err, ErrDenied) {
		t.Fatalf("world-readable sp_credentials_file error = %v, want ErrDenied", err)
	}
	if err := os.Chmod(spPath, 0o600); err != nil {
		t.Fatal(err)
	}

	var c ProviderConfig
	_ = json.Unmarshal(baseTestConfigJSON("linux"), &c)
	c.SPCredentialsFile = spPath
	raw, _ := json.Marshal(c)

	backend := newFakeAzureBackend()
	drv := Driver{
		NewClients: func(ProviderConfig, azcore.TokenCredential) (ComputeAPI, NetworkAPI, error) {
			return backend, backend, nil
		},
	}
	topo, err := drv.ResolveConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	rt, closeFn, err := drv.Gather(context.Background(), labsupply.GatherInput{}, topo)
	if err != nil {
		t.Fatalf("Gather error = %v", err)
	}
	defer closeFn()
	if !rt.DirectProvision || !rt.InstanceAllowed("az-1") || rt.InstanceAllowed("az-99") || rt.SetReservationSSHPublicKey == nil {
		t.Fatalf("unexpected gathered Runtime: %+v", rt)
	}
	ctrl, err := drv.NewController(context.Background(), rt, topo)
	if err != nil {
		t.Fatalf("NewController error = %v", err)
	}
	if err := rt.SetReservationSSHPublicKey(testResID1, testSSHPubKey); err != nil {
		t.Fatalf("SetReservationSSHPublicKey error = %v", err)
	}
	if present, err := rt.Network.Present(context.Background(), "", ""); err != nil || !present {
		t.Fatalf("Network.Present = (%t, %v), want (true, nil)", present, err)
	}
	if _, err := ctrl.GetTemplate(context.Background(), ""); err != nil {
		t.Fatalf("GetTemplate error = %v", err)
	}
}

func TestResolveConfigAutoDerivesSlotsAndTotalVCPUs(t *testing.T) {
	var linuxCfg ProviderConfig
	if err := json.Unmarshal(baseTestConfigJSON("linux"), &linuxCfg); err != nil {
		t.Fatal(err)
	}
	linuxCfg.AllowedSlots = nil
	linuxCfg.MaxTotalVCPUs = 0
	linuxCfg.MaxConcurrentVMs = 3
	linuxCfg.SlotPrefix = "az-fw-"
	rawLinux, _ := json.Marshal(linuxCfg)
	topoLinux, err := (Driver{}).ResolveConfig(rawLinux)
	if err != nil {
		t.Fatalf("ResolveConfig(linux auto-slots): %v", err)
	}
	if len(topoLinux.InstanceIDs) != 3 || topoLinux.InstanceIDs[0] != "az-fw-1" || topoLinux.InstanceIDs[2] != "az-fw-3" {
		t.Fatalf("unexpected auto-derived linux slots: %v", topoLinux.InstanceIDs)
	}
	if parsed := topoLinux.ProviderParsed.(*ProviderConfig); parsed.MaxTotalVCPUs != 12 {
		t.Fatalf("MaxTotalVCPUs = %d, want 12", parsed.MaxTotalVCPUs)
	}

	var winCfg ProviderConfig
	if err := json.Unmarshal(baseTestConfigJSON("windows"), &winCfg); err != nil {
		t.Fatal(err)
	}
	winCfg.AllowedSlots = nil
	winCfg.MaxTotalVCPUs = 0
	winCfg.AutoSlots = true
	winCfg.MaxConcurrentVMs = 3
	rawWin, _ := json.Marshal(winCfg)
	topoWin, err := (Driver{}).ResolveConfig(rawWin)
	if err != nil {
		t.Fatalf("ResolveConfig(windows auto-slots): %v", err)
	}
	if len(topoWin.InstanceIDs) != 3 || topoWin.InstanceIDs[0] != "01" || topoWin.InstanceIDs[2] != "03" {
		t.Fatalf("unexpected auto-derived windows slots: %v", topoWin.InstanceIDs)
	}
	if parsed := topoWin.ProviderParsed.(*ProviderConfig); parsed.MaxTotalVCPUs != 12 {
		t.Fatalf("windows MaxTotalVCPUs = %d, want 12", parsed.MaxTotalVCPUs)
	}
}

func TestAzureAllowedGuestOSGuard(t *testing.T) {
	var cfg ProviderConfig
	if err := json.Unmarshal(baseTestConfigJSON("windows"), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.AllowedGuestOS = []string{"WINDOWS"}
	rawAllow, _ := json.Marshal(cfg)
	if _, err := (Driver{}).ResolveConfig(rawAllow); err != nil {
		t.Fatalf("matching azure allowed_guest_os failed: %v", err)
	}

	cfg.AllowedGuestOS = []string{"linux"}
	rawDeny, _ := json.Marshal(cfg)
	if _, err := (Driver{}).ResolveConfig(rawDeny); !errors.Is(err, ErrInvalid) {
		t.Fatalf("disallowed azure guest_os error = %v, want ErrInvalid", err)
	}

	rawEmpty := strings.Replace(string(baseTestConfigJSON("windows")), `"guest_os":"windows"`, `"guest_os":"windows","allowed_guest_os":[]`, 1)
	if !strings.Contains(rawEmpty, `"allowed_guest_os":[]`) {
		t.Fatal("test fixture setup failed to inject empty allowed_guest_os")
	}
	if _, err := (Driver{}).ResolveConfig([]byte(rawEmpty)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty azure allowed_guest_os error = %v, want ErrInvalid", err)
	}
}
