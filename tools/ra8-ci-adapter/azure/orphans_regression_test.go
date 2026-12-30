// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
)

func TestReapOrphansFailClosedAndScaleSetIsolation(t *testing.T) {
	ctx := context.Background()
	c, backend, _ := openTestClient(t, "linux", func(cfg *ProviderConfig) {
		cfg.ScaleSet = "ss-alpha"
		cfg.NamePrefix = "ra8-az-alpha-"
	})
	now := c.now()
	oldTime := now.Add(-3 * time.Hour).Format(time.RFC3339)
	rg := "rg-ra8ci-runners-centralus"

	// 1. Own expired VM (must be reaped).
	backend.vms[resKey(rg, "ra8-az-alpha-1")] = armcompute.VirtualMachine{
		Name: ptr("ra8-az-alpha-1"),
		Tags: map[string]*string{
			tagManagedBy: ptr(tagManagedByVal),
			tagScaleSet:  ptr("ss-alpha"),
			tagCreatedAt: ptr(oldTime),
		},
	}
	// 2. Own VM missing created-at tag (must fail CLOSED and NOT be deleted).
	backend.vms[resKey(rg, "ra8-az-alpha-notime")] = armcompute.VirtualMachine{
		Name: ptr("ra8-az-alpha-notime"),
		Tags: map[string]*string{
			tagManagedBy: ptr(tagManagedByVal),
			tagScaleSet:  ptr("ss-alpha"),
		},
	}
	// 3. Own VM with unparseable created-at tag (must fail CLOSED and NOT be deleted).
	backend.vms[resKey(rg, "ra8-az-alpha-badtime")] = armcompute.VirtualMachine{
		Name: ptr("ra8-az-alpha-badtime"),
		Tags: map[string]*string{
			tagManagedBy: ptr(tagManagedByVal),
			tagScaleSet:  ptr("ss-alpha"),
			tagCreatedAt: ptr("garbage-timestamp"),
		},
	}
	// 4. Another scale-set's expired VM in same RG (must NEVER be deleted).
	backend.vms[resKey(rg, "ra8-az-beta-1")] = armcompute.VirtualMachine{
		Name: ptr("ra8-az-beta-1"),
		Tags: map[string]*string{
			tagManagedBy: ptr(tagManagedByVal),
			tagScaleSet:  ptr("ss-beta"),
			tagCreatedAt: ptr(oldTime),
		},
	}
	// 5. Another prefix's expired VM without scale-set tag (must NEVER be deleted).
	backend.vms[resKey(rg, "ra8-az-beta-2")] = armcompute.VirtualMachine{
		Name: ptr("ra8-az-beta-2"),
		Tags: map[string]*string{
			tagManagedBy: ptr(tagManagedByVal),
			tagCreatedAt: ptr(oldTime),
		},
	}
	// 6. Another scale-set's expired NIC/PIP/Disk (must NEVER be deleted).
	backend.nics[resKey(rg, "ra8-az-beta-1-nic")] = armnetwork.Interface{
		Name: ptr("ra8-az-beta-1-nic"),
		Tags: map[string]*string{
			tagManagedBy: ptr(tagManagedByVal),
			tagScaleSet:  ptr("ss-beta"),
			tagCreatedAt: ptr(oldTime),
		},
	}
	backend.pips[resKey(rg, "ra8-az-beta-1-pip")] = armnetwork.PublicIPAddress{
		Name: ptr("ra8-az-beta-1-pip"),
		Tags: map[string]*string{
			tagManagedBy: ptr(tagManagedByVal),
			tagScaleSet:  ptr("ss-beta"),
			tagCreatedAt: ptr(oldTime),
		},
	}
	backend.disks[resKey(rg, "ra8-az-beta-1-osdisk")] = armcompute.Disk{
		Name: ptr("ra8-az-beta-1-osdisk"),
		Tags: map[string]*string{
			tagManagedBy: ptr(tagManagedByVal),
			tagScaleSet:  ptr("ss-beta"),
			tagCreatedAt: ptr(oldTime),
		},
	}
	// 7. Own disk with missing timestamp and nil TimeCreated (must fail CLOSED).
	backend.disks[resKey(rg, "ra8-az-alpha-notime-osdisk")] = armcompute.Disk{
		Name: ptr("ra8-az-alpha-notime-osdisk"),
		Tags: map[string]*string{
			tagManagedBy: ptr(tagManagedByVal),
			tagScaleSet:  ptr("ss-alpha"),
		},
	}

	rep, err := c.ReapOrphans(ctx, time.Hour)
	if err != nil {
		t.Fatalf("ReapOrphans error = %v", err)
	}
	if rep.VMsDeleted != 1 || rep.NICsDeleted != 0 || rep.PublicIPsDeleted != 0 || rep.DisksDeleted != 0 {
		t.Fatalf("unexpected ReapReport: %+v (want only ra8-az-alpha-1 deleted)", rep)
	}
	if _, exists := backend.vms[resKey(rg, "ra8-az-alpha-1")]; exists {
		t.Fatal("expected own expired VM ra8-az-alpha-1 to be deleted")
	}
	for _, surviveVM := range []string{"ra8-az-alpha-notime", "ra8-az-alpha-badtime", "ra8-az-beta-1", "ra8-az-beta-2"} {
		if _, exists := backend.vms[resKey(rg, surviveVM)]; !exists {
			t.Fatalf("VM %s must NOT have been deleted", surviveVM)
		}
	}
	if _, exists := backend.nics[resKey(rg, "ra8-az-beta-1-nic")]; !exists {
		t.Fatal("beta NIC must NOT have been deleted")
	}
	if _, exists := backend.pips[resKey(rg, "ra8-az-beta-1-pip")]; !exists {
		t.Fatal("beta PIP must NOT have been deleted")
	}
	if _, exists := backend.disks[resKey(rg, "ra8-az-beta-1-osdisk")]; !exists {
		t.Fatal("beta disk must NOT have been deleted")
	}
	if _, exists := backend.disks[resKey(rg, "ra8-az-alpha-notime-osdisk")]; !exists {
		t.Fatal("alpha disk with missing timestamp must NOT have been deleted")
	}
}
