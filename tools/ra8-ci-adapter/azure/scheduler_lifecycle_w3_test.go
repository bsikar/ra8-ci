// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func TestAzureCheckBudgetStatusDigestAndValidIdentity(t *testing.T) {
	c, _, _ := openTestClient(t, "linux", nil)
	ctx := context.Background()

	if _, err := (*Client)(nil).CheckBudget(ctx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil CheckBudget = %v, want ErrInvalid", err)
	}
	c.budget = nil
	if snap, err := c.CheckBudget(ctx); err != nil || snap.Provider != providerName {
		t.Fatalf("nil-tracker CheckBudget = (%+v, %v)", snap, err)
	}
	if _, err := New(ProviderConfig{}, labsupply.ResolvedTopology{}, nil, nil, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("New nil clients = %v, want ErrInvalid", err)
	}

	for code, want := range map[string]string{
		"PowerState/running":      "running",
		"PowerState/stopped":      "stopped",
		"PowerState/deallocated":  "stopped",
		"PowerState/starting":     "starting",
		"PowerState/stopping":     "stopping",
		"PowerState/deallocating": "stopping",
	} {
		vm := armcompute.VirtualMachine{
			Properties: &armcompute.VirtualMachineProperties{
				InstanceView: &armcompute.VirtualMachineInstanceView{
					Statuses: []*armcompute.InstanceViewStatus{{Code: ptr(code)}},
				},
			},
		}
		if got := resolveVMStatus(vm); got != want {
			t.Errorf("resolveVMStatus(%q) = %q, want %q", code, got, want)
		}
	}
	for prov, want := range map[string]string{"Deleting": "deleting", "Failed": "failed", "Succeeded": "stopped"} {
		vm := armcompute.VirtualMachine{
			Properties: &armcompute.VirtualMachineProperties{ProvisioningState: ptr(prov)},
		}
		if got := resolveVMStatus(vm); got != want {
			t.Errorf("resolveVMStatus(prov=%q) = %q, want %q", prov, got, want)
		}
	}

	sz := armcompute.VirtualMachineSizeTypesStandardD4SV3
	vm := armcompute.VirtualMachine{
		ID:   ptr("/subscriptions/s/vm/v1"),
		Name: ptr("v1"),
		Properties: &armcompute.VirtualMachineProperties{
			HardwareProfile: &armcompute.HardwareProfile{VMSize: &sz},
		},
	}
	if d := vmConfigDigest(vm, "centralus"); len(d) != 40 {
		t.Fatalf("vmConfigDigest fallback len = %d, want 40", len(d))
	}

	id := makeIdentity(c, "az-1", testResID1, testOpID1)
	badLoc := id
	badLoc.Location = "other"
	badScope := id
	badScope.Scope = "other"
	badStorage := id
	badStorage.Storage = "other"
	badRes := id
	badRes.ReservationID = "bad res!"
	badOp := id
	badOp.CreationOperationID = "bad op!"
	for _, bad := range []scaleset.Identity{badLoc, badScope, badStorage, badRes, badOp} {
		if c.validIdentity(bad) {
			t.Errorf("validIdentity(%+v) = true, want false", bad)
		}
	}
}

func TestAzureNetworkPresentGalleryTimeAndDeleteHelper(t *testing.T) {
	c, backend, _ := openTestClient(t, "linux", nil)
	ctx := context.Background()

	if _, err := (*Client)(nil).NetworkPresent(ctx, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil NetworkPresent = %v, want ErrInvalid", err)
	}
	for k := range backend.subnets {
		delete(backend.subnets, k)
	}
	if ok, err := c.NetworkPresent(ctx, c.topology.Network); err != nil || ok {
		t.Fatalf("no-subnets NetworkPresent = (%v, %v), want (false, nil)", ok, err)
	}

	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	ver := armcompute.GalleryImageVersion{
		Properties: &armcompute.GalleryImageVersionProperties{
			PublishingProfile: &armcompute.GalleryImageVersionPublishingProfile{PublishedDate: &now},
		},
	}
	if !galleryVersionPublishedAt(ver).Equal(now) {
		t.Fatal("galleryVersionPublishedAt did not return published date")
	}
	if !galleryVersionPublishedAt(armcompute.GalleryImageVersion{}).IsZero() {
		t.Fatal("empty gallery version should have zero PublishedAt")
	}

	rg := c.cfg.Regions[0].ResourceGroup
	if err := ignoreNotFound(c.deleteVMIfPresent(ctx, rg, "nonexistent-vm")); err != nil {
		t.Fatalf("deleteVMIfPresent absent = %v, want nil", err)
	}
	backend.vms[resKey(rg, "temp-vm")] = armcompute.VirtualMachine{Name: ptr("temp-vm")}
	if err := c.deleteVMIfPresent(ctx, rg, "temp-vm"); err != nil {
		t.Fatalf("deleteVMIfPresent present = %v, want nil", err)
	}
	obs := c.toScalesetVM(scaleset.Identity{InstanceID: "az-1", Name: "vm-1"}, c.cfg.Regions[0], armcompute.VirtualMachine{Name: ptr("vm-1")})
	if obs.Identity.Location != c.topology.Location || obs.Identity.Scope != c.topology.Scope || obs.Identity.Storage != c.topology.Storage {
		t.Fatalf("toScalesetVM did not backfill topology fields: %+v", obs.Identity)
	}
}

func FuzzAzureVMStatusDigestAndTags(f *testing.F) {
	f.Add("PowerState/running", "Succeeded", "ra8-ci", "2026-12-24T00:00:00Z")
	f.Add("PowerState/deallocated", "Failed", "other", "not-a-date")
	f.Add("", "Deleting", "", "")

	f.Fuzz(func(t *testing.T, powerCode, provState, managedVal, createdRaw string) {
		tags := map[string]*string{
			tagManagedBy: ptr(managedVal),
			tagCreatedAt: ptr(createdRaw),
		}
		vm := armcompute.VirtualMachine{
			Name: ptr("vm-fuzz"),
			Tags: tags,
			Properties: &armcompute.VirtualMachineProperties{
				ProvisioningState: ptr(provState),
				InstanceView: &armcompute.VirtualMachineInstanceView{
					Statuses: []*armcompute.InstanceViewStatus{{Code: ptr(powerCode)}},
				},
			},
		}
		if st := resolveVMStatus(vm); st == "" {
			t.Fatal("resolveVMStatus returned empty string")
		}
		if d := vmConfigDigest(vm, "centralus"); d == "" {
			t.Fatal("vmConfigDigest returned empty string")
		}
		_ = isManagedTag(tags)
		_ = tagCreatedAtTime(tags)
		_ = shortHexDigest(powerCode, provState)
	})
}
