// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"errors"
	"testing"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
	"google.golang.org/api/compute/v1"
)

const testGCPW3FamilyCfg = `{
	"project_id": "ra8-ci-burst-example",
	"machine_type": "c3d-standard-8",
	"source_image_family": "fam-linux",
	"subnetwork": "ci-sub",
	"network_tags": ["ra8ci-runner"],
	"service_account_email": "ra8-ci-runner@ra8-ci-burst-example.iam.gserviceaccount.com",
	"user_name": "ra8ci",
	"guest_os": "linux",
	"allowed_slots": ["gcp-1", "gcp-2"]
}`

func TestGCPBudgetMarkersIdentityAndNewValidation(t *testing.T) {
	api := newFakeComputeAPI()
	billing := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: true}}
	c, topo, _ := newTestClientAndTopo(t, testGCPW3FamilyCfg, api, billing)
	ctx := context.Background()

	if _, err := (*Client)(nil).CheckBudget(ctx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil CheckBudget = %v, want ErrInvalid", err)
	}
	c.budget = nil
	if snap, err := c.CheckBudget(ctx); err != nil || snap.Provider != providerName {
		t.Fatalf("nil-tracker CheckBudget = (%+v, %v)", snap, err)
	}
	if _, err := New(ProviderConfig{}, labsupply.ResolvedTopology{}, nil, nil, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("New nil computeAPI = %v, want ErrInvalid", err)
	}

	unmanaged := &compute.Instance{Name: "other"}
	id := scaleset.Identity{
		InstanceID: "gcp-1", Name: topo.Profiles["gcp-1"].Name,
		ReservationID: "res-1", CreationOperationID: "op-1",
	}
	if err := checkReservationMarkers(unmanaged, id); !errors.Is(err, ErrConflict) {
		t.Fatalf("unmanaged checkReservationMarkers = %v, want ErrConflict", err)
	}
	resVal := "res-other"
	opVal := "op-other"
	managedWrongRes := &compute.Instance{
		Labels: map[string]string{labelManagedBy: labelManagedByVal},
		Metadata: &compute.Metadata{Items: []*compute.MetadataItems{
			{Key: metaReservationID, Value: &resVal},
		}},
	}
	if err := checkReservationMarkers(managedWrongRes, id); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong reservation marker = %v, want ErrConflict", err)
	}
	managedWrongOp := &compute.Instance{
		Labels: map[string]string{labelManagedBy: labelManagedByVal},
		Metadata: &compute.Metadata{Items: []*compute.MetadataItems{
			{Key: metaOperationID, Value: &opVal},
		}},
	}
	if err := checkReservationMarkers(managedWrongOp, id); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong op marker = %v, want ErrConflict", err)
	}

	badSlot := id
	badSlot.InstanceID = "unknown-slot"
	badName := id
	badName.Name = "bad name!"
	badRes := id
	badRes.ReservationID = "bad res!"
	badOp := id
	badOp.CreationOperationID = "bad op!"
	for _, bad := range []scaleset.Identity{badSlot, badName, badRes, badOp} {
		if c.validIdentity(bad) {
			t.Errorf("validIdentity(%+v) = true, want false", bad)
		}
	}
}

func TestGCPFamilyImageNetworkAndStartErrors(t *testing.T) {
	api := newFakeComputeAPI()
	billing := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: true}}
	c, topo, _ := newTestClientAndTopo(t, testGCPW3FamilyCfg, api, billing)
	ctx := context.Background()

	tpl, err := c.GetTemplate(ctx, topo.TemplateID)
	if err != nil || !tpl.Template {
		t.Fatalf("GetTemplate family = (%+v, %v)", tpl, err)
	}
	if _, err := c.GetTemplate(ctx, "wrong-tpl"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("GetTemplate mismatch = %v, want ErrInvalid", err)
	}
	delete(api.families, "ra8-ci-burst-example/fam-linux")
	if _, err := c.GetTemplate(ctx, topo.TemplateID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetTemplate missing family = %v, want ErrNotFound", err)
	}

	if _, err := (*Client)(nil).NetworkPresent(ctx, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil NetworkPresent = %v, want ErrInvalid", err)
	}
	delete(api.subnetworks, "ra8-ci-burst-example/us-central1/ci-sub")
	if ok, err := c.NetworkPresent(ctx, topo.Network); err != nil || ok {
		t.Fatalf("missing subnetwork NetworkPresent = (%v, %v), want (false, nil)", ok, err)
	}
	delete(api.networks, "ra8-ci-burst-example/default")
	if ok, err := c.NetworkPresent(ctx, topo.Network); err != nil || ok {
		t.Fatalf("missing network NetworkPresent = (%v, %v), want (false, nil)", ok, err)
	}

	if _, _, err := c.findVMByInstanceID(ctx, "bad-slot"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("findVMByInstanceID bad slot = %v, want ErrInvalid", err)
	}
	id := scaleset.Identity{InstanceID: "gcp-1", Name: topo.Profiles["gcp-1"].Name, ReservationID: "res-1", CreationOperationID: "op-1"}
	if _, err := c.Start(ctx, scaleset.Action{ID: "00000000-0000-4000-8000-000000000999"}, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Start missing VM = %v, want ErrNotFound", err)
	}
}

func FuzzGCPLabelsMetadataAndVMStatus(f *testing.F) {
	f.Add("RUNNING", "managed-by", "ra8-ci", "img-1")
	f.Add("TERMINATED", "k", "v", "fam-linux")
	f.Add("STAGING", "", "", "")

	f.Fuzz(func(t *testing.T, status, key, val, imgName string) {
		v := val
		inst := &compute.Instance{
			Status: status,
			Labels: map[string]string{key: val},
			Metadata: &compute.Metadata{Items: []*compute.MetadataItems{
				{Key: key, Value: &v},
			}},
		}
		_ = labelValue(inst.Labels, key)
		_ = metadataValue(inst.Metadata, key)
		_ = resolveVMStatus(inst)
		_ = isManagedInstance(inst)
		id := deriveTemplateID(imageRef{Project: "p", Name: imgName, IsFamily: len(status)%2 == 0})
		if !scaleset.ValidInstanceID(id) {
			t.Fatalf("deriveTemplateID invalid: %q", id)
		}
	})
}
