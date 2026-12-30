// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"testing"
	"time"

	"google.golang.org/api/compute/v1"
)

func TestGCPReapOrphansFailClosedAndScaleSetIsolation(t *testing.T) {
	ctx := context.Background()
	cfgJSON := `{
		"project_id": "ra8-ci-burst-example",
		"machine_type": "c3d-standard-8",
		"guest_os": "linux",
		"source_image": "projects/ra8-ci-burst-example/global/images/img-1",
		"zones": ["us-central1-a"],
		"scale_set": "ss-alpha",
		"name_prefix": "ra8-gcp-alpha-",
		"user_name": "ra8ci",
		"allowed_slots": ["slot-1"]
	}`
	computeAPI := newFakeComputeAPI()
	billingAPI := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: true}}
	c, _, now := newTestClientAndTopo(t, cfgJSON, computeAPI, billingAPI)

	oldTime := now.Add(-3 * time.Hour).Format(time.RFC3339)
	zone := "us-central1-a"

	computeAPI.instances[zone] = map[string]*compute.Instance{
		// 1. Own expired instance (must be reaped).
		"ra8-gcp-alpha-1": {
			Name:   "ra8-gcp-alpha-1",
			Labels: map[string]string{labelManagedBy: labelManagedByVal, labelScaleSet: "ss-alpha"},
			Metadata: &compute.Metadata{Items: []*compute.MetadataItems{
				{Key: metaCreatedAt, Value: ptr(oldTime)},
			}},
		},
		// 2. Own instance with missing timestamp (must fail CLOSED).
		"ra8-gcp-alpha-notime": {
			Name:   "ra8-gcp-alpha-notime",
			Labels: map[string]string{labelManagedBy: labelManagedByVal, labelScaleSet: "ss-alpha"},
		},
		// 3. Own instance with malformed timestamp (must fail CLOSED).
		"ra8-gcp-alpha-badtime": {
			Name:              "ra8-gcp-alpha-badtime",
			CreationTimestamp: "not-a-timestamp",
			Labels:            map[string]string{labelManagedBy: labelManagedByVal, labelScaleSet: "ss-alpha"},
		},
		// 4. Another scale-set's expired instance (must NEVER be deleted).
		"ra8-gcp-beta-1": {
			Name:   "ra8-gcp-beta-1",
			Labels: map[string]string{labelManagedBy: labelManagedByVal, labelScaleSet: "ss-beta"},
			Metadata: &compute.Metadata{Items: []*compute.MetadataItems{
				{Key: metaCreatedAt, Value: ptr(oldTime)},
			}},
		},
		// 5. Another prefix's expired instance without scale-set label (must NEVER be deleted).
		"ra8-gcp-beta-2": {
			Name:   "ra8-gcp-beta-2",
			Labels: map[string]string{labelManagedBy: labelManagedByVal},
			Metadata: &compute.Metadata{Items: []*compute.MetadataItems{
				{Key: metaCreatedAt, Value: ptr(oldTime)},
			}},
		},
	}

	computeAPI.disks[zone] = map[string]*compute.Disk{
		// Own expired unattached disk (must be reaped).
		"ra8-gcp-alpha-disk": {
			Name:              "ra8-gcp-alpha-disk",
			CreationTimestamp: oldTime,
			Labels:            map[string]string{labelManagedBy: labelManagedByVal, labelScaleSet: "ss-alpha"},
		},
		// Own disk with missing timestamp (must fail CLOSED).
		"ra8-gcp-alpha-notime-disk": {
			Name:   "ra8-gcp-alpha-notime-disk",
			Labels: map[string]string{labelManagedBy: labelManagedByVal, labelScaleSet: "ss-alpha"},
		},
		// Beta scale-set expired disk (must NEVER be deleted).
		"ra8-gcp-beta-disk": {
			Name:              "ra8-gcp-beta-disk",
			CreationTimestamp: oldTime,
			Labels:            map[string]string{labelManagedBy: labelManagedByVal, labelScaleSet: "ss-beta"},
		},
	}

	rep, err := c.ReapOrphans(ctx, time.Hour)
	if err != nil {
		t.Fatalf("ReapOrphans error = %v", err)
	}
	if rep.InstancesDeleted != 1 || rep.DisksDeleted != 1 {
		t.Fatalf("unexpected ReapReport: %+v (want 1 instance, 1 disk)", rep)
	}
	if _, exists := computeAPI.instances[zone]["ra8-gcp-alpha-1"]; exists {
		t.Fatal("expected own expired instance ra8-gcp-alpha-1 to be deleted")
	}
	for _, survive := range []string{"ra8-gcp-alpha-notime", "ra8-gcp-alpha-badtime", "ra8-gcp-beta-1", "ra8-gcp-beta-2"} {
		if _, exists := computeAPI.instances[zone][survive]; !exists {
			t.Fatalf("instance %s must NOT have been deleted", survive)
		}
	}
	if _, exists := computeAPI.disks[zone]["ra8-gcp-alpha-disk"]; exists {
		t.Fatal("expected own expired disk to be deleted")
	}
	for _, survive := range []string{"ra8-gcp-alpha-notime-disk", "ra8-gcp-beta-disk"} {
		if _, exists := computeAPI.disks[zone][survive]; !exists {
			t.Fatalf("disk %s must NOT have been deleted", survive)
		}
	}
}
