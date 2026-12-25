// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/googleapi"
)

const testGCPDeepCfg = `{
	"project_id": "ra8-ci-burst-example",
	"machine_type": "c3d-standard-8",
	"source_image": "img-1",
	"subnetwork": "ci-sub",
	"network_tags": ["ra8ci-runner"],
	"service_account_email": "ra8-ci-runner@ra8-ci-burst-example.iam.gserviceaccount.com",
	"user_name": "ra8ci",
	"guest_os": "linux",
	"startup_script": "#!/bin/bash\necho ready\n",
	"allowed_slots": ["gcp-1", "gcp-2"]
}`

func TestGCPReconcileAllKindsAndErrorPaths(t *testing.T) {
	api := newFakeComputeAPI()
	billing := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: true}}
	c, topo, now := newTestClientAndTopo(t, testGCPDeepCfg, api, billing)
	ctx := context.Background()
	tpl, err := c.GetTemplate(ctx, topo.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	resID := "00000000-0000-4000-8000-000000000901"
	opID := "00000000-0000-4000-8000-000000000902"
	_ = c.sshKeys.Set(resID, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey ra8ci@test")
	id := scaleset.Identity{
		InstanceID: "gcp-1", Name: topo.Profiles["gcp-1"].Name,
		ReservationID: resID, CreationOperationID: opID, RunID: "run-rec",
	}

	if _, err := c.Reconcile(ctx, "bad op!", id, "clone", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Reconcile bad op = %v, want ErrInvalid", err)
	}
	if _, err := c.Reconcile(ctx, opID, id, "unknown-kind", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Reconcile unknown kind = %v, want ErrInvalid", err)
	}
	if _, err := c.Clone(ctx, scaleset.Action{ID: opID}, scaleset.CloneSpec{
		Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatalf("Clone: %v", err)
	}
	// Reconcile "start" brings stopped instance to running.
	if res, err := c.Reconcile(ctx, opID, id, "start", ""); err != nil || res.VM.Status != "running" {
		t.Fatalf("Reconcile(start) = (%+v, %v)", res, err)
	}
	// Reconcile "stop" brings running instance to stopped.
	if res, err := c.Reconcile(ctx, opID, id, "stop", ""); err != nil || res.VM.Status != "stopped" {
		t.Fatalf("Reconcile(stop) = (%+v, %v)", res, err)
	}
	// Reconcile "destroy" while instance exists must return ErrSettling.
	if _, err := c.Reconcile(ctx, opID, id, "destroy", ""); !errors.Is(err, ErrSettling) {
		t.Fatalf("Reconcile(destroy present) = %v, want ErrSettling", err)
	}
	api.mu.Lock()
	for _, zmap := range api.instances {
		delete(zmap, id.Name)
	}
	api.mu.Unlock()
	// Reconcile "destroy" when absent cleans leftover disks.
	if res, err := c.Reconcile(ctx, opID, id, "destroy", ""); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Reconcile(destroy absent) = (%+v, %v)", res, err)
	}
	_ = now
}

func TestGCPStartStopDestroyAndOrphanDiskErrors(t *testing.T) {
	api := newFakeComputeAPI()
	billing := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: true}}
	c, topo, now := newTestClientAndTopo(t, testGCPDeepCfg, api, billing)
	ctx := context.Background()

	badID := scaleset.Identity{InstanceID: "bad", Name: "bad"}
	if _, err := c.Start(ctx, scaleset.Action{ID: "00000000-0000-4000-8000-000000000903"}, badID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Start invalid = %v, want ErrInvalid", err)
	}
	if _, err := c.Stop(ctx, scaleset.Action{ID: "00000000-0000-4000-8000-000000000904"}, badID, scaleset.IdleProof{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Stop invalid = %v, want ErrInvalid", err)
	}
	if _, err := c.Destroy(ctx, scaleset.Action{ID: "00000000-0000-4000-8000-000000000905"}, badID, scaleset.DestroyProof{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Destroy invalid = %v, want ErrInvalid", err)
	}

	// Seed an orphaned managed disk in us-central1-a to exercise orphan disk reaping.
	zone := c.cfg.Zones[0]
	api.mu.Lock()
	api.disks[zone] = map[string]*compute.Disk{
		"orphan-disk-1": {
			Name:              "orphan-disk-1",
			CreationTimestamp: now.Add(-3 * time.Hour).Format(time.RFC3339),
			Labels: map[string]string{
				labelManagedBy: labelManagedByVal,
				labelScaleSet:  sanitizeLabelValue(c.cfg.ScaleSet),
			},
		},
	}
	api.mu.Unlock()
	rep, err := c.ReapOrphans(ctx, time.Hour)
	if err != nil || rep.DisksDeleted != 1 {
		t.Fatalf("ReapOrphans orphan disk = (%+v, %v), want 1 reaped disk", rep, err)
	}
	if _, err := c.ResolveGuestSSH(ctx, "gcp-1", topo.Profiles["gcp-1"]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ResolveGuestSSH missing = %v, want ErrNotFound", err)
	}
}

func TestGCPOperationErrorAndSupplierValidation(t *testing.T) {
	if err := operationError(nil); err != nil {
		t.Fatalf("operationError(nil) = %v", err)
	}
	if err := operationError(&compute.Operation{Name: "op-ok"}); err != nil {
		t.Fatalf("operationError(no error) = %v", err)
	}
	opErr := operationError(&compute.Operation{
		Name: "op-fail",
		Error: &compute.OperationError{
			Errors: []*compute.OperationErrorErrors{{Code: "QUOTA_EXCEEDED", Message: "out of quota"}},
		},
	})
	if opErr == nil {
		t.Fatal("expected non-nil operationError")
	}
	if isManagedInstance(nil) || isManagedDisk(nil) {
		t.Fatal("nil instance/disk must not be managed")
	}
	if !instanceCreatedAt(nil).IsZero() {
		t.Fatal("nil instance CreatedAt should be zero")
	}
	if _, err := (Driver{}).NewController(context.Background(), labsupply.Runtime{}, labsupply.ResolvedTopology{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewController empty topology = %v, want ErrInvalid", err)
	}
}

func FuzzGCPStartupAndErrorClassification(f *testing.F) {
	f.Add("ra8ci", "ssh-ed25519 AAAA test@ci", "#!/bin/bash\necho ok\n", "QUOTA_EXCEEDED", 403)
	f.Add("user", "not-a-key", "", "not found", 404)
	f.Add("", "", "", "billing must be enabled", 403)

	f.Fuzz(func(t *testing.T, user, pubKey, extraScript, msg string, code int) {
		_ = validSSHPublicKey(pubKey)
		script := buildLinuxStartupScript(extraScript)
		if script == "" {
			t.Fatal("buildLinuxStartupScript returned empty script")
		}
		gErr := &googleapi.Error{Code: code, Message: msg}
		_ = classifyGCPError(gErr)
		_ = isNotFoundError(gErr)
		_ = isQuotaOrStockoutError(gErr)
		_ = isBillingDisabledError(gErr)
		cfg := ProviderConfig{ProjectID: "proj-1", SourceImage: user}
		_, _, _ = parseSourceImageRef(&cfg)
		_ = code == http.StatusForbidden
	})
}
