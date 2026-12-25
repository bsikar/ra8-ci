// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/scaleset"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/googleapi"
)

type billingDisabledComputeAPI struct {
	*fakeComputeAPI
	failAllWith error
}

func (b *billingDisabledComputeAPI) GetImage(ctx context.Context, project, image string) (*compute.Image, error) {
	if b.failAllWith != nil {
		return nil, b.failAllWith
	}
	return b.fakeComputeAPI.GetImage(ctx, project, image)
}
func (b *billingDisabledComputeAPI) GetImageFromFamily(ctx context.Context, project, family string) (*compute.Image, error) {
	if b.failAllWith != nil {
		return nil, b.failAllWith
	}
	return b.fakeComputeAPI.GetImageFromFamily(ctx, project, family)
}
func (b *billingDisabledComputeAPI) GetInstance(ctx context.Context, project, zone, name string) (*compute.Instance, error) {
	if b.failAllWith != nil {
		return nil, b.failAllWith
	}
	return b.fakeComputeAPI.GetInstance(ctx, project, zone, name)
}
func (b *billingDisabledComputeAPI) ListInstances(ctx context.Context, project, zone, filter string) ([]*compute.Instance, error) {
	if b.failAllWith != nil {
		return nil, b.failAllWith
	}
	return b.fakeComputeAPI.ListInstances(ctx, project, zone, filter)
}
func (b *billingDisabledComputeAPI) InsertInstance(ctx context.Context, project, zone string, inst *compute.Instance) (*compute.Operation, error) {
	if b.failAllWith != nil {
		return nil, b.failAllWith
	}
	return b.fakeComputeAPI.InsertInstance(ctx, project, zone, inst)
}
func (b *billingDisabledComputeAPI) StartInstance(ctx context.Context, project, zone, name string) (*compute.Operation, error) {
	if b.failAllWith != nil {
		return nil, b.failAllWith
	}
	return b.fakeComputeAPI.StartInstance(ctx, project, zone, name)
}
func (b *billingDisabledComputeAPI) StopInstance(ctx context.Context, project, zone, name string) (*compute.Operation, error) {
	if b.failAllWith != nil {
		return nil, b.failAllWith
	}
	return b.fakeComputeAPI.StopInstance(ctx, project, zone, name)
}
func (b *billingDisabledComputeAPI) DeleteInstance(ctx context.Context, project, zone, name string) (*compute.Operation, error) {
	if b.failAllWith != nil {
		return nil, b.failAllWith
	}
	return b.fakeComputeAPI.DeleteInstance(ctx, project, zone, name)
}
func (b *billingDisabledComputeAPI) ListDisks(ctx context.Context, project, zone, filter string) ([]*compute.Disk, error) {
	if b.failAllWith != nil {
		return nil, b.failAllWith
	}
	return b.fakeComputeAPI.ListDisks(ctx, project, zone, filter)
}
func (b *billingDisabledComputeAPI) DeleteDisk(ctx context.Context, project, zone, name string) (*compute.Operation, error) {
	if b.failAllWith != nil {
		return nil, b.failAllWith
	}
	return b.fakeComputeAPI.DeleteDisk(ctx, project, zone, name)
}

func gcpBillingDisabled403() error {
	return &googleapi.Error{
		Code:    http.StatusForbidden,
		Message: "Billing account for project 'ra8-ci-burst-example' is not found. Billing must be enabled for activation of service(s) 'compute.googleapis.com' to proceed.",
		Errors: []googleapi.ErrorItem{
			{Reason: "accountDisabled", Message: "Billing must be enabled"},
		},
		Details: []any{
			map[string]any{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "BILLING_DISABLED"},
		},
	}
}

func TestIsBillingDisabledErrorAndClassify(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"googleapi BILLING_DISABLED detail + accountDisabled", gcpBillingDisabled403(), true},
		{"googleapi 403 reason billingNotActive", &googleapi.Error{Code: 403, Errors: []googleapi.ErrorItem{{Reason: "billingNotActive"}}}, true},
		{"wrapped text BILLING_DISABLED", errors.New("rpc error: code = PermissionDenied desc = BILLING_DISABLED"), true},
		{"generic 403 IAM forbidden", &googleapi.Error{Code: 403, Message: "Required 'compute.instances.create' permission", Errors: []googleapi.ErrorItem{{Reason: "forbidden"}}}, false},
		{"generic 404 not found", gceNotFound("vm"), false},
	}
	for _, tc := range cases {
		if got := isBillingDisabledError(tc.err); got != tc.want {
			t.Errorf("%s: isBillingDisabledError = %t, want %t", tc.name, got, tc.want)
		}
	}

	classified := classifyGCPError(gcpBillingDisabled403())
	if !errors.Is(classified, ErrBillingDisabled) || !errors.Is(classified, ErrBudgetExhausted) || !errors.Is(classified, ErrUnavailable) {
		t.Fatalf("classifyGCPError(BILLING_DISABLED) = %v, want ErrBillingDisabled+ErrBudgetExhausted+ErrUnavailable", classified)
	}
	if errors.Is(classified, ErrDenied) {
		t.Fatalf("classifyGCPError(BILLING_DISABLED) must not be classified as ErrDenied: %v", classified)
	}

	iamErr := classifyGCPError(&googleapi.Error{Code: 403, Message: "Permission denied", Errors: []googleapi.ErrorItem{{Reason: "forbidden"}}})
	if !errors.Is(iamErr, ErrDenied) || errors.Is(iamErr, ErrBillingDisabled) {
		t.Fatalf("generic 403 IAM error must remain ErrDenied: %v", iamErr)
	}
}

func TestClientBillingDisabledGracefulCleanupAndReconcile(t *testing.T) {
	ctx := context.Background()
	rawCfg := `{
		"project_id": "ra8-ci-burst-example",
		"region": "us-central1",
		"zones": ["us-central1-a", "us-central1-b"],
		"machine_type": "c3d-standard-4",
		"source_image": "img-1",
		"user_name": "ra8ci",
		"guest_os": "linux",
		"allowed_slots": ["gcp-fw-1", "gcp-fw-4"],
		"name_prefix": "ra8-gcp-",
		"budget": {"require_billing_enabled": true, "budget_limit_usd": 100, "max_spend_usd": 80}
	}`
	baseCompute := newFakeComputeAPI()
	wrapCompute := &billingDisabledComputeAPI{fakeComputeAPI: baseCompute}
	billing := &fakeBillingAPI{
		info: ProjectBillingInfo{ProjectID: "ra8-ci-burst-example", BillingEnabled: true},
	}
	topo, err := (Driver{}).ResolveConfig([]byte(rawCfg))
	if err != nil {
		t.Fatalf("ResolveConfig: %v", err)
	}
	client, err := New(*topo.ProviderParsed.(*ProviderConfig), topo, wrapCompute, billing, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	now := time.Date(2026, 12, 23, 9, 42, 0, 0, time.UTC)
	client.now = func() time.Time { return now }
	client.budget.now = client.now

	// First provision gcp-fw-4 cleanly while billing is enabled.
	id := scaleset.Identity{
		InstanceID:          "gcp-fw-4",
		Location:            topo.Location,
		Scope:               topo.Scope,
		Storage:             topo.Storage,
		Name:                topo.Profiles["gcp-fw-4"].Name,
		ReservationID:       "res-fw-4",
		CreationOperationID: "op-create-4",
		RunID:               "0123456789abcdef",
	}
	if err := client.sshKeys.Set(id.ReservationID, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey test@example"); err != nil {
		t.Fatal(err)
	}
	tpl, err := client.GetTemplate(ctx, topo.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	if _, err := client.Clone(ctx, scaleset.Action{ID: "op-create-4"}, scaleset.CloneSpec{
		Target: id, TemplateID: topo.TemplateID, TemplateName: topo.TemplateName, TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatalf("Clone: %v", err)
	}
	if _, err := client.Start(ctx, scaleset.Action{ID: "op-start-4"}, id); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Kill-switch fires: Compute API now returns HTTP 403 BILLING_DISABLED!
	now = now.Add(time.Minute)
	wrapCompute.failAllWith = gcpBillingDisabled403()
	billing.err = gcpBillingDisabled403()

	idleProof := scaleset.IdleProof{
		InstanceID:    id.InstanceID,
		ReservationID: id.ReservationID,
		EvidenceID:    "ev-1",
		ObservedAt:    now,
		Drained:       true,
		NoActiveJob:   true,
	}

	// 1) Stop succeeds idempotently instead of returning ErrDenied / UnknownOutcomeError!
	stopRes, err := client.Stop(ctx, scaleset.Action{ID: "op-stop-4"}, id, idleProof)
	if err != nil || !stopRes.AlreadySatisfied {
		t.Fatalf("Stop() under BILLING_DISABLED = (%+v, %v), want AlreadySatisfied=true, nil", stopRes, err)
	}

	// 2) Destroy succeeds idempotently and cleans up local tracking state!
	destroyProof := scaleset.DestroyProof{
		IdleProof:            idleProof,
		ApprovalID:           "apr-1",
		ExpectedConfigDigest: "0000000000000000000000000000000000000000",
		RunnerDeregistered:   true,
		StateReconciled:      true,
	}
	destRes, err := client.Destroy(ctx, scaleset.Action{ID: "op-destroy-4"}, id, destroyProof)
	if err != nil || !destRes.AlreadySatisfied {
		t.Fatalf("Destroy() under BILLING_DISABLED = (%+v, %v), want AlreadySatisfied=true, nil", destRes, err)
	}
	if _, exists := client.sshKeys.Get(id.ReservationID); exists {
		t.Fatal("expected ssh key deleted after BILLING_DISABLED Destroy")
	}

	// 3) Reconcile("stop") and Reconcile("destroy") resolve cleanly instead of staying unknown_outcome=true!
	recStop, err := client.Reconcile(ctx, "op-stop-4", id, "stop", "gcp-stop-op-stop-4")
	if err != nil || !recStop.AlreadySatisfied {
		t.Fatalf("Reconcile(stop) = (%+v, %v), want AlreadySatisfied=true, nil", recStop, err)
	}
	recDest, err := client.Reconcile(ctx, "op-destroy-4", id, "destroy", "gcp-destroy-op-destroy-4")
	if err != nil || !recDest.AlreadySatisfied {
		t.Fatalf("Reconcile(destroy) = (%+v, %v), want AlreadySatisfied=true, nil", recDest, err)
	}

	// 4) AvailableSlots returns (0, nil) and OccupiedInstances returns (nil, nil).
	avail, err := client.AvailableSlots(ctx)
	if err != nil || avail != 0 {
		t.Fatalf("AvailableSlots() = (%d, %v), want (0, nil)", avail, err)
	}
	occ, err := client.OccupiedInstances(ctx)
	if err != nil || len(occ) != 0 {
		t.Fatalf("OccupiedInstances() = (%v, %v), want empty, nil", occ, err)
	}

	// 5) ReapOrphans returns cleanly without error storm.
	rep, err := client.ReapOrphans(ctx, time.Hour)
	if err != nil {
		t.Fatalf("ReapOrphans() under BILLING_DISABLED returned err = %v, want nil (rep=%+v)", err, rep)
	}

	// 6) CheckBudget reflects billing disabled cleanly (LimitReached=true, nil error).
	snap, err := client.CheckBudget(ctx)
	if err != nil || !snap.LimitReached {
		t.Fatalf("CheckBudget() = (%+v, %v), want LimitReached=true, nil", snap, err)
	}

	// 7) New Clone under BILLING_DISABLED returns ErrBillingDisabled+ErrBudgetExhausted (NOT UnknownOutcomeError).
	id1 := scaleset.Identity{
		InstanceID:          "gcp-fw-1",
		Location:            topo.Location,
		Scope:               topo.Scope,
		Storage:             topo.Storage,
		Name:                topo.Profiles["gcp-fw-1"].Name,
		ReservationID:       "res-fw-1",
		CreationOperationID: "op-create-1",
		RunID:               "fedcba9876543210",
	}
	_, err = client.Clone(ctx, scaleset.Action{ID: "op-create-1"}, scaleset.CloneSpec{
		Target: id1, TemplateID: topo.TemplateID, TemplateName: topo.TemplateName, TemplateDigest: tpl.ConfigDigest,
	})
	if !errors.Is(err, ErrBillingDisabled) || !errors.Is(err, ErrBudgetExhausted) || errors.Is(err, scaleset.ErrUnknownOutcome) {
		t.Fatalf("Clone() under BILLING_DISABLED err = %v, want ErrBillingDisabled+ErrBudgetExhausted without UnknownOutcome", err)
	}

	// 8) clearVMZone removes activeLocalVMs entry (leak regression check).
	client.mu.Lock()
	_, stillTracked := client.activeLocalVMs[id.Name]
	client.mu.Unlock()
	if stillTracked {
		t.Fatal("expected clearVMZone to remove activeLocalVMs entry")
	}
}
