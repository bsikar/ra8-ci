// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/googleapi"
)

type fakeComputeAPI struct {
	mu          sync.Mutex
	images      map[string]*compute.Image
	families    map[string]*compute.Image
	networks    map[string]*compute.Network
	subnetworks map[string]*compute.Subnetwork
	instances   map[string]map[string]*compute.Instance // zone -> name -> instance
	disks       map[string]map[string]*compute.Disk     // zone -> name -> disk
	insertErr   map[string]error
	startErr    error
	stopErr     error
	deleteErr   error
	opSeq       int
}

func newFakeComputeAPI() *fakeComputeAPI {
	return &fakeComputeAPI{
		images: map[string]*compute.Image{
			"ra8-ci-burst-example/img-1": {
				Id:                1001,
				Name:              "img-1",
				SelfLink:          "projects/ra8-ci-burst-example/global/images/img-1",
				Status:            "READY",
				CreationTimestamp: "2026-12-01T00:00:00Z",
			},
		},
		families: map[string]*compute.Image{
			"ra8-ci-burst-example/fam-linux": {
				Id:                2001,
				Name:              "img-linux-v1",
				SelfLink:          "projects/ra8-ci-burst-example/global/images/img-linux-v1",
				Status:            "READY",
				CreationTimestamp: "2026-12-02T00:00:00Z",
			},
		},
		networks: map[string]*compute.Network{
			"ra8-ci-burst-example/default": {Name: "default"},
		},
		subnetworks: map[string]*compute.Subnetwork{
			"ra8-ci-burst-example/us-central1/ci-sub": {Name: "ci-sub"},
		},
		instances: make(map[string]map[string]*compute.Instance),
		disks:     make(map[string]map[string]*compute.Disk),
		insertErr: make(map[string]error),
	}
}

func gceNotFound(what string) error {
	return &googleapi.Error{Code: http.StatusNotFound, Message: what + " was not found"}
}

func (f *fakeComputeAPI) nextOp(name string) *compute.Operation {
	f.opSeq++
	return &compute.Operation{Name: fmt.Sprintf("op-%s-%d", name, f.opSeq), Status: "DONE"}
}

func (f *fakeComputeAPI) GetImage(_ context.Context, project, image string) (*compute.Image, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	img, ok := f.images[project+"/"+image]
	if !ok {
		return nil, gceNotFound("image " + image)
	}
	return img, nil
}

func (f *fakeComputeAPI) GetImageFromFamily(_ context.Context, project, family string) (*compute.Image, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	img, ok := f.families[project+"/"+family]
	if !ok {
		return nil, gceNotFound("family " + family)
	}
	return img, nil
}

func (f *fakeComputeAPI) GetNetwork(_ context.Context, project, network string) (*compute.Network, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.networks[project+"/"+network]
	if !ok {
		return nil, gceNotFound("network " + network)
	}
	return n, nil
}

func (f *fakeComputeAPI) GetSubnetwork(_ context.Context, project, region, subnetwork string) (*compute.Subnetwork, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.subnetworks[project+"/"+region+"/"+subnetwork]
	if !ok {
		return nil, gceNotFound("subnetwork " + subnetwork)
	}
	return s, nil
}

func (f *fakeComputeAPI) GetInstance(_ context.Context, _, zone, name string) (*compute.Instance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	zMap := f.instances[zone]
	if zMap == nil {
		return nil, gceNotFound("instance " + name)
	}
	inst, ok := zMap[name]
	if !ok {
		return nil, gceNotFound("instance " + name)
	}
	return inst, nil
}

func (f *fakeComputeAPI) ListInstances(_ context.Context, _, zone, _ string) ([]*compute.Instance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*compute.Instance
	for _, inst := range f.instances[zone] {
		out = append(out, inst)
	}
	return out, nil
}

func (f *fakeComputeAPI) InsertInstance(_ context.Context, _, zone string, inst *compute.Instance) (*compute.Operation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.insertErr[zone]; err != nil {
		return nil, err
	}
	if f.instances[zone] == nil {
		f.instances[zone] = make(map[string]*compute.Instance)
	}
	if f.disks[zone] == nil {
		f.disks[zone] = make(map[string]*compute.Disk)
	}
	cp := *inst
	cp.Status = "RUNNING"
	if len(cp.NetworkInterfaces) > 0 && cp.NetworkInterfaces[0] != nil {
		nic := *cp.NetworkInterfaces[0]
		nic.NetworkIP = "10.128.0.10"
		if len(nic.AccessConfigs) > 0 && nic.AccessConfigs[0] != nil {
			ac := *nic.AccessConfigs[0]
			ac.NatIP = "34.10.20.30"
			nic.AccessConfigs = []*compute.AccessConfig{&ac}
		}
		cp.NetworkInterfaces = []*compute.NetworkInterface{&nic}
	}
	f.instances[zone][cp.Name] = &cp
	for _, d := range cp.Disks {
		if d != nil && d.InitializeParams != nil && d.InitializeParams.DiskName != "" {
			f.disks[zone][d.InitializeParams.DiskName] = &compute.Disk{
				Name:              d.InitializeParams.DiskName,
				Labels:            d.InitializeParams.Labels,
				Users:             []string{"zones/" + zone + "/instances/" + cp.Name},
				CreationTimestamp: "2026-12-12T10:00:00Z",
			}
		}
	}
	return f.nextOp("insert"), nil
}

func (f *fakeComputeAPI) StartInstance(_ context.Context, _, zone, name string) (*compute.Operation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.startErr != nil {
		return nil, f.startErr
	}
	inst, ok := f.instances[zone][name]
	if !ok {
		return nil, gceNotFound("instance " + name)
	}
	inst.Status = "RUNNING"
	return f.nextOp("start"), nil
}

func (f *fakeComputeAPI) StopInstance(_ context.Context, _, zone, name string) (*compute.Operation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stopErr != nil {
		return nil, f.stopErr
	}
	inst, ok := f.instances[zone][name]
	if !ok {
		return nil, gceNotFound("instance " + name)
	}
	inst.Status = "TERMINATED"
	return f.nextOp("stop"), nil
}

func (f *fakeComputeAPI) DeleteInstance(_ context.Context, _, zone, name string) (*compute.Operation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deleteErr != nil {
		return nil, f.deleteErr
	}
	inst, ok := f.instances[zone][name]
	if !ok {
		return nil, gceNotFound("instance " + name)
	}
	delete(f.instances[zone], name)
	for _, d := range inst.Disks {
		if d != nil && d.InitializeParams != nil && d.InitializeParams.DiskName != "" {
			if d.AutoDelete {
				delete(f.disks[zone], d.InitializeParams.DiskName)
			} else if disk, exists := f.disks[zone][d.InitializeParams.DiskName]; exists {
				disk.Users = nil
			}
		}
	}
	return f.nextOp("delete"), nil
}

func (f *fakeComputeAPI) ListDisks(_ context.Context, _, zone, _ string) ([]*compute.Disk, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*compute.Disk
	for _, d := range f.disks[zone] {
		out = append(out, d)
	}
	return out, nil
}

func (f *fakeComputeAPI) DeleteDisk(_ context.Context, _, zone, name string) (*compute.Operation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.disks[zone] == nil || f.disks[zone][name] == nil {
		return nil, gceNotFound("disk " + name)
	}
	delete(f.disks[zone], name)
	return f.nextOp("del-disk"), nil
}

func (f *fakeComputeAPI) WaitZoneOperation(context.Context, string, string, string) error {
	return nil
}

func newTestClientAndTopo(t *testing.T, rawCfg string, computeAPI *fakeComputeAPI, billingAPI *fakeBillingAPI) (*Client, labsupply.ResolvedTopology, time.Time) {
	t.Helper()
	topo, err := (Driver{}).ResolveConfig(json.RawMessage(rawCfg))
	if err != nil {
		t.Fatalf("ResolveConfig: %v", err)
	}
	cfg := *topo.ProviderParsed.(*ProviderConfig)
	keys := newReservationSSHKeyStore()
	if err := keys.Set("res-1", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey ra8ci@test"); err != nil {
		t.Fatalf("sshKeys.Set: %v", err)
	}
	c, err := New(cfg, topo, computeAPI, billingAPI, keys)
	if err != nil {
		t.Fatalf("New client: %v", err)
	}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	return c, topo, now
}

func TestLifecycleCloneStartStopDestroyAndSpotFields(t *testing.T) {
	computeAPI := newFakeComputeAPI()
	billingAPI := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: true}}
	raw := `{
		"project_id": "ra8-ci-burst-example",
		"machine_type": "c3d-standard-8",
		"source_image": "img-1",
		"subnetwork": "ci-sub",
		"network_tags": ["ra8ci-runner"],
		"service_account_email": "ra8-ci-runner@ra8-ci-burst-example.iam.gserviceaccount.com",
		"user_name": "ra8ci",
		"guest_os": "linux",
		"startup_script": "#!/bin/bash\necho ready\n",
		"allowed_slots": ["gcp-1", "gcp-2"],
		"labels": {"env": "ci"}
	}`
	c, topo, now := newTestClientAndTopo(t, raw, computeAPI, billingAPI)
	ctx := context.Background()

	okNet, err := c.NetworkPresent(ctx, topo.Network)
	if err != nil || !okNet {
		t.Fatalf("NetworkPresent = (%v, %v), want (true, nil)", okNet, err)
	}
	tpl, err := c.GetTemplate(ctx, topo.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}

	id := scaleset.Identity{
		InstanceID:          "gcp-1",
		Name:                topo.Profiles["gcp-1"].Name,
		ReservationID:       "res-1",
		CreationOperationID: "op-1",
		RunID:               "actions:42",
	}
	cloneRes, err := c.Clone(ctx, scaleset.Action{ID: "op-1"}, scaleset.CloneSpec{
		Target:         id,
		TemplateID:     tpl.ID,
		TemplateName:   tpl.Name,
		TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil {
		t.Fatalf("Clone: %v", err)
	}
	if cloneRes.VM == nil || cloneRes.VM.Status != "stopped" {
		t.Fatalf("Clone VM = %+v, want status=stopped", cloneRes.VM)
	}

	zone, inst, err := c.findVM(ctx, id.Name)
	if err != nil {
		t.Fatalf("findVM after Clone: %v", err)
	}
	if inst.Scheduling == nil || inst.Scheduling.ProvisioningModel != "SPOT" ||
		inst.Scheduling.InstanceTerminationAction != "DELETE" ||
		inst.Scheduling.MaxRunDuration == nil || inst.Scheduling.MaxRunDuration.Seconds != 5400 ||
		inst.Scheduling.AutomaticRestart == nil || *inst.Scheduling.AutomaticRestart ||
		inst.Scheduling.OnHostMaintenance != "TERMINATE" {
		t.Fatalf("unexpected Spot scheduling: %+v", inst.Scheduling)
	}
	if len(inst.Disks) != 1 || !inst.Disks[0].Boot || !inst.Disks[0].AutoDelete {
		t.Fatalf("unexpected boot disk config: %+v", inst.Disks)
	}
	if inst.Labels[labelManagedBy] != labelManagedByVal || inst.Labels[labelReservationID] != "res-1" ||
		inst.Labels[labelRunID] != "actions-42" || inst.Labels["env"] != "ci" {
		t.Fatalf("unexpected GCE labels: %+v", inst.Labels)
	}
	if metadataValue(inst.Metadata, metaRunID) != "actions:42" ||
		!strings.Contains(metadataValue(inst.Metadata, "ssh-keys"), "ra8ci:ssh-ed25519") ||
		metadataValue(inst.Metadata, "startup-script") == "" {
		t.Fatalf("unexpected GCE metadata: %+v", inst.Metadata)
	}
	if len(inst.ServiceAccounts) != 1 || inst.ServiceAccounts[0].Email != "ra8-ci-runner@ra8-ci-burst-example.iam.gserviceaccount.com" {
		t.Fatalf("unexpected ServiceAccounts: %+v", inst.ServiceAccounts)
	}
	_ = zone

	// Idempotent Clone replay returns AlreadySatisfied.
	replayRes, err := c.Clone(ctx, scaleset.Action{ID: "op-1"}, scaleset.CloneSpec{
		Target:         id,
		TemplateID:     tpl.ID,
		TemplateName:   tpl.Name,
		TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil || !replayRes.AlreadySatisfied {
		t.Fatalf("Clone replay = (%+v, %v), want AlreadySatisfied", replayRes, err)
	}

	occupied, err := c.OccupiedInstances(ctx)
	if err != nil || len(occupied) != 1 || occupied[0] != "gcp-1" {
		t.Fatalf("OccupiedInstances = (%v, %v), want [gcp-1]", occupied, err)
	}
	avail, err := c.AvailableSlots(ctx)
	if err != nil || avail != 1 {
		t.Fatalf("AvailableSlots = (%d, %v), want 1", avail, err)
	}

	startRes, err := c.Start(ctx, scaleset.Action{ID: "op-2"}, id)
	if err != nil || startRes.VM == nil || startRes.VM.Status != "running" {
		t.Fatalf("Start = (%+v, %v), want status=running", startRes, err)
	}

	sshTarget, err := c.ResolveGuestSSH(ctx, "gcp-1", topo.Profiles["gcp-1"])
	if err != nil || sshTarget.Host != "34.10.20.30" || sshTarget.Port != 22 || sshTarget.User != "ra8ci" {
		t.Fatalf("ResolveGuestSSH = (%+v, %v)", sshTarget, err)
	}

	idleProof := scaleset.IdleProof{
		InstanceID:    "gcp-1",
		ReservationID: "res-1",
		EvidenceID:    "ev-1",
		ObservedAt:    now,
		Drained:       true,
		NoActiveJob:   true,
	}
	stopRes, err := c.Stop(ctx, scaleset.Action{ID: "op-3"}, id, idleProof)
	if err != nil || stopRes.VM == nil || stopRes.VM.Status != "stopped" {
		t.Fatalf("Stop = (%+v, %v), want status=stopped", stopRes, err)
	}

	destroyProof := scaleset.DestroyProof{
		IdleProof:            idleProof,
		ApprovalID:           "apr-1",
		ExpectedConfigDigest: stopRes.VM.ConfigDigest,
		RunnerDeregistered:   true,
		StateReconciled:      true,
	}
	destroyRes, err := c.Destroy(ctx, scaleset.Action{ID: "op-4"}, id, destroyProof)
	if err != nil || destroyRes.AlreadySatisfied {
		t.Fatalf("Destroy = (%+v, %v)", destroyRes, err)
	}
	if _, err := c.Get(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after Destroy = %v, want ErrNotFound", err)
	}
}

func TestCloneRefusesWhenBillingDisabled(t *testing.T) {
	computeAPI := newFakeComputeAPI()
	billingAPI := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: false}}
	raw := `{
		"project_id": "ra8-ci-burst-example",
		"machine_type": "e2-standard-4",
		"source_image_family": "fam-linux",
		"user_name": "ra8ci",
		"guest_os": "linux",
		"allowed_slots": ["gcp-1"]
	}`
	c, topo, _ := newTestClientAndTopo(t, raw, computeAPI, billingAPI)
	ctx := context.Background()
	tpl, err := c.GetTemplate(ctx, topo.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	id := scaleset.Identity{
		InstanceID:          "gcp-1",
		Name:                topo.Profiles["gcp-1"].Name,
		ReservationID:       "res-1",
		CreationOperationID: "op-1",
	}
	_, err = c.Clone(ctx, scaleset.Action{ID: "op-1"}, scaleset.CloneSpec{
		Target:         id,
		TemplateID:     tpl.ID,
		TemplateName:   tpl.Name,
		TemplateDigest: tpl.ConfigDigest,
	})
	if !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("Clone with billingEnabled=false err = %v, want ErrBudgetExhausted", err)
	}
	if len(computeAPI.instances) != 0 {
		t.Fatalf("expected zero instances created when billing disabled")
	}
}

func TestCloneZoneFailoverAndCooldown(t *testing.T) {
	computeAPI := newFakeComputeAPI()
	computeAPI.insertErr["us-central1-a"] = &googleapi.Error{
		Code:    http.StatusServiceUnavailable,
		Message: "ZONE_RESOURCE_POOL_EXHAUSTED",
	}
	billingAPI := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: true}}
	raw := `{
		"project_id": "ra8-ci-burst-example",
		"zones": ["us-central1-a", "us-central1-b"],
		"machine_type": "c3d-standard-4",
		"source_image": "img-1",
		"user_name": "ra8ci",
		"guest_os": "linux",
		"allowed_slots": ["gcp-1"]
	}`
	c, topo, _ := newTestClientAndTopo(t, raw, computeAPI, billingAPI)
	ctx := context.Background()
	tpl, _ := c.GetTemplate(ctx, topo.TemplateID)
	id := scaleset.Identity{
		InstanceID:          "gcp-1",
		Name:                topo.Profiles["gcp-1"].Name,
		ReservationID:       "res-1",
		CreationOperationID: "op-1",
	}
	res, err := c.Clone(ctx, scaleset.Action{ID: "op-1"}, scaleset.CloneSpec{
		Target:         id,
		TemplateID:     tpl.ID,
		TemplateName:   tpl.Name,
		TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil {
		t.Fatalf("Clone failover failed: %v", err)
	}
	if res.VM == nil {
		t.Fatalf("expected VM in failover result")
	}
	if _, ok := computeAPI.instances["us-central1-b"][id.Name]; !ok {
		t.Fatalf("expected VM created in fallback zone us-central1-b")
	}

	// All zones failing stockout -> ErrQuotaExhausted.
	computeAPI.insertErr["us-central1-b"] = &googleapi.Error{
		Code:    http.StatusForbidden,
		Errors:  []googleapi.ErrorItem{{Reason: "quotaExceeded", Message: "PREEMPTIBLE_CPUS exceeded"}},
		Message: "QUOTA_EXCEEDED",
	}
	c.zoneCooldown = make(map[string]time.Time)
	_ = c.sshKeys.Set("res-2", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey ra8ci@test")
	_, err = c.Clone(ctx, scaleset.Action{ID: "op-2"}, scaleset.CloneSpec{
		Target: scaleset.Identity{
			InstanceID:          "gcp-1",
			Name:                "ra8-gcp-other",
			ReservationID:       "res-2",
			CreationOperationID: "op-2",
		},
		TemplateID:     tpl.ID,
		TemplateName:   tpl.Name,
		TemplateDigest: tpl.ConfigDigest,
	})
	// Note: name doesn't matter since gcp-1 already exists; delete gcp-1 first to test full stockout.
	delete(computeAPI.instances["us-central1-b"], id.Name)
	c.clearVMZone(id.Name)
	_, err = c.Clone(ctx, scaleset.Action{ID: "op-2"}, scaleset.CloneSpec{
		Target: scaleset.Identity{
			InstanceID:          "gcp-1",
			Name:                id.Name,
			ReservationID:       "res-2",
			CreationOperationID: "op-2",
		},
		TemplateID:     tpl.ID,
		TemplateName:   tpl.Name,
		TemplateDigest: tpl.ConfigDigest,
	})
	if !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("all zones stockout err = %v, want ErrQuotaExhausted", err)
	}
}

func TestReconcileAndOrphanReapAndDriver(t *testing.T) {
	computeAPI := newFakeComputeAPI()
	billingAPI := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: true}}
	raw := `{
		"project_id": "ra8-ci-burst-example",
		"zones": ["us-central1-a"],
		"machine_type": "e2-standard-4",
		"source_image": "img-1",
		"user_name": "ra8ci",
		"guest_os": "windows",
		"assign_external_ip": false,
		"allowed_slots": ["gcp-1"]
	}`
	driver := Driver{
		NewServices: func(context.Context, ProviderConfig) (ComputeAPI, BillingAPI, error) {
			return computeAPI, billingAPI, nil
		},
	}
	topo, err := driver.ResolveConfig(json.RawMessage(raw))
	if err != nil {
		t.Fatalf("ResolveConfig: %v", err)
	}
	ctx := context.Background()
	rt, closeFn, err := driver.Gather(ctx, labsupply.GatherInput{}, topo)
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	defer closeFn()
	if !rt.DirectProvision || !rt.InstanceAllowed("gcp-1") || rt.InstanceAllowed("gcp-9") {
		t.Fatalf("unexpected Gather runtime flags")
	}
	ctrl, err := driver.NewController(ctx, rt, topo)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	client := ctrl.(*Client)
	now := time.Date(2026, 12, 12, 14, 0, 0, 0, time.UTC)
	client.now = func() time.Time { return now }

	if err := rt.SetReservationSSHPublicKey("res-win", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey ra8ci@test"); err != nil {
		t.Fatalf("SetReservationSSHPublicKey: %v", err)
	}
	tpl, _ := ctrl.GetTemplate(ctx, topo.TemplateID)
	id := scaleset.Identity{
		InstanceID:          "gcp-1",
		Name:                topo.Profiles["gcp-1"].Name,
		ReservationID:       "res-win",
		CreationOperationID: "op-w1",
	}
	if _, err := ctrl.Clone(ctx, scaleset.Action{ID: "op-w1"}, scaleset.CloneSpec{
		Target:         id,
		TemplateID:     tpl.ID,
		TemplateName:   tpl.Name,
		TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatalf("Windows Clone: %v", err)
	}
	// Reconcile start transitions stopped -> running.
	recStart, err := ctrl.Reconcile(ctx, "op-w2", id, "start", "")
	if err != nil || recStart.VM == nil || recStart.VM.Status != "running" {
		t.Fatalf("Reconcile(start) = (%+v, %v)", recStart, err)
	}
	sshTarget, err := rt.PrepareGuestSSH(ctx, "gcp-1", topo.Profiles["gcp-1"])
	if err != nil || sshTarget.Host != "10.128.0.10" {
		t.Fatalf("PrepareGuestSSH private IP = (%+v, %v), want 10.128.0.10", sshTarget, err)
	}
	// Reconcile stop with empty providerTaskID stops idempotently.
	recStop, err := ctrl.Reconcile(ctx, "op-w3", id, "stop", "")
	if err != nil || recStop.VM == nil || recStop.VM.Status != "stopped" {
		t.Fatalf("Reconcile(stop) = (%+v, %v)", recStop, err)
	}
	// Add an orphaned old instance and unattached disk and a fresh instance.
	oldTime := now.Add(-2 * time.Hour).Format(time.RFC3339)
	freshTime := now.Add(-10 * time.Minute).Format(time.RFC3339)
	computeAPI.instances["us-central1-a"][id.Name].Metadata.Items[7].Value = ptr(oldTime)
	computeAPI.instances["us-central1-a"]["ra8-gcp-orphan"] = &compute.Instance{
		Name:   "ra8-gcp-orphan",
		Labels: map[string]string{labelManagedBy: labelManagedByVal},
		Metadata: &compute.Metadata{Items: []*compute.MetadataItems{
			{Key: metaCreatedAt, Value: ptr(oldTime)},
		}},
	}
	computeAPI.instances["us-central1-a"]["ra8-gcp-fresh"] = &compute.Instance{
		Name:   "ra8-gcp-fresh",
		Labels: map[string]string{labelManagedBy: labelManagedByVal},
		Metadata: &compute.Metadata{Items: []*compute.MetadataItems{
			{Key: metaCreatedAt, Value: ptr(freshTime)},
		}},
	}
	computeAPI.disks["us-central1-a"]["ra8-gcp-orphan-disk"] = &compute.Disk{
		Name:              "ra8-gcp-orphan-disk",
		Labels:            map[string]string{labelManagedBy: labelManagedByVal},
		CreationTimestamp: oldTime,
	}
	reap, err := client.ReapOrphans(ctx, 90*time.Minute)
	if err != nil {
		t.Fatalf("ReapOrphans: %v", err)
	}
	if reap.InstancesDeleted != 2 || reap.DisksDeleted != 1 {
		t.Fatalf("ReapOrphans = %+v, want 2 instances and 1 disk deleted", reap)
	}
	if _, ok := computeAPI.instances["us-central1-a"]["ra8-gcp-fresh"]; !ok {
		t.Fatalf("expected fresh instance to survive ReapOrphans")
	}
	recDestroy, err := ctrl.Reconcile(ctx, "op-w4", id, "destroy", "")
	if err != nil || !recDestroy.AlreadySatisfied {
		t.Fatalf("Reconcile(destroy) = (%+v, %v)", recDestroy, err)
	}
}

func TestBuildResourceLabelsAndMetadataLinuxAlwaysEnsuresSSHHostKeys(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	profile := labsupply.RunnerProfile{UserName: "ra8ci", RunnerName: "runner-gcp-fw-1"}
	id := scaleset.Identity{
		Name:                "ra8-gcp-fw-1",
		InstanceID:          "gcp-fw-1",
		ReservationID:       "res-1",
		CreationOperationID: "op-1",
		RunID:               "run-1",
	}

	cDefault := &Client{cfg: ProviderConfig{GuestOS: "linux", MachineType: "e2-standard-4", SourceImageFamily: "ra8ci-linux-ubuntu2404"}}
	_, metaDefault := cDefault.buildResourceLabelsAndMetadata(id, profile, "us-central1-a", "ssh-ed25519 AAAA", now)
	defaultScript := metadataValue(metaDefault, "startup-script")
	if !strings.Contains(defaultScript, "ssh-keygen -A") || !strings.Contains(defaultScript, "sshd -t") {
		t.Fatalf("expected Linux startup-script to validate sshd -t and run ssh-keygen -A, got %q", defaultScript)
	}

	cCustom := &Client{cfg: ProviderConfig{
		GuestOS:           "linux",
		MachineType:       "e2-standard-4",
		SourceImageFamily: "ra8ci-linux-ubuntu2404",
		StartupScript:     "#!/usr/bin/env bash\necho custom-hook\n",
	}}
	_, metaCustom := cCustom.buildResourceLabelsAndMetadata(id, profile, "us-central1-a", "ssh-ed25519 AAAA", now)
	customScript := metadataValue(metaCustom, "startup-script")
	if !strings.Contains(customScript, "ssh-keygen -A") || !strings.Contains(customScript, "echo custom-hook") {
		t.Fatalf("expected combined Linux startup-script with ssh-keygen -A and custom hook, got %q", customScript)
	}
}
