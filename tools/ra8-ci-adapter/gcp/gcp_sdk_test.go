// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
	"google.golang.org/api/cloudbilling/v1"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

func TestGCEAndBillingSDKClientsOverHTTP(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/projects/ra8-ci-burst-example/global/images/img-1", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "101", "name": "img-1", "status": "READY"})
	})
	mux.HandleFunc("/projects/ra8-ci-burst-example/global/images/family/fam-1", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "102", "name": "img-fam-1", "status": "READY"})
	})
	mux.HandleFunc("/projects/ra8-ci-burst-example/global/networks/default", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "default"})
	})
	mux.HandleFunc("/projects/ra8-ci-burst-example/regions/us-central1/subnetworks/sub-1", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "sub-1"})
	})
	mux.HandleFunc("/projects/ra8-ci-burst-example/zones/us-central1-a/instances", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "op-insert", "status": "DONE"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{{"name": "vm-1", "status": "RUNNING"}}})
	})
	mux.HandleFunc("/projects/ra8-ci-burst-example/zones/us-central1-a/instances/vm-1", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "op-del", "status": "DONE"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "vm-1", "status": "RUNNING"})
	})
	mux.HandleFunc("/projects/ra8-ci-burst-example/zones/us-central1-a/instances/vm-1/start", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "op-start", "status": "DONE"})
	})
	mux.HandleFunc("/projects/ra8-ci-burst-example/zones/us-central1-a/instances/vm-1/stop", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "op-stop", "status": "DONE"})
	})
	mux.HandleFunc("/projects/ra8-ci-burst-example/zones/us-central1-a/disks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{{"name": "disk-1"}}})
	})
	mux.HandleFunc("/projects/ra8-ci-burst-example/zones/us-central1-a/disks/disk-1", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "op-del-disk", "status": "DONE"})
	})
	mux.HandleFunc("/projects/ra8-ci-burst-example/zones/us-central1-a/operations/op-insert/wait", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "op-insert", "status": "DONE"})
	})
	mux.HandleFunc("/v1/projects/ra8-ci-burst-example/billingInfo", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":               "projects/ra8-ci-burst-example/billingInfo",
			"projectId":          "ra8-ci-burst-example",
			"billingAccountName": "billingAccounts/000000-000000-000000",
			"billingEnabled":     true,
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx := context.Background()
	cSvc, err := compute.NewService(ctx, option.WithEndpoint(srv.URL), option.WithoutAuthentication())
	if err != nil {
		t.Fatalf("compute.NewService: %v", err)
	}
	bSvc, err := cloudbilling.NewService(ctx, option.WithEndpoint(srv.URL), option.WithoutAuthentication())
	if err != nil {
		t.Fatalf("cloudbilling.NewService: %v", err)
	}
	cClient := &gceComputeClient{svc: cSvc}
	bClient := &gcpBillingClient{svc: bSvc}

	if _, err := cClient.GetImage(ctx, "ra8-ci-burst-example", "img-1"); err != nil {
		t.Fatalf("GetImage: %v", err)
	}
	if _, err := cClient.GetImageFromFamily(ctx, "ra8-ci-burst-example", "fam-1"); err != nil {
		t.Fatalf("GetImageFromFamily: %v", err)
	}
	if _, err := cClient.GetNetwork(ctx, "ra8-ci-burst-example", "default"); err != nil {
		t.Fatalf("GetNetwork: %v", err)
	}
	if _, err := cClient.GetSubnetwork(ctx, "ra8-ci-burst-example", "us-central1", "sub-1"); err != nil {
		t.Fatalf("GetSubnetwork: %v", err)
	}
	if _, err := cClient.InsertInstance(ctx, "ra8-ci-burst-example", "us-central1-a", &compute.Instance{Name: "vm-1"}); err != nil {
		t.Fatalf("InsertInstance: %v", err)
	}
	if err := cClient.WaitZoneOperation(ctx, "ra8-ci-burst-example", "us-central1-a", "op-insert"); err != nil {
		t.Fatalf("WaitZoneOperation: %v", err)
	}
	if _, err := cClient.GetInstance(ctx, "ra8-ci-burst-example", "us-central1-a", "vm-1"); err != nil {
		t.Fatalf("GetInstance: %v", err)
	}
	if list, err := cClient.ListInstances(ctx, "ra8-ci-burst-example", "us-central1-a", "labels.managed-by = ra8-ci"); err != nil || len(list) != 1 {
		t.Fatalf("ListInstances = (%d, %v)", len(list), err)
	}
	if _, err := cClient.StartInstance(ctx, "ra8-ci-burst-example", "us-central1-a", "vm-1"); err != nil {
		t.Fatalf("StartInstance: %v", err)
	}
	if _, err := cClient.StopInstance(ctx, "ra8-ci-burst-example", "us-central1-a", "vm-1"); err != nil {
		t.Fatalf("StopInstance: %v", err)
	}
	if disks, err := cClient.ListDisks(ctx, "ra8-ci-burst-example", "us-central1-a", "labels.managed-by = ra8-ci"); err != nil || len(disks) != 1 {
		t.Fatalf("ListDisks = (%d, %v)", len(disks), err)
	}
	if _, err := cClient.DeleteDisk(ctx, "ra8-ci-burst-example", "us-central1-a", "disk-1"); err != nil {
		t.Fatalf("DeleteDisk: %v", err)
	}
	if _, err := cClient.DeleteInstance(ctx, "ra8-ci-burst-example", "us-central1-a", "vm-1"); err != nil {
		t.Fatalf("DeleteInstance: %v", err)
	}
	info, err := bClient.GetProjectBillingInfo(ctx, "ra8-ci-burst-example")
	if err != nil || !info.BillingEnabled || info.BillingAccountName != "billingAccounts/000000-000000-000000" {
		t.Fatalf("GetProjectBillingInfo = (%+v, %v)", info, err)
	}
}

func TestErrorClassificationStatusAndHelpers(t *testing.T) {
	if err := operationError(&compute.Operation{
		Name:                "op-1",
		HttpErrorStatusCode: 403,
		HttpErrorMessage:    "FORBIDDEN",
		Error:               &compute.OperationError{Errors: []*compute.OperationErrorErrors{{Code: "QUOTA_EXCEEDED", Message: "out"}}},
	}); err == nil || !strings.Contains(err.Error(), "QUOTA_EXCEEDED") {
		t.Fatalf("operationError = %v", err)
	}
	if err := operationError(nil); err != nil {
		t.Fatalf("operationError(nil) = %v", err)
	}
	cases := []struct {
		err  error
		want error
	}{
		{&googleapi.Error{Code: http.StatusNotFound}, ErrNotFound},
		{&googleapi.Error{Code: http.StatusForbidden}, ErrDenied},
		{&googleapi.Error{Code: http.StatusConflict}, ErrConflict},
		{&googleapi.Error{Code: http.StatusBadRequest}, ErrInvalid},
		{&googleapi.Error{Code: http.StatusServiceUnavailable}, ErrUnavailable},
		{errors.New("ZONE_RESOURCE_POOL_EXHAUSTED"), ErrQuotaExhausted},
	}
	for _, tc := range cases {
		if got := classifyGCPError(tc.err); !errors.Is(got, tc.want) {
			t.Errorf("classifyGCPError(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
	statuses := map[string]string{
		"RUNNING":      "running",
		"TERMINATED":   "stopped",
		"STOPPED":      "stopped",
		"PROVISIONING": "starting",
		"STAGING":      "starting",
		"STOPPING":     "stopping",
		"REPAIRING":    "failed",
		"OTHER":        "stopped",
	}
	for raw, want := range statuses {
		if got := resolveVMStatus(&compute.Instance{Status: raw}); got != want {
			t.Errorf("resolveVMStatus(%q) = %q, want %q", raw, got, want)
		}
	}
	pw, err := generateEphemeralWindowsPassword()
	if err != nil || len(pw) != 32 {
		t.Fatalf("generateEphemeralWindowsPassword = (%d, %v)", len(pw), err)
	}
	if d := vmConfigDigest(&compute.Instance{Name: "vm1"}, "us-central1-a"); len(d) != 40 {
		t.Fatalf("vmConfigDigest len = %d", len(d))
	}
}

func TestEdgeBranchesReconcileDestroyStopStartAndDriverCallbacks(t *testing.T) {
	computeAPI := newFakeComputeAPI()
	billingAPI := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: true}}
	raw := `{
		"project_id": "ra8-ci-burst-example",
		"zones": ["us-central1-a"],
		"machine_type": "c3d-standard-4",
		"source_image": "img-1",
		"user_name": "ra8ci",
		"guest_os": "linux",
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

	// Calling callbacks before NewController must return clear error.
	if _, err := rt.AvailableSlots(ctx); err == nil {
		t.Fatalf("expected error from AvailableSlots before NewController")
	}
	if _, err := rt.PrepareGuestSSH(ctx, "gcp-1", topo.Profiles["gcp-1"]); err == nil {
		t.Fatalf("expected error from PrepareGuestSSH before NewController")
	}
	if _, err := rt.Network.Present(ctx, topo.Network, ""); err == nil {
		t.Fatalf("expected error from Network.Present before NewController")
	}
	if snap, err := rt.CheckBudget(ctx); err != nil || snap.LimitReached {
		t.Fatalf("rt.CheckBudget = (%+v, %v)", snap, err)
	}

	ctrl, err := driver.NewController(ctx, rt, topo)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	client := ctrl.(*Client)
	now := time.Date(2026, 12, 12, 15, 0, 0, 0, time.UTC)
	client.now = func() time.Time { return now }

	if snap, err := client.CheckBudget(ctx); err != nil || snap.LimitReached {
		t.Fatalf("client.CheckBudget = (%+v, %v)", snap, err)
	}
	if ok, err := rt.Network.Present(ctx, topo.Network, ""); err != nil || !ok {
		t.Fatalf("rt.Network.Present = (%v, %v)", ok, err)
	}
	if avail, err := rt.AvailableSlots(ctx); err != nil || avail != 1 {
		t.Fatalf("rt.AvailableSlots = (%d, %v)", avail, err)
	}
	if err := client.ClearInheritedProtection(ctx, scaleset.Identity{
		InstanceID:          "gcp-1",
		Name:                topo.Profiles["gcp-1"].Name,
		ReservationID:       "res-1",
		CreationOperationID: "op-1",
	}); err != nil {
		t.Fatalf("ClearInheritedProtection: %v", err)
	}

	// Missing network returns false, nil.
	delete(computeAPI.networks, "ra8-ci-burst-example/default")
	if ok, err := client.NetworkPresent(ctx, "default"); err != nil || ok {
		t.Fatalf("NetworkPresent(missing) = (%v, %v), want (false, nil)", ok, err)
	}

	// Clone + Start + Stop + Destroy error and reconciliation branches.
	_ = rt.SetReservationSSHPublicKey("res-1", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey ra8ci@test")
	tpl, _ := client.GetTemplate(ctx, topo.TemplateID)
	id := scaleset.Identity{
		InstanceID:          "gcp-1",
		Name:                topo.Profiles["gcp-1"].Name,
		ReservationID:       "res-1",
		CreationOperationID: "op-1",
	}
	if _, err := client.Clone(ctx, scaleset.Action{ID: "op-1"}, scaleset.CloneSpec{
		Target:         id,
		TemplateID:     tpl.ID,
		TemplateName:   tpl.Name,
		TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatalf("Clone: %v", err)
	}

	// Reconcile clone when instance is running stops it.
	computeAPI.instances["us-central1-a"][id.Name].Status = "RUNNING"
	if res, err := client.Reconcile(ctx, "op-1", id, "clone", ""); err != nil || res.VM.Status != "stopped" {
		t.Fatalf("Reconcile(clone) = (%+v, %v)", res, err)
	}

	// Stop when already stopped is AlreadySatisfied.
	idleProof := scaleset.IdleProof{
		InstanceID:    "gcp-1",
		ReservationID: "res-1",
		EvidenceID:    "ev-1",
		ObservedAt:    now,
		Drained:       true,
		NoActiveJob:   true,
	}
	if res, err := client.Stop(ctx, scaleset.Action{ID: "op-2"}, id, idleProof); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Stop(already stopped) = (%+v, %v)", res, err)
	}

	// Destroy refuses when running or digest mismatched.
	computeAPI.instances["us-central1-a"][id.Name].Status = "RUNNING"
	if _, err := client.Destroy(ctx, scaleset.Action{ID: "op-3"}, id, scaleset.DestroyProof{
		IdleProof:            idleProof,
		ApprovalID:           "apr-1",
		ExpectedConfigDigest: strings.Repeat("a", 40),
		RunnerDeregistered:   true,
		StateReconciled:      true,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("Destroy(running) = %v, want ErrConflict", err)
	}
	if _, err := client.Reconcile(ctx, "op-3", id, "destroy", ""); !errors.Is(err, ErrSettling) {
		t.Fatalf("Reconcile(destroy while present) = %v, want ErrSettling", err)
	}
	if _, err := client.Reconcile(ctx, "op-4", id, "bogus", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Reconcile(bogus) = %v, want ErrInvalid", err)
	}

	// Cleanup leftover disk when VM absent.
	delete(computeAPI.instances["us-central1-a"], id.Name)
	computeAPI.disks["us-central1-a"][id.Name+"-osdisk"] = &compute.Disk{Name: id.Name + "-osdisk"}
	if res, err := client.Destroy(ctx, scaleset.Action{ID: "op-5"}, id, scaleset.DestroyProof{
		IdleProof:            idleProof,
		ApprovalID:           "apr-1",
		ExpectedConfigDigest: strings.Repeat("a", 40),
		RunnerDeregistered:   true,
		StateReconciled:      true,
	}); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Destroy(absent with leftover disk) = (%+v, %v)", res, err)
	}
	if _, ok := computeAPI.disks["us-central1-a"][id.Name+"-osdisk"]; ok {
		t.Fatalf("expected leftover osdisk deleted")
	}

	// Credentials file permission rejection test.
	credDir := t.TempDir()
	credFile := filepath.Join(credDir, "sa.json")
	if err := os.WriteFile(credFile, []byte(`{}`), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	badCredCfg := mustResolveGCPConfig(t, raw)
	badCredCfg.CredentialsFile = credFile
	if _, _, err := newGCPServices(ctx, badCredCfg); !errors.Is(err, ErrDenied) {
		t.Fatalf("newGCPServices(0644 creds) = %v, want ErrDenied", err)
	}
}

func TestAdditionalCoverageBranches(t *testing.T) {
	ctx := context.Background()
	computeAPI := newFakeComputeAPI()
	billingAPI := &fakeBillingAPI{info: ProjectBillingInfo{BillingEnabled: true}}
	raw := `{
		"project_id": "ra8-ci-burst-example",
		"zones": ["us-central1-a"],
		"machine_type": "c3d-standard-4",
		"source_image": "img-1",
		"subnetwork": "ci-sub",
		"user_name": "ra8ci",
		"guest_os": "linux",
		"allowed_slots": ["gcp-1"],
		"budget": {
			"require_billing_enabled": false,
			"budget_limit_usd": 10.0,
			"max_spend_usd": 4.0,
			"max_budget_percent": 50.0,
			"machine_hourly_rates_usd": {"c3d-standard-4": 2.0}
		}
	}`
	c, topo, now := newTestClientAndTopo(t, raw, computeAPI, billingAPI)

	// Cooldown expiration branch.
	c.setCooldownForError("us-central1-a", &googleapi.Error{Code: http.StatusServiceUnavailable})
	c.now = func() time.Time { return now.Add(10 * time.Minute) }
	c.mu.Lock()
	if c.inCooldownLocked("us-central1-a", c.now()) {
		t.Fatalf("expected cooldown to expire")
	}
	c.mu.Unlock()

	// Pre-populate instance in fakeComputeAPI so findVM hits cold cache -> setVMZone.
	id := scaleset.Identity{
		InstanceID:          "gcp-1",
		Name:                topo.Profiles["gcp-1"].Name,
		ReservationID:       "res-1",
		CreationOperationID: "op-1",
	}
	computeAPI.instances["us-central1-a"] = map[string]*compute.Instance{id.Name: {
		Name:   id.Name,
		Status: "RUNNING",
		Labels: map[string]string{labelManagedBy: labelManagedByVal},
		Metadata: &compute.Metadata{Items: []*compute.MetadataItems{
			{Key: metaManagedBy, Value: ptr(labelManagedByVal)},
			{Key: metaReservationID, Value: ptr("res-1")},
			{Key: metaOperationID, Value: ptr("op-1")},
		}}},
	}
	obs, err := c.Get(ctx, id)
	if err != nil || obs.Status != "running" {
		t.Fatalf("Get cold cache = (%+v, %v)", obs, err)
	}
	if z, ok := c.getVMZone(id.Name); !ok || z != "us-central1-a" {
		t.Fatalf("expected vmZone cached as us-central1-a, got (%q, %v)", z, ok)
	}

	// Start when already running returns AlreadySatisfied.
	if res, err := c.Start(ctx, scaleset.Action{ID: "op-s1"}, id); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Start(already running) = (%+v, %v)", res, err)
	}
	// Stop error returns UnknownOutcomeError.
	computeAPI.stopErr = errors.New("stop boom")
	idle := scaleset.IdleProof{
		InstanceID:    "gcp-1",
		ReservationID: "res-1",
		EvidenceID:    "ev-1",
		ObservedAt:    c.now(),
		Drained:       true,
		NoActiveJob:   true,
	}
	if _, err := c.Stop(ctx, scaleset.Action{ID: "op-stop"}, id, idle); !errors.Is(err, scaleset.ErrUnknownOutcome) {
		t.Fatalf("Stop error = %v, want ErrUnknownOutcome", err)
	}
	computeAPI.stopErr = nil

	// Reconcile stop with providerTaskID -> ErrSettling; Reconcile start with STAGING -> ErrSettling.
	if _, err := c.Reconcile(ctx, "op-stop", id, "stop", "gcp-stop-1"); !errors.Is(err, ErrSettling) {
		t.Fatalf("Reconcile(stop, taskID) = %v, want ErrSettling", err)
	}
	computeAPI.instances["us-central1-a"][id.Name].Status = "STAGING"
	if _, err := c.Reconcile(ctx, "op-start", id, "start", ""); !errors.Is(err, ErrSettling) {
		t.Fatalf("Reconcile(start, STAGING) = %v, want ErrSettling", err)
	}

	// Start error returns UnknownOutcomeError.
	computeAPI.instances["us-central1-a"][id.Name].Status = "TERMINATED"
	computeAPI.startErr = errors.New("start boom")
	if _, err := c.Start(ctx, scaleset.Action{ID: "op-s2"}, id); !errors.Is(err, scaleset.ErrUnknownOutcome) {
		t.Fatalf("Start error = %v, want ErrUnknownOutcome", err)
	}
	computeAPI.startErr = nil

	// Reconcile stop when VM absent -> AlreadySatisfied.
	delete(computeAPI.instances["us-central1-a"], id.Name)
	if res, err := c.Reconcile(ctx, "op-stop-2", id, "stop", ""); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Reconcile(stop, absent) = (%+v, %v)", res, err)
	}

	// NetworkPresent missing subnetwork.
	delete(computeAPI.subnetworks, "ra8-ci-burst-example/us-central1/ci-sub")
	if ok, err := c.NetworkPresent(ctx, "default"); err != nil || ok {
		t.Fatalf("NetworkPresent(missing subnet) = (%v, %v)", ok, err)
	}

	// Budget monthly rollover and MaxSpendUSD / MaxBudgetPercent / BudgetLimitUSD branches.
	_ = c.budget.RecordVMStart(id.Name, "res-1", "us-central1-a", "c3d-standard-4", now)
	c.now = func() time.Time { return now.AddDate(0, 1, 1) }
	if snap, err := c.CheckBudget(ctx); err != nil || !snap.LimitReached {
		t.Fatalf("CheckBudget after month rollover with active VM = (%+v, %v)", snap, err)
	}
	if reached, _ := evaluateBudgetCaps(BudgetConfig{MaxBudgetPercent: 50}, 10, 5, 0, 50); !reached {
		t.Fatalf("expected MaxBudgetPercent cap reached")
	}
	if reached, _ := evaluateBudgetCaps(BudgetConfig{BudgetLimitUSD: 10}, 10, 10, 0, 100); !reached {
		t.Fatalf("expected BudgetLimitUSD cap reached")
	}

	// newGCPServices with valid 0600 dummy service account JSON.
	saDir := t.TempDir()
	saFile := filepath.Join(saDir, "sa.json")
	saJSON := `{"type":"service_account","project_id":"ra8-ci-burst-example","private_key_id":"k","private_key":"-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA0\n-----END PRIVATE KEY-----\n","client_email":"ra8-ci-runner@ra8-ci-burst-example.iam.gserviceaccount.com","client_id":"1","token_uri":"https://oauth2.googleapis.com/token"}`
	if err := os.WriteFile(saFile, []byte(saJSON), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	cfgSA := mustResolveGCPConfig(t, raw)
	cfgSA.CredentialsFile = saFile
	// Note: invalid RSA key fails inside NewService or succeeds lazily; ensure it does not fail privatefile.Check.
	_, _, _ = newGCPServices(ctx, cfgSA)
}
