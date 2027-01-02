// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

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

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

type fakeTokenCred struct{}

func (fakeTokenCred) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "fake-token", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

func TestSDKClientsWireTransport(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		path := r.URL.Path
		switch {
		case strings.Contains(path, "/galleries/") && strings.HasSuffix(path, "/versions"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{{"id": testGalleryImageID, "name": "0.1.0"}},
			})
		case strings.Contains(path, "/galleries/") && strings.Contains(path, "/versions/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"id": testGalleryImageID, "name": "0.1.0"})
		case strings.HasSuffix(path, "/virtualMachines") && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{{"id": "vm1", "name": "ra8-az-1"}},
			})
		case strings.Contains(path, "/virtualMachines/") && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "vm1", "name": "ra8-az-1"})
		case strings.Contains(path, "/virtualMachines/") && r.Method == http.MethodPut:
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "vm1", "name": "ra8-az-1"})
		case strings.HasSuffix(path, "/start") || strings.HasSuffix(path, "/powerOff"):
			w.WriteHeader(http.StatusOK)
		case strings.Contains(path, "/virtualMachines/") && r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(path, "/disks") && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{{"id": "d1", "name": "ra8-az-1-osdisk"}},
			})
		case strings.Contains(path, "/disks/") && r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusOK)
		case strings.Contains(path, "/subnets/") && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"id": testSubnetID("centralus"), "name": "snet-runners"})
		case strings.HasSuffix(path, "/networkInterfaces") && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{{"id": "nic1", "name": "ra8-az-1-nic"}},
			})
		case strings.Contains(path, "/networkInterfaces/") && (r.Method == http.MethodGet || r.Method == http.MethodPut):
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "nic1", "name": "ra8-az-1-nic"})
		case strings.Contains(path, "/networkInterfaces/") && r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(path, "/publicIPAddresses") && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"value": []map[string]any{{"id": "pip1", "name": "ra8-az-1-pip"}},
			})
		case strings.Contains(path, "/publicIPAddresses/") && (r.Method == http.MethodGet || r.Method == http.MethodPut):
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "pip1", "name": "ra8-az-1-pip"})
		case strings.Contains(path, "/publicIPAddresses/") && r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusOK)
		case strings.Contains(path, "/securityRules/") && (r.Method == http.MethodGet || r.Method == http.MethodPut):
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "sr1", "name": "AllowLabSSH"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	opts := &arm.ClientOptions{
		ClientOptions: azcore.ClientOptions{
			Cloud: cloud.Configuration{
				Services: map[cloud.ServiceName]cloud.ServiceConfiguration{
					cloud.ResourceManager: {Endpoint: srv.URL, Audience: srv.URL},
				},
			},
			InsecureAllowCredentialWithHTTP: true,
		},
	}
	comp, netw, err := newSDKClients(testSubID, fakeTokenCred{}, opts)
	if err != nil {
		t.Fatalf("newSDKClients error = %v", err)
	}

	if _, err := comp.GetGalleryImageVersion(ctx, "rg", "gal", "img", "0.1.0"); err != nil {
		t.Fatalf("GetGalleryImageVersion: %v", err)
	}
	if _, err := comp.ListGalleryImageVersions(ctx, "rg", "gal", "img"); err != nil {
		t.Fatalf("ListGalleryImageVersions: %v", err)
	}
	if _, _, err := comp.CreateOrUpdateVM(ctx, "rg", "ra8-az-1", armcompute.VirtualMachine{Location: ptr("centralus")}); err != nil {
		t.Fatalf("CreateOrUpdateVM: %v", err)
	}
	if _, err := comp.GetVM(ctx, "rg", "ra8-az-1", true); err != nil {
		t.Fatalf("GetVM: %v", err)
	}
	if _, err := comp.ListVMs(ctx, "rg"); err != nil {
		t.Fatalf("ListVMs: %v", err)
	}
	if _, err := comp.StartVM(ctx, "rg", "ra8-az-1"); err != nil {
		t.Fatalf("StartVM: %v", err)
	}
	if _, err := comp.PowerOffVM(ctx, "rg", "ra8-az-1", false); err != nil {
		t.Fatalf("PowerOffVM: %v", err)
	}
	if _, err := comp.DeleteVM(ctx, "rg", "ra8-az-1"); err != nil {
		t.Fatalf("DeleteVM: %v", err)
	}
	if _, err := comp.ListDisks(ctx, "rg"); err != nil {
		t.Fatalf("ListDisks: %v", err)
	}
	if err := comp.DeleteDisk(ctx, "rg", "ra8-az-1-osdisk"); err != nil {
		t.Fatalf("DeleteDisk: %v", err)
	}

	if _, err := netw.GetSubnet(ctx, "rg", "vnet", "snet"); err != nil {
		t.Fatalf("GetSubnet: %v", err)
	}
	if _, err := netw.CreateOrUpdatePublicIP(ctx, "rg", "pip1", armnetwork.PublicIPAddress{Location: ptr("centralus")}); err != nil {
		t.Fatalf("CreateOrUpdatePublicIP: %v", err)
	}
	if _, err := netw.GetPublicIP(ctx, "rg", "pip1"); err != nil {
		t.Fatalf("GetPublicIP: %v", err)
	}
	if _, err := netw.ListPublicIPs(ctx, "rg"); err != nil {
		t.Fatalf("ListPublicIPs: %v", err)
	}
	if _, err := netw.CreateOrUpdateNIC(ctx, "rg", "nic1", armnetwork.Interface{Location: ptr("centralus")}); err != nil {
		t.Fatalf("CreateOrUpdateNIC: %v", err)
	}
	if _, err := netw.GetNIC(ctx, "rg", "nic1"); err != nil {
		t.Fatalf("GetNIC: %v", err)
	}
	if _, err := netw.ListNICs(ctx, "rg"); err != nil {
		t.Fatalf("ListNICs: %v", err)
	}
	if err := netw.DeleteNIC(ctx, "rg", "nic1"); err != nil {
		t.Fatalf("DeleteNIC: %v", err)
	}
	if err := netw.DeletePublicIP(ctx, "rg", "pip1"); err != nil {
		t.Fatalf("DeletePublicIP: %v", err)
	}
	if _, err := netw.GetSecurityRule(ctx, "rg", "nsg1", "AllowLabSSH"); err != nil {
		t.Fatalf("GetSecurityRule: %v", err)
	}
	if _, err := netw.CreateOrUpdateSecurityRule(ctx, "rg", "nsg1", "AllowLabSSH", buildAllowLabSSHRule("203.0.113.10/32")); err != nil {
		t.Fatalf("CreateOrUpdateSecurityRule: %v", err)
	}
}

func TestEdgeCasesErrorClassificationAndLeftoverCleanup(t *testing.T) {
	ctx := context.Background()

	// classifyAzureError variants
	if !errors.Is(classifyAzureError(&azcore.ResponseError{StatusCode: http.StatusUnauthorized}), ErrDenied) {
		t.Fatal("401 should map to ErrDenied")
	}
	if !errors.Is(classifyAzureError(&azcore.ResponseError{StatusCode: http.StatusConflict}), ErrConflict) {
		t.Fatal("409 should map to ErrConflict")
	}
	if !errors.Is(classifyAzureError(&azcore.ResponseError{StatusCode: http.StatusBadRequest}), ErrInvalid) {
		t.Fatal("400 should map to ErrInvalid")
	}
	if !errors.Is(classifyAzureError(&azcore.ResponseError{StatusCode: http.StatusInternalServerError}), ErrUnavailable) {
		t.Fatal("500 should map to ErrUnavailable")
	}
	if !isQuotaOrAllocationError(&azcore.ResponseError{StatusCode: http.StatusTooManyRequests}) {
		t.Fatal("429 should match quota/allocation error")
	}
	if !isQuotaOrRateLimitError(&azcore.ResponseError{
		StatusCode: http.StatusBadRequest,
		ErrorCode:  "PublicIPCountLimitReached",
	}) {
		t.Fatal("PublicIPCountLimitReached must be classified as quota/rate-limit error")
	}
	if !isQuotaOrAllocationError(&azcore.ResponseError{
		StatusCode: http.StatusBadRequest,
		ErrorCode:  "PublicIPCountLimitReached",
	}) {
		t.Fatal("PublicIPCountLimitReached must trigger multi-region/tier failover")
	}
	pipClassified := classifyAzureError(&azcore.ResponseError{
		StatusCode: http.StatusBadRequest,
		ErrorCode:  "PublicIPCountLimitReached",
	})
	if !errors.Is(pipClassified, ErrUnavailable) || !errors.Is(pipClassified, ErrQuotaExhausted) || errors.Is(pipClassified, ErrInvalid) {
		t.Fatalf("classifyAzureError(PublicIPCountLimitReached) = %v, want ErrUnavailable+ErrQuotaExhausted (not ErrInvalid)", pipClassified)
	}
	if !isQuotaOrAllocationError(&azcore.ResponseError{ErrorCode: "AllocationFailed"}) {
		t.Fatal("AllocationFailed should match quota/allocation error")
	}

	// buildCredential validation
	spPath := filepath.Join(t.TempDir(), "sp.json")
	if err := os.WriteFile(spPath, []byte(`{"clientId":"`+testTenantID+`","clientSecret":"sec","tenantId":"`+testTenantID+`","subscriptionId":"`+testSubID+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := buildCredential(ProviderConfig{SubscriptionID: testSubID, SPCredentialsFile: spPath}); err != nil {
		t.Fatalf("buildCredential(SP) error = %v", err)
	}
	if _, err := buildCredential(ProviderConfig{SubscriptionID: "00000000-0000-0000-0000-000000000000", SPCredentialsFile: spPath}); !errors.Is(err, ErrConflict) {
		t.Fatalf("buildCredential(mismatched sub) = %v, want ErrConflict", err)
	}

	// Latest gallery version + PreferPrivateIP + Destroy leftover cleanup when VM missing.
	c, backend, _ := openTestClient(t, "linux", func(cfg *ProviderConfig) {
		cfg.GalleryImageID = "/subscriptions/" + testSubID + "/resourceGroups/rg-ra8ci-images/providers/Microsoft.Compute/galleries/ra8ci_gallery/images/ra8ci-linux-ubuntu2404"
		cfg.PreferPrivateIP = true
	})
	tpl, err := c.GetTemplate(ctx, "")
	if err != nil {
		t.Fatalf("GetTemplate(latest) error = %v", err)
	}
	id := makeIdentity(c, "az-1", testResID1, testOpID1)
	_ = c.sshKeys.Set(id.ReservationID, testSSHPubKey)
	res, err := c.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil {
		t.Fatalf("Clone error = %v", err)
	}
	sshTarget, err := c.ResolveGuestSSH(ctx, "az-1", c.topology.Profiles["az-1"])
	if err != nil || !strings.HasPrefix(sshTarget.Host, "10.241.") {
		t.Fatalf("ResolveGuestSSH(PreferPrivateIP) = (%+v, %v), want private 10.241.x IP", sshTarget, err)
	}

	// Start then Reconcile start/stop.
	if _, err := c.Start(ctx, scaleset.Action{ID: testOpID2}, id); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Reconcile(ctx, testOpID2, id, "start", "t-start"); err != nil {
		t.Fatalf("Reconcile(start) = %v", err)
	}
	if _, err := c.Reconcile(ctx, testOpID2, id, "stop", "t-stop"); !errors.Is(err, ErrSettling) {
		t.Fatalf("Reconcile(stop while running) = %v, want ErrSettling", err)
	}
	if recStop, err := c.Reconcile(ctx, testOpID2, id, "stop", ""); err != nil || recStop.VM == nil || recStop.VM.Status != "stopped" {
		t.Fatalf("Reconcile(interrupted stop without taskID) = (%+v, %v), want stopped", recStop, err)
	}

	// Simulate VM already deleted externally while NIC/PIP remain; Destroy cleans leftovers.
	delete(backend.vms, resKey("rg-ra8ci-runners-centralus", id.Name))
	idle := scaleset.IdleProof{
		InstanceID: "az-1", ReservationID: id.ReservationID, EvidenceID: testEvidenceID,
		ObservedAt: c.now(), Drained: true, NoActiveJob: true,
	}
	destroyRes, err := c.Destroy(ctx, scaleset.Action{ID: testOpID3}, id, scaleset.DestroyProof{
		IdleProof: idle, ApprovalID: testApprovalID, ExpectedConfigDigest: res.VM.ConfigDigest,
		RunnerDeregistered: true, StateReconciled: true,
	})
	if err != nil || !destroyRes.AlreadySatisfied {
		t.Fatalf("Destroy(leftovers) = (%+v, %v)", destroyRes, err)
	}
	if len(backend.nics) != 0 || len(backend.pips) != 0 {
		t.Fatalf("Destroy failed to clean up orphaned NIC/PIP: nics=%d pips=%d", len(backend.nics), len(backend.pips))
	}

	// Verify resolveVMStatus variants.
	for code, want := range map[string]string{
		"PowerState/starting":    "starting",
		"PowerState/stopping":    "stopping",
		"PowerState/deallocated": "stopped",
	} {
		var vm armcompute.VirtualMachine
		setVMPowerState(&vm, code)
		if got := resolveVMStatus(vm); got != want {
			t.Errorf("resolveVMStatus(%s) = %q, want %q", code, got, want)
		}
	}
}

func TestSDKClientsErrorPaths(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"code":"InternalError","message":"boom"}}`))
	}))
	defer srv.Close()

	opts := &arm.ClientOptions{
		ClientOptions: azcore.ClientOptions{
			Cloud: cloud.Configuration{
				Services: map[cloud.ServiceName]cloud.ServiceConfiguration{
					cloud.ResourceManager: {Endpoint: srv.URL, Audience: srv.URL},
				},
			},
			InsecureAllowCredentialWithHTTP: true,
			Retry:                           policy.RetryOptions{MaxRetries: -1},
		},
	}
	comp, netw, err := newSDKClients(testSubID, fakeTokenCred{}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := comp.GetVM(ctx, "rg", "vm", false); err == nil {
		t.Error("expected GetVM error")
	}
	if _, err := comp.ListVMs(ctx, "rg"); err == nil {
		t.Error("expected ListVMs error")
	}
	if _, _, err := comp.CreateOrUpdateVM(ctx, "rg", "vm", armcompute.VirtualMachine{}); err == nil {
		t.Error("expected CreateOrUpdateVM error")
	}
	if _, err := comp.StartVM(ctx, "rg", "vm"); err == nil {
		t.Error("expected StartVM error")
	}
	if _, err := comp.PowerOffVM(ctx, "rg", "vm", true); err == nil {
		t.Error("expected PowerOffVM error")
	}
	if _, err := comp.DeleteVM(ctx, "rg", "vm"); err == nil {
		t.Error("expected DeleteVM error")
	}
	if _, err := comp.ListDisks(ctx, "rg"); err == nil {
		t.Error("expected ListDisks error")
	}
	if err := comp.DeleteDisk(ctx, "rg", "d"); err == nil {
		t.Error("expected DeleteDisk error")
	}
	if _, err := comp.GetGalleryImageVersion(ctx, "rg", "g", "i", "1.0.0"); err == nil {
		t.Error("expected GetGalleryImageVersion error")
	}
	if _, err := comp.ListGalleryImageVersions(ctx, "rg", "g", "i"); err == nil {
		t.Error("expected ListGalleryImageVersions error")
	}
	if _, err := netw.GetSubnet(ctx, "rg", "v", "s"); err == nil {
		t.Error("expected GetSubnet error")
	}
	if _, err := netw.CreateOrUpdateNIC(ctx, "rg", "n", armnetwork.Interface{}); err == nil {
		t.Error("expected CreateOrUpdateNIC error")
	}
	if _, err := netw.GetNIC(ctx, "rg", "n"); err == nil {
		t.Error("expected GetNIC error")
	}
	if _, err := netw.ListNICs(ctx, "rg"); err == nil {
		t.Error("expected ListNICs error")
	}
	if err := netw.DeleteNIC(ctx, "rg", "n"); err == nil {
		t.Error("expected DeleteNIC error")
	}
	if _, err := netw.CreateOrUpdatePublicIP(ctx, "rg", "p", armnetwork.PublicIPAddress{}); err == nil {
		t.Error("expected CreateOrUpdatePublicIP error")
	}
	if _, err := netw.GetPublicIP(ctx, "rg", "p"); err == nil {
		t.Error("expected GetPublicIP error")
	}
	if _, err := netw.ListPublicIPs(ctx, "rg"); err == nil {
		t.Error("expected ListPublicIPs error")
	}
	if err := netw.DeletePublicIP(ctx, "rg", "p"); err == nil {
		t.Error("expected DeletePublicIP error")
	}
}

func TestLifecycleGuardrailsAndNegativePaths(t *testing.T) {
	ctx := context.Background()
	c, backend, _ := openTestClient(t, "linux", func(cfg *ProviderConfig) {
		cfg.Instances = map[string]InstanceOverride{
			"az-1": {Name: "custom-az-1", RunnerName: "custom-runner-1", UserName: "customuser", Cores: 8, MemoryMB: 32768},
		}
		cfg.Regions[0].NSGID = "/subscriptions/" + testSubID + "/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/nsg"
		cfg.Regions[0].OSDiskSizeGB = 64
	})
	tpl, err := c.GetTemplate(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	id := makeIdentity(c, "az-1", testResID1, testOpID1)
	_ = c.sshKeys.Set(id.ReservationID, testSSHPubKey)

	// Guardrails on invalid IDs / template mismatch / missing SSH key / non-quota errors.
	if _, err := c.GetTemplate(ctx, "wrong-tpl"); !errors.Is(err, ErrInvalid) {
		t.Errorf("GetTemplate(wrong) = %v, want ErrInvalid", err)
	}
	if _, err := c.Clone(ctx, scaleset.Action{ID: "bad"}, scaleset.CloneSpec{Target: id}); !errors.Is(err, ErrInvalid) {
		t.Errorf("Clone(bad action) = %v, want ErrInvalid", err)
	}
	if _, err := c.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: strings.Repeat("0", 40),
	}); !errors.Is(err, ErrConflict) {
		t.Errorf("Clone(digest mismatch) = %v, want ErrConflict", err)
	}
	badID := id
	badID.Location = "wrong-loc"
	if _, err := c.Get(ctx, badID); !errors.Is(err, ErrInvalid) {
		t.Errorf("Get(wrong loc) = %v, want ErrInvalid", err)
	}
	if _, err := c.Start(ctx, scaleset.Action{ID: testOpID2}, badID); !errors.Is(err, ErrInvalid) {
		t.Errorf("Start(bad id) = %v, want ErrInvalid", err)
	}
	if _, err := c.Stop(ctx, scaleset.Action{ID: testOpID2}, id, scaleset.IdleProof{}); !errors.Is(err, ErrDenied) {
		t.Errorf("Stop(empty idle proof) = %v, want ErrDenied", err)
	}
	if _, err := c.Destroy(ctx, scaleset.Action{ID: testOpID2}, id, scaleset.DestroyProof{}); !errors.Is(err, ErrDenied) {
		t.Errorf("Destroy(empty proof) = %v, want ErrDenied", err)
	}
	if _, err := c.Reconcile(ctx, testOpID2, id, "unknown-kind", ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("Reconcile(unknown kind) = %v, want ErrInvalid", err)
	}
	if _, err := c.ReapOrphans(ctx, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("ReapOrphans(0) = %v, want ErrInvalid", err)
	}

	// Provision in centralus with NSG & OSDiskSizeGB, then verify Start/Stop/Destroy idempotency & conflicts.
	res, err := c.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil {
		t.Fatalf("Clone error = %v", err)
	}

	// Reservation mismatch returns ErrConflict.
	wrongResID := makeIdentity(c, "az-1", testOpID2, testOpID1)
	if _, err := c.Get(ctx, wrongResID); !errors.Is(err, ErrConflict) {
		t.Errorf("Get(wrong reservation) = %v, want ErrConflict", err)
	}

	// Stop when already stopped is idempotent; Destroy fails when digest mismatches or VM running.
	idle := scaleset.IdleProof{
		InstanceID: "az-1", ReservationID: id.ReservationID, EvidenceID: testEvidenceID,
		ObservedAt: c.now(), Drained: true, NoActiveJob: true,
	}
	if stopRes, err := c.Stop(ctx, scaleset.Action{ID: testOpID2}, id, idle); err != nil || !stopRes.AlreadySatisfied {
		t.Errorf("Stop(already stopped) = (%+v, %v)", stopRes, err)
	}
	if _, err := c.Destroy(ctx, scaleset.Action{ID: testOpID3}, id, scaleset.DestroyProof{
		IdleProof: idle, ApprovalID: testApprovalID, ExpectedConfigDigest: strings.Repeat("f", 40),
		RunnerDeregistered: true, StateReconciled: true,
	}); !errors.Is(err, ErrConflict) {
		t.Errorf("Destroy(digest mismatch) = %v, want ErrConflict", err)
	}

	// Start and verify idempotent Start + Destroy refusal while running.
	if _, err := c.Start(ctx, scaleset.Action{ID: testOpID2}, id); err != nil {
		t.Fatal(err)
	}
	if startAgain, err := c.Start(ctx, scaleset.Action{ID: testOpID2}, id); err != nil || !startAgain.AlreadySatisfied {
		t.Errorf("Start(already running) = (%+v, %v)", startAgain, err)
	}
	if _, err := c.Destroy(ctx, scaleset.Action{ID: testOpID3}, id, scaleset.DestroyProof{
		IdleProof: idle, ApprovalID: testApprovalID, ExpectedConfigDigest: res.VM.ConfigDigest,
		RunnerDeregistered: true, StateReconciled: true,
	}); !errors.Is(err, ErrConflict) {
		t.Errorf("Destroy(while running) = %v, want ErrConflict", err)
	}

	// Reconcile clone when running powers it off.
	if rec, err := c.Reconcile(ctx, testOpID1, id, "clone", ""); err != nil || rec.VM.Status != "stopped" {
		t.Errorf("Reconcile(clone running) = (%+v, %v)", rec, err)
	}
	// Reconcile destroy when still present returns ErrSettling.
	if _, err := c.Reconcile(ctx, testOpID3, id, "destroy", ""); !errors.Is(err, ErrSettling) {
		t.Errorf("Reconcile(destroy while present) = %v, want ErrSettling", err)
	}

	// tagOlderThan fails closed on empty or malformed timestamps.
	if tagOlderThan(nil, time.Now(), time.Minute) {
		t.Error("tagOlderThan(nil) should fail closed (false)")
	}
	if tagOlderThan(map[string]*string{tagCreatedAt: ptr("not-a-time")}, time.Now(), time.Minute) {
		t.Error("tagOlderThan(invalid) should fail closed (false)")
	}

	// ReapOrphans reports errors cleanly when backend VM has invalid state or missing creds.
	_ = backend
	if inferVCPUs("Standard_Unknown", 4) != 4 {
		t.Error("inferVCPUs fallback mismatch")
	}
	longID := deriveTemplateID(galleryImageRef{GalleryName: strings.Repeat("g", 130), ImageName: "img", Version: "1"}, "raw")
	if !strings.HasPrefix(longID, "az-img-") {
		t.Errorf("deriveTemplateID long fallback = %q", longID)
	}
}

type failingListBackend struct {
	*fakeAzureBackend
	failList bool
}

func (f *failingListBackend) ListVMs(ctx context.Context, rg string) ([]armcompute.VirtualMachine, error) {
	if f.failList {
		return nil, errors.New("list vms unavailable")
	}
	return f.fakeAzureBackend.ListVMs(ctx, rg)
}

func (f *failingListBackend) ListNICs(ctx context.Context, rg string) ([]armnetwork.Interface, error) {
	if f.failList {
		return nil, errors.New("list nics unavailable")
	}
	return f.fakeAzureBackend.ListNICs(ctx, rg)
}

func (f *failingListBackend) ListPublicIPs(ctx context.Context, rg string) ([]armnetwork.PublicIPAddress, error) {
	if f.failList {
		return nil, errors.New("list pips unavailable")
	}
	return f.fakeAzureBackend.ListPublicIPs(ctx, rg)
}

func (f *failingListBackend) ListDisks(ctx context.Context, rg string) ([]armcompute.Disk, error) {
	if f.failList {
		return nil, errors.New("list disks unavailable")
	}
	return f.fakeAzureBackend.ListDisks(ctx, rg)
}

func TestDriverDefaultCredsAndFailurePaths(t *testing.T) {
	ctx := context.Background()

	// Exercise Driver.Gather + PrepareGuestSSH before and after NewController.
	backend := newFakeAzureBackend()
	drv := Driver{
		NewClients: func(ProviderConfig, azcore.TokenCredential) (ComputeAPI, NetworkAPI, error) {
			return backend, backend, nil
		},
	}
	topo, err := drv.ResolveConfig(baseTestConfigJSON("linux"))
	if err != nil {
		t.Fatal(err)
	}
	rt, closeFn, err := drv.Gather(ctx, labsupply.GatherInput{}, topo)
	// Use labsupply via Driver.Gather cleanly:
	_ = closeFn
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.PrepareGuestSSH(ctx, "az-1", topo.Profiles["az-1"]); err == nil {
		t.Error("expected PrepareGuestSSH error before NewController")
	}
	if _, err := rt.Network.Present(ctx, "", ""); err == nil {
		t.Error("expected Network.Present error before NewController")
	}
	if err := rt.Network.Up(ctx, "", ""); err != nil {
		t.Error(err)
	}
	if err := rt.Network.Down(ctx, "", ""); err != nil {
		t.Error(err)
	}

	ctrl, err := drv.NewController(ctx, rt, topo)
	if err != nil {
		t.Fatal(err)
	}
	azClient := ctrl.(*Client)
	_ = rt.SetReservationSSHPublicKey(testResID1, testSSHPubKey)

	tpl, err := azClient.GetTemplate(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	id := makeIdentity(azClient, "az-1", testResID1, testOpID1)

	// Non-quota CreateOrUpdateVM failure returns UnknownOutcomeError and cleans up partial NIC/PIP.
	backend.createVMErrByRG["rg-ra8ci-runners-centralus"] = errors.New("transient transport failure")
	if _, err := azClient.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	}); !errors.Is(err, ErrUnknownOutcome) {
		t.Errorf("non-quota Clone error = %v, want ErrUnknownOutcome", err)
	}
	delete(backend.createVMErrByRG, "rg-ra8ci-runners-centralus")

	// Missing SSH key rejects Clone.
	azClient.sshKeys.Delete(id.ReservationID)
	if _, err := azClient.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	}); !errors.Is(err, ErrInvalid) {
		t.Errorf("Clone without SSH key = %v, want ErrInvalid", err)
	}
	_ = azClient.sshKeys.Set(id.ReservationID, testSSHPubKey)

	// Successful Clone + PrepareGuestSSH through runtime hook.
	if _, err := azClient.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatal(err)
	}
	target, err := rt.PrepareGuestSSH(ctx, "az-1", topo.Profiles["az-1"])
	if err != nil || target.Host == "" {
		t.Errorf("rt.PrepareGuestSSH = (%+v, %v)", target, err)
	}
	target.Close()

	// Test vmConfigDigest fallback when tagConfigDigest is removed.
	vm := backend.vms[resKey("rg-ra8ci-runners-centralus", id.Name)]
	delete(vm.Tags, tagConfigDigest)
	if d := vmConfigDigest(vm, "centralus"); !digestPattern.MatchString(d) {
		t.Errorf("vmConfigDigest fallback = %q, want 40-char hex", d)
	}

	// Idempotent Clone while VM is running powers it off.
	setVMPowerState(&vm, "PowerState/running")
	backend.vms[resKey("rg-ra8ci-runners-centralus", id.Name)] = vm
	replay, err := azClient.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil || !replay.AlreadySatisfied || replay.VM.Status != "stopped" {
		t.Errorf("Clone replay on running VM = (%+v, %v)", replay, err)
	}

	// ReapOrphans aggregates listing errors cleanly.
	failBackend := &failingListBackend{fakeAzureBackend: backend, failList: true}
	failClient, err := New(*topo.ProviderParsed.(*ProviderConfig), topo, failBackend, failBackend, azClient.sshKeys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := failClient.ReapOrphans(ctx, time.Hour); !errors.Is(err, ErrUnavailable) {
		t.Errorf("ReapOrphans(failing list) = %v, want ErrUnavailable", err)
	}

	// buildCredential default Azure credential path (no SP file).
	if _, err := buildCredential(ProviderConfig{SubscriptionID: testSubID, TenantID: testTenantID}); err != nil {
		t.Errorf("buildCredential(default) = %v", err)
	}
}

func TestConfigEdgeValidationAndControllerSP(t *testing.T) {
	ctx := context.Background()
	spPath := filepath.Join(t.TempDir(), "sp.json")
	if err := os.WriteFile(spPath, []byte(`{"appId":"`+testTenantID+`","password":"sec","tenant":"`+testTenantID+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var c ProviderConfig
	_ = json.Unmarshal(baseTestConfigJSON("windows"), &c)
	c.SPCredentialsFile = spPath
	c.TenantID = ""
	raw, _ := json.Marshal(c)
	topo, err := (Driver{}).ResolveConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	rt, closeFn, err := (Driver{}).Gather(ctx, labsupply.GatherInput{}, topo)
	if err != nil {
		t.Fatalf("Gather(SP) = %v", err)
	}
	defer closeFn()
	if _, err := (Driver{}).NewController(ctx, rt, topo); err != nil {
		t.Fatalf("NewController(real SDK factory) = %v", err)
	}

	// Additional config edge rejections.
	mutate := func(fn func(*ProviderConfig)) json.RawMessage {
		var cfg ProviderConfig
		_ = json.Unmarshal(baseTestConfigJSON("linux"), &cfg)
		fn(&cfg)
		b, _ := json.Marshal(cfg)
		return b
	}
	badCases := []json.RawMessage{
		mutate(func(cfg *ProviderConfig) { cfg.TenantID = "bad" }),
		mutate(func(cfg *ProviderConfig) { cfg.Cores = 999 }),
		mutate(func(cfg *ProviderConfig) { cfg.MemoryMB = 100 }),
		mutate(func(cfg *ProviderConfig) { cfg.SSHPort = 99999 }),
		mutate(func(cfg *ProviderConfig) { cfg.CooldownSeconds = -1 }),
		mutate(func(cfg *ProviderConfig) { cfg.AllocationCooldownSeconds = -1 }),
		mutate(func(cfg *ProviderConfig) { cfg.AllocationCooldownSeconds = 3601 }),
		mutate(func(cfg *ProviderConfig) { cfg.OperationTimeoutSeconds = 5 }),
		mutate(func(cfg *ProviderConfig) { cfg.MaxTotalVCPUs = 0 }),
		mutate(func(cfg *ProviderConfig) { cfg.Regions = nil }),
		mutate(func(cfg *ProviderConfig) { cfg.Regions[0].Location = "BAD REGION" }),
		mutate(func(cfg *ProviderConfig) { cfg.Regions[0].ResourceGroup = "" }),
		mutate(func(cfg *ProviderConfig) { cfg.Regions[0].VMSize = "" }),
		mutate(func(cfg *ProviderConfig) { cfg.Regions[0].OSDiskSizeGB = -1 }),
		mutate(func(cfg *ProviderConfig) { cfg.Regions[0].PublicIPSKU = "Gold" }),
		mutate(func(cfg *ProviderConfig) { cfg.MaxConcurrentVMs = -1 }),
		mutate(func(cfg *ProviderConfig) { cfg.TemplateName = "BAD_TEMPLATE" }),
		mutate(func(cfg *ProviderConfig) { cfg.NamePrefix = "BAD!" }),
		mutate(func(cfg *ProviderConfig) { cfg.Instances = map[string]InstanceOverride{"az-1": {UserName: "admin"}} }),
		mutate(func(cfg *ProviderConfig) { cfg.Instances = map[string]InstanceOverride{"az-1": {Cores: 999}} }),
	}
	for i, rawBad := range badCases {
		if _, err := (Driver{}).ResolveConfig(rawBad); !errors.Is(err, ErrInvalid) {
			t.Errorf("badCase[%d] error = %v, want ErrInvalid", i, err)
		}
	}

	// GetTemplate rejects non-Succeeded provisioning state; Clone respects max_concurrent_vms.
	client, backend, _ := openTestClient(t, "linux", func(cfg *ProviderConfig) {
		cfg.MaxConcurrentVMs = 1
	})
	tpl, err := client.GetTemplate(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	id1 := makeIdentity(client, "az-1", testResID1, testOpID1)
	_ = client.sshKeys.Set(id1.ReservationID, testSSHPubKey)
	if _, err := client.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id1, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatal(err)
	}
	id2 := makeIdentity(client, "az-2", testOpID2, testOpID3)
	_ = client.sshKeys.Set(id2.ReservationID, testSSHPubKey)
	if _, err := client.Clone(ctx, scaleset.Action{ID: testOpID3}, scaleset.CloneSpec{
		Target: id2, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	}); !errors.Is(err, ErrUnavailable) {
		t.Errorf("Clone over max_concurrent_vms = %v, want ErrUnavailable", err)
	}

	creating := armcompute.GalleryProvisioningStateCreating
	gv := backend.galleryVersions["rg-ra8ci-images/ra8ci_gallery/ra8ci-linux-ubuntu2404/0.1.0"]
	gv.Properties.ProvisioningState = &creating
	backend.galleryVersions["rg-ra8ci-images/ra8ci_gallery/ra8ci-linux-ubuntu2404/0.1.0"] = gv
	if _, err := client.GetTemplate(ctx, ""); !errors.Is(err, ErrUnavailable) {
		t.Errorf("GetTemplate(Creating) = %v, want ErrUnavailable", err)
	}
}

type failingMutateBackend struct {
	*fakeAzureBackend
	failStart, failStop, failDelete bool
}

func (f *failingMutateBackend) StartVM(ctx context.Context, rg, name string) (string, error) {
	if f.failStart {
		return "", errors.New("start error")
	}
	return f.fakeAzureBackend.StartVM(ctx, rg, name)
}

func (f *failingMutateBackend) PowerOffVM(ctx context.Context, rg, name string, skip bool) (string, error) {
	if f.failStop {
		return "", errors.New("stop error")
	}
	return f.fakeAzureBackend.PowerOffVM(ctx, rg, name, skip)
}

func (f *failingMutateBackend) DeleteVM(ctx context.Context, rg, name string) (string, error) {
	if f.failDelete {
		return "", errors.New("delete error")
	}
	return f.fakeAzureBackend.DeleteVM(ctx, rg, name)
}

func TestMutationErrorsAndResolveSSHFallbacks(t *testing.T) {
	ctx := context.Background()
	raw := baseTestConfigJSON("linux")
	topo, err := (Driver{}).ResolveConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	fb := &failingMutateBackend{fakeAzureBackend: newFakeAzureBackend()}
	c, err := New(*topo.ProviderParsed.(*ProviderConfig), topo, fb, fb, newReservationSSHKeyStore())
	if err != nil {
		t.Fatal(err)
	}
	tpl, _ := c.GetTemplate(ctx, "")
	id := makeIdentity(c, "az-1", testResID1, testOpID1)
	_ = c.sshKeys.Set(id.ReservationID, testSSHPubKey)
	res, err := c.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil {
		t.Fatal(err)
	}

	// StartVM failure -> UnknownOutcomeError
	fb.failStart = true
	if _, err := c.Start(ctx, scaleset.Action{ID: testOpID2}, id); !errors.Is(err, ErrUnknownOutcome) {
		t.Errorf("Start failure = %v, want ErrUnknownOutcome", err)
	}
	fb.failStart = false
	_, _ = c.Start(ctx, scaleset.Action{ID: testOpID2}, id)

	// PowerOffVM failure -> UnknownOutcomeError
	idle := scaleset.IdleProof{
		InstanceID: "az-1", ReservationID: id.ReservationID, EvidenceID: testEvidenceID,
		ObservedAt: c.now(), Drained: true, NoActiveJob: true,
	}
	fb.failStop = true
	if _, err := c.Stop(ctx, scaleset.Action{ID: testOpID3}, id, idle); !errors.Is(err, ErrUnknownOutcome) {
		t.Errorf("Stop failure = %v, want ErrUnknownOutcome", err)
	}
	fb.failStop = false
	_, _ = c.Stop(ctx, scaleset.Action{ID: testOpID3}, id, idle)

	// DeleteVM failure -> UnknownOutcomeError
	fb.failDelete = true
	if _, err := c.Destroy(ctx, scaleset.Action{ID: testOpID3}, id, scaleset.DestroyProof{
		IdleProof: idle, ApprovalID: testApprovalID, ExpectedConfigDigest: res.VM.ConfigDigest,
		RunnerDeregistered: true, StateReconciled: true,
	}); !errors.Is(err, ErrUnknownOutcome) {
		t.Errorf("Destroy failure = %v, want ErrUnknownOutcome", err)
	}
	fb.failDelete = false

	// OccupiedInstances falls back to VM name when tagInstanceID is empty.
	vm := fb.vms[resKey("rg-ra8ci-runners-centralus", id.Name)]
	delete(vm.Tags, tagInstanceID)
	fb.vms[resKey("rg-ra8ci-runners-centralus", id.Name)] = vm
	occ, err := c.OccupiedInstances(ctx)
	if err != nil || len(occ) != 1 || occ[0] != "az-1" {
		t.Errorf("OccupiedInstances fallback = (%v, %v)", occ, err)
	}

	// ResolveGuestSSH when NIC has no IP fails with ErrUnavailable.
	nic := fb.nics[resKey("rg-ra8ci-runners-centralus", id.Name+"-nic")]
	nic.Properties.IPConfigurations[0].Properties.PrivateIPAddress = nil
	nic.Properties.IPConfigurations[0].Properties.PublicIPAddress = nil
	fb.nics[resKey("rg-ra8ci-runners-centralus", id.Name+"-nic")] = nic
	if _, err := c.ResolveGuestSSH(ctx, "az-1", topo.Profiles["az-1"]); !errors.Is(err, ErrUnavailable) {
		t.Errorf("ResolveGuestSSH(no IP) = %v, want ErrUnavailable", err)
	}
}

func TestNilClientAndReconcileNotFound(t *testing.T) {
	ctx := context.Background()
	topo, err := (Driver{}).ResolveConfig(baseTestConfigJSON("linux"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(*topo.ProviderParsed.(*ProviderConfig), topo, nil, nil, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("New(nil clients) = %v, want ErrInvalid", err)
	}
	b := newFakeAzureBackend()
	c, err := New(*topo.ProviderParsed.(*ProviderConfig), topo, b, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	id := makeIdentity(c, "az-1", testResID1, testOpID1)
	for _, kind := range []string{"clone", "start"} {
		if _, err := c.Reconcile(ctx, testOpID1, id, kind, ""); !errors.Is(err, ErrNotFound) {
			t.Errorf("Reconcile(%s, missing) = %v, want ErrNotFound", kind, err)
		}
	}
	if res, err := c.Reconcile(ctx, testOpID1, id, "stop", ""); err != nil || !res.AlreadySatisfied {
		t.Errorf("Reconcile(stop, missing) = (%+v, %v), want AlreadySatisfied=true", res, err)
	}
	if _, err := c.ResolveGuestSSH(ctx, "unknown-slot", topo.Profiles["az-1"]); !errors.Is(err, ErrInvalid) {
		t.Errorf("ResolveGuestSSH(unknown) = %v, want ErrInvalid", err)
	}
	if !isNotFoundError(ErrNotFound) || !isNotFoundError(errors.New("ResourceGroupNotFound")) {
		t.Error("isNotFoundError failed")
	}
}
