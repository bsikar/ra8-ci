// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func openTestClient(t *testing.T, guestOS string, mutate func(*ProviderConfig)) (*Client, *fakeAzureBackend, func(time.Time)) {
	t.Helper()
	raw := baseTestConfigJSON(guestOS)
	var cfg ProviderConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(&cfg)
	}
	mutRaw, _ := json.Marshal(cfg)
	topo, err := (Driver{}).ResolveConfig(mutRaw)
	if err != nil {
		t.Fatalf("ResolveConfig: %v", err)
	}
	parsedCfg := topo.ProviderParsed.(*ProviderConfig)
	backend := newFakeAzureBackend()
	sshKeys := newReservationSSHKeyStore()
	c, err := New(*parsedCfg, topo, backend, backend, sshKeys)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	now := time.Date(2026, 12, 9, 13, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	return c, backend, func(next time.Time) { now = next }
}

func makeIdentity(c *Client, slot, resID, opID string) scaleset.Identity {
	prof := c.topology.Profiles[slot]
	return scaleset.Identity{
		InstanceID:          slot,
		Location:            c.topology.Location,
		Scope:               c.topology.Scope,
		Storage:             c.topology.Storage,
		Name:                prof.Name,
		ReservationID:       resID,
		CreationOperationID: opID,
		RunID:               "run-" + resID,
	}
}

func TestLinuxEphemeralLifecycleAndSafeguards(t *testing.T) {
	ctx := context.Background()
	c, backend, _ := openTestClient(t, "linux", nil)

	tpl, err := c.GetTemplate(ctx, c.topology.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	if !digestPattern.MatchString(tpl.ConfigDigest) || !tpl.Template || tpl.Status != "stopped" {
		t.Fatalf("unexpected template: %+v", tpl)
	}

	okNet, err := c.NetworkPresent(ctx, c.topology.Network)
	if err != nil || !okNet {
		t.Fatalf("NetworkPresent = (%t, %v), want (true, nil)", okNet, err)
	}
	delete(backend.subnets, "rg-ra8ci-runners-eastus2/vnet-ra8ci-eastus2/snet-runners")
	okNet, err = c.NetworkPresent(ctx, c.topology.Network)
	if err != nil || okNet {
		t.Fatalf("NetworkPresent with missing subnet = (%t, %v), want (false, nil)", okNet, err)
	}
	backend.subnets["rg-ra8ci-runners-eastus2/vnet-ra8ci-eastus2/snet-runners"] = true

	id := makeIdentity(c, "az-1", testResID1, testOpID1)
	if err := c.ClearInheritedProtection(ctx, id); err != nil {
		t.Fatalf("ClearInheritedProtection: %v", err)
	}
	if err := c.sshKeys.Set(id.ReservationID, testSSHPubKey); err != nil {
		t.Fatal(err)
	}

	cloneRes, err := c.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target:         id,
		TemplateID:     tpl.ID,
		TemplateName:   tpl.Name,
		TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil {
		t.Fatalf("Clone: %v", err)
	}
	if cloneRes.ProviderTaskID == "" || cloneRes.VM == nil || cloneRes.VM.Status != "stopped" {
		t.Fatalf("unexpected Clone result: %+v", cloneRes)
	}

	// Verify Azure safeguards on created VM, NIC, PIP.
	vm := backend.vms[resKey("rg-ra8ci-runners-centralus", id.Name)]
	if vm.Properties.Priority != nil {
		t.Fatalf("VM Priority = %v, want nil (non-Spot)", *vm.Properties.Priority)
	}
	osDisk := vm.Properties.StorageProfile.OSDisk
	if osDisk.DeleteOption == nil || *osDisk.DeleteOption != armcompute.DiskDeleteOptionTypesDelete {
		t.Fatalf("OSDisk DeleteOption = %v, want Delete", osDisk.DeleteOption)
	}
	if osDisk.DiffDiskSettings == nil || *osDisk.DiffDiskSettings.Option != armcompute.DiffDiskOptionsLocal ||
		*osDisk.DiffDiskSettings.Placement != armcompute.DiffDiskPlacementNvmeDisk {
		t.Fatalf("unexpected DiffDiskSettings: %+v", osDisk.DiffDiskSettings)
	}
	if osDisk.Caching == nil || *osDisk.Caching != armcompute.CachingTypesReadOnly {
		t.Fatalf("Ephemeral OSDisk Caching = %v, want ReadOnly", osDisk.Caching)
	}
	nicRef := vm.Properties.NetworkProfile.NetworkInterfaces[0]
	if nicRef.Properties == nil || *nicRef.Properties.DeleteOption != armcompute.DeleteOptionsDelete {
		t.Fatalf("NIC DeleteOption = %+v, want Delete", nicRef.Properties)
	}
	if vm.Properties.OSProfile.LinuxConfiguration == nil ||
		!*vm.Properties.OSProfile.LinuxConfiguration.DisablePasswordAuthentication ||
		*vm.Properties.OSProfile.LinuxConfiguration.SSH.PublicKeys[0].KeyData != testSSHPubKey {
		t.Fatalf("SSH public key not injected into LinuxConfiguration: %+v", vm.Properties.OSProfile)
	}
	for _, k := range []string{tagManagedBy, tagScaleSet, tagReservationID, tagRunID, tagInstanceID, tagOperationID, tagCreatedAt, tagConfigDigest} {
		if tagValue(vm.Tags, k) == "" {
			t.Fatalf("missing required VM tag %q", k)
		}
	}
	pip := backend.pips[resKey("rg-ra8ci-runners-centralus", id.Name+"-pip")]
	if pip.Properties.DeleteOption == nil || *pip.Properties.DeleteOption != armnetwork.DeleteOptionsDelete {
		t.Fatalf("PIP DeleteOption = %v, want Delete", pip.Properties.DeleteOption)
	}

	// Idempotent Clone replay returns AlreadySatisfied.
	replayRes, err := c.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target:         id,
		TemplateID:     tpl.ID,
		TemplateName:   tpl.Name,
		TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil || !replayRes.AlreadySatisfied {
		t.Fatalf("Clone replay = (%+v, %v), want AlreadySatisfied", replayRes, err)
	}

	// OccupiedInstances reports az-1.
	occ, err := c.OccupiedInstances(ctx)
	if err != nil || len(occ) != 1 || occ[0] != "az-1" {
		t.Fatalf("OccupiedInstances = (%v, %v), want [az-1]", occ, err)
	}

	// PrepareGuestSSH resolves the Public IP.
	sshTarget, err := c.ResolveGuestSSH(ctx, "az-1", c.topology.Profiles["az-1"])
	if err != nil || !strings.HasPrefix(sshTarget.Host, "20.55.10.") || sshTarget.Port != 22 || sshTarget.User != "ra8ci" {
		t.Fatalf("ResolveGuestSSH = (%+v, %v)", sshTarget, err)
	}

	// Start -> Stop -> Destroy.
	startRes, err := c.Start(ctx, scaleset.Action{ID: "0195a3f1-7b4d-7000-8000-000000000802"}, id)
	if err != nil || startRes.VM.Status != "running" {
		t.Fatalf("Start = (%+v, %v)", startRes, err)
	}
	idle := scaleset.IdleProof{
		InstanceID: "az-1", ReservationID: id.ReservationID, EvidenceID: testEvidenceID,
		ObservedAt: c.now(), Drained: true, NoActiveJob: true,
	}
	stopRes, err := c.Stop(ctx, scaleset.Action{ID: testOpID3}, id, idle)
	if err != nil || stopRes.VM.Status != "stopped" {
		t.Fatalf("Stop = (%+v, %v)", stopRes, err)
	}
	destroyRes, err := c.Destroy(ctx, scaleset.Action{ID: testOpID3}, id, scaleset.DestroyProof{
		IdleProof:            idle,
		ApprovalID:           testApprovalID,
		ExpectedConfigDigest: stopRes.VM.ConfigDigest,
		RunnerDeregistered:   true,
		StateReconciled:      true,
	})
	if err != nil || destroyRes.ProviderTaskID == "" {
		t.Fatalf("Destroy = (%+v, %v)", destroyRes, err)
	}
	if len(backend.vms) != 0 || len(backend.nics) != 0 || len(backend.pips) != 0 || len(backend.disks) != 0 {
		t.Fatalf("leftover resources after Destroy: vms=%d nics=%d pips=%d disks=%d",
			len(backend.vms), len(backend.nics), len(backend.pips), len(backend.disks))
	}
}

func TestWindowsCustomDataSSHInjectionAndManagedDiskDestroy(t *testing.T) {
	ctx := context.Background()
	c, backend, _ := openTestClient(t, "windows", func(cfg *ProviderConfig) {
		cfg.NamePrefix = "ra8-az-win-long-"
		cfg.Regions[0].EphemeralOSPlacement = "" // exercise non-ephemeral managed disk cleanup
	})
	tpl, err := c.GetTemplate(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	id := makeIdentity(c, "az-1", testResID1, testOpID1)
	if err := c.sshKeys.Set(id.ReservationID, testSSHPubKey); err != nil {
		t.Fatal(err)
	}
	res, err := c.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil {
		t.Fatalf("Windows Clone error = %v", err)
	}
	vm := backend.vms[resKey("rg-ra8ci-runners-centralus", id.Name)]
	if len(ptrStr(vm.Properties.OSProfile.ComputerName)) > 15 {
		t.Fatalf("Windows ComputerName %q exceeds 15 chars", ptrStr(vm.Properties.OSProfile.ComputerName))
	}
	if ptrStr(vm.Properties.OSProfile.AdminPassword) == "" {
		t.Fatal("Windows OSProfile missing AdminPassword")
	}
	decoded, err := base64.StdEncoding.DecodeString(ptrStr(vm.Properties.OSProfile.CustomData))
	script := string(decoded)
	if err != nil || !strings.Contains(script, testSSHPubKey) ||
		!strings.Contains(script, "Subsystem sftp C:/Windows/System32/OpenSSH/sftp-server.exe") ||
		!strings.Contains(script, "sshd_config.tmp") ||
		!strings.Contains(script, "if ($cfgChanged)") ||
		!strings.Contains(script, "administrators_authorized_keys") ||
		!strings.Contains(script, "Match Group administrators") ||
		!strings.Contains(script, "if (Test-Path $userProfileDir)") {
		t.Fatalf("unexpected Windows CustomData: %q, err=%v", script, err)
	}
	cfgIdx := strings.Index(script, "Restart-Service sshd")
	keyIdx := strings.Index(script, "administrators_authorized_keys.tmp")
	if cfgIdx < 0 || keyIdx < 0 || keyIdx < cfgIdx {
		t.Fatalf("expected SSH authorized_keys to be written after sshd_config/restart (cfgIdx=%d keyIdx=%d)", cfgIdx, keyIdx)
	}
	if len(backend.disks) != 1 {
		t.Fatalf("expected 1 managed disk for non-ephemeral test, got %d", len(backend.disks))
	}

	idle := scaleset.IdleProof{
		InstanceID: "az-1", ReservationID: id.ReservationID, EvidenceID: testEvidenceID,
		ObservedAt: c.now(), Drained: true, NoActiveJob: true,
	}
	if _, err := c.Destroy(ctx, scaleset.Action{ID: "0195a3f1-7b4d-7000-8000-000000000802"}, id, scaleset.DestroyProof{
		IdleProof: idle, ApprovalID: testApprovalID, ExpectedConfigDigest: res.VM.ConfigDigest,
		RunnerDeregistered: true, StateReconciled: true,
	}); err != nil {
		t.Fatalf("Destroy error = %v", err)
	}
	if len(backend.disks) != 0 {
		t.Fatalf("managed disk was not deleted on Destroy: %+v", backend.disks)
	}
}

func TestMultiRegionQuotaFailoverAndCooldown(t *testing.T) {
	ctx := context.Background()
	c, backend, advanceNow := openTestClient(t, "linux", func(cfg *ProviderConfig) {
		cfg.MaxTotalVCPUs = 8
		cfg.MaxConcurrentVMs = 2
	})
	tpl, err := c.GetTemplate(ctx, "")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate QuotaExceeded in centralus; driver must clean up partial NIC/PIP,
	// cool down centralus, and fail over to eastus2.
	backend.createVMErrByRG["rg-ra8ci-runners-centralus"] = &azcore.ResponseError{
		StatusCode: http.StatusForbidden,
		ErrorCode:  "QuotaExceeded",
	}

	id1 := makeIdentity(c, "az-1", testResID1, testOpID1)
	if err := c.sshKeys.Set(id1.ReservationID, testSSHPubKey); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id1, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatalf("Clone failover error = %v", err)
	}
	if _, ok := backend.vms[resKey("rg-ra8ci-runners-eastus2", id1.Name)]; !ok {
		t.Fatal("expected VM to fail over to eastus2")
	}
	// Verify no leaked NIC/PIP left behind in centralus.
	for k := range backend.nics {
		if strings.HasPrefix(k, "rg-ra8ci-runners-centralus/") {
			t.Fatalf("leaked NIC in failed region: %s", k)
		}
	}
	for k := range backend.pips {
		if strings.HasPrefix(k, "rg-ra8ci-runners-centralus/") {
			t.Fatalf("leaked PIP in failed region: %s", k)
		}
	}

	// Second VM while centralus is still in cooldown and eastus2 is at 4/4 vCPUs -> ErrUnavailable.
	res2 := "01945000-0000-7000-8000-000000000011"
	op2 := "01945000-0000-7000-8000-000000000012"
	id2 := makeIdentity(c, "az-2", res2, op2)
	if err := c.sshKeys.Set(res2, testSSHPubKey); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Clone(ctx, scaleset.Action{ID: op2}, scaleset.CloneSpec{
		Target: id2, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Clone with centralus in cooldown and eastus2 full = %v, want ErrUnavailable", err)
	}

	// Clear centralus quota error and advance clock past cooldown -> az-2 succeeds in centralus.
	delete(backend.createVMErrByRG, "rg-ra8ci-runners-centralus")
	advanceNow(c.now().Add(65 * time.Second))
	if _, err := c.Clone(ctx, scaleset.Action{ID: op2}, scaleset.CloneSpec{
		Target: id2, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatalf("Clone after cooldown expired = %v", err)
	}
	if _, ok := backend.vms[resKey("rg-ra8ci-runners-centralus", id2.Name)]; !ok {
		t.Fatal("expected az-2 to land in centralus after cooldown")
	}
}

func TestMultiRegionPublicIPLimitFailoverAndQuotaExhausted(t *testing.T) {
	ctx := context.Background()
	c, backend, _ := openTestClient(t, "linux", func(cfg *ProviderConfig) {
		cfg.MaxTotalVCPUs = 8
		cfg.MaxConcurrentVMs = 2
		cfg.CooldownSeconds = 60
	})
	tpl, err := c.GetTemplate(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	pipLimitErr := &azcore.ResponseError{
		StatusCode: http.StatusBadRequest,
		ErrorCode:  "PublicIPCountLimitReached",
	}
	backend.createPIPErrByRG["rg-ra8ci-runners-centralus"] = pipLimitErr

	id1 := makeIdentity(c, "az-1", testResID1, testOpID1)
	if err := c.sshKeys.Set(id1.ReservationID, testSSHPubKey); err != nil {
		t.Fatal(err)
	}

	// centralus hits PublicIPCountLimitReached -> must cool down centralus and land in eastus2.
	if _, err := c.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id1, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatalf("Clone with centralus PublicIPCountLimitReached = %v, want failover to eastus2", err)
	}
	if _, ok := backend.vms[resKey("rg-ra8ci-runners-eastus2", id1.Name)]; !ok {
		t.Fatal("expected az-1 to fail over to eastus2 on PublicIPCountLimitReached")
	}
	if !c.inCooldown("centralus", c.now()) {
		t.Fatal("expected centralus to enter cooldown after PublicIPCountLimitReached")
	}

	// When every configured region hits PublicIPCountLimitReached, Clone must
	// return ErrQuotaExhausted so hybridControllerHandler overflows to Tier 2 Proxmox.
	backend.createPIPErrByRG["rg-ra8ci-runners-eastus2"] = pipLimitErr
	c.clearVMRegion(id1.Name)
	delete(backend.vms, resKey("rg-ra8ci-runners-eastus2", id1.Name))
	id2 := makeIdentity(c, "az-2", "0195a3f1-7b4d-7000-8000-000000000702", "0195a3f1-7b4d-7000-8000-000000000802")
	if err := c.sshKeys.Set(id2.ReservationID, testSSHPubKey); err != nil {
		t.Fatal(err)
	}
	_, err = c.Clone(ctx, scaleset.Action{ID: "0195a3f1-7b4d-7000-8000-000000000802"}, scaleset.CloneSpec{
		Target: id2, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	})
	if !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("Clone with all regions hitting PublicIPCountLimitReached = %v, want ErrQuotaExhausted", err)
	}
}

func TestReconcileAndReapOrphans(t *testing.T) {
	ctx := context.Background()
	c, backend, _ := openTestClient(t, "linux", nil)
	tpl, _ := c.GetTemplate(ctx, "")
	id := makeIdentity(c, "az-1", testResID1, testOpID1)
	_ = c.sshKeys.Set(id.ReservationID, testSSHPubKey)
	_, err := c.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Reconcile clone when VM exists.
	recClone, err := c.Reconcile(ctx, testOpID1, id, "clone", "")
	if err != nil || recClone.ProviderTaskID == "" || !recClone.AlreadySatisfied {
		t.Fatalf("Reconcile(clone) = (%+v, %v)", recClone, err)
	}
	// Reconcile start while stopped completes the interrupted start instead of looping forever.
	recStart, err := c.Reconcile(ctx, "0195a3f1-7b4d-7000-8000-000000000802", id, "start", "t-1")
	if err != nil || !recStart.AlreadySatisfied || recStart.VM == nil || recStart.VM.Status != "running" {
		t.Fatalf("Reconcile(start while stopped) = (%+v, %v), want running", recStart, err)
	}

	// Seed stale unattached NIC, PIP, Disk, and an unmanaged NIC (should NOT be deleted).
	staleTime := c.now().Add(-2 * time.Hour).Format(time.RFC3339)
	freshTime := c.now().Add(-10 * time.Minute).Format(time.RFC3339)
	backend.nics[resKey("rg-ra8ci-runners-eastus2", "orphan-nic")] = armnetwork.Interface{
		Name: ptr("orphan-nic"),
		Tags: map[string]*string{tagManagedBy: ptr(tagManagedByVal), tagCreatedAt: ptr(staleTime)},
	}
	backend.nics[resKey("rg-ra8ci-runners-eastus2", "unmanaged-nic")] = armnetwork.Interface{
		Name: ptr("unmanaged-nic"),
		Tags: map[string]*string{tagCreatedAt: ptr(staleTime)},
	}
	backend.pips[resKey("rg-ra8ci-runners-eastus2", "orphan-pip")] = armnetwork.PublicIPAddress{
		Name: ptr("orphan-pip"),
		Tags: map[string]*string{tagManagedBy: ptr(tagManagedByVal), tagCreatedAt: ptr(staleTime)},
	}
	backend.disks[resKey("rg-ra8ci-runners-eastus2", "orphan-disk")] = armcompute.Disk{
		Name: ptr("orphan-disk"),
		Tags: map[string]*string{tagManagedBy: ptr(tagManagedByVal), tagCreatedAt: ptr(staleTime)},
	}
	backend.disks[resKey("rg-ra8ci-runners-eastus2", "fresh-disk")] = armcompute.Disk{
		Name: ptr("fresh-disk"),
		Tags: map[string]*string{tagManagedBy: ptr(tagManagedByVal), tagCreatedAt: ptr(freshTime)},
	}

	// Age the VM in centralus past 90m so ReapOrphans deletes it too.
	vm := backend.vms[resKey("rg-ra8ci-runners-centralus", id.Name)]
	vm.Tags[tagCreatedAt] = ptr(staleTime)
	backend.vms[resKey("rg-ra8ci-runners-centralus", id.Name)] = vm

	rep, err := c.ReapOrphans(ctx, 90*time.Minute)
	if err != nil {
		t.Fatalf("ReapOrphans error = %v", err)
	}
	if rep.VMsDeleted != 1 || rep.NICsDeleted != 1 || rep.PublicIPsDeleted != 1 || rep.DisksDeleted != 1 {
		t.Fatalf("unexpected ReapReport: %+v", rep)
	}
	if _, ok := backend.nics[resKey("rg-ra8ci-runners-eastus2", "unmanaged-nic")]; !ok {
		t.Fatal("ReapOrphans deleted unmanaged NIC")
	}
	if _, ok := backend.disks[resKey("rg-ra8ci-runners-eastus2", "fresh-disk")]; !ok {
		t.Fatal("ReapOrphans deleted fresh disk")
	}

	// Reconcile destroy after VM is gone succeeds.
	recDestroy, err := c.Reconcile(ctx, testOpID3, id, "destroy", "")
	if err != nil || recDestroy.ProviderTaskID == "" || !recDestroy.AlreadySatisfied {
		t.Fatalf("Reconcile(destroy) = (%+v, %v)", recDestroy, err)
	}
}

func TestScaleSetQuotaIsolation(t *testing.T) {
	ctx := context.Background()
	c, backend, _ := openTestClient(t, "linux", func(cfg *ProviderConfig) {
		cfg.ScaleSet = "ra8-ci-win-emu"
		cfg.MaxConcurrentVMs = 1
		cfg.MaxTotalVCPUs = 4
	})

	// Seed a VM owned by a different scale set filling centralus's 4-vCPU quota.
	// It must count toward regional vCPU usage (forcing failover to eastus2)
	// without counting against this scale set's MaxConcurrentVMs or MaxTotalVCPUs.
	backend.vms[resKey("rg-ra8ci-runners-centralus", "other-ss-vm-1")] = armcompute.VirtualMachine{
		Name: ptr("other-ss-vm-1"),
		Properties: &armcompute.VirtualMachineProperties{
			HardwareProfile: &armcompute.HardwareProfile{
				VMSize: ptr(armcompute.VirtualMachineSizeTypesStandardF4SV2),
			},
		},
		Tags: map[string]*string{
			tagManagedBy: ptr(tagManagedByVal),
			tagScaleSet:  ptr("ra8-ci-fw"),
		},
	}

	tpl, err := c.GetTemplate(ctx, c.topology.TemplateID)
	if err != nil {
		t.Fatal(err)
	}
	id := makeIdentity(c, "az-1", testResID1, testOpID1)
	_ = c.sshKeys.Set(id.ReservationID, testSSHPubKey)
	if _, err := c.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatalf("Clone failed when only another scale set held quota: %v", err)
	}
	if _, ok := backend.vms[resKey("rg-ra8ci-runners-eastus2", id.Name)]; !ok {
		t.Fatal("expected Clone to fail over to eastus2 because centralus regional quota is full")
	}
}

func TestPowerOffUsesSkipShutdown(t *testing.T) {
	cases := []struct {
		guestOS       string
		wantCloneSkip bool
		wantStopSkip  bool
	}{
		{guestOS: "windows", wantCloneSkip: true, wantStopSkip: true},
		{guestOS: "linux", wantCloneSkip: false, wantStopSkip: true},
	}
	for _, tc := range cases {
		t.Run(tc.guestOS, func(t *testing.T) {
			ctx := context.Background()
			c, backend, _ := openTestClient(t, tc.guestOS, nil)
			tpl, err := c.GetTemplate(ctx, c.topology.TemplateID)
			if err != nil {
				t.Fatal(err)
			}
			id := makeIdentity(c, "az-1", testResID1, testOpID1)
			_ = c.sshKeys.Set(id.ReservationID, testSSHPubKey)
			if _, err := c.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
				Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
			}); err != nil {
				t.Fatalf("Clone: %v", err)
			}
			if _, err := c.Start(ctx, scaleset.Action{ID: "0195a3f1-7b4d-7000-8000-000000000802"}, id); err != nil {
				t.Fatalf("Start: %v", err)
			}
			idle := scaleset.IdleProof{
				InstanceID: "az-1", ReservationID: id.ReservationID, EvidenceID: testEvidenceID,
				ObservedAt: c.now(), Drained: true, NoActiveJob: true,
			}
			if _, err := c.Stop(ctx, scaleset.Action{ID: testOpID3}, id, idle); err != nil {
				t.Fatalf("Stop: %v", err)
			}
			if len(backend.powerOffSkipShutdowns) != 2 {
				t.Fatalf("powerOffCount = %d, want 2", len(backend.powerOffSkipShutdowns))
			}
			if backend.powerOffSkipShutdowns[0] != tc.wantCloneSkip {
				t.Fatalf("Clone PowerOffVM skipShutdown = %v, want %v", backend.powerOffSkipShutdowns[0], tc.wantCloneSkip)
			}
			if backend.powerOffSkipShutdowns[1] != tc.wantStopSkip {
				t.Fatalf("Stop PowerOffVM skipShutdown = %v, want %v", backend.powerOffSkipShutdowns[1], tc.wantStopSkip)
			}
		})
	}
}

func TestConcurrentClonePicksDistinctRegions(t *testing.T) {
	ctx := context.Background()
	c, backend, _ := openTestClient(t, "linux", func(cfg *ProviderConfig) {
		cfg.MaxConcurrentVMs = 4
		cfg.MaxTotalVCPUs = 16
		cfg.AllowedSlots = []string{"az-1", "az-2", "az-3", "az-4"}
		for _, loc := range []string{"westus2", "eastus"} {
			cfg.Regions = append(cfg.Regions, RegionConfig{
				Location:      loc,
				ResourceGroup: "rg-ra8ci-runners-" + loc,
				SubnetID:      "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-ra8ci-runners-" + loc + "/providers/Microsoft.Network/virtualNetworks/vnet-ra8ci-" + loc + "/subnets/snet-runners",
				VMSize:        "Standard_D4ads_v7",
				MaxVCPUs:      4,
				VCPUsPerVM:    4,
				PublicIP:      true,
				PublicIPSKU:   "Standard",
			})
		}
	})
	_ = backend
	tpl, err := c.GetTemplate(ctx, c.topology.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}

	slots := []string{"az-1", "az-2", "az-3", "az-4"}
	resIDs := []string{
		"01967c00-0000-7000-8000-000000000101",
		"01967c00-0000-7000-8000-000000000102",
		"01967c00-0000-7000-8000-000000000103",
		"01967c00-0000-7000-8000-000000000104",
	}
	opIDs := []string{
		"01967c00-0000-7000-8000-000000000201",
		"01967c00-0000-7000-8000-000000000202",
		"01967c00-0000-7000-8000-000000000203",
		"01967c00-0000-7000-8000-000000000204",
	}

	type cloneRes struct {
		loc string
		err error
	}
	results := make([]cloneRes, 4)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		id := makeIdentity(c, slots[i], resIDs[i], opIDs[i])
		if err := c.sshKeys.Set(id.ReservationID, testSSHPubKey); err != nil {
			t.Fatalf("sshKeys.Set: %v", err)
		}
		wg.Add(1)
		go func(idx int, target scaleset.Identity) {
			defer wg.Done()
			action := scaleset.Action{ID: target.CreationOperationID}
			spec := scaleset.CloneSpec{
				Target:         target,
				TemplateID:     c.topology.TemplateID,
				TemplateName:   c.topology.TemplateName,
				TemplateDigest: tpl.ConfigDigest,
			}
			_, err := c.Clone(ctx, action, spec)
			loc := ""
			if r, ok := c.getVMRegion(target.Name); ok {
				loc = r.Location
			}
			results[idx] = cloneRes{loc: loc, err: err}
		}(i, id)
	}
	wg.Wait()

	seen := make(map[string]bool)
	for i, r := range results {
		if r.err != nil {
			t.Fatalf("concurrent Clone[%d] failed: %v", i, r.err)
		}
		if r.loc == "" {
			t.Fatalf("concurrent Clone[%d] missing region assignment", i)
		}
		if seen[r.loc] {
			t.Fatalf("duplicate region %q picked across concurrent Clone calls (%+v)", r.loc, results)
		}
		seen[r.loc] = true
	}
}

func TestSplitQuotaAndAllocationCooldowns(t *testing.T) {
	ctx := context.Background()
	c, backend, advanceNow := openTestClient(t, "linux", func(cfg *ProviderConfig) {
		cfg.MaxTotalVCPUs = 8
		cfg.MaxConcurrentVMs = 2
		cfg.CooldownSeconds = 0
		cfg.AllocationCooldownSeconds = 0
	})
	if c.cfg.CooldownSeconds != defaultCooldownSeconds {
		t.Fatalf("default CooldownSeconds = %d, want %d", c.cfg.CooldownSeconds, defaultCooldownSeconds)
	}
	if c.cfg.AllocationCooldownSeconds != defaultAllocationCooldownSeconds {
		t.Fatalf("default AllocationCooldownSeconds = %d, want %d", c.cfg.AllocationCooldownSeconds, defaultAllocationCooldownSeconds)
	}
	tpl, err := c.GetTemplate(ctx, "")
	if err != nil {
		t.Fatal(err)
	}

	// AllocationFailed in centralus triggers longer allocation_cooldown_seconds (120s).
	backend.createVMErrByRG["rg-ra8ci-runners-centralus"] = &azcore.ResponseError{
		StatusCode: http.StatusConflict,
		ErrorCode:  "AllocationFailed",
	}
	id1 := makeIdentity(c, "az-1", testResID1, testOpID1)
	if err := c.sshKeys.Set(id1.ReservationID, testSSHPubKey); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id1, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatalf("Clone failover error = %v", err)
	}
	delete(backend.createVMErrByRG, "rg-ra8ci-runners-centralus")

	// Still in allocation cooldown after 45s (past 30s quota cooldown, before 120s stockout cooldown).
	advanceNow(c.now().Add(45 * time.Second))
	if !c.inCooldown("centralus", c.now()) {
		t.Fatal("expected centralus to remain in allocation cooldown at 45s")
	}
	// Clears after 120s total.
	advanceNow(c.now().Add(80 * time.Second))
	if c.inCooldown("centralus", c.now()) {
		t.Fatal("expected centralus allocation cooldown to expire after 125s")
	}

	// Clean Destroy must not apply any cooldown to eastus2.
	obs, err := c.Get(ctx, id1)
	if err != nil {
		t.Fatalf("Get before destroy: %v", err)
	}
	if _, err := c.Destroy(ctx, scaleset.Action{ID: "0195a3f1-7b4d-7000-8000-000000000802"}, id1, scaleset.DestroyProof{
		IdleProof: scaleset.IdleProof{
			InstanceID:    id1.InstanceID,
			ReservationID: id1.ReservationID,
			EvidenceID:    testEvidenceID,
			Drained:       true,
			NoActiveJob:   true,
			ObservedAt:    c.now(),
		},
		ApprovalID:           testApprovalID,
		RunnerDeregistered:   true,
		StateReconciled:      true,
		ExpectedConfigDigest: obs.ConfigDigest,
	}); err != nil {
		t.Fatalf("Destroy error = %v", err)
	}
	if c.inCooldown("eastus2", c.now()) {
		t.Fatal("clean Destroy must not put eastus2 into cooldown")
	}

	// HTTP 429 rate-limit triggers shorter quota cooldown (30s).
	backend.createVMErrByRG["rg-ra8ci-runners-centralus"] = &azcore.ResponseError{
		StatusCode: http.StatusTooManyRequests,
		ErrorCode:  "TooManyRequests",
	}
	res2 := "01945000-0000-7000-8000-000000000021"
	op2 := "01945000-0000-7000-8000-000000000022"
	id2 := makeIdentity(c, "az-2", res2, op2)
	if err := c.sshKeys.Set(res2, testSSHPubKey); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Clone(ctx, scaleset.Action{ID: op2}, scaleset.CloneSpec{
		Target: id2, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatalf("Clone 429 failover error = %v", err)
	}
	delete(backend.createVMErrByRG, "rg-ra8ci-runners-centralus")
	if !c.inCooldown("centralus", c.now()) {
		t.Fatal("expected centralus to be in cooldown immediately after 429")
	}
	advanceNow(c.now().Add(31 * time.Second))
	if c.inCooldown("centralus", c.now()) {
		t.Fatal("expected 429 cooldown to expire after 31s")
	}
}

func TestParallelRegionListingAndFindVM(t *testing.T) {
	ctx := context.Background()
	extraRegions := []string{
		"westus2", "eastus", "northcentralus", "southcentralus",
		"westus", "westcentralus", "canadacentral", "canadaeast",
		"ukwest", "swedencentral", "italynorth", "brazilsouth",
	}
	c, _, _ := openTestClient(t, "linux", func(cfg *ProviderConfig) {
		cfg.MaxConcurrentVMs = 14
		cfg.MaxTotalVCPUs = 56
		cfg.AllowedSlots = nil
		cfg.AutoSlots = true
		cfg.SlotPrefix = "az-"
		for _, loc := range extraRegions {
			cfg.Regions = append(cfg.Regions, RegionConfig{
				Location:             loc,
				ResourceGroup:        "rg-ra8ci-runners-" + loc,
				SubnetID:             testSubnetID(loc),
				VMSize:               "Standard_D4alds_v7",
				MaxVCPUs:             4,
				VCPUsPerVM:           4,
				EphemeralOSPlacement: "NvmeDisk",
				PublicIP:             true,
				PublicIPSKU:          "Standard",
			})
		}
	})
	tpl, err := c.GetTemplate(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	id1 := makeIdentity(c, "az-1", testResID1, testOpID1)
	if err := c.sshKeys.Set(id1.ReservationID, testSSHPubKey); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id1, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatalf("Clone across 14 regions: %v", err)
	}

	avail, err := c.AvailableSlots(ctx)
	if err != nil {
		t.Fatalf("AvailableSlots: %v", err)
	}
	if avail != 13 {
		t.Fatalf("AvailableSlots = %d, want 13", avail)
	}
	occupied, err := c.OccupiedInstances(ctx)
	if err != nil {
		t.Fatalf("OccupiedInstances: %v", err)
	}
	if len(occupied) != 1 || occupied[0] != "az-1" {
		t.Fatalf("OccupiedInstances = %v, want [az-1]", occupied)
	}

	// Clear cached VM region so findVM performs parallel cross-region lookup.
	c.clearVMRegion(id1.Name)
	foundRegion, foundVM, err := c.findVM(ctx, id1.Name)
	if err != nil {
		t.Fatalf("findVM after cache clear: %v", err)
	}
	if foundRegion.Location != "centralus" || ptrStr(foundVM.Name) != id1.Name {
		t.Fatalf("unexpected findVM result: region=%s name=%s", foundRegion.Location, ptrStr(foundVM.Name))
	}
}

func TestReconcileCloneStoppingForcesPowerOff(t *testing.T) {
	ctx := context.Background()
	c, backend, _ := openTestClient(t, "linux", nil)
	tpl, err := c.GetTemplate(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	id := makeIdentity(c, "az-1", testResID1, testOpID1)
	if err := c.sshKeys.Set(id.ReservationID, testSSHPubKey); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatalf("Clone: %v", err)
	}
	key := resKey("rg-ra8ci-runners-centralus", id.Name)
	vm := backend.vms[key]
	setVMPowerState(&vm, "PowerState/stopping")
	backend.vms[key] = vm
	backend.powerOffSkipShutdowns = nil

	rec, err := c.Reconcile(ctx, testOpID1, id, "clone", "")
	if err != nil || !rec.AlreadySatisfied {
		t.Fatalf("Reconcile(clone while stopping) = (%+v, %v)", rec, err)
	}
	if len(backend.powerOffSkipShutdowns) != 1 || !backend.powerOffSkipShutdowns[0] {
		t.Fatalf("expected Reconcile PowerOffVM skipShutdown=true, got %v", backend.powerOffSkipShutdowns)
	}
	if rec.VM == nil || rec.VM.Status != "stopped" {
		t.Fatalf("expected stopped VM after forced power-off, got %+v", rec.VM)
	}
}
