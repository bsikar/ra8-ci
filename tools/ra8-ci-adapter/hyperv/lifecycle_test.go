// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

const (
	testResID1     = "11111111-1111-4111-8111-111111111111"
	testResID2     = "22222222-2222-4222-8222-222222222222"
	testOpID1      = "33333333-3333-4333-8333-333333333333"
	testOpID2      = "44444444-4444-4444-8444-444444444444"
	testOpID3      = "55555555-5555-4555-8555-555555555555"
	testOpID4      = "66666666-6666-4666-8666-666666666666"
	testEvidenceID = "77777777-7777-4777-8777-777777777777"
	testApprovalID = "88888888-8888-4888-8888-888888888888"
	testSSHPubKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestHyperVRunnerKey ra8ci@test"
)

type fakeHost struct {
	mu           sync.Mutex
	name         string
	status       HostStatus
	probeErr     error
	template     TemplateInfo
	templateErr  error
	switches     map[string]bool
	vms          map[string]HostVM
	files        map[string]OrphanFile
	ipByVM       map[string][]string
	ipCallCount  map[string]int
	createErr    error
	createHook   func(ctx context.Context, req CreateVMRequest) error
	destroyedVMs []string
}

func newFakeHost(name string) *fakeHost {
	return &fakeHost{
		name: name,
		status: HostStatus{
			Host:         name,
			Role:         string(RoleDesktopPro),
			Draining:     false,
			FreeMemoryMB: 24576,
			FreeDiskGB:   250,
		},
		template: TemplateInfo{
			Path:      `D:\Hyper-V\Templates\ra8-debian12-base.vhdx`,
			Exists:    true,
			ReadOnly:  true,
			SizeBytes: 1 << 30,
			SHA256:    testTemplateSHA,
		},
		switches: map[string]bool{
			"External-2.5GbE": true,
			"External-10GbE":  true,
			"Default Switch":  true,
		},
		vms:         make(map[string]HostVM),
		files:       make(map[string]OrphanFile),
		ipByVM:      make(map[string][]string),
		ipCallCount: make(map[string]int),
	}
}

func (f *fakeHost) ProbeHost(_ context.Context, host HostConfig) (HostStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.probeErr != nil {
		return HostStatus{}, f.probeErr
	}
	st := f.status
	if st.Host == "" {
		st.Host = host.Name
	}
	if st.Role == "" {
		st.Role = host.Role
	}
	running := 0
	for _, vm := range f.vms {
		if vm.NormalizedState() == "running" {
			running++
		}
	}
	st.RunningVMCount = running
	return st, nil
}

func (f *fakeHost) VerifyTemplate(_ context.Context, _ HostConfig, _ string) (TemplateInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.templateErr != nil {
		return TemplateInfo{}, f.templateErr
	}
	return f.template, nil
}

func (f *fakeHost) SwitchPresent(_ context.Context, _ HostConfig, switchName string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.probeErr != nil {
		return false, f.probeErr
	}
	return f.switches[switchName], nil
}

func (f *fakeHost) ListManagedVMs(_ context.Context, _ HostConfig) ([]HostVM, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.probeErr != nil {
		return nil, f.probeErr
	}
	out := make([]HostVM, 0, len(f.vms))
	for _, vm := range f.vms {
		out = append(out, vm)
	}
	return out, nil
}

func (f *fakeHost) GetVM(_ context.Context, _ HostConfig, vmName string) (HostVM, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.probeErr != nil {
		return HostVM{}, f.probeErr
	}
	vm, ok := f.vms[vmName]
	if !ok {
		return HostVM{}, ErrNotFound
	}
	return vm, nil
}

func (f *fakeHost) CreateDiffVM(ctx context.Context, _ HostConfig, req CreateVMRequest) (HostVM, error) {
	f.mu.Lock()
	hook := f.createHook
	createErr := f.createErr
	f.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, req); err != nil {
			return HostVM{}, err
		}
	}
	if createErr != nil {
		return HostVM{}, createErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	vm := HostVM{
		Name:           req.Name,
		ID:             "vm-" + req.Name,
		State:          "Off",
		ProcessorCount: req.Cores,
		MemoryMB:       req.MemoryMB,
		Notes:          req.NotesJSON,
		VHDPaths:       []string{req.DiffVHDPath},
		DVDPaths:       []string{req.SeedISOPath},
	}
	f.vms[req.Name] = vm
	f.files[strings.ToLower(req.DiffVHDPath)] = OrphanFile{Path: req.DiffVHDPath, ModifiedAt: time.Now().UTC(), SizeBytes: 4096}
	f.files[strings.ToLower(req.SeedISOPath)] = OrphanFile{Path: req.SeedISOPath, ModifiedAt: time.Now().UTC(), SizeBytes: 2048}
	return vm, nil
}

func (f *fakeHost) StartVM(_ context.Context, _ HostConfig, vmName string) (HostVM, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	vm, ok := f.vms[vmName]
	if !ok {
		return HostVM{}, ErrNotFound
	}
	vm.State = "Running"
	f.vms[vmName] = vm
	return vm, nil
}

func (f *fakeHost) StopVM(_ context.Context, _ HostConfig, vmName string, _ bool) (HostVM, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	vm, ok := f.vms[vmName]
	if !ok {
		return HostVM{}, ErrNotFound
	}
	vm.State = "Off"
	f.vms[vmName] = vm
	return vm, nil
}

func (f *fakeHost) DestroyVM(_ context.Context, _ HostConfig, vmName string, artifacts VMArtifacts) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.destroyedVMs = append(f.destroyedVMs, vmName)
	delete(f.vms, vmName)
	delete(f.files, strings.ToLower(artifacts.DiffVHDPath))
	delete(f.files, strings.ToLower(artifacts.SeedISOPath))
	return nil
}

func (f *fakeHost) GetVMIPv4(_ context.Context, _ HostConfig, vmName string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.vms[vmName]; !ok {
		return "", ErrNotFound
	}
	seq := f.ipByVM[vmName]
	if len(seq) == 0 {
		return "192.0.2.100", nil
	}
	idx := f.ipCallCount[vmName]
	f.ipCallCount[vmName]++
	if idx >= len(seq) {
		idx = len(seq) - 1
	}
	return seq[idx], nil
}

func (f *fakeHost) ListOrphanVHDs(_ context.Context, _ HostConfig) ([]OrphanFile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]OrphanFile, 0, len(f.files))
	for _, file := range f.files {
		out = append(out, file)
	}
	return out, nil
}

func (f *fakeHost) RemoveFile(_ context.Context, _ HostConfig, path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := strings.ToLower(path)
	if _, ok := f.files[key]; !ok {
		return ErrNotFound
	}
	delete(f.files, key)
	return nil
}

func buildMixedFleetClient(t *testing.T) (*Client, labsupply.ResolvedTopology, map[string]*fakeHost) {
	t.Helper()
	raw := json.RawMessage(`{
		"pool_name": "hyperv-mixed",
		"guest_os": "linux",
		"template_name": "ra8-hv-debian12",
		"template_sha256": "` + testTemplateSHA + `",
		"user_name": "ra8ci",
		"cores": 4,
		"memory_mb": 8192,
		"scale_set": "ra8ci-linux-hv",
		"auto_slots": true,
		"slot_prefix": "hv-",
		"max_concurrent_vms": 4,
		"max_total_vcpus": 16,
		"hosts": [
			{
				"name": "srv-1",
				"role": "windows_server",
				"ssh_host": "198.51.100.21",
				"ssh_user": "ci-admin",
				"vswitch": "External-10GbE",
				"template_path": "D:\\Hyper-V\\Templates\\ra8-debian12-base.vhdx",
				"vhd_dir": "D:\\Hyper-V\\VHDs",
				"max_vcpus": 8,
				"max_memory_mb": 16384,
				"max_disk_gb": 20,
				"max_concurrent_vms": 2
			},
			{
				"name": "srv-2",
				"role": "windows_server",
				"ssh_host": "198.51.100.22",
				"ssh_user": "ci-admin",
				"vswitch": "External-10GbE",
				"template_path": "D:\\Hyper-V\\Templates\\ra8-debian12-base.vhdx",
				"vhd_dir": "D:\\Hyper-V\\VHDs",
				"max_vcpus": 8,
				"max_memory_mb": 16384,
				"max_disk_gb": 20,
				"max_concurrent_vms": 2
			},
			{
				"name": "win",
				"role": "desktop_pro",
				"ssh_host": "198.51.100.12",
				"ssh_user": "ci-admin",
				"vswitch": "External-2.5GbE",
				"template_path": "D:\\Hyper-V\\Templates\\ra8-debian12-base.vhdx",
				"vhd_dir": "D:\\Hyper-V\\VHDs",
				"max_vcpus": 8,
				"max_memory_mb": 16384,
				"max_disk_gb": 20,
				"max_concurrent_vms": 2
			}
		]
	}`)
	topo, err := (Driver{}).ResolveConfig(raw)
	if err != nil {
		t.Fatalf("ResolveConfig: %v", err)
	}
	fakes := map[string]*fakeHost{
		"srv-1": newFakeHost("srv-1"),
		"srv-2": newFakeHost("srv-2"),
		"win":   newFakeHost("win"),
	}
	fakes["srv-1"].status.Role = string(RoleWindowsServer)
	fakes["srv-2"].status.Role = string(RoleWindowsServer)
	fakes["win"].status.Role = string(RoleDesktopPro)

	cfg := topo.ProviderParsed.(*ProviderConfig)
	keys := newReservationSSHKeyStore()
	client, err := New(*cfg, topo, func(h HostConfig) (HostExecutor, error) {
		return fakes[h.Name], nil
	}, keys)
	if err != nil {
		t.Fatalf("New client: %v", err)
	}
	client.ipPollInterval = time.Millisecond
	client.ipPollTimeout = 200 * time.Millisecond
	return client, topo, fakes
}

func makeIdentity(topo labsupply.ResolvedTopology, slot, resID, opID, jobID string) scaleset.Identity {
	prof := topo.Profiles[slot]
	labels := map[string]string{}
	if jobID != "" {
		labels["job_id"] = jobID
	}
	return scaleset.Identity{
		InstanceID:          slot,
		Location:            topo.Location,
		Scope:               topo.Scope,
		Storage:             topo.Storage,
		Name:                prof.Name,
		Labels:              labels,
		ReservationID:       resID,
		CreationOperationID: opID,
		RunID:               "run-1001",
	}
}

func TestFullDifferencingVMLifecycleAndPolling(t *testing.T) {
	ctx := context.Background()
	client, topo, fakes := buildMixedFleetClient(t)
	now := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	client.now = func() time.Time { return now }

	tpl, err := client.GetTemplate(ctx, topo.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	if !tpl.Template || tpl.Status != "stopped" || !digestPattern.MatchString(tpl.ConfigDigest) {
		t.Fatalf("unexpected template: %+v", tpl)
	}

	if err := client.sshKeys.Set(testResID1, testSSHPubKey); err != nil {
		t.Fatalf("Set SSH key: %v", err)
	}
	id := makeIdentity(topo, "hv-1", testResID1, testOpID1, "job-9001")

	// Clone lands on highest-priority windows_server (srv-1) in Off/stopped state.
	cloneRes, err := client.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target:         id,
		TemplateID:     topo.TemplateID,
		TemplateName:   topo.TemplateName,
		TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil {
		t.Fatalf("Clone: %v", err)
	}
	if cloneRes.AlreadySatisfied || cloneRes.VM == nil || cloneRes.VM.Status != "stopped" {
		t.Fatalf("unexpected Clone result: %+v", cloneRes)
	}
	vmOnSrv1, exists := fakes["srv-1"].vms[id.Name]
	if !exists {
		t.Fatalf("expected VM %q placed on srv-1", id.Name)
	}
	if notes := vmOnSrv1.ParsedNotes(); notes == nil || notes.JobID != "job-9001" || !notes.IsManaged() {
		t.Fatalf("unexpected VM notes: %+v", notes)
	}

	// Idempotent Clone returns AlreadySatisfied.
	again, err := client.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target:         id,
		TemplateID:     topo.TemplateID,
		TemplateName:   topo.TemplateName,
		TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil || !again.AlreadySatisfied {
		t.Fatalf("idempotent Clone = (%+v, %v), want AlreadySatisfied", again, err)
	}

	// OccupiedInstances reports hv-1.
	occ, err := client.OccupiedInstances(ctx)
	if err != nil || len(occ) != 1 || occ[0] != "hv-1" {
		t.Fatalf("OccupiedInstances = (%v, %v)", occ, err)
	}

	// Start powers on the VM.
	startRes, err := client.Start(ctx, scaleset.Action{ID: testOpID2}, id)
	if err != nil || startRes.VM == nil || startRes.VM.Status != "running" {
		t.Fatalf("Start = (%+v, %v)", startRes, err)
	}

	// ResolveGuestSSH polls past empty and link-local 169.254.* until DHCP IP appears.
	fakes["srv-1"].ipByVM[id.Name] = []string{"", "169.254.10.5", "192.0.2.42"}
	sshTarget, err := client.ResolveGuestSSH(ctx, "hv-1", topo.Profiles["hv-1"])
	if err != nil {
		t.Fatalf("ResolveGuestSSH: %v", err)
	}
	if sshTarget.Host != "192.0.2.42" || sshTarget.Port != 22 || sshTarget.User != "ra8ci" {
		t.Fatalf("unexpected SSH target: %+v", sshTarget)
	}

	// Stop refuses stale IdleProof.
	staleProof := scaleset.IdleProof{
		InstanceID:    "hv-1",
		ReservationID: testResID1,
		EvidenceID:    testEvidenceID,
		ObservedAt:    now.Add(-45 * time.Second),
		Drained:       true,
		NoActiveJob:   true,
	}
	if _, err := client.Stop(ctx, scaleset.Action{ID: testOpID3}, id, staleProof); !errors.Is(err, ErrDenied) {
		t.Fatalf("stale Stop error = %v, want ErrDenied", err)
	}

	freshProof := staleProof
	freshProof.ObservedAt = now.Add(-2 * time.Second)
	stopRes, err := client.Stop(ctx, scaleset.Action{ID: testOpID3}, id, freshProof)
	if err != nil || stopRes.VM == nil || stopRes.VM.Status != "stopped" {
		t.Fatalf("Stop = (%+v, %v)", stopRes, err)
	}

	// Destroy refuses digest mismatch.
	badDestroy := scaleset.DestroyProof{
		IdleProof:            freshProof,
		ApprovalID:           testApprovalID,
		ExpectedConfigDigest: "0000000000000000000000000000000000000000",
		RunnerDeregistered:   true,
		StateReconciled:      true,
	}
	if _, err := client.Destroy(ctx, scaleset.Action{ID: testOpID4}, id, badDestroy); !errors.Is(err, ErrConflict) {
		t.Fatalf("bad digest Destroy = %v, want ErrConflict", err)
	}

	// Valid Destroy removes VM, diff VHDX, and seed ISO.
	goodDestroy := badDestroy
	goodDestroy.ExpectedConfigDigest = stopRes.VM.ConfigDigest
	if _, err := client.Destroy(ctx, scaleset.Action{ID: testOpID4}, id, goodDestroy); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if len(fakes["srv-1"].vms) != 0 || len(fakes["srv-1"].files) != 0 {
		t.Fatalf("leftover state after Destroy: vms=%d files=%d", len(fakes["srv-1"].vms), len(fakes["srv-1"].files))
	}
	if _, ok := client.sshKeys.Get(testResID1); ok {
		t.Fatal("expected reservation SSH key evicted after Destroy")
	}
}

func TestDesktopProDrainPreemptionAndMultiHostPlacement(t *testing.T) {
	ctx := context.Background()
	client, topo, fakes := buildMixedFleetClient(t)
	now := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	client.now = func() time.Time { return now }
	tpl, err := client.GetTemplate(ctx, topo.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}

	// Initially: srv-1 (2) + srv-2 (2) + win (2) = 6 raw, capped at pool max_concurrent_vms=4.
	avail, err := client.AvailableSlots(ctx)
	if err != nil || avail != 4 {
		t.Fatalf("initial AvailableSlots = (%d, %v), want 4", avail, err)
	}

	// Place 1st VM -> srv-1 (priority 10). Place 2nd VM -> srv-2 (priority 10, lower utilization than srv-1!).
	for i, tc := range []struct {
		slot, res, op, wantHost string
	}{
		{"hv-1", testResID1, testOpID1, "srv-1"},
		{"hv-2", testResID2, testOpID2, "srv-2"},
	} {
		_ = client.sshKeys.Set(tc.res, testSSHPubKey)
		id := makeIdentity(topo, tc.slot, tc.res, tc.op, fmt.Sprintf("job-%d", i))
		if _, err := client.Clone(ctx, scaleset.Action{ID: tc.op}, scaleset.CloneSpec{
			Target: id, TemplateID: topo.TemplateID, TemplateName: topo.TemplateName, TemplateDigest: tpl.ConfigDigest,
		}); err != nil {
			t.Fatalf("Clone %s: %v", tc.slot, err)
		}
		if _, ok := fakes[tc.wantHost].vms[id.Name]; !ok {
			t.Fatalf("expected %s on %s", id.Name, tc.wantHost)
		}
	}

	// Saturate both servers (each max_concurrent_vms=2) and trigger Apollo gaming drain on win.
	fakes["srv-1"].status.FreeMemoryMB = 4096 // below 8192 MB needed for a 2nd VM
	fakes["srv-2"].status.FreeMemoryMB = 4096
	fakes["win"].status.Draining = true
	fakes["win"].status.ApolloStreaming = true
	fakes["win"].status.Reasons = []string{"apollo_streaming"}

	// AvailableSlots must be 0 when servers are full and desktop_pro is draining.
	avail, err = client.AvailableSlots(ctx)
	if err != nil || avail != 0 {
		t.Fatalf("draining AvailableSlots = (%d, %v), want 0", avail, err)
	}

	// Existing VMs on srv-1 and srv-2 are completely untouched!
	if len(fakes["srv-1"].vms) != 1 || len(fakes["srv-2"].vms) != 1 {
		t.Fatal("draining desktop must not affect existing VMs on servers")
	}

	// Clone must refuse placement while win is draining and servers have no headroom.
	res3 := "99999999-9999-4999-8999-999999999999"
	op3 := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	_ = client.sshKeys.Set(res3, testSSHPubKey)
	id3 := makeIdentity(topo, "hv-3", res3, op3, "job-3")
	if _, err := client.Clone(ctx, scaleset.Action{ID: op3}, scaleset.CloneSpec{
		Target: id3, TemplateID: topo.TemplateID, TemplateName: topo.TemplateName, TemplateDigest: tpl.ConfigDigest,
	}); !errors.Is(err, ErrUnavailable) || !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("Clone during drain = %v, want ErrUnavailable+ErrQuotaExhausted", err)
	}

	// Once gaming ends and cooldown passes, win accepts burst VM cleanly.
	fakes["win"].status.Draining = false
	fakes["win"].status.ApolloStreaming = false
	fakes["win"].status.Reasons = nil
	now = now.Add(2 * time.Minute)
	if _, err := client.Clone(ctx, scaleset.Action{ID: op3}, scaleset.CloneSpec{
		Target: id3, TemplateID: topo.TemplateID, TemplateName: topo.TemplateName, TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatalf("Clone onto idle desktop after cooldown: %v", err)
	}
	if _, ok := fakes["win"].vms[id3.Name]; !ok {
		t.Fatalf("expected %s placed on win after drain ended", id3.Name)
	}
}

func TestCloneFailoverAndRollbackOnCreateErrorAndCancel(t *testing.T) {
	ctx := context.Background()
	client, topo, fakes := buildMixedFleetClient(t)
	tpl, err := client.GetTemplate(ctx, topo.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}

	// srv-1 fails CreateDiffVM -> rolls back partial resources and fails over to srv-2.
	fakes["srv-1"].createErr = fmt.Errorf("%w: disk busy", ErrUnavailable)
	_ = client.sshKeys.Set(testResID1, testSSHPubKey)
	id1 := makeIdentity(topo, "hv-1", testResID1, testOpID1, "job-failover")
	res, err := client.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id1, TemplateID: topo.TemplateID, TemplateName: topo.TemplateName, TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil || res.VM == nil {
		t.Fatalf("failover Clone failed: (%+v, %v)", res, err)
	}
	if len(fakes["srv-1"].destroyedVMs) != 1 || fakes["srv-1"].destroyedVMs[0] != id1.Name {
		t.Fatalf("expected rollback DestroyVM on srv-1, got %v", fakes["srv-1"].destroyedVMs)
	}
	if _, ok := fakes["srv-2"].vms[id1.Name]; !ok {
		t.Fatalf("expected failover placement on srv-2")
	}

	// Mid-provision cancellation rolls back cleanly and returns UnknownOutcomeError.
	cancelCtx, cancel := context.WithCancel(ctx)
	fakes["srv-2"].createHook = func(_ context.Context, _ CreateVMRequest) error {
		cancel()
		return context.Canceled
	}
	_ = client.sshKeys.Set(testResID2, testSSHPubKey)
	id2 := makeIdentity(topo, "hv-2", testResID2, testOpID2, "job-cancel")
	_, err = client.Clone(cancelCtx, scaleset.Action{ID: testOpID2}, scaleset.CloneSpec{
		Target: id2, TemplateID: topo.TemplateID, TemplateName: topo.TemplateName, TemplateDigest: tpl.ConfigDigest,
	})
	if !errors.Is(err, ErrUnknownOutcome) {
		t.Fatalf("cancelled Clone error = %v, want ErrUnknownOutcome", err)
	}
	if len(fakes["srv-2"].destroyedVMs) != 1 || fakes["srv-2"].destroyedVMs[0] != id2.Name {
		t.Fatalf("expected rollback on cancelled host srv-2, got %v", fakes["srv-2"].destroyedVMs)
	}
}

func TestUnmanagedVMProtectionAndReconcile(t *testing.T) {
	ctx := context.Background()
	client, topo, fakes := buildMixedFleetClient(t)
	now := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	client.now = func() time.Time { return now }

	id := makeIdentity(topo, "hv-1", testResID1, testOpID1, "job-1")
	// Plant an unmanaged personal VM colliding with the slot name.
	fakes["win"].vms[id.Name] = HostVM{
		Name:  id.Name,
		State: "Running",
		Notes: "Personal workstation VM - DO NOT TOUCH",
	}

	if _, err := client.Get(ctx, id); !errors.Is(err, ErrConflict) {
		t.Fatalf("Get unmanaged VM = %v, want ErrConflict", err)
	}
	proof := scaleset.IdleProof{
		InstanceID: "hv-1", ReservationID: testResID1, EvidenceID: testEvidenceID,
		ObservedAt: now, Drained: true, NoActiveJob: true,
	}
	if _, err := client.Stop(ctx, scaleset.Action{ID: testOpID2}, id, proof); !errors.Is(err, ErrConflict) {
		t.Fatalf("Stop unmanaged VM = %v, want ErrConflict", err)
	}

	// Replace with managed stopped VM and exercise Reconcile("start"), ("stop"), ("destroy").
	notes, _ := json.Marshal(VMNotes{
		ManagedBy:           managedByValue,
		ReservationID:       testResID1,
		CreationOperationID: testOpID1,
		InstanceID:          "hv-1",
		ConfigDigest:        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		CreatedAt:           now.Format(time.RFC3339),
	})
	fakes["win"].vms[id.Name] = HostVM{Name: id.Name, State: "Off", Notes: string(notes)}

	recStart, err := client.Reconcile(ctx, testOpID2, id, "start", "")
	if err != nil || recStart.VM == nil || recStart.VM.Status != "running" {
		t.Fatalf("Reconcile(start) = (%+v, %v)", recStart, err)
	}
	if _, err := client.Reconcile(ctx, testOpID3, id, "stop", "hv-stop-prev"); !errors.Is(err, ErrSettling) {
		t.Fatalf("Reconcile(stop, with taskID) = %v, want ErrSettling", err)
	}
	recStop, err := client.Reconcile(ctx, testOpID3, id, "stop", "")
	if err != nil || recStop.VM == nil || recStop.VM.Status != "stopped" {
		t.Fatalf("Reconcile(stop, no taskID) = (%+v, %v)", recStop, err)
	}
	if _, err := client.Reconcile(ctx, testOpID4, id, "destroy", ""); !errors.Is(err, ErrSettling) {
		t.Fatalf("Reconcile(destroy while present) = %v, want ErrSettling", err)
	}
	delete(fakes["win"].vms, id.Name)
	fakes["win"].files[strings.ToLower(artifactsForVM(client.cfg.Hosts[2], id.Name).DiffVHDPath)] = OrphanFile{
		Path: artifactsForVM(client.cfg.Hosts[2], id.Name).DiffVHDPath,
	}
	if _, err := client.Reconcile(ctx, testOpID4, id, "destroy", ""); err != nil {
		t.Fatalf("Reconcile(destroy absent): %v", err)
	}
	if len(fakes["win"].files) != 0 {
		t.Fatalf("expected leftover diff VHD cleaned on destroy reconcile, got %v", fakes["win"].files)
	}
}

func TestReapOrphansAndReapByJobID(t *testing.T) {
	ctx := context.Background()
	client, _, fakes := buildMixedFleetClient(t)
	now := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	client.now = func() time.Time { return now }

	makeNotes := func(jobID string, createdAt time.Time) string {
		raw, _ := json.Marshal(VMNotes{
			ManagedBy:     managedByValue,
			ScaleSet:      "ra8ci-linux-hv",
			ReservationID: testResID1,
			JobID:         jobID,
			CreatedAt:     createdAt.Format(time.RFC3339),
		})
		return string(raw)
	}

	// Old managed VM (2h old) -> should be reaped by ReapOrphans(30m).
	fakes["win"].vms["ra8-hv-old"] = HostVM{
		Name:     "ra8-hv-old",
		State:    "Running",
		Notes:    makeNotes("job-old", now.Add(-2*time.Hour)),
		VHDPaths: []string{`D:\Hyper-V\VHDs\ra8-hv-old.vhdx`},
	}
	// Fresh managed VM (5m old, job-cancel-me) -> preserved by ReapOrphans, reaped by ReapByJobID.
	fakes["srv-1"].vms["ra8-hv-fresh"] = HostVM{
		Name:     "ra8-hv-fresh",
		State:    "Running",
		Notes:    makeNotes("job-cancel-me", now.Add(-5*time.Minute)),
		VHDPaths: []string{`D:\Hyper-V\VHDs\ra8-hv-fresh.vhdx`},
	}
	// Unmanaged personal VM -> NEVER reaped!
	fakes["win"].vms["gaming-vm"] = HostVM{
		Name:  "gaming-vm",
		State: "Running",
		Notes: "My personal VM",
	}
	// Unattached old differencing VHDX & seed ISO + protected golden parent template + fresh unattached file.
	fakes["win"].files[strings.ToLower(`D:\Hyper-V\VHDs\ra8-hv-stray.vhdx`)] = OrphanFile{
		Path: `D:\Hyper-V\VHDs\ra8-hv-stray.vhdx`, ModifiedAt: now.Add(-2 * time.Hour),
	}
	fakes["win"].files[strings.ToLower(`D:\Hyper-V\VHDs\seeds\ra8-hv-stray-seed.iso`)] = OrphanFile{
		Path: `D:\Hyper-V\VHDs\seeds\ra8-hv-stray-seed.iso`, ModifiedAt: now.Add(-2 * time.Hour),
	}
	fakes["win"].files[strings.ToLower(`D:\Hyper-V\Templates\ra8-debian12-base.vhdx`)] = OrphanFile{
		Path: `D:\Hyper-V\Templates\ra8-debian12-base.vhdx`, ModifiedAt: now.Add(-48 * time.Hour),
	}
	fakes["srv-1"].files[strings.ToLower(`D:\Hyper-V\VHDs\ra8-hv-fresh.vhdx`)] = OrphanFile{
		Path: `D:\Hyper-V\VHDs\ra8-hv-fresh.vhdx`, ModifiedAt: now.Add(-2 * time.Hour),
	}

	report, err := client.ReapOrphans(ctx, 30*time.Minute)
	if err != nil {
		t.Fatalf("ReapOrphans: %v", err)
	}
	if report.VMsDeleted != 1 || report.VHDsDeleted != 1 || report.SeedISOsDeleted != 1 {
		t.Fatalf("unexpected ReapOrphans report: %+v", report)
	}
	if _, ok := fakes["win"].vms["gaming-vm"]; !ok {
		t.Fatal("unmanaged VM was deleted by ReapOrphans")
	}
	if _, ok := fakes["srv-1"].vms["ra8-hv-fresh"]; !ok {
		t.Fatal("fresh VM was deleted by ReapOrphans")
	}
	if _, ok := fakes["win"].files[strings.ToLower(`D:\Hyper-V\Templates\ra8-debian12-base.vhdx`)]; !ok {
		t.Fatal("golden template was deleted by ReapOrphans")
	}
	if _, ok := fakes["srv-1"].files[strings.ToLower(`D:\Hyper-V\VHDs\ra8-hv-fresh.vhdx`)]; !ok {
		t.Fatal("active VM's VHDX was deleted by ReapOrphans")
	}

	// RA8CI-266 job_id cancel reaping removes ONLY job-cancel-me.
	jobReport, err := client.ReapByJobID(ctx, "job-cancel-me")
	if err != nil {
		t.Fatalf("ReapByJobID: %v", err)
	}
	if jobReport.VMsDeleted != 1 {
		t.Fatalf("ReapByJobID VMsDeleted = %d, want 1", jobReport.VMsDeleted)
	}
	if _, ok := fakes["srv-1"].vms["ra8-hv-fresh"]; ok {
		t.Fatal("expected job-cancel-me VM removed")
	}
	if _, ok := fakes["win"].vms["gaming-vm"]; !ok {
		t.Fatal("unmanaged VM touched by ReapByJobID")
	}
}

func TestConcurrentCloneRespectsHostCapsAndTemplateIntegrityFailover(t *testing.T) {
	ctx := context.Background()
	client, topo, fakes := buildMixedFleetClient(t)
	tpl, err := client.GetTemplate(ctx, topo.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}

	// Corrupt template on srv-1 (not ReadOnly) -> GetTemplate still passes via srv-2/win,
	// and Clone skips srv-1 and places on srv-2/win.
	fakes["srv-1"].template.ReadOnly = false

	// Launch 2 concurrent Clones with a brief barrier inside CreateDiffVM to exercise
	// mutex-protected pending reservation accounting under -race.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	slots := []struct{ slot, res, op string }{
		{"hv-1", testResID1, testOpID1},
		{"hv-2", testResID2, testOpID2},
	}
	for i, s := range slots {
		_ = client.sshKeys.Set(s.res, testSSHPubKey)
		wg.Add(1)
		go func(idx int, slot, resID, opID string) {
			defer wg.Done()
			id := makeIdentity(topo, slot, resID, opID, fmt.Sprintf("job-conc-%d", idx))
			_, errs[idx] = client.Clone(ctx, scaleset.Action{ID: opID}, scaleset.CloneSpec{
				Target: id, TemplateID: topo.TemplateID, TemplateName: topo.TemplateName, TemplateDigest: tpl.ConfigDigest,
			})
		}(i, s.slot, s.res, s.op)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent Clone[%d] failed: %v", i, err)
		}
	}
	if len(fakes["srv-1"].vms) != 0 {
		t.Fatalf("expected corrupted-template srv-1 skipped, got %d VMs", len(fakes["srv-1"].vms))
	}
	if total := len(fakes["srv-2"].vms) + len(fakes["win"].vms); total != 2 {
		t.Fatalf("expected 2 total VMs across srv-2 and win, got %d", total)
	}

	// Exercise ClearInheritedProtection, Stop on absent VM, Destroy on absent VM,
	// PriorRequestIssued guard, and GetTemplate failure when all hosts mismatch.
	id3 := makeIdentity(topo, "hv-3", testResID1, testOpID3, "job-3")
	if err := client.ClearInheritedProtection(ctx, id3); err != nil {
		t.Fatalf("ClearInheritedProtection: %v", err)
	}
	proof := scaleset.IdleProof{
		InstanceID: "hv-3", ReservationID: testResID1, EvidenceID: testEvidenceID,
		ObservedAt: time.Now().UTC(), Drained: true, NoActiveJob: true,
	}
	if res, err := client.Stop(ctx, scaleset.Action{ID: testOpID3}, id3, proof); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Stop absent = (%+v, %v), want AlreadySatisfied", res, err)
	}
	dProof := scaleset.DestroyProof{
		IdleProof: proof, ApprovalID: testApprovalID,
		ExpectedConfigDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		RunnerDeregistered:   true, StateReconciled: true,
	}
	if res, err := client.Destroy(ctx, scaleset.Action{ID: testOpID4}, id3, dProof); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Destroy absent = (%+v, %v), want AlreadySatisfied", res, err)
	}
	if _, err := client.Start(ctx, scaleset.Action{ID: testOpID3, PriorRequestIssued: true}, id3); !errors.Is(err, ErrUnknownOutcome) {
		t.Fatalf("Start PriorRequestIssued = %v, want ErrUnknownOutcome", err)
	}

	// All hosts have wrong SHA-256 -> GetTemplate returns ErrConflict.
	for _, f := range fakes {
		f.template.ReadOnly = true
		f.template.SHA256 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	}
	if _, err := client.GetTemplate(ctx, topo.TemplateID); !errors.Is(err, ErrConflict) {
		t.Fatalf("GetTemplate all mismatch = %v, want ErrConflict", err)
	}
}

func TestMultiHostOfflineHostDoesNotBlockOnlineHost(t *testing.T) {
	ctx := context.Background()
	client, topo, fakes := buildMixedFleetClient(t)
	now := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	client.now = func() time.Time { return now }
	tpl, err := client.GetTemplate(ctx, topo.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}

	// Simulate sleeping desktop_pro (win) and offline srv-2 returning ErrUnavailable.
	fakes["win"].probeErr = fmt.Errorf("%w: ssh connect timeout", ErrUnavailable)
	fakes["srv-2"].probeErr = fmt.Errorf("%w: host unreachable", ErrUnavailable)

	_ = client.sshKeys.Set(testResID1, testSSHPubKey)
	id := makeIdentity(topo, "hv-1", testResID1, testOpID1, "job-online")
	cloneRes, err := client.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id, TemplateID: topo.TemplateID, TemplateName: topo.TemplateName, TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil || cloneRes.VM == nil {
		t.Fatalf("Clone with offline peers failed: (%+v, %v)", cloneRes, err)
	}
	if _, ok := fakes["srv-1"].vms[id.Name]; !ok {
		t.Fatal("expected VM placed on online srv-1")
	}

	// Absent Destroy must also succeed cleanly across online hosts even when other hosts are offline.
	id2 := makeIdentity(topo, "hv-2", testResID2, testOpID2, "job-absent")
	proof := scaleset.IdleProof{
		InstanceID: "hv-2", ReservationID: testResID2, EvidenceID: testEvidenceID,
		ObservedAt: now, Drained: true, NoActiveJob: true,
	}
	dProof := scaleset.DestroyProof{
		IdleProof: proof, ApprovalID: testApprovalID,
		ExpectedConfigDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		RunnerDeregistered:   true, StateReconciled: true,
	}
	if res, err := client.Destroy(ctx, scaleset.Action{ID: testOpID3}, id2, dProof); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Destroy absent with offline hosts = (%+v, %v), want AlreadySatisfied", res, err)
	}
}

func TestReapOrphansSkipsFileReapingWhenListManagedVMsFails(t *testing.T) {
	ctx := context.Background()
	client, _, fakes := buildMixedFleetClient(t)
	now := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	client.now = func() time.Time { return now }

	// Plant an old VHDX on srv-1 while ListManagedVMs fails -> file MUST NOT be deleted.
	vhdxPath := `D:\Hyper-V\VHDs\ra8-hv-maybe-active.vhdx`
	fakes["srv-1"].files[strings.ToLower(vhdxPath)] = OrphanFile{
		Path: vhdxPath, ModifiedAt: now.Add(-3 * time.Hour), SizeBytes: 4096,
	}
	fakes["srv-1"].probeErr = fmt.Errorf("%w: transient list failure", ErrUnavailable)

	report, err := client.ReapOrphans(ctx, 30*time.Minute)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable when ListManagedVMs fails, got %v", err)
	}
	if report.VHDsDeleted != 0 {
		t.Fatalf("expected 0 VHDs deleted when ListManagedVMs failed, got %d", report.VHDsDeleted)
	}
	if _, stillPresent := fakes["srv-1"].files[strings.ToLower(vhdxPath)]; !stillPresent {
		t.Fatal("VHDX was deleted despite ListManagedVMs failure")
	}
}
