// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/scaleset"
)

type rollbackInspectHost struct {
	*fakeHost
	mu              sync.Mutex
	destroyCalled   bool
	destroyCtxErr   error
	destroyDeadline time.Time
	hasDeadline     bool
	lastCreateReq   CreateVMRequest
}

func (r *rollbackInspectHost) CreateDiffVM(ctx context.Context, host HostConfig, req CreateVMRequest) (HostVM, error) {
	r.mu.Lock()
	r.lastCreateReq = req
	r.mu.Unlock()
	return r.fakeHost.CreateDiffVM(ctx, host, req)
}

func (r *rollbackInspectHost) DestroyVM(ctx context.Context, host HostConfig, vmName string, artifacts VMArtifacts) error {
	r.mu.Lock()
	r.destroyCalled = true
	r.destroyCtxErr = ctx.Err()
	r.destroyDeadline, r.hasDeadline = ctx.Deadline()
	r.mu.Unlock()
	return r.fakeHost.DestroyVM(ctx, host, vmName, artifacts)
}

func TestCloneRollbackUsesBoundedTimeoutOnCanceledContext(t *testing.T) {
	ctx := context.Background()
	hostCfg := sampleSSHHost()
	cfgRaw, err := json.Marshal(ProviderConfig{
		GuestOS:        "linux",
		TemplateName:   "ra8-debian12-base",
		TemplateSHA256: testTemplateSHA,
		UserName:       "ra8ci",
		GuestSSHPort:   2222,
		AllowedSlots:   []string{"hv-1"},
		Hosts:          []HostConfig{hostCfg},
	})
	if err != nil {
		t.Fatal(err)
	}
	topo, err := resolveProviderTopology(cfgRaw)
	if err != nil {
		t.Fatalf("resolveProviderTopology: %v", err)
	}
	pcfg := topo.ProviderParsed.(*ProviderConfig)
	wrap := &rollbackInspectHost{fakeHost: newFakeHost(hostCfg.Name)}
	client, err := New(*pcfg, topo, func(HostConfig) (HostExecutor, error) { return wrap, nil }, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	client.rollbackTimeout = 5 * time.Second

	cancelCtx, cancel := context.WithCancel(ctx)
	wrap.createHook = func(_ context.Context, _ CreateVMRequest) error {
		cancel()
		return context.Canceled
	}

	tpl, err := client.GetTemplate(ctx, topo.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	id := makeIdentity(topo, "hv-1", testResID1, testOpID1, "job-rb")
	if err := client.sshKeys.Set(id.ReservationID, testSSHPubKey); err != nil {
		t.Fatalf("Set ssh key: %v", err)
	}
	_, err = client.Clone(cancelCtx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id, TemplateID: topo.TemplateID, TemplateName: topo.TemplateName, TemplateDigest: tpl.ConfigDigest,
	})
	var unk *scaleset.UnknownOutcomeError
	if !errors.As(err, &unk) {
		t.Fatalf("expected UnknownOutcomeError on canceled clone, got %v", err)
	}

	wrap.mu.Lock()
	defer wrap.mu.Unlock()
	if !wrap.destroyCalled {
		t.Fatal("expected rollback DestroyVM to be called")
	}
	if wrap.destroyCtxErr != nil {
		t.Fatalf("expected rollback ctx to detach cancellation, got %v", wrap.destroyCtxErr)
	}
	if !wrap.hasDeadline {
		t.Fatal("expected rollback ctx to carry a bounded deadline")
	}
	if rem := time.Until(wrap.destroyDeadline); rem <= 0 || rem > 6*time.Second {
		t.Fatalf("unexpected rollback deadline remaining: %v", rem)
	}
	if wrap.lastCreateReq.GuestSSHPort != 2222 {
		t.Fatalf("CreateVMRequest.GuestSSHPort = %d, want 2222", wrap.lastCreateReq.GuestSSHPort)
	}
}

type barrierHost struct {
	*fakeHost
	onList  func()
	mu      sync.Mutex
	created int
}

func (b *barrierHost) ListManagedVMs(ctx context.Context, host HostConfig) ([]HostVM, error) {
	if b.onList != nil {
		b.onList()
	}
	return b.fakeHost.ListManagedVMs(ctx, host)
}

func (b *barrierHost) CreateDiffVM(ctx context.Context, host HostConfig, req CreateVMRequest) (HostVM, error) {
	vm, err := b.fakeHost.CreateDiffVM(ctx, host, req)
	if err == nil {
		b.mu.Lock()
		b.created++
		b.mu.Unlock()
	}
	return vm, err
}

func TestCloneConcurrentCapacityTOCTOUEnforcesCaps(t *testing.T) {
	ctx := context.Background()
	hostCfg := sampleSSHHost()
	hostCfg.MaxConcurrentVMs = 2
	hostCfg.MaxVCPUs = 16
	hostCfg.MaxMemoryMB = 32768
	cfgRaw, err := json.Marshal(ProviderConfig{
		GuestOS:          "linux",
		TemplateName:     "ra8-debian12-base",
		TemplateSHA256:   testTemplateSHA,
		UserName:         "ra8ci",
		MaxConcurrentVMs: 1,
		AllowedSlots:     []string{"hv-1", "hv-2"},
		Hosts:            []HostConfig{hostCfg},
	})
	if err != nil {
		t.Fatal(err)
	}
	topo, err := resolveProviderTopology(cfgRaw)
	if err != nil {
		t.Fatalf("resolveProviderTopology: %v", err)
	}
	pcfg := topo.ProviderParsed.(*ProviderConfig)
	bh := &barrierHost{fakeHost: newFakeHost(hostCfg.Name)}
	client, err := New(*pcfg, topo, func(HostConfig) (HostExecutor, error) { return bh, nil }, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	tpl, err := client.GetTemplate(ctx, topo.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}

	// Synchronize both Clones inside measurePoolUsage so both observe 0 active VMs
	// before either reserves capacity. Then allow Clone 1 to complete and commit
	// (releasing its pending reservation into activeLocalVMs) before Clone 2 reserves.
	var listWG sync.WaitGroup
	listWG.Add(2)
	var listMu sync.Mutex
	listCalls := 0
	firstDone := make(chan struct{})
	bh.onList = func() {
		listMu.Lock()
		listCalls++
		idx := listCalls
		listMu.Unlock()
		if idx <= 2 {
			listWG.Done()
			listWG.Wait()
			if idx == 2 {
				<-firstDone
			}
		}
	}

	id1 := makeIdentity(topo, "hv-1", testResID1, testOpID1, "job-1")
	id2 := makeIdentity(topo, "hv-2", testResID2, testOpID2, "job-2")
	_ = client.sshKeys.Set(id1.ReservationID, testSSHPubKey)
	_ = client.sshKeys.Set(id2.ReservationID, testSSHPubKey)

	errs := make([]error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	var closeOnce sync.Once
	go func() {
		defer wg.Done()
		_, errs[0] = client.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
			Target: id1, TemplateID: topo.TemplateID, TemplateName: topo.TemplateName, TemplateDigest: tpl.ConfigDigest,
		})
		closeOnce.Do(func() { close(firstDone) })
	}()
	go func() {
		defer wg.Done()
		_, errs[1] = client.Clone(ctx, scaleset.Action{ID: testOpID2}, scaleset.CloneSpec{
			Target: id2, TemplateID: topo.TemplateID, TemplateName: topo.TemplateName, TemplateDigest: tpl.ConfigDigest,
		})
		closeOnce.Do(func() { close(firstDone) })
	}()
	wg.Wait()

	successes := 0
	unavail := 0
	for _, e := range errs {
		if e == nil {
			successes++
		} else if errors.Is(e, ErrUnavailable) {
			unavail++
		} else {
			t.Fatalf("unexpected clone error: %v", e)
		}
	}
	if successes != 1 || unavail != 1 {
		t.Fatalf("expected 1 success and 1 ErrUnavailable under max_concurrent_vms=1, got successes=%d unavail=%d errs=%v", successes, unavail, errs)
	}
	if bh.created != 1 {
		t.Fatalf("expected exactly 1 CreateDiffVM call, got %d", bh.created)
	}

	// AvailableSlots must report 0 (and not double-count when vm-1 is live).
	bh.onList = nil
	avail, err := client.AvailableSlots(ctx)
	if err != nil || avail != 0 {
		t.Fatalf("AvailableSlots = (%d, %v), want (0, nil)", avail, err)
	}
}

func TestDestroyVMErrorPropagationAndVMDirOrphanCleanup(t *testing.T) {
	ctx := context.Background()
	host := sampleSSHHost()
	runner := &fakeCommandRunner{}
	exec := &SSHPowerShellExecutor{Runner: runner}

	// 1. DestroyVM must not swallow Remove-Item errors with SilentlyContinue.
	var destroyScript string
	runner.fn = func(_ context.Context, _ string, _ []string, script string) ([]byte, []byte, error) {
		destroyScript = script
		return []byte(`{"destroyed":true}`), nil, nil
	}
	if err := exec.DestroyVM(ctx, host, "ra8-hv-1", artifactsForVM(host, "ra8-hv-1")); err != nil {
		t.Fatalf("DestroyVM: %v", err)
	}
	if strings.Contains(destroyScript, "Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue") ||
		strings.Contains(destroyScript, "Remove-Item -LiteralPath $vmSub -Recurse -Force -ErrorAction SilentlyContinue") {
		t.Fatalf("DestroyVM script still swallows Remove-Item errors: %s", destroyScript)
	}
	if !strings.Contains(destroyScript, "Remove-Item -LiteralPath $f -Force -ErrorAction Stop") ||
		!strings.Contains(destroyScript, "Remove-Item -LiteralPath $vmSub -Recurse -Force -ErrorAction Stop") {
		t.Fatalf("DestroyVM script missing strict -ErrorAction Stop: %s", destroyScript)
	}

	// 2. ListOrphanVHDs scans VMDir and RemoveFile allows strict child of VMDir while rejecting VMDir itself.
	var listScript string
	runner.fn = func(_ context.Context, _ string, _ []string, script string) ([]byte, []byte, error) {
		listScript = script
		return []byte(`[{"path":"D:\\Hyper-V\\VMs\\ra8-hv-stale","modified_at":"2026-12-11T10:00:00Z","size_bytes":0,"is_dir":true}]`), nil, nil
	}
	orphans, err := exec.ListOrphanVHDs(ctx, host)
	if err != nil || len(orphans) != 1 || !orphans[0].IsDir {
		t.Fatalf("ListOrphanVHDs = (%+v, %v)", orphans, err)
	}
	if !strings.Contains(listScript, host.VMDir) {
		t.Fatalf("ListOrphanVHDs script does not scan VMDir %q", host.VMDir)
	}

	var removeScript string
	runner.fn = func(_ context.Context, _ string, _ []string, script string) ([]byte, []byte, error) {
		removeScript = script
		return []byte(`{"removed":true}`), nil, nil
	}
	if err := exec.RemoveFile(ctx, host, `D:\Hyper-V\VMs\ra8-hv-stale`); err != nil {
		t.Fatalf("RemoveFile(vm subdir): %v", err)
	}
	if !strings.Contains(removeScript, "Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Stop") {
		t.Fatalf("RemoveFile(vm subdir) did not use recursive strict delete: %s", removeScript)
	}
	if err := exec.RemoveFile(ctx, host, host.VMDir); !errors.Is(err, ErrDenied) {
		t.Fatalf("RemoveFile(parent VMDir) = %v, want ErrDenied", err)
	}

	// 3. ReapOrphans deletes old orphaned VMDir entries while preserving active, fresh, and unmanaged dirs.
	client, _, fakes := buildMixedFleetClient(t)
	now := time.Date(2026, 12, 29, 18, 0, 0, 0, time.UTC)
	client.now = func() time.Time { return now }

	activeNotes, _ := json.Marshal(VMNotes{
		ManagedBy: managedByValue,
		ScaleSet:  "ra8ci-linux-hv",
		CreatedAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
	})
	fakes["win"].vms["ra8-hv-active"] = HostVM{Name: "ra8-hv-active", State: "Running", Notes: string(activeNotes)}
	fakes["win"].files[strings.ToLower(`D:\Hyper-V\VMs\ra8-hv-old`)] = OrphanFile{
		Path: `D:\Hyper-V\VMs\ra8-hv-old`, ModifiedAt: now.Add(-2 * time.Hour), IsDir: true,
	}
	fakes["win"].files[strings.ToLower(`D:\Hyper-V\VMs\ra8-hv-active`)] = OrphanFile{
		Path: `D:\Hyper-V\VMs\ra8-hv-active`, ModifiedAt: now.Add(-2 * time.Hour), IsDir: true,
	}
	fakes["win"].files[strings.ToLower(`D:\Hyper-V\VMs\ra8-hv-fresh`)] = OrphanFile{
		Path: `D:\Hyper-V\VMs\ra8-hv-fresh`, ModifiedAt: now.Add(-5 * time.Minute), IsDir: true,
	}
	fakes["win"].files[strings.ToLower(`D:\Hyper-V\VMs\unmanaged-vm`)] = OrphanFile{
		Path: `D:\Hyper-V\VMs\unmanaged-vm`, ModifiedAt: now.Add(-5 * time.Hour), IsDir: true,
	}

	rep, err := client.ReapOrphans(ctx, time.Hour)
	if err != nil {
		t.Fatalf("ReapOrphans: %v", err)
	}
	if rep.VMDirsDeleted != 1 {
		t.Fatalf("VMDirsDeleted = %d, want 1 (report=%+v)", rep.VMDirsDeleted, rep)
	}
	if _, stillThere := fakes["win"].files[strings.ToLower(`D:\Hyper-V\VMs\ra8-hv-old`)]; stillThere {
		t.Fatal("expected orphaned ra8-hv-old VMDir to be deleted")
	}
	for _, keep := range []string{`D:\Hyper-V\VMs\ra8-hv-active`, `D:\Hyper-V\VMs\ra8-hv-fresh`, `D:\Hyper-V\VMs\unmanaged-vm`} {
		if _, ok := fakes["win"].files[strings.ToLower(keep)]; !ok {
			t.Fatalf("expected %s to be preserved", keep)
		}
	}
}

func TestCreateDiffVMSandboxACLUsesConfiguredGuestSSHPort(t *testing.T) {
	ctx := context.Background()
	host := sampleSSHHost()
	runner := &fakeCommandRunner{}
	exec := &SSHPowerShellExecutor{Runner: runner}
	var captured string
	runner.fn = func(_ context.Context, _ string, _ []string, script string) ([]byte, []byte, error) {
		captured = script
		return []byte(`{"name":"ra8-hv-01","id":"vm-1","state":"Off","processor_count":4,"memory_mb":8192,"notes":"{}","vhd_paths":[],"dvd_paths":[],"ipv4_addresses":[]}`), nil, nil
	}

	req := CreateVMRequest{
		Name:               "ra8-hv-01",
		GuestOS:            "linux",
		UserName:           "ra8ci",
		SSHPublicKey:       testSSHPubKey,
		GuestSSHPort:       2222,
		Cores:              4,
		MemoryMB:           8192,
		Generation:         2,
		SecureBootTemplate: "Off",
		VSwitch:            "Default Switch",
		ParentVHDPath:      `D:\Hyper-V\Templates\ra8-debian12-base.vhdx`,
		DiffVHDPath:        `D:\Hyper-V\VHDs\ra8-hv-01.vhdx`,
		SeedISOPath:        `D:\Hyper-V\VHDs\seeds\ra8-hv-01-seed.iso`,
		VMDir:              `D:\Hyper-V\VMs\ra8-hv-01`,
		NotesJSON:          `{"managed_by":"ra8-ci"}`,
	}
	if _, err := exec.CreateDiffVM(ctx, host, req); err != nil {
		t.Fatalf("CreateDiffVM: %v", err)
	}
	if !strings.Contains(captured, "-LocalPort 2222 -Stateful $true") {
		t.Fatalf("expected sandbox ACL to allow configured GuestSSHPort 2222, got:\n%s", captured)
	}
	if strings.Contains(captured, "-LocalPort 22 -Stateful $true") {
		t.Fatalf("sandbox ACL must not hardcode port 22 when GuestSSHPort=2222")
	}

	bad := req
	bad.GuestSSHPort = 70000
	if _, err := exec.CreateDiffVM(ctx, host, bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for GuestSSHPort=70000, got %v", err)
	}
}
