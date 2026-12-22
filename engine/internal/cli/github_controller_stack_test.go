// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	provscaleset "github.com/bsikar/ra8-ci/engine/scaleset"
)

type fakeDirectDriver struct {
	rt         labsupply.Runtime
	ctrl       provscaleset.Controller
	gatherErr  error
	newCtrlErr error
}

func (d fakeDirectDriver) ResolveConfig(json.RawMessage) (labsupply.ResolvedTopology, error) {
	return labsupply.ResolvedTopology{}, nil
}

func (d fakeDirectDriver) Gather(context.Context, labsupply.GatherInput, labsupply.ResolvedTopology) (labsupply.Runtime, func(), error) {
	if d.gatherErr != nil {
		return labsupply.Runtime{}, nil, d.gatherErr
	}
	return d.rt, func() {}, nil
}

func (d fakeDirectDriver) NewController(context.Context, labsupply.Runtime, labsupply.ResolvedTopology) (provscaleset.Controller, error) {
	if d.newCtrlErr != nil {
		return nil, d.newCtrlErr
	}
	return d.ctrl, nil
}

type fakeDirectController struct {
	mu           sync.RWMutex
	template     provscaleset.Template
	calls        []string
	status       string
	lastClone    provscaleset.CloneSpec
	netPresent   bool
	destroyCount int
}

func (c *fakeDirectController) record(call string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, call)
}

func (c *fakeDirectController) Get(_ context.Context, id provscaleset.Identity) (provscaleset.VM, error) {
	c.record("get:" + id.InstanceID)
	c.mu.Lock()
	st := c.status
	c.mu.Unlock()
	return provscaleset.VM{Identity: id, Status: st, ConfigDigest: strings.Repeat("a", 40)}, nil
}

func (c *fakeDirectController) Clone(_ context.Context, action provscaleset.Action, spec provscaleset.CloneSpec) (provscaleset.Result, error) {
	c.record("clone:" + spec.Target.InstanceID)
	c.mu.Lock()
	c.lastClone = spec
	c.status = "stopped"
	c.mu.Unlock()
	vm := provscaleset.VM{Identity: spec.Target, Status: "stopped", ConfigDigest: strings.Repeat("a", 40)}
	return provscaleset.Result{VM: &vm, ProviderTaskID: "direct-clone-" + action.ID}, nil
}

func (c *fakeDirectController) Start(_ context.Context, action provscaleset.Action, id provscaleset.Identity) (provscaleset.Result, error) {
	c.record("start:" + id.InstanceID)
	c.mu.Lock()
	c.status = "running"
	c.mu.Unlock()
	vm := provscaleset.VM{Identity: id, Status: "running", ConfigDigest: strings.Repeat("a", 40)}
	return provscaleset.Result{VM: &vm, ProviderTaskID: "direct-start-" + action.ID}, nil
}

func (c *fakeDirectController) Stop(_ context.Context, action provscaleset.Action, id provscaleset.Identity, _ provscaleset.IdleProof) (provscaleset.Result, error) {
	c.record("stop:" + id.InstanceID)
	c.mu.Lock()
	c.status = "stopped"
	c.mu.Unlock()
	vm := provscaleset.VM{Identity: id, Status: "stopped", ConfigDigest: strings.Repeat("a", 40)}
	return provscaleset.Result{VM: &vm, ProviderTaskID: "direct-stop-" + action.ID}, nil
}

func (c *fakeDirectController) Destroy(_ context.Context, action provscaleset.Action, id provscaleset.Identity, _ provscaleset.DestroyProof) (provscaleset.Result, error) {
	c.record("destroy:" + id.InstanceID)
	c.mu.Lock()
	c.destroyCount++
	c.status = ""
	c.mu.Unlock()
	return provscaleset.Result{ProviderTaskID: "direct-destroy-" + action.ID}, nil
}

func (c *fakeDirectController) Reconcile(_ context.Context, opID string, id provscaleset.Identity, kind, taskID string) (provscaleset.Result, error) {
	c.record("reconcile:" + kind + ":" + id.InstanceID)
	if taskID == "" {
		taskID = "direct-reconcile-" + opID
	}
	return provscaleset.Result{ProviderTaskID: taskID}, nil
}

func (c *fakeDirectController) GetTemplate(context.Context, string) (provscaleset.Template, error) {
	return c.template, nil
}

func (c *fakeDirectController) OccupiedInstances(context.Context) ([]string, error) {
	return nil, nil
}

func (c *fakeDirectController) NetworkPresent(context.Context, string) (bool, error) {
	return c.netPresent, nil
}

func (c *fakeDirectController) ClearInheritedProtection(context.Context, provscaleset.Identity) error {
	return nil
}

func TestOpenControllerStackDirectProvision(t *testing.T) {
	runtimeDir := filepath.Join(t.TempDir(), "runtime")
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		t.Fatalf("mkdir runtimeDir: %v", err)
	}

	sshPubKeys := make(map[string]string)
	var netUpCalled, netDownCalled bool
	ctrl := &fakeDirectController{
		template: provscaleset.Template{
			ID:           "tpl-1",
			Name:         "tpl-linux",
			Status:       "stopped",
			Template:     true,
			ConfigDigest: strings.Repeat("b", 40),
		},
		netPresent: true,
	}

	drv := fakeDirectDriver{
		ctrl: ctrl,
		rt: labsupply.Runtime{
			DirectProvision: true,
			InstanceAllowed: func(id string) bool { return id == "slot-1" },
			PrepareGuestSSH: func(_ context.Context, instanceID string, profile labsupply.RunnerProfile) (labsupply.GuestSSHTarget, error) {
				return labsupply.GuestSSHTarget{Host: "203.0.113.10", Port: 22, User: profile.UserName}, nil
			},
			SetReservationSSHPublicKey: func(resID, pubKey string) error {
				sshPubKeys[resID] = pubKey
				return nil
			},
			CheckBudget: func(context.Context) (labsupply.BudgetSnapshot, error) {
				return labsupply.BudgetSnapshot{Provider: "azure", BudgetLimitUSD: 200}, nil
			},
			Network: labsupply.NetworkLifecycle{
				Present: func(context.Context, string, string) (bool, error) { return true, nil },
				Up:      func(context.Context, string, string) error { netUpCalled = true; return nil },
				Down:    func(context.Context, string, string) error { netDownCalled = true; return nil },
			},
		},
	}

	cfg := controllerConfig{
		Provider:         "azure",
		RuntimeDirectory: runtimeDir,
		driver:           drv,
		topology: labsupply.ResolvedTopology{
			Provider:     "azure",
			GuestOS:      "linux",
			Location:     "azure",
			Scope:        "sub-1",
			Storage:      "ephemeral",
			Network:      "azure-vnet",
			TemplateID:   "tpl-1",
			TemplateName: "tpl-linux",
			InstanceIDs:  []string{"slot-1"},
			Profiles: map[string]labsupply.RunnerProfile{
				"slot-1": {InstanceID: "slot-1", GuestOS: "linux", Name: "ra8-az-1", UserName: "ra8ci"},
			},
		},
	}

	stack, err := openControllerStack(context.Background(), github.SessionConfig{}, nil, cfg)
	if err != nil {
		t.Fatalf("openControllerStack(DirectProvision) error = %v", err)
	}
	defer stack.Close()

	if stack.checkBudget == nil {
		t.Fatal("stack.checkBudget was not wired from Runtime.CheckBudget")
	}
	if snap, bErr := stack.checkBudget(context.Background()); bErr != nil || snap.BudgetLimitUSD != 200 {
		t.Fatalf("stack.checkBudget = (%+v, %v), want BudgetLimitUSD=200", snap, bErr)
	}
	if stack.templateDigest != strings.Repeat("b", 40) {
		t.Fatalf("templateDigest = %q, want 40-char digest", stack.templateDigest)
	}
	if _, err := os.Stat(filepath.Join(runtimeDir, "terraform-state")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("terraform-state dir should not be created in DirectProvision mode, err = %v", err)
	}

	resID, err := store.NewID()
	if err != nil {
		t.Fatalf("store.NewID() resID: %v", err)
	}
	opID, err := store.NewID()
	if err != nil {
		t.Fatalf("store.NewID() opID: %v", err)
	}
	runID := "run-" + resID
	identity := provscaleset.Identity{
		InstanceID:          "slot-1",
		Location:            "azure",
		Scope:               "sub-1",
		Storage:             "ephemeral",
		Name:                "ra8-az-1",
		ReservationID:       resID,
		CreationOperationID: opID,
		RunID:               runID,
	}

	// Disallowed slot is rejected before touching the controller.
	badID := identity
	badID.InstanceID = "slot-2"
	if _, err := stack.provisioner.Get(context.Background(), badID); !errors.Is(err, provscaleset.ErrInvalid) {
		t.Fatalf("Get(disallowed slot) error = %v, want ErrInvalid", err)
	}

	// Clone generates reservation SSH key, hands public key to driver, and calls direct.Clone.
	cloneRes, err := stack.provisioner.Clone(context.Background(), provscaleset.Action{ID: opID}, provscaleset.CloneSpec{
		Target:         identity,
		TemplateID:     "tpl-1",
		TemplateName:   "tpl-linux",
		TemplateDigest: strings.Repeat("b", 40),
	})
	if err != nil || cloneRes.ProviderTaskID == "" || !netUpCalled {
		t.Fatalf("Clone = (%+v, %v, netUp=%t)", cloneRes, err, netUpCalled)
	}
	if !strings.HasPrefix(sshPubKeys[resID], "ssh-ed25519 ") {
		t.Fatalf("handed off SSH public key = %q, want ssh-ed25519 key", sshPubKeys[resID])
	}
	if _, err := stack.sshKeys.Load(resID); err != nil {
		t.Fatalf("sshKeys.Load(%s) after Clone error = %v", resID, err)
	}

	// PrepareGuestSSH delegates cleanly.
	target, err := stack.prepareGuestSSH(context.Background(), "slot-1", cfg.topology.Profiles["slot-1"])
	if err != nil || target.Host != "203.0.113.10" || target.Port != 22 || target.User != "ra8ci" {
		t.Fatalf("prepareGuestSSH = (%+v, %v)", target, err)
	}

	// Start -> Stop -> Destroy delegates directly and cleans up network + reservation SSH key.
	if _, err := stack.provisioner.Start(context.Background(), provscaleset.Action{ID: opID}, identity); err != nil {
		t.Fatalf("Start error = %v", err)
	}
	if _, err := stack.provisioner.Stop(context.Background(), provscaleset.Action{ID: opID}, identity, provscaleset.IdleProof{
		InstanceID: "slot-1", ReservationID: resID, EvidenceID: opID, ObservedAt: time.Now(), Drained: true, NoActiveJob: true,
	}); err != nil {
		t.Fatalf("Stop error = %v", err)
	}
	destroyRes, err := stack.provisioner.Destroy(context.Background(), provscaleset.Action{ID: opID}, identity, provscaleset.DestroyProof{
		IdleProof:            provscaleset.IdleProof{InstanceID: "slot-1", ReservationID: resID, EvidenceID: opID, ObservedAt: time.Now(), Drained: true, NoActiveJob: true},
		ApprovalID:           opID,
		ExpectedConfigDigest: strings.Repeat("a", 40),
		RunnerDeregistered:   true,
		StateReconciled:      true,
	})
	if err != nil || destroyRes.ProviderTaskID == "" || !netDownCalled {
		t.Fatalf("Destroy = (%+v, %v, netDown=%t)", destroyRes, err, netDownCalled)
	}
	if _, err := stack.sshKeys.Load(resID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sshKeys.Load(%s) after Destroy = %v, want os.ErrNotExist", resID, err)
	}

	// Reconcile destroy also cleans up reservation SSH key.
	if _, err := stack.sshKeys.Ensure(resID); err != nil {
		t.Fatalf("re-Ensure sshKey: %v", err)
	}
	if _, err := stack.provisioner.Reconcile(context.Background(), opID, identity, "destroy", "task-1"); err != nil {
		t.Fatalf("Reconcile(destroy) error = %v", err)
	}
	if _, err := stack.sshKeys.Load(resID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sshKeys.Load(%s) after Reconcile(destroy) = %v, want os.ErrNotExist", resID, err)
	}
}

func TestOpenControllerStackDirectProvisionRequiresSSHKeyHook(t *testing.T) {
	runtimeDir := filepath.Join(t.TempDir(), "runtime")
	drv := fakeDirectDriver{
		ctrl: &fakeDirectController{},
		rt: labsupply.Runtime{
			DirectProvision: true,
			InstanceAllowed: func(string) bool { return true },
			PrepareGuestSSH: func(context.Context, string, labsupply.RunnerProfile) (labsupply.GuestSSHTarget, error) {
				return labsupply.GuestSSHTarget{}, nil
			},
			// Intentionally omit SetReservationSSHPublicKey.
		},
	}
	cfg := controllerConfig{
		Provider:         "azure",
		RuntimeDirectory: runtimeDir,
		driver:           drv,
		topology: labsupply.ResolvedTopology{
			TemplateID:  "tpl-1",
			InstanceIDs: []string{"slot-1"},
		},
	}
	if _, err := openControllerStack(context.Background(), github.SessionConfig{}, nil, cfg); err == nil || !strings.Contains(err.Error(), "SSH key handoff") {
		t.Fatalf("openControllerStack without SetReservationSSHPublicKey = %v, want SSH key handoff error", err)
	}
}

func TestOpenControllerStackTerraformModeStillRequiresTerraformHooks(t *testing.T) {
	runtimeDir := filepath.Join(t.TempDir(), "runtime")
	drv := fakeDirectDriver{
		ctrl: &fakeDirectController{},
		rt: labsupply.Runtime{
			DirectProvision: false,
			InstanceAllowed: func(string) bool { return true },
			PrepareGuestSSH: func(context.Context, string, labsupply.RunnerProfile) (labsupply.GuestSSHTarget, error) {
				return labsupply.GuestSSHTarget{}, nil
			},
			Network: labsupply.NetworkLifecycle{
				Present: func(context.Context, string, string) (bool, error) { return true, nil },
				Up:      func(context.Context, string, string) error { return nil },
				Down:    func(context.Context, string, string) error { return nil },
			},
			// Missing BuildTerraformVariables & VerifyTerraformStateResource.
		},
	}
	cfg := controllerConfig{
		Provider:         "proxmox",
		RuntimeDirectory: runtimeDir,
		driver:           drv,
		topology: labsupply.ResolvedTopology{
			TemplateID:  "9010",
			InstanceIDs: []string{"9020"},
		},
	}
	if _, err := openControllerStack(context.Background(), github.SessionConfig{}, nil, cfg); err == nil || !strings.Contains(err.Error(), "required lifecycle hooks") {
		t.Fatalf("openControllerStack(!DirectProvision) without Terraform hooks = %v, want required lifecycle hooks error", err)
	}
}

func TestApplyControllerLimitsOverridesEnvDefaults(t *testing.T) {
	baseSession := github.SessionConfig{MaxRunners: 14}
	baseDeps := listenRuntimeDeps{maxConcurrentVMs: 14}
	proxmoxFallback := controllerConfig{MaxRunners: 4, MaxConcurrentVMs: 4}

	sess, deps, err := applyControllerLimits(baseSession, baseDeps, proxmoxFallback, func(key string) string {
		if key == envAllowMultiRunner {
			return "1"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("applyControllerLimits: %v", err)
	}
	if sess.MaxRunners != 4 || deps.maxConcurrentVMs != 4 {
		t.Fatalf("got (MaxRunners=%d, MaxConcurrentVMs=%d), want (4, 4)", sess.MaxRunners, deps.maxConcurrentVMs)
	}

	// Zero controller overrides preserve env defaults.
	sess2, deps2, err := applyControllerLimits(baseSession, baseDeps, controllerConfig{}, func(string) string { return "1" })
	if err != nil {
		t.Fatalf("applyControllerLimits(zero): %v", err)
	}
	if sess2.MaxRunners != 14 || deps2.maxConcurrentVMs != 14 {
		t.Fatalf("zero override got (%d, %d), want (14, 14)", sess2.MaxRunners, deps2.maxConcurrentVMs)
	}
}

func TestProviderSupportsParallel(t *testing.T) {
	for _, provider := range []string{"azure", "proxmox", "hyperv"} {
		if !providerSupportsParallel(provider) {
			t.Fatalf("providerSupportsParallel(%q) = false, want true", provider)
		}
	}
	for _, provider := range []string{"", "container", "unknown"} {
		if providerSupportsParallel(provider) {
			t.Fatalf("providerSupportsParallel(%q) = true, want false", provider)
		}
	}
}

func TestBoundPrimaryAvailableSlots(t *testing.T) {
	ctx := context.Background()
	baseCalls := 0
	active := 14
	baseAvail := 10

	wrapped := boundPrimaryAvailableSlots(14,
		func(context.Context) (int, error) { return active, nil },
		func(context.Context) (int, error) {
			baseCalls++
			return baseAvail, nil
		},
	)

	// When DB active reaches primaryCap, short-circuit to 0 without probing base.
	got, err := wrapped(ctx)
	if err != nil || got != 0 || baseCalls != 0 {
		t.Fatalf("full DB cap: got=(%d, %v) baseCalls=%d, want (0, nil) baseCalls=0", got, err, baseCalls)
	}

	// When DB has 5 free and base has 10 free, return min(5, 10) = 5.
	active = 9
	got, err = wrapped(ctx)
	if err != nil || got != 5 || baseCalls != 1 {
		t.Fatalf("DB-bounded: got=(%d, %v) baseCalls=%d, want (5, nil) baseCalls=1", got, err, baseCalls)
	}

	// When base reports fewer slots (e.g. cooldowns), return min(5, 2) = 2.
	baseAvail = 2
	got, err = wrapped(ctx)
	if err != nil || got != 2 || baseCalls != 2 {
		t.Fatalf("base-bounded: got=(%d, %v) baseCalls=%d, want (2, nil) baseCalls=2", got, err, baseCalls)
	}
}

func TestOverflowBudgetRefresherPollsImmediatelyAndPeriodically(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var calls atomic.Int32
	doneFirst := make(chan struct{})
	doneSecond := make(chan struct{})
	var onceFirst, onceSecond sync.Once

	var wg sync.WaitGroup
	startOverflowBudgetRefresher(ctx, &wg, 10*time.Millisecond, []overflowBudgetCheck{
		{},
		{
			provider: "gcp",
			check: func(context.Context) (labsupply.BudgetSnapshot, error) {
				n := calls.Add(1)
				if n >= 1 {
					onceFirst.Do(func() { close(doneFirst) })
				}
				if n >= 2 {
					onceSecond.Do(func() { close(doneSecond) })
				}
				return labsupply.BudgetSnapshot{Provider: "gcp"}, nil
			},
		},
	}, nil)

	select {
	case <-doneFirst:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for immediate overflow budget refresh")
	}
	select {
	case <-doneSecond:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for periodic overflow budget refresh")
	}
	cancel()
	wg.Wait()
}

func TestOverflowBudgetRefresherLogsErrorAndRecovers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var calls atomic.Int32
	recovered := make(chan struct{})
	var onceRecovered sync.Once
	var evMu sync.Mutex
	var events []map[string]any

	var wg sync.WaitGroup
	startOverflowBudgetRefresher(ctx, &wg, 10*time.Millisecond, []overflowBudgetCheck{
		{
			provider: "gcp",
			check: func(context.Context) (labsupply.BudgetSnapshot, error) {
				if calls.Add(1) == 1 {
					return labsupply.BudgetSnapshot{}, errors.New("billing API timeout")
				}
				onceRecovered.Do(func() { close(recovered) })
				return labsupply.BudgetSnapshot{Provider: "gcp"}, nil
			},
		},
	}, func(ev any) {
		if m, ok := ev.(map[string]any); ok {
			evMu.Lock()
			events = append(events, m)
			evMu.Unlock()
		}
	})

	select {
	case <-recovered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for overflow budget refresher recovery")
	}
	cancel()
	wg.Wait()

	evMu.Lock()
	defer evMu.Unlock()
	if len(events) < 2 {
		t.Fatalf("expected error + recovery events, got %+v", events)
	}
	if events[0]["event"] != "overflow_budget_refresh_error" || events[0]["provider"] != "gcp" {
		t.Fatalf("unexpected error event: %+v", events[0])
	}
	if events[1]["event"] != "overflow_budget_recovered" || events[1]["provider"] != "gcp" {
		t.Fatalf("unexpected recovery event: %+v", events[1])
	}
}
