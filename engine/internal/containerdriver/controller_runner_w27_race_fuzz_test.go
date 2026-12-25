// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package containerdriver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func TestContainerDriverRunnerLimitedBufferAndConfigErrorsW27(t *testing.T) {
	// limitedBuffer bounds capture while reporting full len(p).
	lb := &limitedBuffer{max: 5}
	if n, err := lb.Write([]byte("abc")); err != nil || n != 3 || lb.buf.String() != "abc" {
		t.Fatalf("Write 3 = (%d, %v, %q)", n, err, lb.buf.String())
	}
	if n, err := lb.Write([]byte("defgh")); err != nil || n != 5 || lb.buf.String() != "abcde" {
		t.Fatalf("Write overflow = (%d, %v, %q)", n, err, lb.buf.String())
	}
	if n, err := lb.Write([]byte("zzz")); err != nil || n != 3 || lb.buf.String() != "abcde" {
		t.Fatalf("Write when full = (%d, %v, %q)", n, err, lb.buf.String())
	}

	// defaultCommandRunner: nil ctx + valid binary (`go version`), nonzero exit, missing binary.
	out, _, code, err := defaultCommandRunner(nil, "go", "version")
	if err != nil || code != 0 || !strings.Contains(out, "go version") {
		t.Fatalf("defaultCommandRunner(go version) = (%q, %d, %v)", out, code, err)
	}
	_, _, code, err = defaultCommandRunner(context.Background(), "go", "definitely-not-a-subcommand-w27")
	if err == nil || code <= 0 {
		t.Fatalf("defaultCommandRunner(bad subcmd) = (%d, %v)", code, err)
	}
	_, _, code, err = defaultCommandRunner(context.Background(), "definitely-nonexistent-bin-w27")
	if err == nil || code != -1 {
		t.Fatalf("defaultCommandRunner(missing bin) = (%d, %v)", code, err)
	}

	// Default lookPath / runCmd fallbacks.
	var zeroDrv driver
	if zeroDrv.lookPath() == nil || zeroDrv.runCmd() == nil {
		t.Fatal("default driver lookPath/runCmd must be non-nil")
	}

	// ResolveConfig error matrix.
	badConfigs := []string{
		`{bad-json`,
		`{"runtime":"podman","image":"img","allowed_slots":["s1"],"unknown":1}`,
		`{"runtime":"podman","image":"img","allowed_slots":["s1"]} trailing`,
		`{"runtime":"containerd","image":"img","allowed_slots":["s1"]}`,
		`{"runtime":"podman","image":"","allowed_slots":["s1"]}`,
		`{"runtime":"podman","image":"img","allowed_slots":[]}`,
		`{"runtime":"podman","image":"img","allowed_slots":["s1","s1"]}`,
		`{"runtime":"podman","image":"img","allowed_slots":["s1"],"cpus":-1}`,
		`{"runtime":"podman","image":"img","allowed_slots":["s1"],"memory_mb":-1}`,
	}
	for i, raw := range badConfigs {
		if _, err := zeroDrv.ResolveConfig(json.RawMessage(raw)); err == nil {
			t.Fatalf("badConfigs[%d] expected error", i)
		}
	}

	// Gather & NewController wrong ProviderParsed + missing runtime binary + default endpoint fallback.
	if _, _, err := zeroDrv.Gather(context.Background(), labsupply.GatherInput{}, labsupply.ResolvedTopology{}); err == nil {
		t.Fatal("Gather with wrong ProviderParsed must fail")
	}
	if _, err := zeroDrv.NewController(context.Background(), labsupply.Runtime{}, labsupply.ResolvedTopology{}); err == nil {
		t.Fatal("NewController with wrong ProviderParsed must fail")
	}
	validRaw := json.RawMessage(`{"runtime":"podman","image":"ra8/runner:v1","allowed_slots":["slot-1","slot-2"],"network":"ra8-net","cpus":2,"memory_mb":2048,"labels":{"env":"ci"}}`)
	topo, err := zeroDrv.ResolveConfig(validRaw)
	if err != nil {
		t.Fatalf("ResolveConfig valid: %v", err)
	}
	missDrv := driver{LookPath: func(string) (string, error) { return "", errors.New("not on PATH") }}
	if _, _, err := missDrv.Gather(context.Background(), labsupply.GatherInput{}, topo); err == nil {
		t.Fatal("Gather with missing runtime must fail")
	}
	okDrv := driver{
		LookPath: func(f string) (string, error) { return "/usr/bin/" + f, nil },
		RunCmd:   func(context.Context, string, ...string) (string, string, int, error) { return "", "", 0, nil },
	}
	rt, cleanup, err := okDrv.Gather(context.Background(), labsupply.GatherInput{}, topo)
	if err != nil || rt.Endpoint != "/usr/bin/podman" || !rt.InstanceAllowed("slot-1") || rt.InstanceAllowed("slot-99") {
		t.Fatalf("Gather valid = (%+v, %v)", rt, err)
	}
	cleanup()
	ctrlFallback, err := okDrv.NewController(context.Background(), labsupply.Runtime{}, topo)
	if err != nil || ctrlFallback == nil {
		t.Fatalf("NewController empty endpoint = (%v, %v)", ctrlFallback, err)
	}

	// sanitizeVMName & firstNonEmpty edges.
	if sanitizeVMName("!!!") != "container-runner" {
		t.Fatalf("sanitizeVMName punctuation = %q", sanitizeVMName("!!!"))
	}
	if long := sanitizeVMName(strings.Repeat("a", 80)); len(long) != 63 {
		t.Fatalf("sanitizeVMName long len = %d, want 63", len(long))
	}
	if firstNonEmpty("", "fallback") != "fallback" || firstNonEmpty("primary", "fallback") != "primary" {
		t.Fatal("firstNonEmpty mismatch")
	}
}

func TestContainerDriverControllerMethodsErrorsAndRaceW27(t *testing.T) {
	ctx := context.Background()
	raw := json.RawMessage(`{"runtime":"docker","image":"ra8/runner:v1","allowed_slots":["slot-1"],"network":"ra8-net","cpus":2,"memory_mb":1024}`)
	var d driver
	topo, err := d.ResolveConfig(raw)
	if err != nil {
		t.Fatalf("ResolveConfig: %v", err)
	}

	// Nil controller guards.
	var nilCtrl *controller
	if _, err := nilCtrl.GetTemplate(ctx, ""); !errors.Is(err, scaleset.ErrInvalid) {
		t.Fatalf("nil GetTemplate = %v", err)
	}
	if _, err := nilCtrl.OccupiedInstances(ctx); !errors.Is(err, scaleset.ErrInvalid) {
		t.Fatalf("nil OccupiedInstances = %v", err)
	}
	if _, err := nilCtrl.Get(ctx, scaleset.Identity{}); !errors.Is(err, scaleset.ErrInvalid) {
		t.Fatalf("nil Get = %v", err)
	}
	if _, err := nilCtrl.Clone(ctx, scaleset.Action{}, scaleset.CloneSpec{}); !errors.Is(err, scaleset.ErrInvalid) {
		t.Fatalf("nil Clone = %v", err)
	}
	if _, err := nilCtrl.Start(ctx, scaleset.Action{}, scaleset.Identity{}); !errors.Is(err, scaleset.ErrInvalid) {
		t.Fatalf("nil Start = %v", err)
	}
	if _, err := nilCtrl.Stop(ctx, scaleset.Action{}, scaleset.Identity{}, scaleset.IdleProof{}); !errors.Is(err, scaleset.ErrInvalid) {
		t.Fatalf("nil Stop = %v", err)
	}
	if _, err := nilCtrl.Destroy(ctx, scaleset.Action{}, scaleset.Identity{}, scaleset.DestroyProof{}); !errors.Is(err, scaleset.ErrInvalid) {
		t.Fatalf("nil Destroy = %v", err)
	}
	if _, err := nilCtrl.Reconcile(ctx, "", scaleset.Identity{}, "running", ""); !errors.Is(err, scaleset.ErrInvalid) {
		t.Fatalf("nil Reconcile = %v", err)
	}

	var mu sync.Mutex
	var netCode int
	var netStderr string
	var netErr error
	var inspectOut string
	var inspectCode int
	var startFail, stopFail, rmFail, psFail bool

	runStub := func(_ context.Context, _ string, args ...string) (string, string, int, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(args) == 0 {
			return "", "", 1, errors.New("empty args")
		}
		switch args[0] {
		case "network":
			return "", netStderr, netCode, netErr
		case "ps":
			if psFail {
				return "", "daemon down", 1, errors.New("ps failed")
			}
			return "slot-1\n\n", "", 0, nil
		case "image":
			return "sha256:abc123\n", "", 0, nil
		case "inspect":
			if inspectCode != 0 {
				return "", "no such container", inspectCode, errors.New("absent")
			}
			return inspectOut, "", 0, nil
		case "start":
			if startFail {
				return "", "start err", 1, errors.New("start err")
			}
			inspectOut = `[{"Name":"c1","Config":{"Labels":{"ra8-ci.instance":"slot-1","ra8-ci.reservation":"res-1","ra8-ci.operation":"op-1"}},"State":{"Status":"running","Running":true}}]`
			return "", "", 0, nil
		case "stop":
			if stopFail {
				return "", "stop err", 1, errors.New("stop err")
			}
			inspectOut = `[{"Name":"c1","Config":{"Labels":{"ra8-ci.instance":"slot-1"}},"State":{"Status":"exited","Running":false}}]`
			return "", "", 0, nil
		case "rm":
			if rmFail {
				return "", "rm err", 1, errors.New("rm err")
			}
			inspectCode = 1
			return "", "", 0, nil
		default:
			return "", "", 0, nil
		}
	}

	c := &controller{binary: "/usr/bin/docker", cfg: topo.ProviderParsed.(config), topology: topo, run: runStub}
	id := scaleset.Identity{InstanceID: "slot-1", ReservationID: "res-1", CreationOperationID: "op-1"}

	// ClearInheritedProtection & containerName fallback / unknown error.
	if err := c.ClearInheritedProtection(ctx, id); err != nil {
		t.Fatalf("ClearInheritedProtection = %v", err)
	}
	if name, err := c.containerName(scaleset.Identity{InstanceID: "unlisted", Name: "valid-vm-1"}); err != nil || name != "valid-vm-1" {
		t.Fatalf("containerName fallback = (%q, %v)", name, err)
	}
	if _, err := c.containerName(scaleset.Identity{InstanceID: "unlisted", Name: ""}); !errors.Is(err, scaleset.ErrInvalid) {
		t.Fatalf("containerName unknown = %v", err)
	}

	// NetworkPresent built-ins + custom present + custom absent + custom unavailable error.
	for _, builtin := range []string{"none", "host", "bridge", "default"} {
		if ok, err := c.NetworkPresent(ctx, builtin); err != nil || !ok {
			t.Fatalf("NetworkPresent(%s) = (%v, %v)", builtin, ok, err)
		}
	}
	if ok, err := c.NetworkPresent(ctx, ""); err != nil || !ok {
		t.Fatalf("NetworkPresent(default cfg.Network) = (%v, %v)", ok, err)
	}
	mu.Lock()
	netCode, netStderr, netErr = 1, "no such network", errors.New("missing")
	mu.Unlock()
	if ok, err := c.NetworkPresent(ctx, "ra8-net"); err != nil || ok {
		t.Fatalf("NetworkPresent(absent) = (%v, %v)", ok, err)
	}
	mu.Lock()
	netCode, netStderr, netErr = 0, "socket timeout", errors.New("timeout")
	mu.Unlock()
	if _, err := c.NetworkPresent(ctx, "ra8-net"); !errors.Is(err, scaleset.ErrUnavailable) {
		t.Fatalf("NetworkPresent(unavailable) = %v", err)
	}
	mu.Lock()
	netCode, netStderr, netErr = 0, "", nil
	mu.Unlock()

	// GetTemplate default empty ID, mismatch error, OccupiedInstances error.
	if tmpl, err := c.GetTemplate(nil, ""); err != nil || tmpl.ID != "ra8/runner:v1" {
		t.Fatalf("GetTemplate default = (%+v, %v)", tmpl, err)
	}
	if _, err := c.GetTemplate(ctx, "other:img"); !errors.Is(err, scaleset.ErrNotFound) {
		t.Fatalf("GetTemplate mismatch = %v", err)
	}
	mu.Lock()
	psFail = true
	mu.Unlock()
	if _, err := c.OccupiedInstances(nil); !errors.Is(err, scaleset.ErrUnavailable) {
		t.Fatalf("OccupiedInstances fail = %v", err)
	}
	mu.Lock()
	psFail = false
	mu.Unlock()

	// Get status normalization (empty status + Running=true / Running=false / malformed JSON).
	mu.Lock()
	inspectOut = `not-json`
	inspectCode = 0
	mu.Unlock()
	if _, err := c.Get(nil, id); !errors.Is(err, scaleset.ErrProtocol) {
		t.Fatalf("Get malformed JSON = %v", err)
	}
	mu.Lock()
	inspectOut = `[{"Name":"c1","Config":{"Labels":{"ra8-ci.instance":"slot-1","ra8-ci.reservation":"res-1","ra8-ci.operation":"op-1"}},"State":{"Status":"","Running":true}}]`
	mu.Unlock()
	if vm, err := c.Get(ctx, id); err != nil || vm.Status != "running" {
		t.Fatalf("Get Running=true = (%+v, %v)", vm, err)
	}
	mu.Lock()
	inspectOut = `[{"Name":"c1","Config":{"Labels":{"ra8-ci.instance":"slot-1","ra8-ci.reservation":"other-res","ra8-ci.operation":"op-2"}},"State":{"Status":"","Running":false}}]`
	mu.Unlock()
	if vm, err := c.Get(ctx, id); err != nil || vm.Status != "stopped" {
		t.Fatalf("Get Running=false = (%+v, %v)", vm, err)
	}

	// Clone conflict when owned by another reservation.
	if _, err := c.Clone(nil, scaleset.Action{}, scaleset.CloneSpec{Target: id}); !errors.Is(err, scaleset.ErrConflict) {
		t.Fatalf("Clone conflict = %v", err)
	}

	// Start fail -> Start success -> Start already-running; Reconcile satisfied & unsatisfied.
	mu.Lock()
	startFail = true
	mu.Unlock()
	if _, err := c.Start(nil, scaleset.Action{}, id); !errors.Is(err, scaleset.ErrUnavailable) {
		t.Fatalf("Start fail = %v", err)
	}
	mu.Lock()
	startFail = false
	mu.Unlock()
	if res, err := c.Start(ctx, scaleset.Action{}, id); err != nil || res.VM.Status != "running" {
		t.Fatalf("Start ok = (%+v, %v)", res, err)
	}
	if res, err := c.Start(ctx, scaleset.Action{}, id); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Start already running = (%+v, %v)", res, err)
	}
	if res, err := c.Reconcile(ctx, "", id, "running", ""); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Reconcile running = (%+v, %v)", res, err)
	}
	if res, err := c.Reconcile(ctx, "", id, "stopped", ""); err != nil || res.AlreadySatisfied {
		t.Fatalf("Reconcile mismatch = (%+v, %v)", res, err)
	}

	// Stop denied proof, fail, ok, already-stopped.
	if _, err := c.Stop(nil, scaleset.Action{}, id, scaleset.IdleProof{}); !errors.Is(err, scaleset.ErrDenied) {
		t.Fatalf("Stop denied = %v", err)
	}
	mu.Lock()
	stopFail = true
	mu.Unlock()
	if _, err := c.Stop(ctx, scaleset.Action{}, id, scaleset.IdleProof{Drained: true, NoActiveJob: true}); !errors.Is(err, scaleset.ErrUnavailable) {
		t.Fatalf("Stop fail = %v", err)
	}
	mu.Lock()
	stopFail = false
	mu.Unlock()
	if res, err := c.Stop(ctx, scaleset.Action{}, id, scaleset.IdleProof{Drained: true, NoActiveJob: true}); err != nil || res.VM.Status != "stopped" {
		t.Fatalf("Stop ok = (%+v, %v)", res, err)
	}
	if res, err := c.Stop(ctx, scaleset.Action{}, id, scaleset.IdleProof{Drained: true, NoActiveJob: true}); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Stop already stopped = (%+v, %v)", res, err)
	}

	// Destroy denied proof, fail, ok, already-absent.
	if _, err := c.Destroy(nil, scaleset.Action{}, id, scaleset.DestroyProof{}); !errors.Is(err, scaleset.ErrDenied) {
		t.Fatalf("Destroy denied = %v", err)
	}
	mu.Lock()
	rmFail = true
	mu.Unlock()
	if _, err := c.Destroy(ctx, scaleset.Action{}, id, scaleset.DestroyProof{RunnerDeregistered: true, StateReconciled: true}); !errors.Is(err, scaleset.ErrUnavailable) {
		t.Fatalf("Destroy fail = %v", err)
	}
	mu.Lock()
	rmFail = false
	mu.Unlock()
	if res, err := c.Destroy(ctx, scaleset.Action{}, id, scaleset.DestroyProof{RunnerDeregistered: true, StateReconciled: true}); err != nil || res.ProviderTaskID == "" {
		t.Fatalf("Destroy ok = (%+v, %v)", res, err)
	}
	if res, err := c.Destroy(ctx, scaleset.Action{}, id, scaleset.DestroyProof{RunnerDeregistered: true, StateReconciled: true}); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Destroy absent = (%+v, %v)", res, err)
	}

	// 8-goroutine -race stress on ResolveConfig, OccupiedInstances, NetworkPresent, GetTemplate.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if _, err := d.ResolveConfig(raw); err != nil {
				t.Errorf("worker %d ResolveConfig: %v", id, err)
			}
			if _, err := c.OccupiedInstances(ctx); err != nil {
				t.Errorf("worker %d OccupiedInstances: %v", id, err)
			}
			if ok, err := c.NetworkPresent(ctx, "ra8-net"); err != nil || !ok {
				t.Errorf("worker %d NetworkPresent: (%v, %v)", id, ok, err)
			}
			if _, err := c.GetTemplate(ctx, "ra8/runner:v1"); err != nil {
				t.Errorf("worker %d GetTemplate: %v", id, err)
			}
		}(i)
	}
	wg.Wait()
}

func FuzzContainerDriverConfigAndNameW27(f *testing.F) {
	f.Add(`{"runtime":"podman","image":"img:1","allowed_slots":["s1"]}`, "My_Runner--01!", "a", "b")
	f.Add(`{"runtime":"docker","image":"img:2","allowed_slots":["a","b"]}`, "!!!", "", "fallback")
	f.Add(`not-json`, strings.Repeat("X", 90), "x", "")

	var d driver
	f.Fuzz(func(t *testing.T, rawCfg, vmName, a, b string) {
		if len(rawCfg) > 1024 || len(vmName) > 256 || len(a) > 64 || len(b) > 64 {
			return
		}
		_, _ = d.ResolveConfig(json.RawMessage(rawCfg))
		s := sanitizeVMName(vmName)
		if s == "" || len(s) > 63 {
			t.Fatalf("sanitizeVMName(%q) invalid result %q", vmName, s)
		}
		_ = firstNonEmpty(a, b)
		lb := &limitedBuffer{max: 16}
		n, err := lb.Write([]byte(rawCfg))
		if err != nil || n != len(rawCfg) || lb.buf.Len() > 16 {
			t.Fatalf("limitedBuffer invariant violated: n=%d len=%d buf=%d err=%v", n, len(rawCfg), lb.buf.Len(), err)
		}
	})
}
