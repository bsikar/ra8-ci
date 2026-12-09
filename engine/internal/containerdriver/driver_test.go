// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package containerdriver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

type fakeContainerEngine struct {
	images     map[string]string
	containers map[string]inspectRecord
}

func (f *fakeContainerEngine) run(_ context.Context, binary string, args ...string) (string, string, int, error) {
	if len(args) == 0 {
		return "", "missing subcommand", 2, errors.New("missing subcommand")
	}
	switch args[0] {
	case "image":
		image := args[len(args)-1]
		id, ok := f.images[image]
		if !ok {
			return "", "no such image", 1, errors.New("exit status 1")
		}
		return id + "\n", "", 0, nil
	case "ps":
		var out []string
		for _, rec := range f.containers {
			if inst := rec.Config.Labels["ra8-ci.instance"]; inst != "" {
				out = append(out, inst)
			}
		}
		return strings.Join(out, "\n"), "", 0, nil
	case "network":
		return "", "no such network", 1, errors.New("exit status 1")
	case "inspect":
		name := args[len(args)-1]
		rec, ok := f.containers[name]
		if !ok {
			return "", "no such container", 1, errors.New("exit status 1")
		}
		b, _ := json.Marshal([]inspectRecord{rec})
		return string(b), "", 0, nil
	case "create":
		var name string
		labels := make(map[string]string)
		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "--name":
				i++
				name = args[i]
			case "--label":
				i++
				k, v, _ := strings.Cut(args[i], "=")
				labels[k] = v
			}
		}
		var rec inspectRecord
		rec.Name = name
		rec.Config.Labels = labels
		rec.State.Status = "created"
		f.containers[name] = rec
		return name + "\n", "", 0, nil
	case "start":
		name := args[len(args)-1]
		rec, ok := f.containers[name]
		if !ok {
			return "", "no such container", 1, errors.New("exit status 1")
		}
		rec.State.Status = "running"
		rec.State.Running = true
		f.containers[name] = rec
		return name + "\n", "", 0, nil
	case "stop":
		name := args[len(args)-1]
		rec, ok := f.containers[name]
		if !ok {
			return "", "no such container", 1, errors.New("exit status 1")
		}
		rec.State.Status = "exited"
		rec.State.Running = false
		f.containers[name] = rec
		return name + "\n", "", 0, nil
	case "rm":
		name := args[len(args)-1]
		delete(f.containers, name)
		return name + "\n", "", 0, nil
	default:
		return "", "unsupported: " + args[0], 1, errors.New("unsupported")
	}
}

func TestContainerDriverLifecycleAndRegistration(t *testing.T) {
	drv, ok := labsupply.Lookup("container")
	if !ok || drv == nil {
		t.Fatal("container driver is not registered in labsupply")
	}

	raw := json.RawMessage(`{
		"runtime": "podman",
		"image": "ghcr.io/example/ci:v1",
		"allowed_slots": ["slot-1", "slot-2"]
	}`)
	topo, err := drv.ResolveConfig(raw)
	if err != nil {
		t.Fatalf("ResolveConfig: %v", err)
	}
	if topo.Provider != "container" || topo.Network != "none" || len(topo.InstanceIDs) != 2 {
		t.Fatalf("unexpected topology: %+v", topo)
	}

	engine := &fakeContainerEngine{
		images:     map[string]string{"ghcr.io/example/ci:v1": "sha256:abc123"},
		containers: map[string]inspectRecord{},
	}
	d := Driver{
		LookPath: func(file string) (string, error) { return "/usr/bin/" + file, nil },
		RunCmd:   engine.run,
	}
	ctx := context.Background()
	rt, cleanup, err := d.Gather(ctx, labsupply.GatherInput{}, topo)
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	defer cleanup()
	if !rt.InstanceAllowed("slot-1") || rt.InstanceAllowed("slot-99") {
		t.Fatalf("InstanceAllowed mismatch")
	}

	ctrl, err := d.NewController(ctx, rt, topo)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	tmpl, err := ctrl.GetTemplate(ctx, "")
	if err != nil || !tmpl.Template || tmpl.Status != "stopped" {
		t.Fatalf("GetTemplate = (%+v, %v)", tmpl, err)
	}

	id := scaleset.Identity{
		InstanceID:          "slot-1",
		ReservationID:       "res-1",
		CreationOperationID: "op-1",
		RunID:               "run-1",
	}
	cloned, err := ctrl.Clone(ctx, scaleset.Action{ID: "op-1"}, scaleset.CloneSpec{Target: id})
	if err != nil || cloned.VM == nil || cloned.VM.Status != "stopped" {
		t.Fatalf("Clone = (%+v, %v)", cloned, err)
	}
	idem, err := ctrl.Clone(ctx, scaleset.Action{ID: "op-1"}, scaleset.CloneSpec{Target: id})
	if err != nil || !idem.AlreadySatisfied {
		t.Fatalf("idempotent Clone = (%+v, %v)", idem, err)
	}
	conflict := id
	conflict.ReservationID = "res-2"
	conflict.CreationOperationID = "op-2"
	if _, err := ctrl.Clone(ctx, scaleset.Action{ID: "op-2"}, scaleset.CloneSpec{Target: conflict}); !errors.Is(err, scaleset.ErrConflict) {
		t.Fatalf("conflict Clone error = %v, want ErrConflict", err)
	}

	started, err := ctrl.Start(ctx, scaleset.Action{ID: "op-start"}, id)
	if err != nil || started.VM.Status != "running" {
		t.Fatalf("Start = (%+v, %v)", started, err)
	}
	occupied, err := ctrl.OccupiedInstances(ctx)
	if err != nil || len(occupied) != 1 || occupied[0] != "slot-1" {
		t.Fatalf("OccupiedInstances = (%v, %v)", occupied, err)
	}
	if netOK, err := ctrl.NetworkPresent(ctx, "none"); err != nil || !netOK {
		t.Fatalf("NetworkPresent(none) = (%t, %v)", netOK, err)
	}

	proof := scaleset.IdleProof{
		InstanceID:    "slot-1",
		ReservationID: "res-1",
		Drained:       true,
		NoActiveJob:   true,
		ObservedAt:    time.Now(),
	}
	stopped, err := ctrl.Stop(ctx, scaleset.Action{ID: "op-stop"}, id, proof)
	if err != nil || stopped.VM.Status != "stopped" {
		t.Fatalf("Stop = (%+v, %v)", stopped, err)
	}
	if _, err := ctrl.Destroy(ctx, scaleset.Action{ID: "op-rm"}, id, scaleset.DestroyProof{
		IdleProof:          proof,
		RunnerDeregistered: true,
		StateReconciled:    true,
	}); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	removed, err := ctrl.Destroy(ctx, scaleset.Action{ID: "op-rm2"}, id, scaleset.DestroyProof{
		IdleProof:          proof,
		RunnerDeregistered: true,
		StateReconciled:    true,
	})
	if err != nil || !removed.AlreadySatisfied {
		t.Fatalf("idempotent Destroy = (%+v, %v)", removed, err)
	}
}

func TestContainerDriverRejectsBadConfig(t *testing.T) {
	d := Driver{}
	for _, bad := range []string{
		`{"runtime":"lxc","image":"alpine:3.20","allowed_slots":["s1"]}`,
		`{"runtime":"podman","image":"","allowed_slots":["s1"]}`,
		`{"runtime":"podman","image":"alpine:3.20","allowed_slots":[]}`,
		`{"runtime":"podman","image":"alpine:3.20","allowed_slots":["s1"],"unknown":1}`,
	} {
		if _, err := d.ResolveConfig(json.RawMessage(bad)); err == nil {
			t.Fatalf("ResolveConfig(%s) unexpectedly succeeded", bad)
		}
	}
}
