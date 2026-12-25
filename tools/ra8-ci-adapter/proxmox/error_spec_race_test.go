// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/bsikar/ra8-ci/engine/labsupply"
)

func TestProxmoxSpecPrivateBytesPortAndCertGuards(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.bin")
	if err := writePrivateBytes(path, []byte("token-value")); err != nil {
		t.Fatalf("writePrivateBytes: %v", err)
	}
	if err := writePrivateBytes(filepath.Join(dir, "missing", "secret.bin"), []byte("x")); err == nil {
		t.Fatal("expected writePrivateBytes failure on missing parent dir")
	}
	port, err := reserveLoopbackPort()
	if err != nil || port <= 0 {
		t.Fatalf("reserveLoopbackPort = (%d, %v)", port, err)
	}
	if _, err := readProxmoxCertificate(context.Background(), "node.example.ts.net", "/etc/pve/pve-root-ca.pem"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("readProxmoxCertificate personal network = %v, want ErrInvalid", err)
	}
	if _, err := readProxmoxCertificate(context.Background(), "bad host!", "/etc/pve/pve-root-ca.pem"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("readProxmoxCertificate bad host = %v, want ErrInvalid", err)
	}
	if _, _, err := gatherProxmoxRuntime(context.Background(), labsupply.GatherInput{}, labsupply.ResolvedTopology{}); err == nil {
		t.Fatal("expected gatherProxmoxRuntime error on unparsed topology")
	}
	if _, err := (Driver{}).NewController(context.Background(), labsupply.Runtime{}, labsupply.ResolvedTopology{}); err == nil {
		t.Fatal("expected NewController error on missing runtime/topology")
	}
}

func TestProxmoxLifecycleErrorAndHostDeviceGuards(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api2/json/cluster/resources":
			_, _ = w.Write([]byte(`{"data":[{"vmid":9001,"node":"pve1","pool":"ra8-tf-lab","type":"qemu","status":"stopped","name":"ra8-lab-debian-template","template":0}]}`))
		case "/api2/json/nodes/pve1/network":
			_, _ = w.Write([]byte(`{"data":[{"iface":"vmbr19","type":"bridge","active":1}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"data":null}`))
		}
	})
	c := newConcurrencyTestClient(t, handler, 3, 12, 24576, []int{9020, 9022})
	ctx := context.Background()

	// Non-template VMID must be refused by GetTemplate.
	if _, err := c.GetTemplate(ctx, "9001"); !errors.Is(err, ErrConflict) {
		t.Fatalf("GetTemplate non-template = %v, want ErrConflict", err)
	}
	if ok, err := c.NetworkPresent(ctx, "vmbr19"); err != nil || !ok {
		t.Fatalf("NetworkPresent(vmbr19) = (%v, %v), want (true, nil)", ok, err)
	}
	if _, err := c.NetworkPresent(ctx, "vmbr99"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NetworkPresent(vmbr99) = %v, want ErrInvalid", err)
	}
	// Host device refusal (PCI / USB passthrough).
	rawPCI, _ := json.Marshal("0000:01:00.0")
	if err := c.checkInspectDevices(map[string]json.RawMessage{"hostpci0": rawPCI}, "ra8-tf-lab"); !errors.Is(err, ErrConflict) {
		t.Fatalf("checkInspectDevices hostpci0 = %v, want ErrConflict", err)
	}
	if _, err := c.Reconcile(ctx, "bad-op", Identity{}, "clone", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Reconcile invalid = %v, want ErrInvalid", err)
	}
	if _, err := c.Start(ctx, Action{}, Identity{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Start invalid = %v, want ErrInvalid", err)
	}
	if _, err := c.Stop(ctx, Action{}, Identity{}, IdleProof{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Stop invalid = %v, want ErrInvalid", err)
	}
	if _, err := c.Destroy(ctx, Action{}, Identity{}, DestroyProof{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Destroy invalid = %v, want ErrInvalid", err)
	}
}

func FuzzProxmoxInspectDevicesAndNetworks(f *testing.F) {
	f.Add("net0", "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr19", "scsi0", "ra8-tf-lab:vm-9020-disk-0")
	f.Add("hostpci0", "0000:01:00.0", "ide2", "none,media=cdrom")
	f.Add("usb0", "host=1234:5678", "virtio0", "local-lvm:vm-100-disk-0")

	c := &Client{bridges: map[string]struct{}{"vmbr19": {}}, storage: "ra8-tf-lab"}
	f.Fuzz(func(t *testing.T, k1, v1, k2, v2 string) {
		r1, _ := json.Marshal(v1)
		r2, _ := json.Marshal(v2)
		cfg := map[string]json.RawMessage{k1: r1, k2: r2}
		_ = c.checkInspectDevices(cfg, "ra8-tf-lab")
		_ = c.checkNetworks(cfg, "vm")
		_, _ = deviceSetting(r1)
		_, _ = stringField(cfg, k1)
		_, _ = optionalStringField(cfg, k2)
		_, _ = boolField(cfg, k1)
		_, _ = bridgeOf(v1)
	})
}
