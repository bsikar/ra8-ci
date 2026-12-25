// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func TestHyperVReconcileKindsAndInvalidRequests(t *testing.T) {
	c, topo, hosts := buildMixedFleetClient(t)
	ctx := context.Background()
	tpl, err := c.GetTemplate(ctx, topo.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	id := makeIdentity(topo, "hv-1", testResID1, testOpID1, "job-rec-1")
	_ = c.sshKeys.Set(id.ReservationID, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey ra8@ci")

	if _, err := c.Reconcile(ctx, "bad op!", id, "clone", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Reconcile bad op = %v, want ErrInvalid", err)
	}
	if _, err := c.Reconcile(ctx, testOpID1, id, "unknown-kind", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Reconcile unknown kind = %v, want ErrInvalid", err)
	}
	if _, err := c.Clone(ctx, scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatalf("Clone: %v", err)
	}
	// Reconcile "start" when VM is stopped should start it.
	if res, err := c.Reconcile(ctx, testOpID2, id, "start", ""); err != nil || res.VM.Status != "running" {
		t.Fatalf("Reconcile(start) = (%+v, %v)", res, err)
	}
	// Reconcile "clone" while running should stop it.
	if res, err := c.Reconcile(ctx, testOpID1, id, "clone", ""); err != nil || res.VM.Status != "stopped" {
		t.Fatalf("Reconcile(clone while running) = (%+v, %v)", res, err)
	}
	// Reconcile "start" on Paused VM returns ErrSettling.
	for _, h := range hosts {
		h.mu.Lock()
		if vm, ok := h.vms[id.Name]; ok {
			vm.State = "Starting"
			h.vms[id.Name] = vm
		}
		h.mu.Unlock()
	}
	if _, err := c.Reconcile(ctx, testOpID2, id, "start", ""); !errors.Is(err, ErrSettling) {
		t.Fatalf("Reconcile(start paused) = %v, want ErrSettling", err)
	}
	// Reconcile "destroy" while VM is still present must return ErrSettling.
	if _, err := c.Reconcile(ctx, testOpID3, id, "destroy", ""); !errors.Is(err, ErrSettling) {
		t.Fatalf("Reconcile(destroy present) = %v, want ErrSettling", err)
	}
	for _, h := range hosts {
		h.mu.Lock()
		delete(h.vms, id.Name)
		h.mu.Unlock()
	}
	// Reconcile "destroy" when already gone triggers cleanupVMArtifactsAcrossHosts.
	if res, err := c.Reconcile(ctx, testOpID3, id, "destroy", ""); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Reconcile(destroy absent) = (%+v, %v)", res, err)
	}
}

type errRemoveHost struct {
	*fakeHost
	removeErr error
}

func (e *errRemoveHost) RemoveFile(ctx context.Context, host HostConfig, path string) error {
	if e.removeErr != nil {
		return e.removeErr
	}
	return e.fakeHost.RemoveFile(ctx, host, path)
}

func TestHyperVCleanupArtifactsAndResolveGuestSSHErrors(t *testing.T) {
	c, topo, hosts := buildMixedFleetClient(t)
	ctx := context.Background()

	wrappers := make(map[string]*errRemoveHost, len(hosts))
	for name, h := range hosts {
		w := &errRemoveHost{fakeHost: h}
		wrappers[name] = w
		c.executors[name] = w
	}
	wrappers["srv-1"].removeErr = ErrUnavailable
	if err := c.cleanupVMArtifactsAcrossHosts(ctx, "ra8-hv-absent"); err != nil {
		t.Fatalf("cleanup with 1 unavailable host = %v, want nil", err)
	}
	for _, w := range wrappers {
		w.removeErr = ErrUnavailable
	}
	if err := c.cleanupVMArtifactsAcrossHosts(ctx, "ra8-hv-absent"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("cleanup with all hosts unavailable = %v, want ErrUnavailable", err)
	}
	wrappers["srv-1"].removeErr = ErrProtocol
	if err := c.cleanupVMArtifactsAcrossHosts(ctx, "ra8-hv-absent"); !errors.Is(err, ErrProtocol) {
		t.Fatalf("cleanup protocol err = %v, want ErrProtocol", err)
	}

	port, err := reserveLoopbackPort()
	if err != nil || port <= 0 {
		t.Fatalf("reserveLoopbackPort = (%d, %v)", port, err)
	}
	if _, err := c.ResolveGuestSSH(ctx, "bad", labsupply.RunnerProfile{Name: "bad"}); !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrInvalid) {
		t.Fatalf("ResolveGuestSSH invalid = %v, want ErrNotFound or ErrInvalid", err)
	}
	if _, err := c.ResolveGuestSSH(ctx, "hv-1", topo.Profiles["hv-1"]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ResolveGuestSSH missing VM = %v, want ErrNotFound", err)
	}
}

func TestHyperVSSHExecutorErrorAndProtocolPaths(t *testing.T) {
	host := sampleSSHHost()
	ctx := context.Background()

	badJSONRunner := &fakeCommandRunner{fn: func(context.Context, string, []string, string) ([]byte, []byte, error) {
		return []byte("{not-json"), nil, nil
	}}
	ex := &SSHPowerShellExecutor{Runner: badJSONRunner}
	if _, err := ex.ProbeHost(ctx, host); !errors.Is(err, ErrProtocol) {
		t.Fatalf("ProbeHost bad JSON = %v, want ErrProtocol", err)
	}
	if _, err := ex.VerifyTemplate(ctx, host, testTemplateSHA); !errors.Is(err, ErrProtocol) {
		t.Fatalf("VerifyTemplate bad JSON = %v, want ErrProtocol", err)
	}
	if _, err := ex.GetVM(ctx, host, "ra8-hv-1"); !errors.Is(err, ErrProtocol) {
		t.Fatalf("GetVM bad JSON = %v, want ErrProtocol", err)
	}
	if _, err := ex.StartVM(ctx, host, "ra8-hv-1"); !errors.Is(err, ErrProtocol) {
		t.Fatalf("StartVM bad JSON = %v, want ErrProtocol", err)
	}
	if _, err := ex.StopVM(ctx, host, "ra8-hv-1", true); !errors.Is(err, ErrProtocol) {
		t.Fatalf("StopVM bad JSON = %v, want ErrProtocol", err)
	}
	if _, err := ex.GetVMIPv4(ctx, host, "ra8-hv-1"); !errors.Is(err, ErrProtocol) {
		t.Fatalf("GetVMIPv4 bad JSON = %v, want ErrProtocol", err)
	}
	if _, err := ex.ListOrphanVHDs(ctx, host); !errors.Is(err, ErrProtocol) {
		t.Fatalf("ListOrphanVHDs bad JSON = %v, want ErrProtocol", err)
	}
	if err := ex.RemoveFile(ctx, host, `C:\Templates\..\escape.vhdx`); !errors.Is(err, ErrInvalid) {
		t.Fatalf("RemoveFile traversal = %v, want ErrInvalid", err)
	}
	if err := ex.DestroyVM(ctx, host, "bad name!", VMArtifacts{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("DestroyVM bad name = %v, want ErrInvalid", err)
	}
	if _, err := ex.GetVM(ctx, host, "bad name!"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("GetVM bad name = %v, want ErrInvalid", err)
	}
	if _, err := ex.StartVM(ctx, host, "bad name!"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("StartVM bad name = %v, want ErrInvalid", err)
	}
	if _, err := ex.StopVM(ctx, host, "bad name!", false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("StopVM bad name = %v, want ErrInvalid", err)
	}
}

func TestHyperVSupplierNewControllerValidation(t *testing.T) {
	drv := Driver{}
	if _, err := drv.NewController(context.Background(), labsupply.Runtime{}, labsupply.ResolvedTopology{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NewController empty topology = %v, want ErrInvalid", err)
	}
	if _, err := defaultExecutorFactory(HostConfig{Transport: "bogus"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("defaultExecutorFactory bogus = %v, want ErrInvalid", err)
	}
}

func FuzzHyperVCloudInitAndSSHArgs(f *testing.F) {
	f.Add("linux", "ra8-hv-1", "ra8ci", "ssh-ed25519 AAAA key", "198.51.100.10", 22)
	f.Add("windows", "ra8-win-1", "Admin", "ssh-ed25519 AAAA 'quoted'", "198.51.100.20", 2222)
	f.Add("", "", "", "", "", 0)

	f.Fuzz(func(t *testing.T, guestOS, hostName, userName, pubKey, ip string, port int) {
		ud := buildCloudInitUserData(guestOS, hostName, userName, pubKey)
		if ud == "" {
			t.Fatal("buildCloudInitUserData returned empty string")
		}
		h := HostConfig{SSHHost: ip, SSHUser: userName, SSHPort: port}
		args := buildSSHArgs(h, "ZW5jb2RlZA==")
		if len(args) < 6 {
			t.Fatalf("buildSSHArgs too short: %v", args)
		}
		tArgs := buildSSHTunnelArgs(h, 22022, ip, port)
		if len(tArgs) < 6 {
			t.Fatalf("buildSSHTunnelArgs too short: %v", tArgs)
		}
		if len(ud) < 2000 {
			enc, err := encodePowerShellTransport(ud)
			if err != nil && !errors.Is(err, ErrInvalid) {
				t.Fatalf("unexpected encodePowerShellTransport error: %v", err)
			}
			if err == nil && strings.TrimSpace(enc) == "" {
				t.Fatal("encodePowerShellTransport returned empty encoded command")
			}
		}
	})
}
