// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

// TestLiveHyperVHostLifecycle exercises the real SSHPowerShellExecutor against
// a live Windows Hyper-V host (such as the operator's lab host). It is strictly
// opt-in via RA8_HYPERV_LIVE_SMOKE=1 so normal unit tests never touch any host.
//
// Required env vars when RA8_HYPERV_LIVE_SMOKE=1:
//   - RA8_HYPERV_LIVE_SSH_HOST       (e.g. host alias or IP)
//   - RA8_HYPERV_LIVE_SSH_USER       (Windows admin SSH username)
//   - RA8_HYPERV_LIVE_VSWITCH        (e.g. External-2.5GbE or Default Switch)
//   - RA8_HYPERV_LIVE_TEMPLATE_PATH  (e.g. D:\Hyper-V\Templates\base.vhdx)
//   - RA8_HYPERV_LIVE_TEMPLATE_SHA256 (64-hex lowercase SHA-256)
//
// Optional env vars:
//   - RA8_HYPERV_LIVE_VHD_DIR        (default D:\Hyper-V\VHDs)
//   - RA8_HYPERV_LIVE_VM_DIR         (default D:\Hyper-V\VMs)
//   - RA8_HYPERV_LIVE_SEED_DIR       (default D:\Hyper-V\VHDs\seeds)
//   - RA8_HYPERV_LIVE_DRAIN_SCRIPT   (e.g. D:\Hyper-V\scripts\check-desktop-drain.ps1)
//   - RA8_HYPERV_LIVE_SECURE_BOOT    (default Off)
//   - RA8_HYPERV_LIVE_GUEST_USER     (default ra8ci)
//   - RA8_HYPERV_LIVE_SSH_PROXY      (set to 1 to jump via SSH host for NAT vSwitch)
func TestLiveHyperVHostLifecycle(t *testing.T) {
	if os.Getenv("RA8_HYPERV_LIVE_SMOKE") != "1" {
		t.Skip("set RA8_HYPERV_LIVE_SMOKE=1 to run live Hyper-V host smoke test")
	}

	sshHost := strings.TrimSpace(os.Getenv("RA8_HYPERV_LIVE_SSH_HOST"))
	sshUser := strings.TrimSpace(os.Getenv("RA8_HYPERV_LIVE_SSH_USER"))
	vswitch := strings.TrimSpace(os.Getenv("RA8_HYPERV_LIVE_VSWITCH"))
	tplPath := strings.TrimSpace(os.Getenv("RA8_HYPERV_LIVE_TEMPLATE_PATH"))
	tplSHA := strings.TrimSpace(os.Getenv("RA8_HYPERV_LIVE_TEMPLATE_SHA256"))
	if sshHost == "" || sshUser == "" || vswitch == "" || tplPath == "" || tplSHA == "" {
		t.Fatal("RA8_HYPERV_LIVE_SSH_HOST, _SSH_USER, _VSWITCH, _TEMPLATE_PATH, and _TEMPLATE_SHA256 are required")
	}

	envOr := func(key, fallback string) string {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
		return fallback
	}

	cfg := ProviderConfig{
		PoolName:                "hyperv-live-smoke",
		GuestOS:                 "linux",
		TemplateName:            "ra8-hv-live-base",
		TemplateSHA256:          tplSHA,
		UserName:                envOr("RA8_HYPERV_LIVE_GUEST_USER", "ra8ci"),
		Cores:                   2,
		MemoryMB:                2048,
		VMGeneration:            2,
		SecureBootTemplate:      envOr("RA8_HYPERV_LIVE_SECURE_BOOT", "Off"),
		NamePrefix:              "ra8-hv-smoke-",
		ScaleSet:                "ra8ci-hyperv-smoke",
		AllowedSlots:            []string{"01"},
		MaxConcurrentVMs:        1,
		MaxTotalVCPUs:           4,
		OperationTimeoutSeconds: 300,
		TrustedOnly:             true,
		Hosts: []HostConfig{
			{
				Name:             "live-host",
				Role:             string(RoleDesktopPro),
				Transport:        string(TransportSSH),
				SSHHost:          sshHost,
				SSHUser:          sshUser,
				VSwitch:          vswitch,
				TemplatePath:     tplPath,
				VHDDir:           envOr("RA8_HYPERV_LIVE_VHD_DIR", `D:\Hyper-V\VHDs`),
				VMDir:            envOr("RA8_HYPERV_LIVE_VM_DIR", `D:\Hyper-V\VMs`),
				SeedDir:          envOr("RA8_HYPERV_LIVE_SEED_DIR", `D:\Hyper-V\VHDs\seeds`),
				MaxVCPUs:         8,
				MaxMemoryMB:      8192,
				MaxDiskGB:        10,
				MaxConcurrentVMs: 1,
				DrainCheckScript: strings.TrimSpace(os.Getenv("RA8_HYPERV_LIVE_DRAIN_SCRIPT")),
			},
		},
	}

	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal live config: %v", err)
	}
	driver := Driver{}
	topo, err := driver.ResolveConfig(rawCfg)
	if err != nil {
		t.Fatalf("ResolveConfig: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	rt, cleanup, err := driver.Gather(ctx, labsupply.GatherInput{}, topo)
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	defer cleanup()

	ctrl, err := driver.NewController(ctx, rt, topo)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	client := ctrl.(*Client)

	tpl, err := client.GetTemplate(ctx, topo.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	t.Logf("verified template %s digest=%s", tpl.Name, tpl.ConfigDigest)

	present, err := client.NetworkPresent(ctx, topo.Network)
	if err != nil || !present {
		t.Fatalf("NetworkPresent = (%v, %v), want (true, nil)", present, err)
	}

	avail, err := client.AvailableSlots(ctx)
	if err != nil {
		t.Fatalf("AvailableSlots: %v", err)
	}
	t.Logf("available slots: %d", avail)
	if avail < 1 {
		t.Skip("live host currently reports 0 available slots (draining or full)")
	}

	keyDir := t.TempDir()
	privKey := filepath.Join(keyDir, "id_ed25519")
	if out, err := exec.CommandContext(ctx, "ssh-keygen", "-t", "ed25519", "-N", "", "-f", privKey).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v (%s)", err, string(out))
	}
	pubBytes, err := os.ReadFile(privKey + ".pub")
	if err != nil {
		t.Fatalf("read pubkey: %v", err)
	}

	const (
		resID = "11111111-1111-4111-8111-111111111199"
		op1   = "22222222-2222-4222-8222-222222222299"
		op2   = "33333333-3333-4333-8333-333333333399"
		op3   = "44444444-4444-4444-8444-444444444499"
		op4   = "55555555-5555-4555-8555-555555555599"
	)
	if err := rt.SetReservationSSHPublicKey(resID, strings.TrimSpace(string(pubBytes))); err != nil {
		t.Fatalf("SetReservationSSHPublicKey: %v", err)
	}
	prof := topo.Profiles["01"]
	id := scaleset.Identity{
		InstanceID:          "01",
		Location:            topo.Location,
		Scope:               topo.Scope,
		Storage:             topo.Storage,
		Name:                prof.Name,
		Labels:              map[string]string{"job_id": "live-smoke-job"},
		ReservationID:       resID,
		CreationOperationID: op1,
		RunID:               "live-smoke-run",
	}

	// Guarantee cleanup even if Start or guest SSH fails mid-test.
	destroyed := false
	t.Cleanup(func() {
		if destroyed {
			return
		}
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cleanCancel()
		_, _ = client.ReapByJobID(cleanCtx, "live-smoke-job")
	})

	t0 := time.Now()
	cloneRes, err := client.Clone(ctx, scaleset.Action{ID: op1}, scaleset.CloneSpec{
		Target:         id,
		TemplateID:     topo.TemplateID,
		TemplateName:   topo.TemplateName,
		TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil {
		t.Fatalf("Clone: %v", err)
	}
	t.Logf("Clone succeeded in %s (status=%s digest=%s)", time.Since(t0).Round(time.Millisecond), cloneRes.VM.Status, cloneRes.VM.ConfigDigest)

	t1 := time.Now()
	if _, err := client.Start(ctx, scaleset.Action{ID: op2}, id); err != nil {
		t.Fatalf("Start: %v", err)
	}
	target, err := rt.PrepareGuestSSH(ctx, "01", prof)
	if err != nil {
		t.Fatalf("PrepareGuestSSH: %v", err)
	}
	defer target.Close()
	t.Logf("Start + IP discovery succeeded in %s -> %s@%s:%d", time.Since(t1).Round(time.Millisecond), target.User, target.Host, target.Port)

	// Poll guest sshd readiness and run a verification command inside the ephemeral guest.
	sshDeadline := time.Now().Add(90 * time.Second)
	var guestOut []byte
	var sshErr error
	for time.Now().Before(sshDeadline) {
		args := []string{
			"-T",
			"-o", "BatchMode=yes",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "ConnectTimeout=5",
			"-i", privKey,
		}
		if os.Getenv("RA8_HYPERV_LIVE_SSH_PROXY") == "1" {
			args = append(args, "-J", sshUser+"@"+sshHost)
		}
		args = append(args, target.User+"@"+target.Host, "hostname && uname -a")
		guestOut, sshErr = exec.CommandContext(ctx, "ssh", args...).CombinedOutput()
		if sshErr == nil {
			break
		}
		time.Sleep(3 * time.Second)
	}
	if sshErr != nil {
		t.Fatalf("guest SSH failed: %v (%s)", sshErr, string(guestOut))
	}
	t.Logf("guest SSH command output: %s", strings.TrimSpace(string(guestOut)))

	t2 := time.Now()
	idle := scaleset.IdleProof{
		InstanceID:    "01",
		ReservationID: resID,
		EvidenceID:    testEvidenceID,
		ObservedAt:    time.Now().UTC(),
		Drained:       true,
		NoActiveJob:   true,
	}
	stopRes, err := client.Stop(ctx, scaleset.Action{ID: op3}, id, idle)
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	destroyProof := scaleset.DestroyProof{
		IdleProof:            idle,
		ApprovalID:           testApprovalID,
		ExpectedConfigDigest: stopRes.VM.ConfigDigest,
		RunnerDeregistered:   true,
		StateReconciled:      true,
	}
	if _, err := client.Destroy(ctx, scaleset.Action{ID: op4}, id, destroyProof); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	destroyed = true
	t.Logf("Stop + Destroy succeeded in %s", time.Since(t2).Round(time.Millisecond))

	if _, err := client.Get(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after Destroy, got %v", err)
	}
}
