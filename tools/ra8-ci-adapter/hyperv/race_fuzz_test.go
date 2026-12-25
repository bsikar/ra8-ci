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

	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func TestDeriveTemplateIDShortAndLongSHAs(t *testing.T) {
	for _, tc := range []struct {
		name string
		sha  string
	}{
		{"win11-tpl", ""},
		{"win11-tpl", "abc"},
		{"win11-tpl", "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"},
		{strings.Repeat("x", 140), "0123456789abcdef"},
	} {
		got := deriveTemplateID(tc.name, tc.sha)
		if !scaleset.ValidInstanceID(got) {
			t.Fatalf("deriveTemplateID(%q, %q) = %q, invalid instance ID", tc.name, tc.sha, got)
		}
	}
}

func TestHyperVPathNotesAndKeyBoundaries(t *testing.T) {
	if validateWindowsPath(`C:\VMs\..\escape.vhdx`) || validateWindowsPath(`C:\VMs\\dup.vhdx`) {
		t.Fatal("expected traversal/double-backslash path rejection")
	}
	if !validateWindowsPath(`C:\HyperV\Runners\vm1.vhdx`) {
		t.Fatal("expected valid Windows path acceptance")
	}
	if got := windowsParentDir(`C:\`); got != `C:` {
		t.Fatalf("windowsParentDir root = %q, want C:", got)
	}
	if got := windowsParentDir(`C:\HyperV\Runners\vm1.vhdx`); got != `C:\HyperV\Runners` {
		t.Fatalf("windowsParentDir = %q", got)
	}
	if got := windowsBaseName(`plain.vhdx`); got != `plain.vhdx` {
		t.Fatalf("windowsBaseName plain = %q", got)
	}
	if !isStrictChildWindowsPath(`C:\Runners\vm1\disk.vhdx`, `C:\Runners`) {
		t.Fatal("expected strict child path match")
	}
	if isStrictChildWindowsPath(`C:\Runners`, `C:\Runners`) {
		t.Fatal("parent must not be strict child of itself")
	}
	if got := sanitizeVMName("!!!"); got != "hyperv-runner" {
		t.Fatalf("sanitizeVMName fallback = %q", got)
	}
	if got := sanitizeVMName(strings.Repeat("a", 80)); len(got) != 63 {
		t.Fatalf("sanitizeVMName max len = %d, want 63", len(got))
	}
}

func TestHyperVExecutorHelpersAndEncoding(t *testing.T) {
	for raw, want := range map[string]string{
		"Running":  "running",
		"Off":      "stopped",
		"Saved":    "stopped",
		"Paused":   "stopped",
		"Starting": "starting",
		"Other":    "other",
	} {
		if got := (HostVM{State: raw}).NormalizedState(); got != want {
			t.Errorf("NormalizedState(%q) = %q, want %q", raw, got, want)
		}
	}
	if _, ok := (*VMNotes)(nil).CreatedTime(); ok {
		t.Fatal("nil VMNotes should not report CreatedTime")
	}
	if !notesOlderThan(nil, time.Now(), time.Hour) {
		t.Fatal("nil notes should be treated as stale")
	}
	if cmd, err := encodePowerShellTransport("Write-Output 'ok'"); err != nil || cmd == "" {
		t.Fatalf("encodePowerShellTransport short: %v", err)
	}
	longScript := strings.Repeat("# padding comment line for gzip transport test\n", 140)
	if cmd, err := encodePowerShellTransport(longScript); err != nil || cmd == "" {
		t.Fatalf("encodePowerShellTransport gzip: %v", err)
	}
	if got := sshTargetAddress(HostConfig{SSHHost: "hv-box"}); got != "hv-box" {
		t.Fatalf("sshTargetAddress no-user = %q", got)
	}
	if got := sshTargetAddress(HostConfig{SSHHost: "hv-box", SSHUser: "ci"}); got != "ci@hv-box" {
		t.Fatalf("sshTargetAddress with user = %q", got)
	}
}

func TestHyperVValidateCreateVMRequestErrors(t *testing.T) {
	base := CreateVMRequest{
		Name:          "ra8-hv-01",
		Generation:    2,
		Cores:         4,
		MemoryMB:      8192,
		VSwitch:       "CI-NAT",
		ParentVHDPath: `C:\Templates\base.vhdx`,
		DiffVHDPath:   `C:\Runners\ra8-hv-01.vhdx`,
		VMDir:         `C:\Runners\ra8-hv-01`,
		SeedISOPath:   `C:\Runners\ra8-hv-01-seed.iso`,
		GuestOS:       "linux",
		UserName:      "ra8ci",
		SSHPublicKey:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForUnitTest ra8@ci",
		NotesJSON:     `{"managed_by":"ra8-ci","reservation_id":"res-1"}`,
	}
	if err := validateCreateVMRequest(base); err != nil {
		t.Fatalf("valid CreateVMRequest rejected: %v", err)
	}
	cases := []func(*CreateVMRequest){
		func(r *CreateVMRequest) { r.Cores = 0 },
		func(r *CreateVMRequest) { r.ParentVHDPath = `C:\Templates\..\bad.vhdx` },
		func(r *CreateVMRequest) { r.SSHPublicKey = "not-a-key" },
		func(r *CreateVMRequest) { r.SecureBootTemplate = "BogusTemplate" },
		func(r *CreateVMRequest) { r.NotesJSON = "not-json" },
	}
	for i, mutate := range cases {
		bad := base
		mutate(&bad)
		if !errors.Is(validateCreateVMRequest(bad), ErrInvalid) {
			t.Fatalf("case %d: expected ErrInvalid", i)
		}
	}
}

func TestHyperVClientConcurrentStateAndReaping(t *testing.T) {
	c, topo, _ := buildMixedFleetClient(t)
	ctx := context.Background()

	if err := c.sshKeys.Set("", "ssh-ed25519 AAAA"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for empty reservation key, got %v", err)
	}
	if _, err := c.Get(ctx, scaleset.Identity{InstanceID: "bad-slot", Name: "bad"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Get invalid identity = %v, want ErrInvalid", err)
	}
	if err := c.ClearInheritedProtection(ctx, scaleset.Identity{InstanceID: "bad-slot", Name: "bad"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ClearInheritedProtection invalid = %v, want ErrInvalid", err)
	}

	slots := []string{"hv-1", "hv-2"}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			resID := fmt.Sprintf("res-race-%d", idx)
			_ = c.sshKeys.Set(resID, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForUnitTest ra8@ci")
			_, _ = c.sshKeys.Get(resID)
			_, _ = c.AvailableSlots(ctx)
			_, _ = c.OccupiedInstances(ctx)
			_, _ = c.NetworkPresent(ctx, topo.Network)
			c.setVMHost(fmt.Sprintf("vm-%d", idx), "srv-1")
			_, _ = c.getVMHost(fmt.Sprintf("vm-%d", idx))
			c.setCooldown("srv-2")
			id := makeIdentity(topo, slots[idx%len(slots)], resID, fmt.Sprintf("op-race-%d", idx), fmt.Sprintf("job-%d", idx))
			_, _ = c.Get(ctx, id)
			_, _ = c.ReapOrphans(ctx, time.Hour)
			_, _ = c.ReapByJobID(ctx, fmt.Sprintf("job-%d", idx))
			c.clearVMHost(fmt.Sprintf("vm-%d", idx))
			c.sshKeys.Delete(resID)
		}(i)
	}
	wg.Wait()
}

func TestHyperVCloneReconcileAndDestroyConcurrent(t *testing.T) {
	c, topo, _ := buildMixedFleetClient(t)
	ctx := context.Background()
	tpl, err := c.GetTemplate(ctx, topo.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	pubKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForUnitTest ra8@ci"
	slots := []string{"hv-1", "hv-2"}

	var wg sync.WaitGroup
	for i, slot := range slots {
		wg.Add(1)
		go func(idx int, s string) {
			defer wg.Done()
			resID := fmt.Sprintf("00000000-0000-4000-8000-00000000001%d", idx)
			opClone := fmt.Sprintf("00000000-0000-4000-8000-00000000002%d", idx)
			opStart := fmt.Sprintf("00000000-0000-4000-8000-00000000003%d", idx)
			opStop := fmt.Sprintf("00000000-0000-4000-8000-00000000004%d", idx)
			_ = c.sshKeys.Set(resID, pubKey)
			id := makeIdentity(topo, s, resID, opClone, fmt.Sprintf("job-life-%d", idx))
			cloneRes, err := c.Clone(ctx, scaleset.Action{ID: opClone}, scaleset.CloneSpec{
				Target: id, TemplateID: tpl.ID, TemplateName: tpl.Name, TemplateDigest: tpl.ConfigDigest,
			})
			if err != nil {
				t.Errorf("Clone(%s): %v", s, err)
				return
			}
			if _, err := c.Start(ctx, scaleset.Action{ID: opStart}, id); err != nil {
				t.Errorf("Start(%s): %v", s, err)
				return
			}
			if _, err := c.Reconcile(ctx, opClone, id, "clone", cloneRes.ProviderTaskID); err != nil {
				t.Errorf("Reconcile(%s): %v", s, err)
			}
			idle := scaleset.IdleProof{
				InstanceID: s, ReservationID: resID, EvidenceID: opStop,
				ObservedAt: c.now(), Drained: true, NoActiveJob: true,
			}
			stopRes, err := c.Stop(ctx, scaleset.Action{ID: opStop}, id, idle)
			if err != nil {
				t.Errorf("Stop(%s): %v", s, err)
				return
			}
			if _, err := c.Destroy(ctx, scaleset.Action{ID: opStop}, id, scaleset.DestroyProof{
				IdleProof: idle, ApprovalID: opStop, ExpectedConfigDigest: stopRes.VM.ConfigDigest,
				RunnerDeregistered: true, StateReconciled: true,
			}); err != nil {
				t.Errorf("Destroy(%s): %v", s, err)
			}
		}(i, slot)
	}
	wg.Wait()
}

func FuzzParseVMNotesAndExtractJSON(f *testing.F) {
	f.Add(`{"managed_by":"ra8-ci","reservation_id":"r1","created_at":"2026-12-24T00:00:00Z"}`)
	f.Add("\xef\xbb\xbfbanner line\n[{\"Name\":\"vm1\",\"State\":\"Running\"}]")
	f.Add("null")
	f.Add("")
	f.Add("not json at all")

	f.Fuzz(func(t *testing.T, input string) {
		notes, err := ParseVMNotes(input)
		if err == nil && notes != nil {
			_ = notes.IsManaged()
			_, _ = notes.CreatedTime()
		}
		payload := extractJSONPayload([]byte(input))
		_, _ = unmarshalArrayOrSingle[HostVM](payload)
	})
}

func FuzzWindowsPathsAndSanitizeVMName(f *testing.F) {
	f.Add(`C:\HyperV\Runners\vm1.vhdx`, `C:\HyperV\Runners`, "win11-tpl", "abcdef0123456789")
	f.Add(`C:\Runners\..\escape.vhdx`, `C:\Runners`, "tpl", "short")
	f.Add("", "", "!!!", "")

	f.Fuzz(func(t *testing.T, path, parent, tplName, sha string) {
		ok := validateWindowsPath(path)
		if ok && strings.Contains(path, "..") {
			t.Fatalf("accepted traversal path %q", path)
		}
		_ = windowsParentDir(path)
		_ = windowsBaseName(path)
		_ = isStrictChildWindowsPath(path, parent)
		name := sanitizeVMName(tplName)
		if len(name) == 0 || len(name) > 63 {
			t.Fatalf("sanitizeVMName(%q) invalid length %d: %q", tplName, len(name), name)
		}
		if id := deriveTemplateID(tplName, sha); !scaleset.ValidInstanceID(id) {
			t.Fatalf("deriveTemplateID(%q, %q) invalid ID %q", tplName, sha, id)
		}
		quoted := psSingleQuote(tplName)
		if len(quoted) < 2 || quoted[0] != '\'' || quoted[len(quoted)-1] != '\'' {
			t.Fatalf("psSingleQuote(%q) malformed: %q", tplName, quoted)
		}
	})
}

func FuzzResolveConfigHyperV(f *testing.F) {
	f.Add(`{}`)
	f.Add(`{"hosts":[]}`)
	f.Add(`not-json`)
	f.Add(`{"hosts":[{"name":"h1"}]} trailing`)

	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = (Driver{}).ResolveConfig(json.RawMessage(raw))
	})
}
