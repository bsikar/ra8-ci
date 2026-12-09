// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/bsikar/ra8-ci/engine/labsupply"
)

func TestCoverageHelpersEdgeCases(t *testing.T) {
	if got := normalizeGuestOS(""); got != "linux" {
		t.Fatalf("normalizeGuestOS(\"\") = %q, want linux", got)
	}
	if got := normalizeGuestOS("windows"); got != "windows" {
		t.Fatalf("normalizeGuestOS(\"windows\") = %q, want windows", got)
	}

	if _, err := parseVMID("not-a-number"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("parseVMID(bad) error = %v, want ErrInvalid", err)
	}
	if _, err := parseVMID("99"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("parseVMID(99) error = %v, want ErrInvalid", err)
	}

	for _, tc := range []struct {
		raw     json.RawMessage
		want    bool
		wantErr bool
	}{
		{raw: nil, want: false},
		{raw: json.RawMessage(`true`), want: true},
		{raw: json.RawMessage(`1`), want: true},
		{raw: json.RawMessage(`"1"`), want: true},
		{raw: json.RawMessage(`false`), want: false},
		{raw: json.RawMessage(`0`), want: false},
		{raw: json.RawMessage(`"0"`), want: false},
		{raw: json.RawMessage(`"invalid"`), wantErr: true},
	} {
		got, err := flagRaw(tc.raw)
		if (err != nil) != tc.wantErr || (!tc.wantErr && got != tc.want) {
			t.Fatalf("flagRaw(%s) = (%v, %v), want (%v, err=%t)", string(tc.raw), got, err, tc.want, tc.wantErr)
		}
	}

	subnet := netip.MustParsePrefix("10.250.19.0/24")
	gateway := netip.MustParseAddr("10.250.19.1")
	for _, tc := range []struct {
		name     string
		offset   int
		vmid     int
		override string
	}{
		{name: "bad override outside subnet", offset: -8990, vmid: 9020, override: "192.168.1.50/24"},
		{name: "override hits gateway", offset: -8990, vmid: 9020, override: "10.250.19.1/24"},
		{name: "derived octet out of range", offset: -8990, vmid: 8990},
		{name: "derived ip hits gateway", offset: -9019, vmid: 9020},
	} {
		if _, err := resolveGuestIP(subnet, gateway, tc.offset, tc.vmid, tc.override); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: error = %v, want ErrInvalid", tc.name, err)
		}
	}

	tmp := t.TempDir()
	privFile := filepath.Join(tmp, "secret.bin")
	if err := writePrivateBytes(privFile, []byte("secret-bytes")); err != nil {
		t.Fatalf("writePrivateBytes() error = %v", err)
	}
	if err := writePrivateBytes(filepath.Join(tmp, "missing-dir", "secret.bin"), []byte("x")); err == nil {
		t.Fatal("writePrivateBytes() accepted missing parent dir")
	}
	if _, err := readProxmoxCertificate(context.Background(), "bad ssh host!", "/etc/pve/pve-root-ca.pem"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("readProxmoxCertificate(bad host) error = %v, want ErrInvalid", err)
	}

	wrapper := filepath.Join(tmp, "mock-wrapper.sh")
	if err := os.WriteFile(wrapper, []byte("#!/bin/sh\nprintf 'pve-tok' > \"$2\"\nchmod 0600 \"$2\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	tokDir, tokFile, err := writeProxmoxTokenFile(context.Background(), wrapper, tmp, tmp)
	if err != nil {
		t.Fatalf("writeProxmoxTokenFile() error = %v", err)
	}
	if _, err := os.Stat(tokFile); err != nil {
		t.Fatalf("token file missing: %v", err)
	}
	_ = os.RemoveAll(tokDir)
	if _, _, err := writeProxmoxTokenFile(context.Background(), filepath.Join(tmp, "absent.sh"), tmp, tmp); err == nil {
		t.Fatal("writeProxmoxTokenFile(missing wrapper) succeeded")
	}
	if _, _, err := writeProxmoxTokenFile(context.Background(), wrapper, tmp, filepath.Join(tmp, "missing-rt")); err == nil {
		t.Fatal("writeProxmoxTokenFile(missing runtimeDir) succeeded")
	}
}

func TestCoverageLifecycleAndSpecGuards(t *testing.T) {
	ctx := context.Background()
	if _, _, err := gatherProxmoxRuntime(ctx, labsupply.GatherInput{}, labsupply.ResolvedTopology{}); err == nil {
		t.Fatal("gatherProxmoxRuntime accepted nil ProviderParsed")
	}
	if _, _, err := gatherProxmoxRuntime(ctx, labsupply.GatherInput{RepositoryRoot: t.TempDir(), RuntimeDirectory: t.TempDir()}, labsupply.ResolvedTopology{
		ProviderParsed: &ProviderConfig{SSHHost: "bad host!"},
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("gatherProxmoxRuntime(bad SSHHost) error = %v, want ErrInvalid", err)
	}
	client := &Client{node: "pve1"}
	badAct := Action{}
	badID := Identity{InstanceID: "bad"}
	if _, err := client.Start(ctx, badAct, Identity{}); err == nil {
		t.Fatal("Start accepted empty action")
	}
	if _, err := client.Start(ctx, Action{ID: "11111111-1111-1111-1111-111111111111"}, badID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Start(badID) error = %v, want ErrInvalid", err)
	}
	if _, err := client.Stop(ctx, badAct, Identity{}, IdleProof{}); err == nil {
		t.Fatal("Stop accepted empty action")
	}
	if _, err := client.Stop(ctx, Action{ID: "11111111-1111-1111-1111-111111111111"}, badID, IdleProof{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Stop(badProof) error = %v, want ErrInvalid", err)
	}
	if _, err := client.Destroy(ctx, badAct, Identity{}, DestroyProof{}); err == nil {
		t.Fatal("Destroy accepted empty action")
	}
	if _, err := client.Destroy(ctx, Action{ID: "11111111-1111-1111-1111-111111111111"}, badID, DestroyProof{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Destroy(badProof) error = %v, want ErrInvalid", err)
	}
	if _, err := client.Reconcile(ctx, "11111111-1111-1111-1111-111111111111", badID, "clone", "UPID"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Reconcile(badID) error = %v, want ErrInvalid", err)
	}
	if port, err := reserveLoopbackPort(); err != nil || port <= 0 {
		t.Fatalf("reserveLoopbackPort() = (%d, %v), want positive port", port, err)
	}
}

func TestCoverageExtraNetworkGuards(t *testing.T) {
	ctx := context.Background()
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := verifyLoopbackProxyTLS(canceledCtx, 1, nil); err == nil {
		t.Fatal("verifyLoopbackProxyTLS succeeded on canceled context")
	}
	tmp := t.TempDir()
	if _, err := checkLabRecipeBridge(ctx, tmp, "", "vmbr19", "run-1", "9020"); err == nil {
		t.Fatal("checkLabRecipeBridge(missing script) unexpectedly succeeded")
	}
	if err := ensureLabNetworkUp(ctx, tmp, "", "pve1", "vmbr19", "run-1", "9020"); err == nil {
		t.Fatal("ensureLabNetworkUp(missing script) unexpectedly succeeded")
	}
	if err := ensureLabNetworkDown(ctx, tmp, "", "pve1", "vmbr19", "run-1", "9020"); err == nil {
		t.Fatal("ensureLabNetworkDown(missing script) unexpectedly succeeded")
	}
}

func TestVerifyProxmoxTerraformStateResourceAndVars(t *testing.T) {
	in := labsupply.TerraformStateVerifyInput{
		InstanceID:          "9020",
		Name:                "ra8-lab-ci-9020",
		ReservationID:       "11111111-1111-1111-1111-111111111111",
		CreationOperationID: "22222222-2222-2222-2222-222222222222",
		RunID:               "0123456789abcdef",
	}
	good := map[string]json.RawMessage{
		"vmid":        json.RawMessage(`9020`),
		"name":        json.RawMessage(`"ra8-lab-ci-9020"`),
		"description": json.RawMessage(`"RA8_CI_RESERVATION=11111111-1111-1111-1111-111111111111;RA8_CI_OPERATION=22222222-2222-2222-2222-222222222222;RA8_LAB_RUN=0123456789abcdef"`),
	}
	if err := verifyProxmoxTerraformStateResource(good, in); err != nil {
		t.Fatalf("verifyProxmoxTerraformStateResource(good) error = %v", err)
	}
	bad := map[string]json.RawMessage{
		"vm_id":       json.RawMessage(`9022`),
		"name":        json.RawMessage(`"ra8-lab-ci-9020"`),
		"description": good["description"],
	}
	if err := verifyProxmoxTerraformStateResource(bad, in); err == nil {
		t.Fatal("verifyProxmoxTerraformStateResource accepted mismatched vmid")
	}
	if err := verifyProxmoxTerraformStateResource(good, labsupply.TerraformStateVerifyInput{InstanceID: "bad"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("verifyProxmoxTerraformStateResource(bad instance) error = %v, want ErrInvalid", err)
	}
	if _, err := buildProxmoxTerraformVariables(labsupply.TerraformVariablesInput{InstanceID: "bad"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("buildProxmoxTerraformVariables(bad instance) error = %v, want ErrInvalid", err)
	}
	if _, err := buildProxmoxTerraformVariables(labsupply.TerraformVariablesInput{InstanceID: "9020", TemplateID: "bad"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("buildProxmoxTerraformVariables(bad template) error = %v, want ErrInvalid", err)
	}
}
