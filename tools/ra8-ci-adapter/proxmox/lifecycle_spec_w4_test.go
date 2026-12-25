// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/bsikar/ra8-ci/engine/labsupply"
)

func TestPrepareProxmoxGuestSSHLinuxWindowsAndInvalid(t *testing.T) {
	repoRoot := t.TempDir()
	scriptDir := filepath.Join(repoRoot, "scripts", "dev")
	if err := os.MkdirAll(scriptDir, 0o755); err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(scriptDir, "ssh_loopback_proxy.py")
	if err := os.WriteFile(scriptPath, []byte("import time\ntime.sleep(30)\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	prep := prepareProxmoxGuestSSH(repoRoot)
	ctx := context.Background()
	if _, err := prep(ctx, "not-a-vmid", labsupply.RunnerProfile{}); err == nil {
		t.Fatal("expected error for invalid VMID")
	}

	for _, guestOS := range []string{"linux", "windows"} {
		target, err := prep(ctx, "9020", labsupply.RunnerProfile{GuestOS: guestOS, UserName: "ra8ci"})
		if err != nil {
			t.Fatalf("prepareProxmoxGuestSSH(%s): %v", guestOS, err)
		}
		if target.Host != "127.0.0.1" || target.Port <= 0 || target.User != "ra8ci" || target.Close == nil {
			t.Fatalf("unexpected GuestSSHTarget(%s): %+v", guestOS, target)
		}
		target.Close()
	}
}

func TestProxmoxTokenFileAndVerifyLoopbackProxyTLS(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()

	okWrapper := filepath.Join(dir, "write-ok.sh")
	okScript := "#!/bin/sh\numask 077\nprintf 'tok=secret\\n' > \"$2\"\nchmod 600 \"$2\"\n"
	if err := os.WriteFile(okWrapper, []byte(okScript), 0o700); err != nil {
		t.Fatal(err)
	}
	tokDir, tokFile, err := writeProxmoxTokenFile(ctx, okWrapper, dir, dir)
	if err != nil {
		t.Fatalf("writeProxmoxTokenFile ok: %v", err)
	}
	defer os.RemoveAll(tokDir)
	if _, statErr := os.Stat(tokFile); statErr != nil {
		t.Fatalf("expected token file %s: %v", tokFile, statErr)
	}

	failWrapper := filepath.Join(dir, "write-fail.sh")
	if err := os.WriteFile(failWrapper, []byte("#!/bin/sh\necho boom >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := writeProxmoxTokenFile(ctx, failWrapper, dir, dir); err == nil {
		t.Fatal("expected error from failing token wrapper")
	}

	permWrapper := filepath.Join(dir, "write-world.sh")
	if err := os.WriteFile(permWrapper, []byte("#!/bin/sh\nprintf 'tok=bad\\n' > \"$2\"\nchmod 644 \"$2\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := writeProxmoxTokenFile(ctx, permWrapper, dir, dir); err == nil {
		t.Fatal("expected privatefile.Check rejection for 0644 token file")
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	u, err := url.Parse(tlsSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(tlsSrv.Certificate())
	if err := verifyLoopbackProxyTLS(ctx, port, pool); err != nil {
		t.Fatalf("verifyLoopbackProxyTLS valid TLS server: %v", err)
	}

	closedPort, err := reserveLoopbackPort()
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := verifyLoopbackProxyTLS(cancelled, closedPort, pool); !errors.Is(err, context.Canceled) {
		t.Fatalf("verifyLoopbackProxyTLS canceled = %v, want context.Canceled", err)
	}
}

func TestProxmoxConfigAndSlotProfileErrorPaths(t *testing.T) {
	privBase := netip.AddrFrom4([4]byte{172, 16, 25, 0})
	privSubnet := netip.PrefixFrom(privBase, 24)
	privGW := netip.AddrFrom4([4]byte{172, 16, 25, 1})

	badSubnets := []struct {
		sub string
		gw  string
	}{
		{"not-a-cidr", privGW.String()},
		{"198.51.100.0/24", "198.51.100.1"},
		{privSubnet.String(), "198.51.100.1"},
		{privSubnet.String(), netip.AddrFrom4([4]byte{172, 16, 25, 0}).String()},
		{privSubnet.String(), netip.AddrFrom4([4]byte{172, 16, 25, 255}).String()},
	}
	for _, tc := range badSubnets {
		if _, _, err := parseSubnetAndGateway(tc.sub, tc.gw); !errors.Is(err, ErrInvalid) {
			t.Errorf("parseSubnetAndGateway(%q, %q) = %v, want ErrInvalid", tc.sub, tc.gw, err)
		}
	}

	validBase := ProviderConfig{
		Node: "pve1", Pool: "ra8-tf-lab", Storage: "ra8-tf-lab", Bridge: "vmbr19",
		SSHHost: "pve-host", TemplateVMID: 9001, TemplateName: "tpl-vm",
		VMNamePrefix: "ra8-ci-", UserName: "ra8ci", Cores: 4, MemoryMB: 8192,
		AllowedVMIDs: []int{9020}, IPv4HostOffset: -9000,
	}
	baseMutators := []func(*ProviderConfig){
		func(c *ProviderConfig) { c.Pool = "ra8ci-control" },
		func(c *ProviderConfig) { c.Bridge = "vmbr0" },
		func(c *ProviderConfig) { c.SSHHost = "node.example.ts.net" },
		func(c *ProviderConfig) { c.TemplateVMID = 100 },
		func(c *ProviderConfig) { c.GuestOS = "plan9" },
		func(c *ProviderConfig) { c.AllowedGuestOS = []string{"windows"} },
		func(c *ProviderConfig) { c.VMNamePrefix = "" },
		func(c *ProviderConfig) { c.UserName = "bad user!" },
		func(c *ProviderConfig) { c.Cores = 999 },
	}
	for i, mutate := range baseMutators {
		cfg := validBase
		mutate(&cfg)
		if err := validateBaseProviderConfig(&cfg); !errors.Is(err, ErrInvalid) {
			t.Errorf("baseMutators[%d] = %v, want ErrInvalid", i, err)
		}
	}

	cfgOverlap := validBase
	cfgOverlap.ExcludedVMIDs = []int{9020}
	if _, err := validateVMIDSets(cfgOverlap); !errors.Is(err, ErrInvalid) {
		t.Fatalf("validateVMIDSets excluded overlap = %v, want ErrInvalid", err)
	}
	cfgBadInst := validBase
	cfgBadInst.Instances = map[string]InstanceOverride{"9099": {Name: "ra8-ci-9099"}}
	if _, err := validateVMIDSets(cfgBadInst); !errors.Is(err, ErrInvalid) {
		t.Fatalf("validateVMIDSets unlisted instance = %v, want ErrInvalid", err)
	}
	cfgBadSlot := validBase
	cfgBadSlot.Instances = map[string]InstanceOverride{"9020": {Name: "wrong-prefix-9020"}}
	if _, err := resolveSlotProfile(cfgBadSlot, privSubnet, privGW, 9020); !errors.Is(err, ErrInvalid) {
		t.Fatalf("resolveSlotProfile wrong prefix = %v, want ErrInvalid", err)
	}
}

func TestProxmoxTerraformVarsAndConcurrentStateVerify(t *testing.T) {
	if _, err := buildProxmoxTerraformVariables(labsupply.TerraformVariablesInput{InstanceID: "bad"}); err == nil {
		t.Fatal("expected error for invalid InstanceID")
	}
	if _, err := buildProxmoxTerraformVariables(labsupply.TerraformVariablesInput{InstanceID: "9020", TemplateID: "bad"}); err == nil {
		t.Fatal("expected error for invalid TemplateID")
	}
	attrs := map[string]json.RawMessage{
		"vmid":        json.RawMessage(`9020`),
		"name":        json.RawMessage(`"ra8-ci-9020"`),
		"description": json.RawMessage(`"RA8_CI_RESERVATION=res-1;RA8_CI_OPERATION=op-1;RA8_LAB_RUN=run-1"`),
	}
	in := labsupply.TerraformStateVerifyInput{
		InstanceID: "9020", Name: "ra8-ci-9020",
		ReservationID: "res-1", CreationOperationID: "op-1", RunID: "run-1",
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := verifyProxmoxTerraformStateResource(attrs, in); err != nil {
				t.Errorf("verifyProxmoxTerraformStateResource valid: %v", err)
			}
		}()
	}
	wg.Wait()
	badIn := in
	badIn.Name = "wrong-name"
	if err := verifyProxmoxTerraformStateResource(attrs, badIn); err == nil {
		t.Fatal("expected mismatch error from verifyProxmoxTerraformStateResource")
	}
}

func FuzzProxmoxConfigAndGuestIP(f *testing.F) {
	privSub := netip.PrefixFrom(netip.AddrFrom4([4]byte{172, 16, 25, 0}), 24)
	privGW := netip.AddrFrom4([4]byte{172, 16, 25, 1})
	f.Add(privSub.String(), privGW.String(), 9020, -9000, "")
	f.Add("198.51.100.0/24", "198.51.100.1", 9020, 0, "bad-override")
	f.Add("", "", 0, 0, "")

	f.Fuzz(func(t *testing.T, subRaw, gwRaw string, vmid, offset int, overrideIP string) {
		_, _, _ = parseSubnetAndGateway(subRaw, gwRaw)
		_, _ = resolveGuestIP(privSub, privGW, offset, vmid, overrideIP)
		_, _ = parseVMID(strconv.Itoa(vmid))
		_, _ = checkedIDs([]int{vmid, vmid + 1})
	})
}
