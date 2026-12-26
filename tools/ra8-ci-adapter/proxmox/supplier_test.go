// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/bsikar/ra8-ci/engine/labsupply"
)

func TestDriverRegisteredOnlyAsProxmox(t *testing.T) {
	d, ok := labsupply.Lookup("proxmox")
	if !ok || d == nil {
		t.Fatal("proxmox driver was not registered in init()")
	}
	providers := labsupply.Providers()
	if !slices.Equal(providers, []string{"proxmox"}) {
		t.Fatalf("registered providers = %v, want [proxmox] with no stubs", providers)
	}
}

func TestResolveConfigRA8AndAlternativeProxmoxTopologies(t *testing.T) {
	drv := Driver{}

	// 1. Canonical RA8 Proxmox topology driven purely from JSON config.
	ra8JSON := []byte(`{
		"node": "pve1",
		"pool": "ra8-tf-lab",
		"storage": "ra8-tf-lab",
		"bridge": "vmbr19",
		"template_vmid": 9001,
		"template_name": "ra8-lab-debian-template",
		"allowed_vmids": [9020, 9022],
		"excluded_vmids": [9021],
		"vm_name_prefix": "ra8-lab-ci-",
		"ipv4_subnet": "172.31.19.0/24",
		"ipv4_gateway": "172.31.19.1",
		"ipv4_host_offset": -8990,
		"user_name": "ra8ci",
		"cores": 4,
		"memory_mb": 8192,
		"ssh_host": "pve",
		"labels": {"managed_by": "ra8-ci", "pool": "ra8-tf-lab"}
	}`)
	top, err := drv.ResolveConfig(ra8JSON)
	if err != nil {
		t.Fatalf("RA8 config rejected: %v", err)
	}
	if top.Provider != "proxmox" || top.Location != "pve1" || top.Scope != "ra8-tf-lab" ||
		top.Storage != "ra8-tf-lab" || top.Network != "vmbr19" || top.TemplateID != "9001" {
		t.Fatalf("unexpected resolved topology: %+v", top)
	}
	p9020 := top.Profiles["9020"]
	if top.GuestOS != "linux" || p9020.GuestOS != "linux" ||
		p9020.Name != "ra8-lab-ci-9020" || p9020.RunnerName != "runner-9020" ||
		p9020.IPv4Address != "172.31.19.30/24" || p9020.IPv4Gateway != "172.31.19.1" ||
		p9020.UserName != "ra8ci" || p9020.Cores != 4 || p9020.MemoryMB != 8192 {
		t.Fatalf("unexpected 9020 profile: %+v", p9020)
	}

	winJSON := []byte(`{
		"node": "pve1",
		"pool": "ra8-tf-lab",
		"storage": "ra8-tf-lab",
		"bridge": "vmbr19",
		"guest_os": "windows",
		"template_vmid": 9012,
		"template_name": "ra8-lab-windows-template",
		"allowed_vmids": [9021],
		"vm_name_prefix": "ra8-lab-ci-",
		"ipv4_subnet": "172.31.19.0/24",
		"ipv4_gateway": "172.31.19.1",
		"ipv4_host_offset": -8990,
		"user_name": "Administrator",
		"cores": 4,
		"memory_mb": 8192,
		"ssh_host": "pve"
	}`)
	winTop, err := drv.ResolveConfig(winJSON)
	if err != nil {
		t.Fatalf("Windows config rejected: %v", err)
	}
	p9021 := winTop.Profiles["9021"]
	if winTop.GuestOS != "windows" || p9021.GuestOS != "windows" || p9021.UserName != "Administrator" ||
		p9021.IPv4Address != "172.31.19.31/24" {
		t.Fatalf("unexpected 9021 windows profile: %+v", p9021)
	}
	tfVars, err := buildProxmoxTerraformVariables(labsupply.TerraformVariablesInput{
		InstanceID: "9021", TemplateID: "9012", TemplateName: winTop.TemplateName,
		Location: winTop.Location, Scope: winTop.Scope, Storage: winTop.Storage, Network: winTop.Network,
		Profile: p9021, ReservationID: "00000000-0000-0000-0000-000000000001",
		CreationOperationID: "00000000-0000-0000-0000-000000000002", RunID: "0000000000000001",
		EndpointVariableName: "proxmox_endpoint",
	})
	if err != nil {
		t.Fatalf("buildProxmoxTerraformVariables failed: %v", err)
	}
	runnerMap := tfVars["runner"].(map[string]any)
	if runnerMap["guest_os"] != "windows" {
		t.Fatalf("runner guest_os = %v, want windows", runnerMap["guest_os"])
	}

	// 2. Completely different Proxmox topology (node/pool/bridge/subnet/prefix/override) works without Go edits.
	altJSON := []byte(`{
		"node": "pve2",
		"pool": "other-lab",
		"storage": "fast-nvme",
		"bridge": "vmbr25",
		"template_vmid": 9100,
		"template_name": "custom-debian-tpl",
		"allowed_vmids": [9201, 9202],
		"vm_name_prefix": "ci-guest-",
		"ipv4_subnet": "172.20.4.0/24",
		"ipv4_gateway": "172.20.4.1",
		"ipv4_host_offset": -9190,
		"user_name": "runner",
		"cores": 8,
		"memory_mb": 16384,
		"ssh_host": "pve2-host",
		"instances": {
			"9202": {"name": "ci-guest-special", "runner_name": "custom-9202", "ipv4_address": "172.20.4.50/24", "cores": 12}
		}
	}`)
	altTop, err := drv.ResolveConfig(altJSON)
	if err != nil {
		t.Fatalf("alternative Proxmox config rejected: %v", err)
	}
	if altTop.Location != "pve2" || altTop.Scope != "other-lab" || altTop.Network != "vmbr25" {
		t.Fatalf("unexpected alternative topology: %+v", altTop)
	}
	p9201 := altTop.Profiles["9201"]
	p9202 := altTop.Profiles["9202"]
	if p9201.Name != "ci-guest-9201" || p9201.IPv4Address != "172.20.4.11/24" || p9201.Cores != 8 {
		t.Fatalf("unexpected 9201 profile: %+v", p9201)
	}
	if p9202.Name != "ci-guest-special" || p9202.RunnerName != "custom-9202" ||
		p9202.IPv4Address != "172.20.4.50/24" || p9202.Cores != 12 || p9202.MemoryMB != 16384 {
		t.Fatalf("unexpected 9202 profile: %+v", p9202)
	}
}

func TestResolveConfigRejectsUnsafeConfigs(t *testing.T) {
	drv := Driver{}
	valid := map[string]any{
		"node": "pve1", "pool": "ra8-tf-lab", "storage": "ra8-tf-lab", "bridge": "vmbr19",
		"template_vmid": 9001, "template_name": "ra8-lab-debian-template",
		"allowed_vmids": []int{9020, 9022}, "excluded_vmids": []int{9021},
		"vm_name_prefix": "ra8-lab-ci-",
		"ipv4_subnet":    "172.31.19.0/24", "ipv4_gateway": "172.31.19.1", "ipv4_host_offset": -8990,
		"user_name": "ra8ci", "ssh_host": "pve",
	}
	withOverride := func(key string, val any) []byte {
		cp := make(map[string]any, len(valid)+1)
		for k, v := range valid {
			cp[k] = v
		}
		cp[key] = val
		b, _ := json.Marshal(cp)
		return b
	}

	for name, payload := range map[string][]byte{
		"vmbr0 refused":         withOverride("bridge", "vmbr0"),
		"control pool refused":  withOverride("pool", "ra8ci-control"),
		"template in allowed":   withOverride("allowed_vmids", []int{9001, 9020}),
		"excluded in allowed":   withOverride("allowed_vmids", []int{9020, 9021}),
		"public subnet refused": withOverride("ipv4_subnet", "192.0.2.0/24"),
		"unknown field refused": withOverride("unexpected_key", true),
		"duplicate override IP": withOverride("instances", map[string]any{"9020": map[string]any{"ipv4_address": "172.31.19.32/24"}}),
		"unknown override VMID": withOverride("instances", map[string]any{"9099": map[string]any{"name": "ra8-lab-ci-9099"}}),
		"tailscale ssh_host":    withOverride("ssh_host", "pve.tailnet.ts.net"),
		"unsupported guest_os":  withOverride("guest_os", "solaris"),
	} {
		if _, err := drv.ResolveConfig(payload); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: got %v, want ErrInvalid", name, err)
		}
	}
}
