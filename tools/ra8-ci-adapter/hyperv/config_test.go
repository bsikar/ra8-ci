// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/bsikar/ra8-ci/engine/labsupply"
)

const testTemplateSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func baseDesktopConfigJSON() json.RawMessage {
	return json.RawMessage(`{
		"pool_name": "hyperv-win-desktop",
		"guest_os": "linux",
		"template_name": "ra8-hv-debian12",
		"template_sha256": "` + testTemplateSHA + `",
		"user_name": "ra8ci",
		"cores": 4,
		"memory_mb": 8192,
		"auto_slots": true,
		"slot_prefix": "hv-",
		"max_concurrent_vms": 2,
		"trusted_only": true,
		"hosts": [
			{
				"name": "win",
				"role": "desktop_pro",
				"ssh_host": "198.51.100.12",
				"ssh_user": "ci-admin",
				"vswitch": "External-2.5GbE",
				"template_path": "D:\\Hyper-V\\Templates\\ra8-debian12-base.vhdx",
				"vhd_dir": "D:\\Hyper-V\\VHDs",
				"max_vcpus": 12,
				"max_memory_mb": 16384,
				"max_concurrent_vms": 2,
				"drain_check_script": "D:\\Hyper-V\\scripts\\check-desktop-drain.ps1",
				"drain_processes": ["steam", "Cyberpunk2077"]
			}
		]
	}`)
}

func TestDriverRegisteredOnLabsupply(t *testing.T) {
	d, ok := labsupply.Lookup("hyperv")
	if !ok || d == nil {
		t.Fatal("expected hyperv driver registered on labsupply")
	}
}

func TestResolveConfigValidDesktopAndDefaults(t *testing.T) {
	topo, err := (Driver{}).ResolveConfig(baseDesktopConfigJSON())
	if err != nil {
		t.Fatalf("ResolveConfig failed: %v", err)
	}
	if topo.Provider != "hyperv" || topo.GuestOS != "linux" || topo.Location != "hyperv-win-desktop" {
		t.Fatalf("unexpected topology header: %+v", topo)
	}
	if topo.Storage != "differencing-vhdx" || topo.Network != "hyperv-vswitch" {
		t.Fatalf("unexpected storage/network: %+v", topo)
	}
	if len(topo.InstanceIDs) != 2 || topo.InstanceIDs[0] != "hv-1" || topo.InstanceIDs[1] != "hv-2" {
		t.Fatalf("unexpected auto slots: %v", topo.InstanceIDs)
	}
	prof := topo.Profiles["hv-1"]
	if prof.Name != "ra8-hv-hv-1" || prof.RunnerName != "runner-hv-1" || prof.UserName != "ra8ci" || prof.Cores != 4 || prof.MemoryMB != 8192 {
		t.Fatalf("unexpected profile: %+v", prof)
	}
	cfg := topo.ProviderParsed.(*ProviderConfig)
	if cfg.VMGeneration != 2 || cfg.SecureBootTemplate != "Off" || cfg.GuestSSHPort != 22 {
		t.Fatalf("unexpected VM defaults: gen=%d sb=%q port=%d", cfg.VMGeneration, cfg.SecureBootTemplate, cfg.GuestSSHPort)
	}
	h := cfg.Hosts[0]
	if h.Transport != "ssh" || h.Priority != defaultPriorityDesktop || h.MaxDiskGB != defaultMinFreeDiskGB {
		t.Fatalf("unexpected host defaults: %+v", h)
	}
	if h.VMDir != `D:\Hyper-V\VMs` || h.SeedDir != `D:\Hyper-V\VHDs\seeds` {
		t.Fatalf("unexpected derived dirs: vm=%q seed=%q", h.VMDir, h.SeedDir)
	}
}

func TestResolveConfigMultiHostAndPeerRules(t *testing.T) {
	raw := json.RawMessage(`{
		"guest_os": "linux",
		"template_name": "ra8-hv-debian12",
		"template_sha256": "` + testTemplateSHA + `",
		"user_name": "ra8ci",
		"allowed_slots": ["hv-1", "hv-2", "hv-3"],
		"trusted_only": false,
		"hosts": [
			{
				"name": "hv-srv-1",
				"role": "windows_server",
				"ssh_host": "198.51.100.20",
				"ssh_user": "ci-admin",
				"vswitch": "External-10GbE",
				"template_path": "D:\\Hyper-V\\Templates\\base.vhdx",
				"vhd_dir": "D:\\Hyper-V\\VHDs",
				"max_vcpus": 32,
				"max_memory_mb": 65536,
				"max_concurrent_vms": 4
			},
			{
				"name": "peer-01",
				"role": "peer",
				"agent_endpoint": "https://broker.example.invalid:8443/v1",
				"vswitch": "Default Switch",
				"template_path": "D:\\Hyper-V\\Templates\\base.vhdx",
				"vhd_dir": "D:\\Hyper-V\\VHDs",
				"max_vcpus": 8,
				"max_memory_mb": 16384,
				"max_concurrent_vms": 2
			}
		]
	}`)
	topo, err := (Driver{}).ResolveConfig(raw)
	if err != nil {
		t.Fatalf("ResolveConfig mixed+peer failed: %v", err)
	}
	cfg := topo.ProviderParsed.(*ProviderConfig)
	if cfg.Hosts[0].Priority != defaultPriorityServer {
		t.Fatalf("server priority = %d, want %d", cfg.Hosts[0].Priority, defaultPriorityServer)
	}
	if cfg.Hosts[1].Priority != defaultPriorityPeer || cfg.Hosts[1].Transport != "pull_agent" {
		t.Fatalf("peer defaults unexpected: %+v", cfg.Hosts[1])
	}
}

func TestResolveConfigRejections(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "unknown field rejected",
			raw:  `{"unknown_key": true}`,
			want: "unknown field",
		},
		{
			name: "trailing JSON rejected",
			raw:  string(baseDesktopConfigJSON()) + `{}`,
			want: "trailing JSON",
		},
		{
			name: "peer with ssh transport rejected",
			raw: `{
				"guest_os":"linux","template_name":"ra8-hv-deb","template_sha256":"` + testTemplateSHA + `","user_name":"ra8ci","allowed_slots":["hv-1"],
				"hosts":[{"name":"peer1","role":"peer","transport":"ssh","ssh_host":"198.51.100.30","ssh_user":"admin","vswitch":"Default Switch","template_path":"D:\\Hyper-V\\Templates\\base.vhdx","vhd_dir":"D:\\Hyper-V\\VHDs","max_vcpus":8,"max_memory_mb":8192,"max_concurrent_vms":1}]
			}`,
			want: "pull_agent",
		},
		{
			name: "peer with allow_privileged_hil rejected",
			raw: `{
				"guest_os":"linux","template_name":"ra8-hv-deb","template_sha256":"` + testTemplateSHA + `","user_name":"ra8ci","allowed_slots":["hv-1"],
				"hosts":[{"name":"peer1","role":"peer","allow_privileged_hil":true,"vswitch":"Default Switch","template_path":"D:\\Hyper-V\\Templates\\base.vhdx","vhd_dir":"D:\\Hyper-V\\VHDs","max_vcpus":8,"max_memory_mb":8192,"max_concurrent_vms":1}]
			}`,
			want: "allow_privileged_hil",
		},
		{
			name: "trusted_only rejects peer host",
			raw: `{
				"guest_os":"linux","template_name":"ra8-hv-deb","template_sha256":"` + testTemplateSHA + `","user_name":"ra8ci","allowed_slots":["hv-1"],"trusted_only":true,
				"hosts":[{"name":"peer1","role":"peer","vswitch":"Default Switch","template_path":"D:\\Hyper-V\\Templates\\base.vhdx","vhd_dir":"D:\\Hyper-V\\VHDs","max_vcpus":8,"max_memory_mb":8192,"max_concurrent_vms":1}]
			}`,
			want: "trusted_only",
		},
		{
			name: "path traversal in template_path rejected",
			raw: `{
				"guest_os":"linux","template_name":"ra8-hv-deb","template_sha256":"` + testTemplateSHA + `","user_name":"ra8ci","allowed_slots":["hv-1"],
				"hosts":[{"name":"srv1","role":"windows_server","ssh_host":"198.51.100.10","ssh_user":"admin","vswitch":"External","template_path":"D:\\Hyper-V\\..\\evil.vhdx","vhd_dir":"D:\\Hyper-V\\VHDs","max_vcpus":8,"max_memory_mb":8192,"max_concurrent_vms":1}]
			}`,
			want: "template_path",
		},
		{
			name: "powershell injection in vswitch rejected",
			raw: `{
				"guest_os":"linux","template_name":"ra8-hv-deb","template_sha256":"` + testTemplateSHA + `","user_name":"ra8ci","allowed_slots":["hv-1"],
				"hosts":[{"name":"srv1","role":"windows_server","ssh_host":"198.51.100.10","ssh_user":"admin","vswitch":"External;calc.exe","template_path":"D:\\Hyper-V\\Templates\\base.vhdx","vhd_dir":"D:\\Hyper-V\\VHDs","max_vcpus":8,"max_memory_mb":8192,"max_concurrent_vms":1}]
			}`,
			want: "vswitch",
		},
		{
			name: "invalid template_sha256 rejected",
			raw: `{
				"guest_os":"linux","template_name":"ra8-hv-deb","template_sha256":"not-hex","user_name":"ra8ci","allowed_slots":["hv-1"],
				"hosts":[{"name":"srv1","role":"windows_server","ssh_host":"198.51.100.10","ssh_user":"admin","vswitch":"External","template_path":"D:\\Hyper-V\\Templates\\base.vhdx","vhd_dir":"D:\\Hyper-V\\VHDs","max_vcpus":8,"max_memory_mb":8192,"max_concurrent_vms":1}]
			}`,
			want: "template_sha256",
		},
		{
			name: "all hosts disabled rejected",
			raw: `{
				"guest_os":"linux","template_name":"ra8-hv-deb","template_sha256":"` + testTemplateSHA + `","user_name":"ra8ci","allowed_slots":["hv-1"],
				"hosts":[{"name":"srv1","role":"windows_server","disabled":true,"ssh_host":"198.51.100.10","ssh_user":"admin","vswitch":"External","template_path":"D:\\Hyper-V\\Templates\\base.vhdx","vhd_dir":"D:\\Hyper-V\\VHDs","max_vcpus":8,"max_memory_mb":8192,"max_concurrent_vms":1}]
			}`,
			want: "at least one enabled",
		},
		{
			name: "duplicate host names rejected",
			raw: `{
				"guest_os":"linux","template_name":"ra8-hv-deb","template_sha256":"` + testTemplateSHA + `","user_name":"ra8ci","allowed_slots":["hv-1"],
				"hosts":[
					{"name":"win","role":"desktop_pro","ssh_host":"198.51.100.10","ssh_user":"admin","vswitch":"External","template_path":"D:\\Hyper-V\\Templates\\base.vhdx","vhd_dir":"D:\\Hyper-V\\VHDs","max_vcpus":8,"max_memory_mb":8192,"max_concurrent_vms":1},
					{"name":"WIN","role":"desktop_pro","ssh_host":"198.51.100.11","ssh_user":"admin","vswitch":"External","template_path":"D:\\Hyper-V\\Templates\\base.vhdx","vhd_dir":"D:\\Hyper-V\\VHDs","max_vcpus":8,"max_memory_mb":8192,"max_concurrent_vms":1}
				]
			}`,
			want: "duplicate host",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := (Driver{}).ResolveConfig(json.RawMessage(tc.raw))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("expected ErrInvalid, got %v", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.want)
			}
		})
	}
}

func TestDriverGatherAndRuntimeHooks(t *testing.T) {
	topo, err := (Driver{}).ResolveConfig(baseDesktopConfigJSON())
	if err != nil {
		t.Fatalf("ResolveConfig: %v", err)
	}
	fake := newFakeHost("win")
	d := Driver{
		NewExecutor: func(_ HostConfig) (HostExecutor, error) { return fake, nil },
	}
	ctx := context.Background()
	rt, cleanup, err := d.Gather(ctx, labsupply.GatherInput{}, topo)
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	defer cleanup()

	if !rt.DirectProvision || !rt.InstanceAllowed("hv-1") || rt.InstanceAllowed("hv-99") {
		t.Fatalf("unexpected Runtime hooks: direct=%v", rt.DirectProvision)
	}
	if _, err := rt.AvailableSlots(ctx); err == nil {
		t.Fatal("expected AvailableSlots error before NewController")
	}
	if _, err := rt.PrepareGuestSSH(ctx, "hv-1", topo.Profiles["hv-1"]); err == nil {
		t.Fatal("expected PrepareGuestSSH error before NewController")
	}
	if _, err := rt.Network.Present(ctx, "", ""); err == nil {
		t.Fatal("expected Network.Present error before NewController")
	}
	if err := rt.Network.Up(ctx, "", ""); err != nil {
		t.Fatalf("Network.Up: %v", err)
	}
	if err := rt.Network.Down(ctx, "", ""); err != nil {
		t.Fatalf("Network.Down: %v", err)
	}

	ctrl, err := d.NewController(ctx, rt, topo)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	if ctrl == nil {
		t.Fatal("nil controller")
	}
	present, err := rt.Network.Present(ctx, "", "")
	if err != nil || !present {
		t.Fatalf("Network.Present = (%v, %v), want (true, nil)", present, err)
	}
	avail, err := rt.AvailableSlots(ctx)
	if err != nil || avail != 2 {
		t.Fatalf("AvailableSlots = (%d, %v), want (2, nil)", avail, err)
	}
}

func TestHyperVAllowedGuestOSGuard(t *testing.T) {
	var cfg ProviderConfig
	if err := json.Unmarshal(baseDesktopConfigJSON(), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.AllowedGuestOS = []string{"LINUX"}
	cfg.Hosts[0].AllowedGuestOS = []string{"linux"}
	rawAllow, _ := json.Marshal(cfg)
	if _, err := (Driver{}).ResolveConfig(rawAllow); err != nil {
		t.Fatalf("matching hyperv allowed_guest_os failed: %v", err)
	}

	// Provider-level rejection.
	cfg.AllowedGuestOS = []string{"windows"}
	rawDenyProv, _ := json.Marshal(cfg)
	if _, err := (Driver{}).ResolveConfig(rawDenyProv); !errors.Is(err, ErrInvalid) {
		t.Fatalf("disallowed hyperv provider guest_os error = %v, want ErrInvalid", err)
	}

	// Host-level rejection while provider-level allows both.
	cfg.AllowedGuestOS = []string{"linux", "windows"}
	cfg.Hosts[0].AllowedGuestOS = []string{"windows"}
	rawDenyHost, _ := json.Marshal(cfg)
	if _, err := (Driver{}).ResolveConfig(rawDenyHost); !errors.Is(err, ErrInvalid) {
		t.Fatalf("disallowed hyperv host guest_os error = %v, want ErrInvalid", err)
	}
}
