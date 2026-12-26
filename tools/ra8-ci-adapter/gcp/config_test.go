// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

func validBaseConfigJSON() string {
	return `{
		"project_id": "ra8-ci-burst-example",
		"machine_type": "c3d-standard-8",
		"source_image": "ra8ci-linux-ubuntu2404-v20261212",
		"user_name": "ra8ci",
		"guest_os": "linux",
		"allowed_slots": ["gcp-1", "gcp-2"]
	}`
}

func TestResolveConfigDefaultsAndNormalization(t *testing.T) {
	topo, err := (Driver{}).ResolveConfig(json.RawMessage(validBaseConfigJSON()))
	if err != nil {
		t.Fatalf("ResolveConfig unexpected error: %v", err)
	}
	if topo.Provider != "gcp" {
		t.Fatalf("Provider = %q, want gcp", topo.Provider)
	}
	if topo.Location != "us-central1" {
		t.Fatalf("Location = %q, want us-central1", topo.Location)
	}
	if topo.Scope != "ra8-ci-burst-example" {
		t.Fatalf("Scope = %q, want ra8-ci-burst-example", topo.Scope)
	}
	if topo.Storage != "pd-balanced" {
		t.Fatalf("Storage = %q, want pd-balanced", topo.Storage)
	}
	if topo.Network != "default" {
		t.Fatalf("Network = %q, want default", topo.Network)
	}
	cfg := topo.ProviderParsed.(*ProviderConfig)
	if cfg.ProvisioningModel != "SPOT" {
		t.Fatalf("ProvisioningModel = %q, want SPOT", cfg.ProvisioningModel)
	}
	if cfg.InstanceTerminationAction != "DELETE" {
		t.Fatalf("InstanceTerminationAction = %q, want DELETE", cfg.InstanceTerminationAction)
	}
	if cfg.MaxRunDurationSeconds != 5400 {
		t.Fatalf("MaxRunDurationSeconds = %d, want 5400", cfg.MaxRunDurationSeconds)
	}
	if cfg.BootDiskSizeGB != 100 {
		t.Fatalf("BootDiskSizeGB = %d, want 100", cfg.BootDiskSizeGB)
	}
	if len(cfg.Zones) != 3 || cfg.Zones[0] != "us-central1-a" || cfg.Zones[2] != "us-central1-c" {
		t.Fatalf("Zones = %v, want us-central1-{a,b,c}", cfg.Zones)
	}
	if cfg.Cores != 8 || cfg.MemoryMB != 32768 {
		t.Fatalf("inferred Cores/Memory = %d/%d, want 8/32768", cfg.Cores, cfg.MemoryMB)
	}
	if !cfg.assignExternalIPBool() || !cfg.requireBillingEnabledBool() {
		t.Fatalf("expected assignExternalIP and requireBillingEnabled to default true")
	}
	if len(topo.InstanceIDs) != 2 {
		t.Fatalf("InstanceIDs = %v, want 2 slots", topo.InstanceIDs)
	}
}

func TestResolveConfigAutoSlotsFamilyWindowsAndFullPaths(t *testing.T) {
	raw := `{
		"project_id": "ra8-ci-burst-example",
		"region": "us-east1",
		"zones": ["us-east1-b", "us-east1-c"],
		"machine_type": "c3-standard-4",
		"boot_disk_size_gb": 128,
		"boot_disk_type": "hyperdisk-balanced",
		"max_run_duration_seconds": 7200,
		"source_image_family": "projects/ra8-images-example/global/images/family/ra8ci-win-2025",
		"network": "projects/ra8-net-example/global/networks/ci-vpc",
		"subnetwork": "ci-subnet",
		"network_tags": ["ra8ci-runner"],
		"assign_external_ip": false,
		"prefer_private_ip": true,
		"service_account_email": "ra8-ci-runner@ra8-ci-burst-example.iam.gserviceaccount.com",
		"credentials_file": "/etc/ra8-ci/gcp-sa.json",
		"user_name": "ra8ci",
		"guest_os": "windows",
		"auto_slots": true,
		"slot_prefix": "gwin-",
		"max_concurrent_vms": 3,
		"labels": {"env": "ci", "team": "ra8"},
		"instances": {
			"gwin-1": {"name": "ra8-gwin-one", "runner_name": "runner-gwin-one", "cores": 8, "memory_mb": 32768}
		},
		"budget": {
			"require_billing_enabled": true,
			"billing_account_name": "billingAccounts/000000-000000-000000",
			"budget_name": "ra8ci-gcp-burst",
			"budget_limit_usd": 100.0,
			"max_spend_usd": 80.0,
			"max_budget_percent": 80.0,
			"daily_spend_limit_usd": 25.0,
			"poll_interval_seconds": 30,
			"local_ledger_file": "/var/lib/ra8-ci/gcp-budget-ledger.json",
			"machine_hourly_rates_usd": {"c3-standard-4": 0.24}
		}
	}`
	topo, err := (Driver{}).ResolveConfig(json.RawMessage(raw))
	if err != nil {
		t.Fatalf("ResolveConfig failed: %v", err)
	}
	if len(topo.InstanceIDs) != 3 || topo.InstanceIDs[0] != "gwin-1" || topo.InstanceIDs[2] != "gwin-3" {
		t.Fatalf("auto_slots IDs = %v", topo.InstanceIDs)
	}
	if topo.Profiles["gwin-1"].Name != "ra8-gwin-one" || topo.Profiles["gwin-1"].Cores != 8 {
		t.Fatalf("instance override not applied: %+v", topo.Profiles["gwin-1"])
	}
	cfg := topo.ProviderParsed.(*ProviderConfig)
	if !cfg.parsedImage.IsFamily || cfg.parsedImage.Project != "ra8-images-example" {
		t.Fatalf("parsedImage = %+v", cfg.parsedImage)
	}
	if cfg.Network != "projects/ra8-net-example/global/networks/ci-vpc" {
		t.Fatalf("Network = %q", cfg.Network)
	}
	if cfg.Subnetwork != "projects/ra8-ci-burst-example/regions/us-east1/subnetworks/ci-subnet" {
		t.Fatalf("Subnetwork = %q", cfg.Subnetwork)
	}
	if cfg.assignExternalIPBool() {
		t.Fatalf("expected assign_external_ip=false")
	}
	if len(cfg.ServiceAccountScopes) != 1 || cfg.ServiceAccountScopes[0] != defaultRunnerSAScope {
		t.Fatalf("ServiceAccountScopes = %v, want [%s]", cfg.ServiceAccountScopes, defaultRunnerSAScope)
	}
}

func TestInferMachineResources(t *testing.T) {
	cases := []struct {
		mt      string
		wantCPU int
		wantMem int
	}{
		{"e2-standard-4", 4, 16384},
		{"c3d-standard-8", 8, 32768},
		{"n2-highcpu-16", 16, 32768},
		{"c3d-highmem-4", 4, 32768},
		{"custom", 4, 16384},
	}
	for _, tc := range cases {
		c, m := inferMachineResources(tc.mt)
		if c != tc.wantCPU || m != tc.wantMem {
			t.Errorf("inferMachineResources(%q) = (%d, %d), want (%d, %d)", tc.mt, c, m, tc.wantCPU, tc.wantMem)
		}
	}
}

func TestConfigValidationRejectsInvalidInputs(t *testing.T) {
	badConfigs := []struct {
		name string
		raw  string
	}{
		{"unknown_field", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","source_image":"img-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"],"bogus":1}`},
		{"trailing_json", validBaseConfigJSON() + `{}`},
		{"bad_project", `{"project_id":"Bad_Project","machine_type":"e2-standard-4","source_image":"img-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"]}`},
		{"bad_region", `{"project_id":"ra8-ci-burst-example","region":"INVALID","machine_type":"e2-standard-4","source_image":"img-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"]}`},
		{"zone_outside_region", `{"project_id":"ra8-ci-burst-example","region":"us-central1","zones":["us-east1-b"],"machine_type":"e2-standard-4","source_image":"img-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"]}`},
		{"dup_zone", `{"project_id":"ra8-ci-burst-example","zones":["us-central1-a","us-central1-a"],"machine_type":"e2-standard-4","source_image":"img-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"]}`},
		{"non_spot", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","provisioning_model":"STANDARD","source_image":"img-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"]}`},
		{"non_delete_term", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","instance_termination_action":"STOP","source_image":"img-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"]}`},
		{"bad_duration", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","max_run_duration_seconds":60,"source_image":"img-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"]}`},
		{"bad_disk_size", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","boot_disk_size_gb":5,"source_image":"img-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"]}`},
		{"bad_disk_type", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","boot_disk_type":"pd-magic","source_image":"img-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"]}`},
		{"both_image_and_family", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","source_image":"img-1","source_image_family":"fam-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"]}`},
		{"neither_image_nor_family", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"]}`},
		{"subnet_wrong_region", `{"project_id":"ra8-ci-burst-example","region":"us-central1","machine_type":"e2-standard-4","source_image":"img-1","subnetwork":"projects/ra8-ci-burst-example/regions/us-east1/subnetworks/sub1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"]}`},
		{"bad_sa_email", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","source_image":"img-1","service_account_email":"not-an-email","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"]}`},
		{"disallowed_cloud_platform_scope", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","source_image":"img-1","service_account_email":"ra8-ci-runner-vm@ra8-ci-burst-example.iam.gserviceaccount.com","service_account_scopes":["https://www.googleapis.com/auth/cloud-platform"],"user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"]}`},
		{"rel_creds_file", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","source_image":"img-1","credentials_file":"creds.json","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"]}`},
		{"bad_guest_os", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","source_image":"img-1","user_name":"ra8ci","guest_os":"macos","allowed_slots":["s1"]}`},
		{"win_long_user", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","source_image":"img-1","user_name":"thisusernameiswaytoolong","guest_os":"windows","allowed_slots":["s1"]}`},
		{"bad_label_key", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","source_image":"img-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"],"labels":{"BadKey":"val"}}`},
		{"auto_slots_with_list", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","source_image":"img-1","user_name":"ra8ci","guest_os":"linux","auto_slots":true,"max_concurrent_vms":2,"allowed_slots":["s1"]}`},
		{"auto_slots_zero_max", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","source_image":"img-1","user_name":"ra8ci","guest_os":"linux","auto_slots":true}`},
		{"empty_slots", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","source_image":"img-1","user_name":"ra8ci","guest_os":"linux"}`},
		{"bad_budget_acct", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","source_image":"img-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"],"budget":{"billing_account_name":"bad"}}`},
		{"bad_budget_pct", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","source_image":"img-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"],"budget":{"max_budget_percent":120,"budget_limit_usd":100}}`},
		{"budget_pct_no_limit", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","source_image":"img-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"],"budget":{"max_budget_percent":80}}`},
		{"rel_ledger", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","source_image":"img-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1"],"budget":{"local_ledger_file":"ledger.json"}}`},
		{"dup_slot", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","source_image":"img-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1","s1"]}`},
		{"dup_vm_name", `{"project_id":"ra8-ci-burst-example","machine_type":"e2-standard-4","source_image":"img-1","user_name":"ra8ci","guest_os":"linux","allowed_slots":["s1","s2"],"instances":{"s2":{"name":"ra8-gcp-s1"}}}`},
	}
	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := (Driver{}).ResolveConfig(json.RawMessage(tc.raw))
			if err == nil || !errors.Is(err, ErrInvalid) {
				t.Fatalf("expected ErrInvalid for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestSanitizeHelpers(t *testing.T) {
	if got := sanitizeVMName("123_BAD NAME!!!"); !strings.HasPrefix(got, "gcp-") {
		t.Fatalf("sanitizeVMName = %q, expected gcp- prefix", got)
	}
	long := strings.Repeat("a", 80)
	if got := sanitizeVMName(long); len(got) > 63 {
		t.Fatalf("sanitizeVMName length = %d > 63", len(got))
	}
	if got := sanitizeLabelValue("Actions:Run/123"); got != "actions-run-123" {
		t.Fatalf("sanitizeLabelValue = %q, want actions-run-123", got)
	}
}

func TestRepoExampleConfigsValidateCleanly(t *testing.T) {
	for _, rel := range []string{
		"../../../infra/gcp/configs/controller-ra8-firmware-gcp.example.json",
		"../../../infra/gcp/configs/controller-ra8-emulator-gcp.example.json",
	} {
		data, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", rel, err)
		}
		var doc struct {
			Provider       string          `json:"provider"`
			ProviderConfig json.RawMessage `json:"provider_config"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("Unmarshal(%s): %v", rel, err)
		}
		if doc.Provider != "gcp" {
			t.Fatalf("%s provider = %q, want gcp", rel, doc.Provider)
		}
		if _, err := (Driver{}).ResolveConfig(doc.ProviderConfig); err != nil {
			t.Fatalf("%s ResolveConfig failed: %v", rel, err)
		}
	}
}

func TestGCPAllowedGuestOSGuard(t *testing.T) {
	allowLinux := strings.Replace(validBaseConfigJSON(), `"guest_os": "linux",`, `"guest_os": "linux", "allowed_guest_os": ["LINUX"],`, 1)
	topo, err := (Driver{}).ResolveConfig(json.RawMessage(allowLinux))
	if err != nil {
		t.Fatalf("matching allowed_guest_os rejected: %v", err)
	}
	if parsed := topo.ProviderParsed.(*ProviderConfig); len(parsed.AllowedGuestOS) != 1 || parsed.AllowedGuestOS[0] != "linux" {
		t.Fatalf("normalized AllowedGuestOS = %v, want [linux]", parsed.AllowedGuestOS)
	}

	denyWin := strings.Replace(validBaseConfigJSON(), `"guest_os": "linux",`, `"guest_os": "windows", "allowed_guest_os": ["linux"],`, 1)
	if _, err := (Driver{}).ResolveConfig(json.RawMessage(denyWin)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("disallowed guest_os error = %v, want ErrInvalid", err)
	}

	emptyList := strings.Replace(validBaseConfigJSON(), `"guest_os": "linux",`, `"guest_os": "linux", "allowed_guest_os": [],`, 1)
	if _, err := (Driver{}).ResolveConfig(json.RawMessage(emptyList)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty allowed_guest_os error = %v, want ErrInvalid", err)
	}
}
