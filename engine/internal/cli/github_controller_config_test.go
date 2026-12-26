// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

type fakeProviderCfg struct {
	Location     string   `json:"location"`
	Scope        string   `json:"scope"`
	Storage      string   `json:"storage"`
	Network      string   `json:"network"`
	TemplateID   string   `json:"template_id"`
	TemplateName string   `json:"template_name"`
	Instances    []string `json:"instances"`
	DupName      bool     `json:"dup_name"`
}

type fakeTestDriver struct{}

func (fakeTestDriver) ResolveConfig(raw json.RawMessage) (labsupply.ResolvedTopology, error) {
	var cfg fakeProviderCfg
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return labsupply.ResolvedTopology{}, err
	}
	profiles := make(map[string]labsupply.RunnerProfile, len(cfg.Instances))
	for i, id := range cfg.Instances {
		name := "worker-" + id
		if cfg.DupName && i > 0 {
			name = "worker-" + cfg.Instances[0]
		}
		profiles[id] = labsupply.RunnerProfile{
			InstanceID: id,
			Name:       name,
			RunnerName: "runner-" + id,
			UserName:   "runner",
			Cores:      4,
			MemoryMB:   8192,
		}
	}
	return labsupply.ResolvedTopology{
		Provider:       "fake-test",
		Location:       cfg.Location,
		Scope:          cfg.Scope,
		Storage:        cfg.Storage,
		Network:        cfg.Network,
		TemplateID:     cfg.TemplateID,
		TemplateName:   cfg.TemplateName,
		InstanceIDs:    cfg.Instances,
		Profiles:       profiles,
		ProviderParsed: cfg,
	}, nil
}

func (fakeTestDriver) Gather(context.Context, labsupply.GatherInput, labsupply.ResolvedTopology) (labsupply.Runtime, func(), error) {
	return labsupply.Runtime{}, func() {}, nil
}

func (fakeTestDriver) NewController(context.Context, labsupply.Runtime, labsupply.ResolvedTopology) (scaleset.Controller, error) {
	return nil, nil
}

var registerFakeDriverOnce sync.Once

func TestResolveControllerTopologyUsesDriverRegistry(t *testing.T) {
	registerFakeDriverOnce.Do(func() {
		labsupply.Register("fake-test", fakeTestDriver{})
	})

	baseCfg := func(provider string, rawCfg string) controllerConfig {
		return controllerConfig{
			Provider:       provider,
			ProviderConfig: json.RawMessage(rawCfg),
		}
	}

	// Unknown provider fails closed.
	unknown := baseCfg("unknown-cloud", `{}`)
	if err := resolveControllerTopology(&unknown); err == nil {
		t.Fatal("unknown provider was accepted")
	}

	// Empty provider_config fails closed.
	empty := baseCfg("fake-test", `null`)
	if err := resolveControllerTopology(&empty); err == nil {
		t.Fatal("null provider_config was accepted")
	}

	// Overlapping template/instance ID rejected.
	overlap := baseCfg("fake-test", `{"location":"us-east-1a","scope":"vpc-1","storage":"gp3","network":"subnet-1","template_id":"ami-1","template_name":"base-tpl","instances":["ami-1"]}`)
	if err := resolveControllerTopology(&overlap); err == nil {
		t.Fatal("template/instance ID overlap was accepted")
	}

	// Duplicate instance names rejected.
	dupName := baseCfg("fake-test", `{"location":"us-east-1a","scope":"vpc-1","storage":"gp3","network":"subnet-1","template_id":"ami-1","template_name":"base-tpl","instances":["inst-01","inst-02"],"dup_name":true}`)
	if err := resolveControllerTopology(&dupName); err == nil {
		t.Fatal("duplicate runner name was accepted")
	}

	// Valid opaque string IDs succeed.
	valid := baseCfg("fake-test", `{"location":"us-east-1a","scope":"vpc-1","storage":"gp3","network":"subnet-1","template_id":"ami-1","template_name":"base-tpl","instances":["inst-01","inst-02"]}`)
	if err := resolveControllerTopology(&valid); err != nil {
		t.Fatalf("valid driver config failed: %v", err)
	}
	if valid.instanceNames["inst-01"] != "worker-inst-01" || valid.runnerNames["inst-02"] != "runner-inst-02" {
		t.Fatalf("unexpected resolved names: instances=%v runners=%v", valid.instanceNames, valid.runnerNames)
	}

	// Unknown JSON field in outer controller config rejected by loadControllerConfig.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "ctrl.json")
	if err := os.WriteFile(cfgPath, []byte(`{"actor":"a","unknown_vm_ids":[9020]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadControllerConfig(cfgPath); err == nil {
		t.Fatal("controller config with unknown field was accepted")
	}
}

func TestFallbackConfigFileValidation(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	validFB := writeValidTestControllerConfig(t, dir, "fb-valid", "fake-test", "ra8-firmware", "")
	primary := writeValidTestControllerConfig(t, dir, "primary", "fake-budget", "ra8-firmware", validFB)
	loaded, err := loadControllerConfig(primary)
	if err != nil {
		t.Fatalf("valid fallback_config_file rejected: %v", err)
	}
	if loaded.FallbackConfigFile != validFB {
		t.Fatalf("FallbackConfigFile = %q, want %q", loaded.FallbackConfigFile, validFB)
	}

	// Relative fallback path rejected.
	relPrimary := writeValidTestControllerConfig(t, dir, "rel", "fake-budget", "ra8-firmware", "relative.json")
	if _, err := loadControllerConfig(relPrimary); err == nil {
		t.Fatal("relative fallback_config_file was accepted")
	}

	// World-readable fallback file rejected.
	if err := os.Chmod(validFB, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadControllerConfig(primary); err == nil {
		t.Fatal("world-readable fallback_config_file was accepted")
	}
	if err := os.Chmod(validFB, 0o600); err != nil {
		t.Fatal(err)
	}

	// Chained fallback_config_file rejected.
	chainedFB := writeValidTestControllerConfig(t, dir, "fb-chained", "fake-test", "ra8-firmware", validFB)
	chainedPrimary := writeValidTestControllerConfig(t, dir, "primary-chained", "fake-budget", "ra8-firmware", chainedFB)
	if _, err := loadControllerConfig(chainedPrimary); err == nil {
		t.Fatal("chained fallback_config_file was accepted")
	}

	// Repository mismatch rejected.
	otherRepoFB := writeValidTestControllerConfig(t, dir, "fb-other-repo", "fake-test", "other-repo", "")
	mismatchPrimary := writeValidTestControllerConfig(t, dir, "primary-mismatch", "fake-budget", "ra8-firmware", otherRepoFB)
	if _, err := loadControllerConfig(mismatchPrimary); err == nil {
		t.Fatal("mismatched repository fallback_config_file was accepted")
	}
}

func TestMultiTierFallbackConfigValidation(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	pveFB := writeValidTestControllerConfig(t, dir, "fb-pve", "fake-test", "ra8-firmware", "")
	hvFB := writeValidTestControllerConfig(t, dir, "fb-hv", "fake-test", "ra8-firmware", "")
	otherRepoFB := writeValidTestControllerConfig(t, dir, "fb-other", "fake-test", "other-repo", "")

	writePrimary := func(name string, extra map[string]any) string {
		basePath := writeValidTestControllerConfig(t, dir, name, "fake-budget", "ra8-firmware", "")
		raw, err := os.ReadFile(basePath)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		for k, v := range extra {
			m[k] = v
		}
		updated, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(basePath, updated, 0o600); err != nil {
			t.Fatal(err)
		}
		return basePath
	}

	// 1. Ordered fallback_config_files loads cleanly in declared order.
	listPrimary := writePrimary("primary-list", map[string]any{
		"fallback_config_files": []string{pveFB, hvFB},
	})
	loaded, err := loadControllerConfig(listPrimary)
	if err != nil {
		t.Fatalf("valid fallback_config_files rejected: %v", err)
	}
	tiers := loaded.resolvedFallbackTiers()
	if len(tiers) != 2 || tiers[0].ConfigFile != pveFB || tiers[1].ConfigFile != hvFB {
		t.Fatalf("unexpected resolved fallback_config_files: %+v", tiers)
	}

	// 2. Prioritized overflow_tiers sorts stably by priority ascending and preserves per-tier caps.
	prioPrimary := writePrimary("primary-prio", map[string]any{
		"overflow_tiers": []map[string]any{
			{"config_file": hvFB, "priority": 20, "max_concurrent_vms": 2},
			{"config_file": pveFB, "priority": 10, "max_concurrent_vms": 4},
		},
	})
	loadedPrio, err := loadControllerConfig(prioPrimary)
	if err != nil {
		t.Fatalf("valid overflow_tiers rejected: %v", err)
	}
	prioTiers := loadedPrio.resolvedFallbackTiers()
	if len(prioTiers) != 2 ||
		prioTiers[0].ConfigFile != pveFB || prioTiers[0].MaxConcurrentVMs != 4 ||
		prioTiers[1].ConfigFile != hvFB || prioTiers[1].MaxConcurrentVMs != 2 {
		t.Fatalf("unexpected priority-sorted overflow_tiers: %+v", prioTiers)
	}

	// 3. Combining fallback_config_file and overflow_tiers rejected.
	conflictPrimary := writePrimary("primary-conflict", map[string]any{
		"fallback_config_file": pveFB,
		"overflow_tiers":       []map[string]any{{"config_file": hvFB}},
	})
	if _, err := loadControllerConfig(conflictPrimary); err == nil {
		t.Fatal("conflicting fallback_config_file + overflow_tiers was accepted")
	}

	// 4. Duplicate fallback path rejected.
	dupPrimary := writePrimary("primary-dup", map[string]any{
		"fallback_config_files": []string{pveFB, pveFB},
	})
	if _, err := loadControllerConfig(dupPrimary); err == nil {
		t.Fatal("duplicate fallback_config_files entry was accepted")
	}

	// 5. Negative priority and out-of-bounds max_concurrent_vms rejected.
	badPrio := writePrimary("primary-bad-prio", map[string]any{
		"overflow_tiers": []map[string]any{{"config_file": pveFB, "priority": -1}},
	})
	if _, err := loadControllerConfig(badPrio); err == nil {
		t.Fatal("negative overflow tier priority was accepted")
	}
	badCap := writePrimary("primary-bad-cap", map[string]any{
		"overflow_tiers": []map[string]any{{"config_file": pveFB, "max_concurrent_vms": 1001}},
	})
	if _, err := loadControllerConfig(badCap); err == nil {
		t.Fatal("out-of-bounds overflow tier max_concurrent_vms was accepted")
	}

	// 6. Repository mismatch in secondary tier rejected.
	mismatchTier := writePrimary("primary-tier-mismatch", map[string]any{
		"fallback_config_files": []string{pveFB, otherRepoFB},
	})
	if _, err := loadControllerConfig(mismatchTier); err == nil {
		t.Fatal("mismatched repository in tier 2 was accepted")
	}
}

func TestControllerAllowedGuestOSGuards(t *testing.T) {
	registerFakeDriverOnce.Do(func() {
		labsupply.Register("fake-test", fakeTestDriver{})
	})

	raw := json.RawMessage(`{"location":"us-east-1a","scope":"vpc-1","storage":"gp3","network":"subnet-1","template_id":"ami-1","template_name":"base-tpl","instances":["inst-01"]}`)

	// Allowed OS matches default topology guest_os ("linux").
	match := controllerConfig{
		Provider:       "fake-test",
		AllowedGuestOS: []string{"LINUX"},
		ProviderConfig: raw,
	}
	if err := resolveControllerTopology(&match); err != nil {
		t.Fatalf("matching allowed_guest_os failed: %v", err)
	}

	// Mismatched top-level allowed_guest_os rejects "linux" when only "windows" is permitted.
	mismatch := controllerConfig{
		Provider:       "fake-test",
		AllowedGuestOS: []string{"windows"},
		ProviderConfig: raw,
	}
	if err := resolveControllerTopology(&mismatch); err == nil {
		t.Fatal("mismatched top-level allowed_guest_os was accepted")
	}

	// Explicit empty / invalid / duplicate allowed_guest_os rejected.
	for _, bad := range [][]string{{}, {"macos"}, {"linux", "linux"}} {
		cfg := controllerConfig{
			Provider:       "fake-test",
			AllowedGuestOS: bad,
			ProviderConfig: raw,
		}
		if err := resolveControllerTopology(&cfg); err == nil {
			t.Fatalf("invalid allowed_guest_os %v was accepted", bad)
		}
	}

	// Overflow tier allowed_guest_os rejects fallback with disallowed guest_os.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	fbPath := writeValidTestControllerConfig(t, dir, "fb-linux", "fake-test", "ra8-firmware", "")
	basePath := writeValidTestControllerConfig(t, dir, "primary-os-guard", "fake-budget", "ra8-firmware", "")
	rawPrimary, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(rawPrimary, &m); err != nil {
		t.Fatal(err)
	}
	m["overflow_tiers"] = []map[string]any{{
		"config_file":      fbPath,
		"priority":         10,
		"allowed_guest_os": []string{"linux"},
	}}
	updated, _ := json.Marshal(m)
	if err := os.WriteFile(basePath, updated, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadControllerConfig(basePath); err != nil {
		t.Fatalf("matching overflow tier allowed_guest_os rejected: %v", err)
	}

	m["overflow_tiers"] = []map[string]any{{
		"config_file":      fbPath,
		"priority":         10,
		"allowed_guest_os": []string{"windows"},
	}}
	updated, _ = json.Marshal(m)
	if err := os.WriteFile(basePath, updated, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadControllerConfig(basePath); err == nil {
		t.Fatal("mismatched overflow tier allowed_guest_os was accepted")
	}
}
