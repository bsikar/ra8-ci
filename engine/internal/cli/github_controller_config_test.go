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
	if err := os.WriteFile(cfgPath, []byte(`{"actor":"a","legacy_vm_ids":[9020]}`), 0o600); err != nil {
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
