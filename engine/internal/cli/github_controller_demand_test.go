// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/demand"
	"github.com/bsikar/ra8-ci/engine/internal/github"
)

type recordingDemandEventStore struct {
	events []demand.Event
}

func (r *recordingDemandEventStore) Record(_ context.Context, event demand.Event) error {
	r.events = append(r.events, event)
	return nil
}

func TestDemandAdaptersConfigValidationAndRegistry(t *testing.T) {
	if err := validateDemandAdapters([]string{demand.ScaleSetAdapter}); err != nil {
		t.Fatalf("validateDemandAdapters(valid) error = %v", err)
	}
	for _, bad := range [][]string{{""}, {" " + demand.ScaleSetAdapter}, {"bad adapter"}, {string(make([]byte, 65))}} {
		if err := validateDemandAdapters(bad); err == nil {
			t.Fatalf("validateDemandAdapters(%q) unexpectedly succeeded", bad)
		}
	}

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := writeValidTestControllerConfig(t, dir, "demand-cfg", "fake-test", "ra8-firmware", "")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["demand_adapters"] = []string{demand.ScaleSetAdapter}
	updated, _ := json.Marshal(m)
	if err := os.WriteFile(cfgPath, updated, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadControllerConfig(cfgPath)
	if err != nil {
		t.Fatalf("loadControllerConfig with demand_adapters failed: %v", err)
	}
	if !slices.Equal(loaded.DemandAdapters, []string{demand.ScaleSetAdapter}) {
		t.Fatalf("DemandAdapters = %v, want [%s]", loaded.DemandAdapters, demand.ScaleSetAdapter)
	}

	m["demand_adapters"] = []string{"bad adapter"}
	badRaw, _ := json.Marshal(m)
	badPath := filepath.Join(dir, "bad-demand.json")
	if err := os.WriteFile(badPath, badRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadControllerConfig(badPath); err == nil {
		t.Fatal("expected loadControllerConfig to reject invalid demand_adapters entry")
	}
}

func TestBuildDemandRegistryAndWiringPreconditions(t *testing.T) {
	rec := &recordingDemandEventStore{}

	defReg, err := buildDemandRegistry(rec, nil)
	if err != nil {
		t.Fatalf("buildDemandRegistry(default) error = %v", err)
	}
	if got, want := defReg.Adapters(), []string{demand.ReconcileAdapter, demand.WebhookAdapter}; !slices.Equal(got, want) {
		t.Fatalf("default Adapters() = %v, want %v", got, want)
	}
	if err := wireControllerDemand(nil, defReg, nil, nil); err != nil {
		t.Fatalf("wireControllerDemand(disabled) should be no-op, got %v", err)
	}

	enabledReg, err := buildDemandRegistry(rec, []string{demand.ScaleSetAdapter})
	if err != nil {
		t.Fatalf("buildDemandRegistry(scale-set) error = %v", err)
	}
	wantAll := []string{demand.ReconcileAdapter, demand.ScaleSetAdapter, demand.WebhookAdapter}
	slices.Sort(wantAll)
	if got := enabledReg.Adapters(); !slices.Equal(got, wantAll) {
		t.Fatalf("enabled Adapters() = %v, want %v", got, wantAll)
	}

	// Enabled ScaleSetAdapter requires a metadata resolver.
	if err := wireControllerDemand(&github.ControllerSession{}, enabledReg, nil, nil); err == nil {
		t.Fatal("expected wireControllerDemand to fail when metadata resolver is nil")
	}
}
