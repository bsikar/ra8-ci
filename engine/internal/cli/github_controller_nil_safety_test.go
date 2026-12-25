// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func TestOptionalControllerBlocksNilSafeAcrossAllPaths(t *testing.T) {
	now := time.Date(2026, 12, 25, 5, 10, 0, 0, time.UTC)
	vm := store.RunnerVM{
		ID:            "res-nilsafe-1",
		InstanceID:    "vm-nilsafe-1",
		Repository:    "bsikar/ra8-firmware",
		WorkflowRunID: 42,
		WorkflowRef:   "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main",
		CommitSHA:     strings.Repeat("a", 40),
	}

	// 1. Validation helpers must accept nil optional blocks cleanly without panicking.
	if err := validateControllerCacheCfg(nil); err != nil {
		t.Fatalf("validateControllerCacheCfg(nil): %v", err)
	}
	if err := validateHILArtifactUploadCfg(nil); err != nil {
		t.Fatalf("validateHILArtifactUploadCfg(nil): %v", err)
	}

	// 2. Spec builders must accept nil and zero-value optional structs cleanly.
	if spec, ok, err := buildCacheSpecForVM(nil, "azure", vm, now); err != nil || ok || spec.serverURL != "" {
		t.Fatalf("buildCacheSpecForVM(nil) = (%+v, %v, %v)", spec, ok, err)
	}
	if spec, ok, err := buildCacheSpecForVM(&controllerCacheCfg{}, "proxmox", vm, now); err != nil || ok || spec.serverURL != "" {
		t.Fatalf("buildCacheSpecForVM(zero) = (%+v, %v, %v)", spec, ok, err)
	}
	if tok, ca, ok, err := buildHILUploadSpecForVM(nil, vm, now); err != nil || ok || tok != "" || len(ca) != 0 {
		t.Fatalf("buildHILUploadSpecForVM(nil) = (%q, %d, %v, %v)", tok, len(ca), ok, err)
	}
	if tok, ca, ok, err := buildHILUploadSpecForVM(&controllerHILArtifactUploadCfg{}, vm, now); err != nil || ok || tok != "" || len(ca) != 0 {
		t.Fatalf("buildHILUploadSpecForVM(zero) = (%q, %d, %v, %v)", tok, len(ca), ok, err)
	}

	// 3. Zero-value controllerConfig helper methods must never panic.
	var zeroCfg controllerConfig
	if zeroCfg.hasFallbackConfig() {
		t.Fatal("zero controllerConfig unexpectedly reported hasFallbackConfig=true")
	}
	if tiers := zeroCfg.resolvedFallbackTiers(); len(tiers) != 0 {
		t.Fatalf("expected 0 fallback tiers on zero config, got %d", len(tiers))
	}

	// 4. HIL upload bootstrapper and reverse tunnel must fail closed with error (never panic)
	// when receiver or HILArtifactUpload pointer is nil.
	var nilBootstrapper *sshGuestBootstrapper
	if _, err := nilBootstrapper.configureLinuxHILUpload(context.Background(), vm, "runner", "runner@127.0.0.1", 22, "/k", "/kh", true, "tok", []byte("ca")); err == nil {
		t.Fatal("expected error from nil sshGuestBootstrapper.configureLinuxHILUpload")
	}
	if err := nilBootstrapper.ensureHILReverseTunnel(context.Background(), vm, "runner@127.0.0.1", 22, "/k", "/kh"); err == nil {
		t.Fatal("expected error from nil sshGuestBootstrapper.ensureHILReverseTunnel")
	}

	noHIL := &sshGuestBootstrapper{cfg: controllerConfig{Provider: "azure", HILArtifactUpload: nil}}
	if _, err := noHIL.configureLinuxHILUpload(context.Background(), vm, "runner", "runner@127.0.0.1", 22, "/k", "/kh", true, "tok", []byte("ca")); err == nil {
		t.Fatal("expected error when HIL upload enabled with nil HILArtifactUpload")
	}
	if err := noHIL.ensureHILReverseTunnel(context.Background(), vm, "runner@127.0.0.1", 22, "/k", "/kh"); err == nil {
		t.Fatal("expected error from ensureHILReverseTunnel with nil HILArtifactUpload")
	}
}

func TestAllExampleControllerConfigsDecodeAndExerciseOptionalBlocksSafely(t *testing.T) {
	patterns := []string{
		filepath.Join("..", "..", "..", "infra", "azure", "configs", "controller-*.example.json"),
		filepath.Join("..", "..", "..", "infra", "gcp", "configs", "controller-*.example.json"),
	}
	var files []string
	for _, pat := range patterns {
		matches, err := filepath.Glob(pat)
		if err != nil {
			t.Fatalf("glob %s: %v", pat, err)
		}
		files = append(files, matches...)
	}
	if len(files) < 5 {
		t.Fatalf("expected >=5 example controller configs across azure/gcp, found %d", len(files))
	}

	now := time.Date(2026, 12, 25, 5, 15, 0, 0, time.UTC)
	vm := store.RunnerVM{
		ID:            "res-ex-1",
		InstanceID:    "vm-ex-1",
		Repository:    "bsikar/ra8-firmware",
		WorkflowRunID: 99,
		WorkflowRef:   "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
		CommitSHA:     strings.Repeat("b", 40),
	}

	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		var cfg controllerConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("unmarshal %s: %v", path, err)
		}
		if _, _, err := buildCacheSpecForVM(cfg.Cache, cfg.Provider, vm, now); err != nil {
			t.Fatalf("%s: buildCacheSpecForVM: %v", path, err)
		}
		if _, _, _, err := buildHILUploadSpecForVM(cfg.HILArtifactUpload, vm, now); err != nil {
			t.Fatalf("%s: buildHILUploadSpecForVM: %v", path, err)
		}
		_ = cfg.hasFallbackConfig()
		_ = cfg.resolvedFallbackTiers()
	}
}
