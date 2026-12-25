// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
)

func TestCLINightlyBudgetAndCloudGuardrailsRace(t *testing.T) {
	if !isNightlyJob(github.Job{EventName: "schedule"}) ||
		!isNightlyJob(github.Job{WorkflowRef: "bsikar/ra8-firmware/.github/workflows/nightly.yml@refs/heads/main"}) ||
		!isNightlyJob(github.Job{DisplayName: "Nightly HIL Soak"}) ||
		!isNightlyJob(github.Job{Labels: []string{"ra8-ci-nightly"}}) ||
		isNightlyJob(github.Job{EventName: "pull_request", DisplayName: "PR Gate"}) {
		t.Fatal("unexpected isNightlyJob classification")
	}

	within := evaluateNightlyBudgetRouting(nightlyRoutingInput{
		PrimaryProvider:        "azure",
		SpendSummary:           store.CloudSpendSummary{Spend24hUSD: 10},
		DailySpendCapUSD:       50,
		PrimaryAvailableSlots:  4,
		OverflowAvailableSlots: map[string]int{"proxmox": 2},
	})
	if within.ReroutedToLocal || within.SelectedProvider != "azure" || within.Reason != "within_budget" {
		t.Fatalf("within budget decision = %+v", within)
	}

	limitHit := evaluateNightlyBudgetRouting(nightlyRoutingInput{
		PrimaryProvider:        "azure",
		BudgetSnapshot:         &labsupply.BudgetSnapshot{LimitReached: true},
		PrimaryAvailableSlots:  4,
		OverflowAvailableSlots: map[string]int{"proxmox": 0, "hyperv": 2},
	})
	if !limitHit.ReroutedToLocal || limitHit.SelectedProvider != "hyperv" || limitHit.Reason != "provider_budget_limit_reached" {
		t.Fatalf("limitHit decision = %+v", limitHit)
	}

	overPct := evaluateNightlyBudgetRouting(nightlyRoutingInput{
		PrimaryProvider:        "gcp",
		SpendSummary:           store.CloudSpendSummary{Spend24hUSD: 45},
		DailySpendCapUSD:       50,
		PrimaryAvailableSlots:  4,
		OverflowAvailableSlots: map[string]int{"proxmox": 3},
	})
	if !overPct.ReroutedToLocal || overPct.SelectedProvider != "proxmox" || overPct.Reason != "nightly_cloud_budget_exceeded" {
		t.Fatalf("overPct decision = %+v", overPct)
	}

	noSlots := evaluateNightlyBudgetRouting(nightlyRoutingInput{
		PrimaryProvider:        "azure",
		PrimaryAvailableSlots:  0,
		OverflowAvailableSlots: map[string]int{"proxmox": 1},
	})
	if !noSlots.ReroutedToLocal || noSlots.Reason != "primary_slots_exhausted" || noSlots.SelectedProvider != "proxmox" {
		t.Fatalf("noSlots decision = %+v", noSlots)
	}

	if pct := effectiveDailyCloudPercent(store.CloudSpendSummary{Spend24hUSD: 10}, 50, &labsupply.BudgetSnapshot{DailySpendUSD: 40, DailyLimitUSD: 50}); pct != 80 {
		t.Fatalf("effectiveDailyCloudPercent = %v, want 80", pct)
	}
	if pct := effectiveDailyCloudPercent(store.CloudSpendSummary{}, 0, &labsupply.BudgetSnapshot{PercentUsed: 65}); pct != 65 {
		t.Fatalf("effectiveDailyCloudPercent fallback = %v, want 65", pct)
	}

	// Cloud slot guardrail wrapper
	if hasCloudGuardrailCaps(controllerConfig{}) || !hasCloudGuardrailCaps(controllerConfig{MaxCloudVMs: 4}) {
		t.Fatal("unexpected hasCloudGuardrailCaps")
	}
	var events []any
	var evMu sync.Mutex
	record := func(v any) {
		evMu.Lock()
		events = append(events, v)
		evMu.Unlock()
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	cfg := controllerConfig{MaxCloudVMs: 5, DailySpendCapUSD: 20, MonthlySpendCapUSD: 100}
	baseProbe := func(context.Context) (int, error) { return 4, nil }

	dailyProbe := wrapCloudAvailableSlots(cfg, func(context.Context) (store.CloudSpendSummary, error) {
		return store.CloudSpendSummary{Spend24hUSD: 25, MeasuredAt: now}, nil
	}, baseProbe, record)
	if n, err := dailyProbe(context.Background()); err != nil || n != 0 {
		t.Fatalf("daily cap probe = (%d, %v)", n, err)
	}

	monthlyProbe := wrapCloudAvailableSlots(cfg, func(context.Context) (store.CloudSpendSummary, error) {
		return store.CloudSpendSummary{Spend30dUSD: 105, MeasuredAt: now}, nil
	}, baseProbe, record)
	if n, err := monthlyProbe(context.Background()); err != nil || n != 0 {
		t.Fatalf("monthly cap probe = (%d, %v)", n, err)
	}

	capProbe := wrapCloudAvailableSlots(cfg, func(context.Context) (store.CloudSpendSummary, error) {
		return store.CloudSpendSummary{ActiveCloudVMs: 3, MeasuredAt: now}, nil
	}, baseProbe, record)
	if n, err := capProbe(context.Background()); err != nil || n != 2 {
		t.Fatalf("headroom clamp probe = (%d, %v), want 2", n, err)
	}

	fullProbe := wrapCloudAvailableSlots(cfg, func(context.Context) (store.CloudSpendSummary, error) {
		return store.CloudSpendSummary{ActiveCloudVMs: 5, MeasuredAt: now}, nil
	}, baseProbe, record)
	if n, err := fullProbe(context.Background()); err != nil || n != 0 {
		t.Fatalf("max VMs probe = (%d, %v)", n, err)
	}

	errProbe := wrapCloudAvailableSlots(cfg, func(context.Context) (store.CloudSpendSummary, error) {
		return store.CloudSpendSummary{}, errors.New("db down")
	}, baseProbe, record)
	if _, err := errProbe(context.Background()); err == nil {
		t.Fatal("expected summary error propagation")
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = capProbe(context.Background())
			_ = evaluateNightlyBudgetRouting(nightlyRoutingInput{PrimaryProvider: "azure", PrimaryAvailableSlots: 2})
		}()
	}
	wg.Wait()
}

func TestCLIPinBotDiamondAndPermissionsRace(t *testing.T) {
	var out, errBuf bytes.Buffer
	if err := runPinBotCommand(context.Background(), nil, &out, &errBuf); err == nil {
		t.Fatal("expected usage error for empty pin-bot args")
	}
	if err := runPinBotCommand(context.Background(), []string{"bogus"}, &out, &errBuf); err == nil {
		t.Fatal("expected usage error for unknown pin-bot subcommand")
	}

	perms, err := parsePermissionsCSV("contents=write, pull_requests=write, metadata=read")
	if err != nil || perms["contents"] != "write" || perms["metadata"] != "read" {
		t.Fatalf("parsePermissionsCSV valid = (%+v, %v)", perms, err)
	}
	for _, bad := range []string{"", "contents=admin", "=read", "missingval"} {
		if _, err := parsePermissionsCSV(bad); err == nil {
			t.Errorf("parsePermissionsCSV(%q) = nil, want error", bad)
		}
	}
	out.Reset()
	if err := writePinBotOutput(&out, map[string]string{"ok": "1"}, true); err != nil || !strings.Contains(out.String(), "\"ok\"") {
		t.Fatalf("writePinBotOutput = (%q, %v)", out.String(), err)
	}

	dir := t.TempDir()
	fwZon := filepath.Join(dir, "fw.zon")
	emuZon := filepath.Join(dir, "emu.zon")
	skewZon := filepath.Join(dir, "skew.zon")
	goodZon := `.{
    .name = .ra8_firmware,
    .version = "0.1.0",
    .fingerprint = 0x1111111111111111,
    .dependencies = .{
        .fw_rpc = .{
            .url = "https://github.com/bsikar/fw-rpc/archive/1111111111111111111111111111111111111111.tar.gz",
            .hash = "fw_rpc-0.1.0-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        },
        .ra8_target_model = .{
            .url = "https://github.com/bsikar/ra8-target-model/archive/3333333333333333333333333333333333333333.tar.gz",
            .hash = "ra8_target_model-0.1.0-cccccccccccccccccccccccccccccccccccccccccccc",
        },
    },
    .paths = .{""},
}
`
	badZon := `.{
    .name = .ra8_emulator,
    .version = "0.1.0",
    .fingerprint = 0x2222222222222222,
    .dependencies = .{
        .fw_rpc = .{
            .url = "https://github.com/bsikar/fw-rpc/archive/2222222222222222222222222222222222222222.tar.gz",
            .hash = "fw_rpc-0.1.0-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        },
    },
    .paths = .{""},
}
`
	if err := os.WriteFile(fwZon, []byte(goodZon), 0o600); err != nil {
		t.Fatalf("write fw.zon: %v", err)
	}
	if err := os.WriteFile(emuZon, []byte(goodZon), 0o600); err != nil {
		t.Fatalf("write emu.zon: %v", err)
	}
	if err := os.WriteFile(skewZon, []byte(badZon), 0o600); err != nil {
		t.Fatalf("write skew.zon: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	if err := runPinBotCommand(context.Background(), []string{"check-diamond", "--firmware-zon", fwZon, "--emulator-zon", emuZon}, &out, &errBuf); err != nil {
		t.Fatalf("coherent check-diamond = %v (stderr=%s)", err, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if err := runPinBotCommand(context.Background(), []string{"check-diamond", "--firmware-zon", fwZon, "--emulator-zon", skewZon, "--json"}, &out, &errBuf); err == nil {
		t.Fatal("skewed check-diamond should fail")
	}
	if err := runPinBotCommand(context.Background(), []string{"check-diamond"}, &out, &errBuf); err == nil {
		t.Fatal("missing required zon flags should fail")
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var lo, le bytes.Buffer
			if err := runPinBotCommand(context.Background(), []string{"check-diamond", "--firmware-zon", fwZon, "--emulator-zon", emuZon}, &lo, &le); err != nil {
				t.Errorf("concurrent check-diamond: %v", err)
			}
			_, _ = parsePermissionsCSV("contents=read")
		}()
	}
	wg.Wait()
}

func TestCLITerraformKeySHAAndHILUploadCfg(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "state.key")
	rawKey := bytes.Repeat([]byte{0x42}, 32)
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(rawKey)+"\n"), 0o600); err != nil {
		t.Fatalf("write state.key: %v", err)
	}
	loaded, err := loadTerraformStateKey(keyPath)
	if err != nil || !bytes.Equal(loaded, rawKey) {
		t.Fatalf("loadTerraformStateKey valid = (%x, %v)", loaded, err)
	}
	if _, err := loadTerraformStateKey(""); err == nil {
		t.Fatal("expected error for empty state key path")
	}
	shortPath := filepath.Join(dir, "short.key")
	if err := os.WriteFile(shortPath, []byte(base64.StdEncoding.EncodeToString([]byte("short"))), 0o600); err != nil {
		t.Fatalf("write short.key: %v", err)
	}
	if _, err := loadTerraformStateKey(shortPath); err == nil {
		t.Fatal("expected error for non-32-byte state key")
	}

	digest, err := sha256FileHex(keyPath, 1024)
	if err != nil || len(digest) != 64 {
		t.Fatalf("sha256FileHex valid = (%q, %v)", digest, err)
	}
	if _, err := sha256FileHex(keyPath, 4); err == nil {
		t.Fatal("expected size bound error in sha256FileHex")
	}

	if err := validateHILArtifactUploadCfg(nil); err != nil {
		t.Fatalf("nil hil upload cfg = %v", err)
	}
	if err := validateHILArtifactUploadCfg(&controllerHILArtifactUploadCfg{ServerURL: "http://insecure.example.test"}); err == nil {
		t.Fatal("expected error for non-https hil upload cfg")
	}
	caPath := filepath.Join(dir, "ca.pem")
	upKey := filepath.Join(dir, "upload.key")
	if err := os.WriteFile(caPath, []byte("-----BEGIN CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}
	if err := os.WriteFile(upKey, []byte(base64.StdEncoding.EncodeToString(rawKey)+"\n"), 0o600); err != nil {
		t.Fatalf("write upload.key: %v", err)
	}
	if err := validateHILArtifactUploadCfg(&controllerHILArtifactUploadCfg{
		ServerURL:           "https://ci.example.test",
		ServerCABundleFile:  caPath,
		UploadKeyFile:       upKey,
		AllowedWorkflowRefs: []string{"bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"},
	}); err != nil {
		t.Fatalf("valid hil upload cfg = %v", err)
	}
	if err := validateHILArtifactUploadCfg(&controllerHILArtifactUploadCfg{
		ServerURL:           "https://ci.example.test",
		ServerCABundleFile:  caPath,
		UploadKeyFile:       upKey,
		AllowedWorkflowRefs: []string{" bad-ref "},
	}); err == nil {
		t.Fatal("expected error for padded workflow ref")
	}
}

func FuzzCLIPinBotPermsAndNightlyW20(f *testing.F) {
	f.Add("contents=write,metadata=read", "azure", "schedule", 45.0, 50.0)
	f.Add("bad=entry", "proxmox", "push", -1.0, 0.0)
	f.Add("", "", "", 0.0, 0.0)

	f.Fuzz(func(t *testing.T, permsCSV, provider, event string, spend24h, cap24h float64) {
		_, _ = parsePermissionsCSV(permsCSV)
		_ = isNightlyJob(github.Job{EventName: event, WorkflowRef: permsCSV, DisplayName: provider})
		_ = evaluateNightlyBudgetRouting(nightlyRoutingInput{
			PrimaryProvider:       provider,
			SpendSummary:          store.CloudSpendSummary{Spend24hUSD: spend24h},
			DailySpendCapUSD:      cap24h,
			PrimaryAvailableSlots: 2,
		})
	})
}
