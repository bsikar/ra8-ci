// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"github.com/bsikar/ra8-ci/engine/internal/github"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

var (
	registerFakeBudgetDriverOnce sync.Once
	fakeBudgetMu                 sync.Mutex
	fakeBudgetSnap               labsupply.BudgetSnapshot
	fakeBudgetErr                error
)

type fakeBudgetDriver struct{}

func (fakeBudgetDriver) ResolveConfig(raw json.RawMessage) (labsupply.ResolvedTopology, error) {
	topo, err := fakeTestDriver{}.ResolveConfig(raw)
	if err == nil {
		topo.Provider = "fake-budget"
	}
	return topo, err
}

func (fakeBudgetDriver) Gather(_ context.Context, _ labsupply.GatherInput, topo labsupply.ResolvedTopology) (labsupply.Runtime, func(), error) {
	return labsupply.Runtime{
		DirectProvision: true,
		InstanceAllowed: func(string) bool { return true },
		PrepareGuestSSH: func(context.Context, string, labsupply.RunnerProfile) (labsupply.GuestSSHTarget, error) {
			return labsupply.GuestSSHTarget{}, nil
		},
		SetReservationSSHPublicKey: func(string, string) error { return nil },
		CheckBudget: func(context.Context) (labsupply.BudgetSnapshot, error) {
			fakeBudgetMu.Lock()
			defer fakeBudgetMu.Unlock()
			return fakeBudgetSnap, fakeBudgetErr
		},
	}, func() {}, nil
}

func (fakeBudgetDriver) NewController(context.Context, labsupply.Runtime, labsupply.ResolvedTopology) (scaleset.Controller, error) {
	return nil, nil
}

func ensureFakeBudgetDriversRegistered() {
	registerFakeDriverOnce.Do(func() {
		labsupply.Register("fake-test", fakeTestDriver{})
	})
	registerFakeBudgetDriverOnce.Do(func() {
		labsupply.Register("fake-budget", fakeBudgetDriver{})
	})
}

func writeValidTestControllerConfig(t *testing.T, dir, name, provider, repo, fallbackPath string) string {
	t.Helper()
	ensureFakeBudgetDriversRegistered()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, name+"-state.key")
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	crtPath := filepath.Join(dir, name+"-state.crt")
	tmpl := x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crtPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(dir, name+"-runner.tar.gz")
	if err := os.WriteFile(archivePath, []byte("archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	agentPath := filepath.Join(dir, name+"-agent")
	if err := os.WriteFile(agentPath, []byte("agent"), 0o600); err != nil {
		t.Fatal(err)
	}

	rawProv, _ := json.Marshal(fakeProviderCfg{
		Location:     "us-east",
		Scope:        "sub-1",
		Storage:      "ephemeral",
		Network:      "vnet-1",
		TemplateID:   "tpl-1",
		TemplateName: "tpl-linux",
		Instances:    []string{"inst-01"},
	})
	cfg := controllerConfig{
		Actor:                 "test-actor",
		RepositoryRoot:        dir,
		RuntimeDirectory:      filepath.Join(dir, "rt-"+name),
		Provider:              provider,
		ProviderConfig:        rawProv,
		CleanupApprovalID:     "01945000-0000-7000-8000-000000000005",
		OpenBaoKVMount:        "secret",
		OpenBaoSecretPath:     "ra8-ci/runner",
		TerraformBinaryPath:   "/usr/local/bin/tofu",
		TerraformVersion:      "1.9.0",
		WrapperHome:           dir,
		UnclaimedLeaseSeconds: 300,
		StateBackend: controllerStateBackendCfg{
			ServerURL:             "https://state.lab.internal:8443",
			ClientCertificateFile: crtPath,
			ClientPrivateKeyFile:  keyPath,
			ServerCABundleFile:    crtPath,
		},
		Policy: controllerPolicyCfg{
			Repository: repo,
			WorkflowRules: []github.WorkflowRule{{
				WorkflowRef: "bsikar/" + repo + "/.github/workflows/ci.yml@refs/heads/main",
				Events:      []string{"push"},
				JobNames:    []string{"build"},
			}},
			Labels: []string{"ra8-ci-linux"},
		},
		RunnerPackage: controllerRunnerPackageCfg{
			ArchivePath:     archivePath,
			ArchiveSHA256:   strings.Repeat("a", 64),
			AgentBinaryPath: agentPath,
			AgentBinarySHA:  strings.Repeat("b", 64),
			ListenerVersion: "2.323.0",
		},
		FallbackConfigFile: fallbackPath,
	}
	cfgPath := filepath.Join(dir, name+".json")
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func TestGithubBudgetStatusCommand(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	fallbackPath := writeValidTestControllerConfig(t, dir, "proxmox", "fake-test", "ra8-firmware", "")
	primaryPath := writeValidTestControllerConfig(t, dir, "azure", "fake-budget", "ra8-firmware", fallbackPath)

	fakeBudgetMu.Lock()
	fakeBudgetSnap = labsupply.BudgetSnapshot{
		Provider:          "azure",
		BudgetName:        "ra8ci-free-trial-200",
		BudgetLimitUSD:    200.0,
		AzureReportedUSD:  120.0,
		LocalTrackedUSD:   185.0,
		EffectiveSpendUSD: 185.0,
		DailySpendUSD:     14.5,
		DailyLimitUSD:     25.0,
		MaxSpendUSD:       180.0,
		MaxBudgetPercent:  90.0,
		DollarsRemaining:  15.0,
		PercentUsed:       92.5,
		PercentRemaining:  7.5,
		LimitReached:      true,
		LimitReason:       "effective spend $185.00 reached max_spend_usd $180.00",
		CheckedAt:         time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC),
	}
	fakeBudgetErr = nil
	fakeBudgetMu.Unlock()

	var out bytes.Buffer
	if err := githubBudgetStatusCommand(context.Background(), []string{"--config", primaryPath}, nil, &out); err != nil {
		t.Fatalf("githubBudgetStatusCommand() error = %v", err)
	}
	var got budgetStatusOutput
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode output JSON: %v\n%s", err, out.String())
	}
	if !got.FallbackConfigured || !got.FallbackWouldTrigger || got.EffectiveSpendUSD != 185.0 ||
		got.DollarsRemaining != 15.0 || got.PercentUsed != 92.5 || got.PercentRemaining != 7.5 ||
		got.DailySpendUSD != 14.5 || !got.LimitReached {
		t.Fatalf("unexpected budgetStatusOutput: %+v", got)
	}

	// Non-budget provider reports healthy zero snapshot without fallback trigger.
	out.Reset()
	if err := githubBudgetStatusCommand(context.Background(), []string{"--config", fallbackPath}, nil, &out); err != nil {
		t.Fatalf("githubBudgetStatusCommand(fallback) error = %v", err)
	}
	var gotFB budgetStatusOutput
	if err := json.Unmarshal(out.Bytes(), &gotFB); err != nil {
		t.Fatal(err)
	}
	if gotFB.FallbackConfigured || gotFB.FallbackWouldTrigger || gotFB.LimitReached {
		t.Fatalf("unexpected fallback budgetStatusOutput: %+v", gotFB)
	}

	// Missing --config and env var returns usage error.
	t.Setenv(envControllerConfigFile, "")
	if err := githubBudgetStatusCommand(context.Background(), nil, nil, &out); err == nil {
		t.Fatal("expected usage error when --config is omitted")
	}
}

func TestRunControllerWithFailoverAndFailback(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	fbPath := writeValidTestControllerConfig(t, dir, "proxmox", "fake-test", "ra8-firmware", "")
	primaryPath := writeValidTestControllerConfig(t, dir, "azure", "fake-budget", "ra8-firmware", fbPath)
	primaryCfg, err := loadControllerConfig(primaryPath)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var sequence []string
	var snap labsupply.BudgetSnapshot
	snap = labsupply.BudgetSnapshot{Provider: "fake-budget", BudgetLimitUSD: 200, EffectiveSpendUSD: 10, LimitReached: false}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var out bytes.Buffer
	deps := failoverDeps{
		loadConfig: loadControllerConfig,
		checkBudget: func(_ context.Context, cfg controllerConfig) (labsupply.BudgetSnapshot, error) {
			mu.Lock()
			defer mu.Unlock()
			return snap, nil
		},
		runSession: func(runCtx context.Context, cfg controllerConfig, monitor *controllerMonitor, _ func(any)) error {
			mu.Lock()
			sequence = append(sequence, cfg.Provider)
			count := len(sequence)
			mu.Unlock()

			if count == 1 {
				// Primary starts under budget, then budget hits cap -> monitor stops primary.
				mu.Lock()
				snap.EffectiveSpendUSD = 185
				snap.LimitReached = true
				snap.LimitReason = "effective spend $185.00 reached max_spend_usd $180.00"
				mu.Unlock()
			} else if count == 2 {
				// Fallback runs, then budget recovers (e.g. UTC midnight reset or raised cap).
				mu.Lock()
				snap.LimitReached = false
				snap.LimitReason = ""
				snap.DailySpendUSD = 0
				mu.Unlock()
			} else if count == 3 {
				// Back on primary; cancel context cleanly.
				cancel()
				<-runCtx.Done()
				return runCtx.Err()
			}

			var draining, switched atomic.Bool
			sCtx, sCancel := context.WithCancel(runCtx)
			defer sCancel()
			go runMonitorLoop(sCtx, sCancel, monitor, &draining, &switched, func(context.Context) (int, error) {
				return 0, nil
			})
			<-sCtx.Done()
			if switched.Load() {
				return errControllerSwitch
			}
			return sCtx.Err()
		},
		budgetCheckInterval:   5 * time.Millisecond,
		recoveryCheckInterval: 5 * time.Millisecond,
		quotaBackoff:          10 * time.Millisecond,
		drainPollInterval:     2 * time.Millisecond,
		drainTimeout:          100 * time.Millisecond,
		now:                   func() time.Time { return time.Now().UTC() },
	}

	if err := runControllerWithFailover(ctx, primaryPath, primaryCfg, 42, &out, deps); err != nil {
		t.Fatalf("runControllerWithFailover() error = %v", err)
	}

	mu.Lock()
	gotSeq := strings.Join(sequence, "->")
	mu.Unlock()
	if gotSeq != "fake-budget->fake-test->fake-budget" {
		t.Fatalf("provider sequence = %q, want fake-budget->fake-test->fake-budget", gotSeq)
	}
	logs := out.String()
	if !strings.Contains(logs, `"event":"provider_failover"`) ||
		!strings.Contains(logs, `"event":"provider_failback"`) ||
		!strings.Contains(logs, `"status":"stopped"`) {
		t.Fatalf("unexpected failover event log:\n%s", logs)
	}
}

func TestRunControllerWithFailoverStartupExhaustedAndQuotaError(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	fbPath := writeValidTestControllerConfig(t, dir, "proxmox", "fake-test", "ra8-firmware", "")
	primaryPath := writeValidTestControllerConfig(t, dir, "azure", "fake-budget", "ra8-firmware", fbPath)
	primaryCfg, err := loadControllerConfig(primaryPath)
	if err != nil {
		t.Fatal(err)
	}

	// Case 1: Startup check already LimitReached -> goes straight to fallback without running primary.
	ctx1, cancel1 := context.WithCancel(context.Background())
	var out1 bytes.Buffer
	var ran []string
	err = runControllerWithFailover(ctx1, primaryPath, primaryCfg, 7, &out1, failoverDeps{
		loadConfig: loadControllerConfig,
		checkBudget: func(context.Context, controllerConfig) (labsupply.BudgetSnapshot, error) {
			return labsupply.BudgetSnapshot{Provider: "fake-budget", LimitReached: true, LimitReason: "daily cap"}, nil
		},
		runSession: func(_ context.Context, cfg controllerConfig, _ *controllerMonitor, _ func(any)) error {
			ran = append(ran, cfg.Provider)
			cancel1()
			return context.Canceled
		},
		recoveryCheckInterval: time.Hour,
		now:                   func() time.Time { return time.Now().UTC() },
	})
	if err != nil {
		t.Fatalf("startup failover error = %v", err)
	}
	if len(ran) != 1 || ran[0] != "fake-test" {
		t.Fatalf("ran = %v, want [fake-test]", ran)
	}
	if !strings.Contains(out1.String(), `"event":"provider_failover"`) {
		t.Fatalf("missing provider_failover log:\n%s", out1.String())
	}

	// Case 2: Primary Clone returns ErrQuotaExhausted -> fails over to fallback; fallback non-failover error stops without crash loop.
	var out2 bytes.Buffer
	ran = nil
	sentinelErr := errors.New("db connection lost")
	err = runControllerWithFailover(context.Background(), primaryPath, primaryCfg, 8, &out2, failoverDeps{
		loadConfig: loadControllerConfig,
		checkBudget: func(context.Context, controllerConfig) (labsupply.BudgetSnapshot, error) {
			return labsupply.BudgetSnapshot{Provider: "fake-budget", LimitReached: false}, nil
		},
		runSession: func(_ context.Context, cfg controllerConfig, _ *controllerMonitor, _ func(any)) error {
			ran = append(ran, cfg.Provider)
			if cfg.Provider == "fake-budget" {
				return labsupply.ErrQuotaExhausted
			}
			return sentinelErr
		},
		budgetCheckInterval:   time.Hour,
		recoveryCheckInterval: time.Hour,
		now:                   func() time.Time { return time.Now().UTC() },
	})
	if !errors.Is(err, sentinelErr) {
		t.Fatalf("expected non-failover error %v, got %v", sentinelErr, err)
	}
	if strings.Join(ran, "->") != "fake-budget->fake-test" {
		t.Fatalf("ran = %v, want fake-budget->fake-test", ran)
	}
}

func TestRunMonitorLoopWaitsForActiveVMsToDrain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var draining, switched atomic.Bool
	var active atomic.Int32
	active.Store(2)

	monitor := &controllerMonitor{
		interval:   5 * time.Millisecond,
		drainPoll:  5 * time.Millisecond,
		drainLimit: 500 * time.Millisecond,
		check: func(context.Context) (bool, error) {
			return true, nil
		},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		runMonitorLoop(ctx, cancel, monitor, &draining, &switched, func(context.Context) (int, error) {
			return int(active.Load()), nil
		})
	}()

	time.Sleep(25 * time.Millisecond)
	if !draining.Load() || !switched.Load() {
		t.Fatalf("expected draining and switched to be set, got draining=%v switched=%v", draining.Load(), switched.Load())
	}
	select {
	case <-ctx.Done():
		t.Fatal("session cancelled before active VMs finished draining")
	default:
	}

	active.Store(0)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runMonitorLoop did not finish after active VMs drained")
	}
	if ctx.Err() == nil {
		t.Fatal("expected session context to be cancelled after drain completed")
	}
}

func TestRunControllerWithFailoverPreservesRemainingOverflowTiers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pvePath := "/etc/ra8-ci/pve.json"
	hvPath := "/etc/ra8-ci/hv.json"
	primary := controllerConfig{
		Provider: "azure",
		OverflowTiers: []controllerOverflowTierCfg{
			{ConfigFile: pvePath, Priority: 10, MaxConcurrentVMs: 4, MaxPerRepoVMs: 2},
			{ConfigFile: hvPath, Priority: 20, MaxConcurrentVMs: 2, MaxPerRepoVMs: 1},
		},
	}
	configs := map[string]controllerConfig{
		"/etc/ra8-ci/azure.json": primary,
		pvePath:                  {Provider: "proxmox", MaxConcurrentVMs: 6, MaxPerRepoVMs: 4},
		hvPath:                   {Provider: "hyperv", MaxConcurrentVMs: 2},
	}

	var ranCfg controllerConfig
	var out bytes.Buffer
	deps := failoverDeps{
		loadConfig: func(path string) (controllerConfig, error) {
			cfg, ok := configs[path]
			if !ok {
				return controllerConfig{}, errors.New("missing config " + path)
			}
			return cfg, nil
		},
		checkBudget: func(context.Context, controllerConfig) (labsupply.BudgetSnapshot, error) {
			return labsupply.BudgetSnapshot{LimitReached: true, LimitReason: "daily limit reached"}, nil
		},
		runSession: func(_ context.Context, cfg controllerConfig, _ *controllerMonitor, _ func(any)) error {
			ranCfg = cfg
			cancel()
			return context.Canceled
		},
		now: time.Now,
	}

	if err := runControllerWithFailover(ctx, "/etc/ra8-ci/azure.json", primary, 5, &out, deps); err != nil {
		t.Fatalf("runControllerWithFailover: %v", err)
	}
	if ranCfg.Provider != "proxmox" {
		t.Fatalf("failover ran provider %q, want proxmox", ranCfg.Provider)
	}
	if ranCfg.MaxConcurrentVMs != 4 {
		t.Fatalf("failover tier MaxConcurrentVMs = %d, want 4", ranCfg.MaxConcurrentVMs)
	}
	if ranCfg.MaxPerRepoVMs != 2 {
		t.Fatalf("failover tier MaxPerRepoVMs = %d, want 2", ranCfg.MaxPerRepoVMs)
	}
	if len(ranCfg.OverflowTiers) != 1 || ranCfg.OverflowTiers[0].ConfigFile != hvPath || ranCfg.OverflowTiers[0].MaxConcurrentVMs != 2 {
		t.Fatalf("failover did not preserve remaining hyperv overflow tier: %+v", ranCfg.OverflowTiers)
	}
}
