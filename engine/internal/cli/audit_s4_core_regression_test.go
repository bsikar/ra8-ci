// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/scaler"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
)

type stubMetaResolver struct {
	actionsJobID int64
}

func (s stubMetaResolver) Resolve(_ context.Context, job github.Job) (scaler.Metadata, error) {
	return scaler.Metadata{
		JobID:         job.JobID,
		WorkflowRunID: job.WorkflowRunID,
		Repository:    job.Owner + "/" + job.Repository,
		ActionsJobID:  s.actionsJobID,
	}, nil
}

func TestResolveHybridLookupJobIDsIncludesCanonicalActionsID(t *testing.T) {
	job := github.Job{
		JobID:           "opaque-guid-123",
		RunnerRequestID: 0,
		WorkflowRunID:   42,
		Owner:           "bsikar",
		Repository:      "ra8-firmware",
	}
	ids := resolveHybridLookupJobIDs(context.Background(), stubMetaResolver{actionsJobID: 987654}, job)
	if len(ids) != 2 || ids[0] != "opaque-guid-123" || ids[1] != "actions:987654" {
		t.Fatalf("resolveHybridLookupJobIDs = %v, want [opaque-guid-123 actions:987654]", ids)
	}
	// Non-direct jobs (RunnerRequestID > 0) keep only raw JobID.
	job.RunnerRequestID = 99
	ids = resolveHybridLookupJobIDs(context.Background(), stubMetaResolver{actionsJobID: 987654}, job)
	if len(ids) != 1 || ids[0] != "opaque-guid-123" {
		t.Fatalf("non-direct resolveHybridLookupJobIDs = %v, want [opaque-guid-123]", ids)
	}
}

func TestCountAvailableOverflowSlotsFailsClosedOnBudgetError(t *testing.T) {
	budgetErr := errors.New("azure cost API 503")
	ovStack := &controllerStack{
		checkBudget: func(context.Context) (labsupply.BudgetSnapshot, error) {
			return labsupply.BudgetSnapshot{}, budgetErr
		},
	}
	free, err := countAvailableOverflowSlots(context.Background(), ovStack, controllerConfig{}, 4, nil, "azure", "eastus")
	if !errors.Is(err, budgetErr) || free != 0 {
		t.Fatalf("countAvailableOverflowSlots = (%d, %v), want (0, %v)", free, err, budgetErr)
	}
}

func TestNightlyPrimaryEligibilityProbeFailsClosedOnSpendOrBudgetErrors(t *testing.T) {
	cfg := controllerConfig{
		Provider:         "azure",
		DailySpendCapUSD: 10,
	}
	job := github.Job{JobID: "nightly-1", EventName: "schedule", WorkflowRef: "bsikar/ra8-firmware/.github/workflows/nightly.yml@refs/heads/main"}

	probe1 := nightlyPrimaryEligibilityProbe(cfg, 80, func(context.Context) (store.CloudSpendSummary, error) {
		return store.CloudSpendSummary{}, errors.New("postgres down")
	}, nil, nil)
	if ok, reason := probe1(context.Background(), job); ok || !strings.Contains(reason, "fail-closed") {
		t.Fatalf("summary error probe = (%v, %q), want (false, fail-closed)", ok, reason)
	}

	probe2 := nightlyPrimaryEligibilityProbe(cfg, 80, func(context.Context) (store.CloudSpendSummary, error) {
		return store.CloudSpendSummary{}, nil
	}, func(context.Context) (labsupply.BudgetSnapshot, error) {
		return labsupply.BudgetSnapshot{}, errors.New("billing API timeout")
	}, nil)
	if ok, reason := probe2(context.Background(), job); ok || !strings.Contains(reason, "fail-closed") {
		t.Fatalf("budget error probe = (%v, %q), want (false, fail-closed)", ok, reason)
	}
}

func TestRunControllerWithFailoverFailsClosedOnCloudBudgetProbeErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pvePath := "/etc/ra8-ci/pve.json"
	primary := controllerConfig{
		Provider: "azure",
		OverflowTiers: []controllerOverflowTierCfg{
			{ConfigFile: pvePath, Priority: 10, MaxConcurrentVMs: 4},
		},
	}
	configs := map[string]controllerConfig{
		"/etc/ra8-ci/azure.json": primary,
		pvePath:                  {Provider: "proxmox", MaxConcurrentVMs: 4},
	}

	// Startup checkBudget error on paid cloud primary must fail over immediately to local fallback.
	var ran []string
	var out bytes.Buffer
	err := runControllerWithFailover(ctx, "/etc/ra8-ci/azure.json", primary, 9, &out, failoverDeps{
		loadConfig: func(p string) (controllerConfig, error) { return configs[p], nil },
		checkBudget: func(context.Context, controllerConfig) (labsupply.BudgetSnapshot, error) {
			return labsupply.BudgetSnapshot{}, errors.New("billing endpoint unreachable")
		},
		runSession: func(_ context.Context, cfg controllerConfig, _ *controllerMonitor, _ func(any)) error {
			ran = append(ran, cfg.Provider)
			cancel()
			return context.Canceled
		},
		now: time.Now,
	})
	if err != nil {
		t.Fatalf("runControllerWithFailover: %v", err)
	}
	if len(ran) != 1 || ran[0] != "proxmox" {
		t.Fatalf("ran = %v, want [proxmox] after cloud startup budget probe error", ran)
	}

	// Consecutive monitor checkBudget errors trigger failover after threshold.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	var calls atomic.Int32
	var out2 bytes.Buffer
	var triggered bool
	err = runControllerWithFailover(ctx2, "/etc/ra8-ci/azure.json", primary, 9, &out2, failoverDeps{
		loadConfig: func(p string) (controllerConfig, error) { return configs[p], nil },
		checkBudget: func(context.Context, controllerConfig) (labsupply.BudgetSnapshot, error) {
			if calls.Add(1) == 1 {
				return labsupply.BudgetSnapshot{LimitReached: false}, nil
			}
			return labsupply.BudgetSnapshot{}, errors.New("cost db unavailable")
		},
		runSession: func(_ context.Context, cfg controllerConfig, monitor *controllerMonitor, _ func(any)) error {
			if cfg.Provider == "azure" && monitor != nil {
				for i := range maxConsecutiveBudgetCheckErrors {
					sw, _ := monitor.check(context.Background())
					if i < maxConsecutiveBudgetCheckErrors-1 && sw {
						t.Fatalf("switched prematurely on error #%d", i+1)
					}
					if i == maxConsecutiveBudgetCheckErrors-1 {
						triggered = sw
					}
				}
				cancel2()
				return context.Canceled
			}
			cancel2()
			return context.Canceled
		},
		now: time.Now,
	})
	if err != nil {
		t.Fatalf("runControllerWithFailover(monitor): %v", err)
	}
	if !triggered {
		t.Fatal("expected failover trigger after maxConsecutiveBudgetCheckErrors consecutive budget errors")
	}
}

func TestValidateControllerCacheCfgRejectsReadOnlyPRsWithoutAuthKey(t *testing.T) {
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "cache.token")
	if err := os.WriteFile(tokenPath, []byte("static-rw-token\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	cfg := &controllerCacheCfg{
		ServerURL:   "https://127.0.0.1:8443",
		TokenFile:   tokenPath,
		ReadOnlyPRs: true,
	}
	if err := validateControllerCacheCfg(cfg); err == nil {
		t.Fatal("validateControllerCacheCfg allowed read_only_prs: true without auth_key_file")
	}
	// Defense-in-depth: buildCacheSpecForVM must also refuse static token_file for PR VMs.
	vm := store.RunnerVM{
		ID: "0195a3f1-7b4d-7000-8000-000000000001",
		RunnerVMInput: store.RunnerVMInput{
			Repository: "bsikar/ra8-firmware",
			EventName:  "pull_request",
		},
	}
	if _, _, err := buildCacheSpecForVM(cfg, "azure", vm, time.Now().UTC()); err == nil {
		t.Fatal("buildCacheSpecForVM allowed static token_file for pull_request VM with read_only_prs=true")
	}
}

func TestStartPeriodicOrphanReaperInvokesProviders(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var hits atomic.Int32
	var eventsMu sync.Mutex
	var events []map[string]any

	startPeriodicOrphanReaper(ctx, &wg, 10*time.Millisecond, 90*time.Minute, []providerOrphanReaper{
		{
			provider: "azure",
			reap: func(_ context.Context, maxAge time.Duration) (any, error) {
				if maxAge != 90*time.Minute {
					t.Errorf("maxAge = %v, want 90m", maxAge)
				}
				if hits.Add(1) >= 2 {
					cancel()
				}
				return map[string]any{"deleted": 1}, nil
			},
		},
	}, func(ev any) {
		eventsMu.Lock()
		if m, ok := ev.(map[string]any); ok {
			events = append(events, m)
		}
		eventsMu.Unlock()
	})

	wg.Wait()
	if hits.Load() < 2 {
		t.Fatalf("reap hits = %d, want >= 2", hits.Load())
	}
	eventsMu.Lock()
	defer eventsMu.Unlock()
	if len(events) == 0 || events[0]["status"] != "reap_orphans" {
		t.Fatalf("events = %+v, want status=reap_orphans", events)
	}
}
