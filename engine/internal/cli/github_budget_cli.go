// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/envnames"
	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
)

const (
	defaultBudgetCheckInterval   = 30 * time.Second
	defaultRecoveryCheckInterval = 60 * time.Second
	defaultQuotaFailoverBackoff  = 2 * time.Minute
	defaultFailoverDrainTimeout  = 20 * time.Minute
)

var errControllerSwitch = errors.New("controller provider switch requested")

type budgetStatusOutput struct {
	Provider              string                   `json:"provider"`
	ConfigFile            string                   `json:"config_file"`
	FallbackConfigFile    string                   `json:"fallback_config_file,omitempty"`
	FallbackConfigFiles   []string                 `json:"fallback_config_files,omitempty"`
	FallbackConfigured    bool                     `json:"fallback_configured"`
	FallbackWouldTrigger  bool                     `json:"fallback_would_trigger"`
	TriggerReason         string                   `json:"trigger_reason,omitempty"`
	BudgetName            string                   `json:"budget_name,omitempty"`
	BudgetLimitUSD        float64                  `json:"budget_limit_usd"`
	AzureReportedSpendUSD float64                  `json:"azure_reported_spend_usd"`
	LocalTrackedSpendUSD  float64                  `json:"local_tracked_spend_usd"`
	EffectiveSpendUSD     float64                  `json:"effective_spend_usd"`
	DollarsRemaining      float64                  `json:"dollars_remaining"`
	PercentUsed           float64                  `json:"percent_used"`
	PercentRemaining      float64                  `json:"percent_remaining"`
	DailySpendUSD         float64                  `json:"daily_spend_usd"`
	DailySpendLimitUSD    float64                  `json:"daily_spend_limit_usd,omitempty"`
	MaxSpendUSD           float64                  `json:"max_spend_usd,omitempty"`
	MaxBudgetPercent      float64                  `json:"max_budget_percent,omitempty"`
	LimitReached          bool                     `json:"limit_reached"`
	LimitReason           string                   `json:"limit_reason,omitempty"`
	CheckedAt             time.Time                `json:"checked_at"`
	Snapshot              labsupply.BudgetSnapshot `json:"snapshot"`
}

func githubBudgetStatusCommand(ctx context.Context, args []string, _ io.Reader, out io.Writer) error {
	if ctx == nil || out == nil {
		return errors.New("github budget-status requires a context and output writer")
	}
	flags := flag.NewFlagSet("github budget-status", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	cfgFlag := flags.String("config", "", "path to controller JSON config")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("usage: ra8-ci github budget-status --config <path>: %w", err)
	}
	if flags.NArg() != 0 {
		return errors.New("usage: ra8-ci github budget-status --config <path>")
	}
	cfgPath := strings.TrimSpace(*cfgFlag)
	if cfgPath == "" {
		cfgPath = strings.TrimSpace(envnames.GetVariable(envControllerConfigFile))
	}
	if cfgPath == "" {
		return errors.New("usage: ra8-ci github budget-status --config <path>")
	}
	return writeBudgetStatus(ctx, cfgPath, out)
}

func writeBudgetStatus(ctx context.Context, cfgPath string, out io.Writer) error {
	ctrlCfg, err := loadControllerConfig(cfgPath)
	if err != nil {
		return err
	}
	snap, err := checkControllerConfigBudget(ctx, ctrlCfg)
	if err != nil {
		return err
	}
	fallbackPaths := ctrlCfg.fallbackConfigPaths()
	fallbackConfigured := len(fallbackPaths) > 0
	wouldTrigger := fallbackConfigured && snap.LimitReached
	triggerReason := ""
	if wouldTrigger {
		triggerReason = snap.LimitReason
	}
	payload := budgetStatusOutput{
		Provider:              ctrlCfg.Provider,
		ConfigFile:            cfgPath,
		FallbackConfigFile:    ctrlCfg.primaryFallbackConfigFile(),
		FallbackConfigFiles:   fallbackPaths,
		FallbackConfigured:    fallbackConfigured,
		FallbackWouldTrigger:  wouldTrigger,
		TriggerReason:         triggerReason,
		BudgetName:            snap.BudgetName,
		BudgetLimitUSD:        snap.BudgetLimitUSD,
		AzureReportedSpendUSD: snap.AzureReportedUSD,
		LocalTrackedSpendUSD:  snap.LocalTrackedUSD,
		EffectiveSpendUSD:     snap.EffectiveSpendUSD,
		DollarsRemaining:      snap.DollarsRemaining,
		PercentUsed:           snap.PercentUsed,
		PercentRemaining:      snap.PercentRemaining,
		DailySpendUSD:         snap.DailySpendUSD,
		DailySpendLimitUSD:    snap.DailyLimitUSD,
		MaxSpendUSD:           snap.MaxSpendUSD,
		MaxBudgetPercent:      snap.MaxBudgetPercent,
		LimitReached:          snap.LimitReached,
		LimitReason:           snap.LimitReason,
		CheckedAt:             snap.CheckedAt,
		Snapshot:              snap,
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}

func checkControllerConfigBudget(ctx context.Context, ctrlCfg controllerConfig) (labsupply.BudgetSnapshot, error) {
	if ctrlCfg.driver == nil {
		return labsupply.BudgetSnapshot{}, errors.New("controller driver was not resolved from configuration")
	}
	rt, closeGather, err := ctrlCfg.driver.Gather(ctx, labsupply.GatherInput{
		RepositoryRoot:   ctrlCfg.RepositoryRoot,
		WrapperHome:      ctrlCfg.WrapperHome,
		RuntimeDirectory: ctrlCfg.RuntimeDirectory,
	}, ctrlCfg.topology)
	if err != nil {
		return labsupply.BudgetSnapshot{}, err
	}
	if closeGather != nil {
		defer closeGather()
	}
	if rt.CheckBudget == nil {
		return labsupply.BudgetSnapshot{
			Provider:  ctrlCfg.Provider,
			CheckedAt: time.Now().UTC(),
		}, nil
	}
	return rt.CheckBudget(ctx)
}

type listenRuntimeDeps struct {
	sessionCfg       github.SessionConfig
	st               *store.Store
	metadata         *github.MetadataResolver
	inbox            github.ReplayInbox
	manifest         []byte
	taskCatalog      *catalog.Catalog
	maxConcurrentVMs int
	reapInterval     time.Duration
}

type failoverReason struct {
	mu       sync.Mutex
	reason   string
	snapshot labsupply.BudgetSnapshot
	byQuota  bool
}

func (f *failoverReason) set(reason string, snap labsupply.BudgetSnapshot, byQuota bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reason == "" {
		f.reason = reason
		f.snapshot = snap
		f.byQuota = byQuota
	}
}

func (f *failoverReason) get() (string, labsupply.BudgetSnapshot, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reason, f.snapshot, f.byQuota
}

type controllerMonitor struct {
	interval   time.Duration
	drainPoll  time.Duration
	drainLimit time.Duration
	check      func(context.Context) (bool, error)
}

type failoverDeps struct {
	loadConfig            func(string) (controllerConfig, error)
	checkBudget           func(context.Context, controllerConfig) (labsupply.BudgetSnapshot, error)
	runSession            func(ctx context.Context, cfg controllerConfig, monitor *controllerMonitor, encodeEvent func(any)) error
	budgetCheckInterval   time.Duration
	recoveryCheckInterval time.Duration
	quotaBackoff          time.Duration
	drainPollInterval     time.Duration
	drainTimeout          time.Duration
	now                   func() time.Time
}

func defaultFailoverDeps(listenDeps listenRuntimeDeps) failoverDeps {
	return failoverDeps{
		loadConfig:  loadControllerConfig,
		checkBudget: checkControllerConfigBudget,
		runSession: func(ctx context.Context, cfg controllerConfig, monitor *controllerMonitor, encodeEvent func(any)) error {
			return runSingleControllerSession(ctx, listenDeps, cfg, monitor, encodeEvent)
		},
		budgetCheckInterval:   defaultBudgetCheckInterval,
		recoveryCheckInterval: defaultRecoveryCheckInterval,
		quotaBackoff:          defaultQuotaFailoverBackoff,
		drainPollInterval:     2 * time.Second,
		drainTimeout:          defaultFailoverDrainTimeout,
		now:                   func() time.Time { return time.Now().UTC() },
	}
}

const maxConsecutiveBudgetCheckErrors = 3

func isFailoverTriggerError(err error) bool {
	return errors.Is(err, labsupply.ErrBudgetExhausted) || errors.Is(err, labsupply.ErrQuotaExhausted)
}

func runControllerWithFailover(
	ctx context.Context,
	primaryPath string,
	primaryCfg controllerConfig,
	scaleSetID int,
	out io.Writer,
	deps failoverDeps,
) error {
	if ctx == nil || out == nil {
		return errors.New("controller failover supervisor requires context and output writer")
	}
	var outMu sync.Mutex
	encodeEvent := func(payload any) {
		outMu.Lock()
		defer outMu.Unlock()
		_ = json.NewEncoder(out).Encode(payload)
	}

	if !primaryCfg.hasFallbackConfig() {
		err := deps.runSession(ctx, primaryCfg, nil, encodeEvent)
		if err != nil && ctx.Err() != nil && isOnlyContextCanceled(err) {
			encodeEvent(map[string]any{"status": "stopped", "scale_set_id": scaleSetID})
			return nil
		}
		return err
	}

	// activeTier == -1 runs primaryCfg; activeTier >= 0 runs fallbackTiers[activeTier].
	activeTier := -1
	var (
		failoverAt      time.Time
		failoverByQuota bool
	)

	for {
		if ctx.Err() != nil {
			encodeEvent(map[string]any{"status": "stopped", "scale_set_id": scaleSetID})
			return nil
		}

		if activeTier < 0 {
			if reloaded, err := deps.loadConfig(primaryPath); err == nil && reloaded.hasFallbackConfig() {
				primaryCfg = reloaded
			}
			fallbackCfg, err := deps.loadConfig(primaryCfg.primaryFallbackConfigFile())
			if err != nil {
				return err
			}

			primaryIsCloud := store.IsCloudProvider(strings.ToLower(strings.TrimSpace(primaryCfg.Provider)))
			snap, budgetErr := deps.checkBudget(ctx, primaryCfg)
			if (budgetErr == nil && snap.LimitReached) || (budgetErr != nil && primaryIsCloud) {
				failReason := snap.LimitReason
				if budgetErr != nil {
					failReason = fmt.Sprintf("budget probe error (fail-closed): %v", budgetErr)
				}
				encodeEvent(map[string]any{
					"event":    "provider_failover",
					"from":     primaryCfg.Provider,
					"to":       fallbackCfg.Provider,
					"reason":   failReason,
					"snapshot": snap,
				})
				failoverAt = deps.now()
				failoverByQuota = false
				activeTier = 0
				continue
			}

			var (
				reason                  failoverReason
				consecutiveBudgetErrors atomic.Int32
			)
			monitor := &controllerMonitor{
				interval:   deps.budgetCheckInterval,
				drainPoll:  deps.drainPollInterval,
				drainLimit: deps.drainTimeout,
				check: func(checkCtx context.Context) (bool, error) {
					s, err := deps.checkBudget(checkCtx, primaryCfg)
					if err != nil {
						if primaryIsCloud && int(consecutiveBudgetErrors.Add(1)) >= maxConsecutiveBudgetCheckErrors {
							reason.set(fmt.Sprintf("budget probe failed %d consecutive times (fail-closed): %v", maxConsecutiveBudgetCheckErrors, err), labsupply.BudgetSnapshot{}, false)
							return true, nil
						}
						return false, nil
					}
					consecutiveBudgetErrors.Store(0)
					if !s.LimitReached {
						return false, nil
					}
					reason.set(s.LimitReason, s, false)
					return true, nil
				},
			}

			runErr := deps.runSession(ctx, primaryCfg, monitor, encodeEvent)
			if ctx.Err() != nil && (runErr == nil || isOnlyContextCanceled(runErr)) {
				encodeEvent(map[string]any{"status": "stopped", "scale_set_id": scaleSetID})
				return nil
			}
			if errors.Is(runErr, errControllerSwitch) || isFailoverTriggerError(runErr) {
				r, s, byQ := reason.get()
				if r == "" {
					if curSnap, err := deps.checkBudget(ctx, primaryCfg); err == nil {
						s = curSnap
						if curSnap.LimitReached {
							r = curSnap.LimitReason
						}
					}
					if r == "" && runErr != nil {
						r = runErr.Error()
						byQ = errors.Is(runErr, labsupply.ErrQuotaExhausted) && !errors.Is(runErr, labsupply.ErrBudgetExhausted)
					}
				}
				encodeEvent(map[string]any{
					"event":    "provider_failover",
					"from":     primaryCfg.Provider,
					"to":       fallbackCfg.Provider,
					"reason":   r,
					"snapshot": s,
				})
				failoverAt = deps.now()
				failoverByQuota = byQ
				activeTier = 0
				continue
			}
			return runErr
		}

		fallbackTiers := primaryCfg.resolvedFallbackTiers()
		if activeTier >= len(fallbackTiers) {
			activeTier = len(fallbackTiers) - 1
		}
		tierSpec := fallbackTiers[activeTier]
		fallbackCfg, err := deps.loadConfig(tierSpec.ConfigFile)
		if err != nil {
			return err
		}
		if tierSpec.MaxConcurrentVMs > 0 && (fallbackCfg.MaxConcurrentVMs == 0 || tierSpec.MaxConcurrentVMs < fallbackCfg.MaxConcurrentVMs) {
			fallbackCfg.MaxConcurrentVMs = tierSpec.MaxConcurrentVMs
		}
		if tierSpec.MaxPerRepoVMs > 0 && (fallbackCfg.MaxPerRepoVMs == 0 || tierSpec.MaxPerRepoVMs < fallbackCfg.MaxPerRepoVMs) {
			fallbackCfg.MaxPerRepoVMs = tierSpec.MaxPerRepoVMs
		}
		hasNextTier := activeTier+1 < len(fallbackTiers)
		fallbackIsCloud := store.IsCloudProvider(strings.ToLower(strings.TrimSpace(fallbackCfg.Provider)))
		if hasNextTier {
			fallbackCfg.OverflowTiers = append([]controllerOverflowTierCfg(nil), fallbackTiers[activeTier+1:]...)
			if fallbackIsCloud {
				fbSnap, bErr := deps.checkBudget(ctx, fallbackCfg)
				if bErr != nil || fbSnap.LimitReached {
					nextCfg, nErr := deps.loadConfig(fallbackTiers[activeTier+1].ConfigFile)
					if nErr != nil {
						return nErr
					}
					fbReason := fbSnap.LimitReason
					if bErr != nil {
						fbReason = fmt.Sprintf("budget probe error (fail-closed): %v", bErr)
					}
					encodeEvent(map[string]any{
						"event":    "provider_failover",
						"from":     fallbackCfg.Provider,
						"to":       nextCfg.Provider,
						"reason":   fbReason,
						"snapshot": fbSnap,
					})
					activeTier++
					continue
				}
			}
		}
		var (
			recoveredSnap             labsupply.BudgetSnapshot
			advanceNext               bool
			advanceReason             failoverReason
			recoveredMu               sync.Mutex
			consecutiveFallbackErrors atomic.Int32
		)
		monitor := &controllerMonitor{
			interval:   deps.recoveryCheckInterval,
			drainPoll:  deps.drainPollInterval,
			drainLimit: deps.drainTimeout,
			check: func(checkCtx context.Context) (bool, error) {
				if hasNextTier && fallbackIsCloud {
					fbSnap, fbErr := deps.checkBudget(checkCtx, fallbackCfg)
					if fbErr != nil {
						if int(consecutiveFallbackErrors.Add(1)) >= maxConsecutiveBudgetCheckErrors {
							advanceReason.set(fmt.Sprintf("budget probe failed %d consecutive times (fail-closed): %v", maxConsecutiveBudgetCheckErrors, fbErr), labsupply.BudgetSnapshot{}, false)
							recoveredMu.Lock()
							advanceNext = true
							recoveredMu.Unlock()
							return true, nil
						}
					} else {
						consecutiveFallbackErrors.Store(0)
						if fbSnap.LimitReached {
							advanceReason.set(fbSnap.LimitReason, fbSnap, false)
							recoveredMu.Lock()
							advanceNext = true
							recoveredMu.Unlock()
							return true, nil
						}
					}
				}
				if failoverByQuota && deps.now().Sub(failoverAt) < deps.quotaBackoff {
					return false, nil
				}
				fresh, err := deps.loadConfig(primaryPath)
				if err != nil || !fresh.hasFallbackConfig() {
					return false, nil
				}
				s, err := deps.checkBudget(checkCtx, fresh)
				if err != nil || s.LimitReached {
					return false, nil
				}
				recoveredMu.Lock()
				recoveredSnap = s
				advanceNext = false
				recoveredMu.Unlock()
				return true, nil
			},
		}

		runErr := deps.runSession(ctx, fallbackCfg, monitor, encodeEvent)
		if ctx.Err() != nil && (runErr == nil || isOnlyContextCanceled(runErr)) {
			encodeEvent(map[string]any{"status": "stopped", "scale_set_id": scaleSetID})
			return nil
		}
		if errors.Is(runErr, errControllerSwitch) {
			recoveredMu.Lock()
			s := recoveredSnap
			next := advanceNext
			recoveredMu.Unlock()
			if next && hasNextTier {
				r, advSnap, _ := advanceReason.get()
				nextCfg, nErr := deps.loadConfig(fallbackTiers[activeTier+1].ConfigFile)
				if nErr != nil {
					return nErr
				}
				encodeEvent(map[string]any{
					"event":    "provider_failover",
					"from":     fallbackCfg.Provider,
					"to":       nextCfg.Provider,
					"reason":   r,
					"snapshot": advSnap,
				})
				activeTier++
				continue
			}
			encodeEvent(map[string]any{
				"event":    "provider_failback",
				"from":     fallbackCfg.Provider,
				"to":       primaryCfg.Provider,
				"snapshot": s,
			})
			activeTier = -1
			continue
		}
		if hasNextTier && isFailoverTriggerError(runErr) {
			nextCfg, nErr := deps.loadConfig(fallbackTiers[activeTier+1].ConfigFile)
			if nErr != nil {
				return nErr
			}
			r := runErr.Error()
			var s labsupply.BudgetSnapshot
			if curSnap, cErr := deps.checkBudget(ctx, fallbackCfg); cErr == nil {
				s = curSnap
				if curSnap.LimitReached {
					r = curSnap.LimitReason
				}
			}
			encodeEvent(map[string]any{
				"event":    "provider_failover",
				"from":     fallbackCfg.Provider,
				"to":       nextCfg.Provider,
				"reason":   r,
				"snapshot": s,
			})
			activeTier++
			continue
		}
		return runErr
	}
}

func runMonitorLoop(
	sessionCtx context.Context,
	cancelSession context.CancelFunc,
	monitor *controllerMonitor,
	draining *atomic.Bool,
	switched *atomic.Bool,
	countActive func(context.Context) (int, error),
) {
	if monitor == nil || monitor.interval <= 0 || monitor.check == nil {
		return
	}
	ticker := time.NewTicker(monitor.interval)
	defer ticker.Stop()
	for {
		select {
		case <-sessionCtx.Done():
			return
		case <-ticker.C:
			stop, err := monitor.check(sessionCtx)
			if err != nil || !stop {
				continue
			}
			draining.Store(true)
			switched.Store(true)
			waitForProviderDrain(sessionCtx, countActive, monitor.drainPoll, monitor.drainLimit)
			cancelSession()
			return
		}
	}
}

func waitForProviderDrain(ctx context.Context, countActive func(context.Context) (int, error), pollInterval, timeout time.Duration) {
	if countActive == nil {
		return
	}
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	var deadline <-chan time.Time
	if timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		deadline = t.C
	}
	for {
		active, err := countActive(ctx)
		if err == nil && active == 0 {
			return
		}
		t := time.NewTimer(pollInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-deadline:
			t.Stop()
			return
		case <-t.C:
		}
	}
}
