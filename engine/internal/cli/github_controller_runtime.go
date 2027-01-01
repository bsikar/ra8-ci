// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/demand"
	"github.com/bsikar/ra8-ci/engine/internal/envnames"
	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/scaler"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func githubListenController(ctx context.Context, out io.Writer) error {
	if ctx == nil || out == nil {
		return errors.New("github listen requires a context and output writer")
	}
	sessionCfg, enabled, err := github.LoadSessionConfigFromEnv()
	if err != nil {
		return err
	}
	if !enabled {
		return errors.New("GitHub scale-set integration is not configured")
	}
	if err := validateReapSessionConfig(sessionCfg, envnames.GetVariable); err != nil {
		return err
	}
	ctrlPath := strings.TrimSpace(envnames.GetVariable(envControllerConfigFile))
	if ctrlPath == "" {
		return fmt.Errorf("ra8-ci github listen requires %s", envControllerConfigFile)
	}
	ctrlCfg, err := loadControllerConfig(ctrlPath)
	if err != nil {
		return err
	}
	maxConcurrentVMs, err := parseMaxConcurrentVMs()
	if err != nil {
		return err
	}
	reapInterval, err := parseReapInterval()
	if err != nil {
		return err
	}
	manifest, taskCatalog, err := catalog.LoadExternal()
	if err == nil && taskCatalog == nil {
		// Verify that an embedded catalog is available for this build.
		_, err = catalog.Load()
	}
	if err != nil {
		return fmt.Errorf("validate worker task catalog: %w", err)
	}
	dsn := strings.TrimSpace(envnames.Get("DATABASE_URL"))
	if dsn == "" {
		return errors.New("ra8-ci github listen requires RA8_CI_DATABASE_URL")
	}
	policy, err := ctrlCfg.Policy.newPolicy(sessionCfg.Owner)
	if err != nil {
		return err
	}
	stateKey, err := loadTerraformStateKey(envnames.GetVariable(envTerraformStateKeyFile))
	if err != nil {
		return err
	}
	metadata, err := github.NewMetadataResolver(github.MetadataConfig{
		AppClientID:    sessionCfg.AppClientID,
		InstallationID: sessionCfg.InstallationID,
		PrivateKeyFile: sessionCfg.PrivateKeyFile,
		Owner:          sessionCfg.Owner,
		Repository:     ctrlCfg.Policy.Repository,
	})
	if err != nil {
		clear(stateKey)
		return err
	}
	policy.SetPullRequestBaseResolver(metadata.ResolvePullRequestBaseBranch)
	st, err := store.OpenWithTerraformStateKey(ctx, dsn, stateKey)
	clear(stateKey)
	if err != nil {
		return fmt.Errorf("open store for GitHub controller: %w", err)
	}
	defer st.Close()
	if maxConcurrentVMs > 0 && ctrlCfg.Provider != "azure" && ctrlCfg.Provider != "gcp" {
		if err := st.SetMaxActiveRunnerVMs(maxConcurrentVMs); err != nil {
			return err
		}
	}
	repoSlug := sessionCfg.Owner + "/" + ctrlCfg.Policy.Repository
	inbox, err := github.NewStoreInboxForRepository(st, repoSlug, sessionCfg.ScaleSetID)
	if err != nil {
		return err
	}
	deps := listenRuntimeDeps{
		sessionCfg:       sessionCfg,
		st:               st,
		metadata:         metadata,
		inbox:            inbox,
		manifest:         manifest,
		taskCatalog:      taskCatalog,
		maxConcurrentVMs: maxConcurrentVMs,
		reapInterval:     reapInterval,
	}
	return runControllerWithFailover(ctx, ctrlPath, ctrlCfg, sessionCfg.ScaleSetID, out, defaultFailoverDeps(deps))
}

func nonCloudMaxConcurrentVMs(provider string, capVMs int) int {
	if capVMs <= 0 || provider == "azure" || provider == "gcp" {
		return 0
	}
	return capVMs
}

func applyControllerLimits(sessionCfg github.SessionConfig, deps listenRuntimeDeps, ctrlCfg controllerConfig, lookup func(string) string) (github.SessionConfig, listenRuntimeDeps, error) {
	if ctrlCfg.MaxRunners > 0 {
		sessionCfg.MaxRunners = ctrlCfg.MaxRunners
		if err := validateReapSessionConfig(sessionCfg, lookup); err != nil {
			return sessionCfg, deps, err
		}
	}
	if ctrlCfg.MaxConcurrentVMs > 0 {
		deps.maxConcurrentVMs = ctrlCfg.MaxConcurrentVMs
	}
	return sessionCfg, deps, nil
}

func runSingleControllerSession(
	ctx context.Context,
	deps listenRuntimeDeps,
	ctrlCfg controllerConfig,
	monitor *controllerMonitor,
	encodeEvent func(any),
) error {
	sessionCfg, deps, err := applyControllerLimits(deps.sessionCfg, deps, ctrlCfg, envnames.GetVariable)
	if err != nil {
		return err
	}
	st := deps.st
	// For Azure-primary controllers, azure.Client already enforces live regional
	// vCPU quota across all scale sets and per-scale-set MaxConcurrentVMs, while
	// Proxmox overflow slots are bounded by allowed_vmids. Applying a per-scale-set
	// max_concurrent_vms (e.g. 3 for Windows) to the global (provider, location)
	// SQL cap would starve Windows whenever Linux scale sets hold >=3 VMs.
	if ctrlCfg.Provider == "azure" || ctrlCfg.Provider == "gcp" {
		_ = st.SetMaxActiveRunnerVMs(0)
	} else if deps.maxConcurrentVMs > 0 {
		if err := st.SetMaxActiveRunnerVMs(deps.maxConcurrentVMs); err != nil {
			return err
		}
	}
	repoSlug := sessionCfg.Owner + "/" + ctrlCfg.Policy.Repository
	policy, err := ctrlCfg.Policy.newPolicy(sessionCfg.Owner)
	if err != nil {
		return err
	}
	policy.SetPullRequestBaseResolver(deps.metadata.ResolvePullRequestBaseBranch)
	primaryHILMatcher := hilJobMatcherFromCfg(ctrlCfg.Provider, ctrlCfg.HILArtifactUpload)
	hilAllowedRefs := append([]string(nil), primaryHILMatcher.allowedRefs...)
	fleetHILMatcher := primaryHILMatcher
	stack, err := openControllerStack(ctx, sessionCfg, st, ctrlCfg)
	if err != nil {
		return err
	}
	defer stack.Close()

	primaryAvailableSlots := wrapCloudAvailableSlots(ctrlCfg, func(callCtx context.Context) (store.CloudSpendSummary, error) {
		return st.CloudSpendSummary(callCtx, time.Time{})
	}, stack.availableSlots, encodeEvent)

	type loadedOverflowTier struct {
		cfg      controllerConfig
		stack    *controllerStack
		slots    int
		priority int
		handler  *scaler.Handler
	}
	var overflowTiers []*loadedOverflowTier
	fallbackSpecs := ctrlCfg.resolvedFallbackTiers()
	if len(fallbackSpecs) > 0 {
		primaryCap := len(ctrlCfg.topology.InstanceIDs)
		if ctrlCfg.MaxConcurrentVMs > 0 && ctrlCfg.MaxConcurrentVMs < primaryCap {
			primaryCap = ctrlCfg.MaxConcurrentVMs
		}
		if deps.maxConcurrentVMs > 0 && deps.maxConcurrentVMs < primaryCap {
			primaryCap = deps.maxConcurrentVMs
		}
		primaryProv := ctrlCfg.Provider
		primaryLoc := ctrlCfg.topology.Location
		if primaryAvailableSlots == nil {
			primaryAvailableSlots = func(callCtx context.Context) (int, error) {
				return countAvailableOverflowSlots(callCtx, stack, ctrlCfg, primaryCap, st, primaryProv, primaryLoc)
			}
		} else if primaryCap > 0 && st != nil {
			primaryScaleSetID := int64(sessionCfg.ScaleSetID)
			primaryAvailableSlots = boundPrimaryAvailableSlots(primaryCap, func(callCtx context.Context) (int, error) {
				return st.CountActiveRunnerVMsForRepoScaleSetProvider(callCtx, repoSlug, primaryScaleSetID, primaryProv)
			}, primaryAvailableSlots)
		}
	}
	if len(fallbackSpecs) > 0 && primaryAvailableSlots != nil {
		for idx, spec := range fallbackSpecs {
			loaded, loadErr := loadControllerConfig(spec.ConfigFile)
			if loadErr != nil {
				encodeEvent(map[string]any{
					"event":       "overflow_init_skipped",
					"config_file": spec.ConfigFile,
					"tier":        idx + 1,
					"error":       loadErr.Error(),
				})
				continue
			}
			if spec.MaxConcurrentVMs > 0 && (loaded.MaxConcurrentVMs == 0 || spec.MaxConcurrentVMs < loaded.MaxConcurrentVMs) {
				loaded.MaxConcurrentVMs = spec.MaxConcurrentVMs
			}
			if spec.MaxPerRepoVMs > 0 && (loaded.MaxPerRepoVMs == 0 || spec.MaxPerRepoVMs < loaded.MaxPerRepoVMs) {
				loaded.MaxPerRepoVMs = spec.MaxPerRepoVMs
			}
			ovStack, ovErr := openControllerStack(ctx, sessionCfg, st, loaded)
			if ovErr != nil {
				encodeEvent(map[string]any{
					"event":    "overflow_init_skipped",
					"provider": loaded.Provider,
					"tier":     idx + 1,
					"error":    ovErr.Error(),
				})
				continue
			}
			ovSlots := len(loaded.topology.InstanceIDs)
			if loaded.MaxConcurrentVMs > 0 && loaded.MaxConcurrentVMs < ovSlots {
				ovSlots = loaded.MaxConcurrentVMs
			}
			if loaded.MaxPerRepoVMs > 0 && loaded.MaxPerRepoVMs < ovSlots {
				ovSlots = loaded.MaxPerRepoVMs
			}
			prio := spec.Priority
			if prio <= 0 {
				prio = idx + 1
			}
			ovStackToClose := ovStack
			defer ovStackToClose.Close()
			sessionCfg.MaxRunners += ovSlots
			overflowTiers = append(overflowTiers, &loadedOverflowTier{
				cfg:      loaded,
				stack:    ovStack,
				slots:    ovSlots,
				priority: prio,
			})
		}
	}
	{
		matchers := make([]hilJobMatcher, 0, 1+len(overflowTiers))
		matchers = append(matchers, primaryHILMatcher)
		for _, tier := range overflowTiers {
			if tier != nil {
				matchers = append(matchers, hilJobMatcherFromCfg(tier.cfg.Provider, tier.cfg.HILArtifactUpload))
			}
		}
		hilAllowedRefs, fleetHILMatcher = mergeHILJobMatchers(matchers...)
	}

	var (
		lifecycleMu   sync.RWMutex
		activeSession *github.Session
		activeHandler *scaler.Handler
		activeHybrid  *hybridControllerHandler
		reapWake      = make(chan struct{}, 1)
	)
	wakeReaper := func() {
		select {
		case reapWake <- struct{}{}:
		default:
		}
	}
	var demandRegistry *demand.Registry
	if st != nil {
		demandRegistry, err = buildDemandRegistry(st.DemandSource(), ctrlCfg.DemandAdapters)
		if err != nil {
			return err
		}
	} else if slices.Contains(ctrlCfg.DemandAdapters, demand.ScaleSetAdapter) {
		return fmt.Errorf("demand adapter %q requires a database store", demand.ScaleSetAdapter)
	}
	controllerSession, err := github.OpenControllerWithHandlerFactory(ctx, sessionCfg, deps.inbox, policy,
		20*time.Minute, func(session *github.Session) (github.Handler, error) {
			runnerObserver, err := scaler.NewGitHubRunnerObserver(int64(sessionCfg.ScaleSetID), ctrlCfg.instanceNames, ctrlCfg.runnerNames, session)
			if err != nil {
				return nil, err
			}
			bootstrapper := &sshGuestBootstrapper{
				cfg:             ctrlCfg,
				keys:            stack.sshKeys,
				store:           st,
				session:         session,
				prepareGuestSSH: stack.prepareGuestSSH,
				catalogManifest: deps.manifest,
				catalogDigest:   deps.taskCatalog.Digest(),
			}
			handler, err := scaler.NewHandler(scaler.Options{
				Actor:                         ctrlCfg.Actor,
				ScaleSetID:                    int64(sessionCfg.ScaleSetID),
				Repository:                    repoSlug,
				Provider:                      ctrlCfg.Provider,
				InstanceIDs:                   ctrlCfg.topology.InstanceIDs,
				InstanceNames:                 ctrlCfg.instanceNames,
				RunnerNames:                   ctrlCfg.runnerNames,
				Location:                      ctrlCfg.topology.Location,
				Scope:                         ctrlCfg.topology.Scope,
				Storage:                       ctrlCfg.topology.Storage,
				TemplateID:                    ctrlCfg.topology.TemplateID,
				TemplateName:                  ctrlCfg.topology.TemplateName,
				TemplateDigest:                stack.templateDigest,
				CleanupApprovalID:             ctrlCfg.CleanupApprovalID,
				UnclaimedLease:                time.Duration(ctrlCfg.UnclaimedLeaseSeconds) * time.Second,
				PostBootIdleTimeout:           time.Duration(ctrlCfg.PostBootIdleTimeoutSeconds) * time.Second,
				HILAllowedWorkflowRefs:        hilAllowedRefs,
				OnUnclaimedExpired:            wakeReaper,
				MaxCloudVMs:                   ctrlCfg.MaxCloudVMs,
				MaxConcurrentVMs:              nonCloudMaxConcurrentVMs(ctrlCfg.Provider, deps.maxConcurrentVMs),
				MaxRepoConcurrentVMs:          ctrlCfg.MaxPerRepoVMs,
				HourlyCostUSD:                 ctrlCfg.HourlyCostUSD,
				DailySpendCapUSD:              ctrlCfg.DailySpendCapUSD,
				MonthlySpendCapUSD:            ctrlCfg.MonthlySpendCapUSD,
				OnCloudGuardrailBlocked:       func(ev map[string]any) { encodeEvent(ev) },
				OnConcurrencyGuardrailBlocked: func(ev map[string]any) { encodeEvent(ev) },
				OnBranchIsolationEvent:        func(ev map[string]any) { encodeEvent(ev) },
				OnTerraformQuarantined:        func(ev map[string]any) { encodeEvent(ev) },
			}, st, stack.provisioner, deps.metadata, bootstrapper, runnerObserver, policy)
			if err != nil {
				return nil, err
			}
			activeSession = session
			activeHandler = handler
			if len(overflowTiers) > 0 {
				scaleSetID := int64(sessionCfg.ScaleSetID)
				hybridTiers := make([]*overflowTier, 0, len(overflowTiers))
				for _, tier := range overflowTiers {
					ovCfg := tier.cfg
					ovStack := tier.stack
					ovObserver, err := scaler.NewGitHubRunnerObserver(scaleSetID, ovCfg.instanceNames, ovCfg.runnerNames, session)
					if err != nil {
						return nil, err
					}
					ovBootstrapper := &sshGuestBootstrapper{
						cfg:             ovCfg,
						keys:            ovStack.sshKeys,
						store:           st,
						session:         session,
						prepareGuestSSH: ovStack.prepareGuestSSH,
						catalogManifest: deps.manifest,
						catalogDigest:   deps.taskCatalog.Digest(),
					}
					ovHILMatcher := hilJobMatcherFromCfg(ovCfg.Provider, ovCfg.HILArtifactUpload)
					ovHILRefs := append([]string(nil), ovHILMatcher.allowedRefs...)
					ovPolicy, err := ovCfg.Policy.newPolicy(sessionCfg.Owner)
					if err != nil {
						return nil, err
					}
					ovPolicy.SetPullRequestBaseResolver(deps.metadata.ResolvePullRequestBaseBranch)
					ovMaxCloudVMs := ovCfg.MaxCloudVMs
					ovDailySpendCap := ovCfg.DailySpendCapUSD
					ovMonthlySpendCap := ovCfg.MonthlySpendCapUSD
					if store.IsCloudProvider(strings.ToLower(strings.TrimSpace(ovCfg.Provider))) {
						if ovMaxCloudVMs == 0 {
							ovMaxCloudVMs = ctrlCfg.MaxCloudVMs
						}
						if ovDailySpendCap == 0 {
							ovDailySpendCap = ctrlCfg.DailySpendCapUSD
						}
						if ovMonthlySpendCap == 0 {
							ovMonthlySpendCap = ctrlCfg.MonthlySpendCapUSD
						}
					}
					ovHandler, err := scaler.NewHandler(scaler.Options{
						Actor:                         ovCfg.Actor,
						ScaleSetID:                    scaleSetID,
						Repository:                    repoSlug,
						Provider:                      ovCfg.Provider,
						InstanceIDs:                   ovCfg.topology.InstanceIDs,
						InstanceNames:                 ovCfg.instanceNames,
						RunnerNames:                   ovCfg.runnerNames,
						Location:                      ovCfg.topology.Location,
						Scope:                         ovCfg.topology.Scope,
						Storage:                       ovCfg.topology.Storage,
						TemplateID:                    ovCfg.topology.TemplateID,
						TemplateName:                  ovCfg.topology.TemplateName,
						TemplateDigest:                ovStack.templateDigest,
						CleanupApprovalID:             ovCfg.CleanupApprovalID,
						UnclaimedLease:                time.Duration(ovCfg.UnclaimedLeaseSeconds) * time.Second,
						PostBootIdleTimeout:           time.Duration(ovCfg.PostBootIdleTimeoutSeconds) * time.Second,
						MaxCloudVMs:                   ovMaxCloudVMs,
						MaxConcurrentVMs:              nonCloudMaxConcurrentVMs(ovCfg.Provider, ovCfg.MaxConcurrentVMs),
						MaxRepoConcurrentVMs:          ovCfg.MaxPerRepoVMs,
						HourlyCostUSD:                 ovCfg.HourlyCostUSD,
						DailySpendCapUSD:              ovDailySpendCap,
						MonthlySpendCapUSD:            ovMonthlySpendCap,
						HILAllowedWorkflowRefs:        ovHILRefs,
						OnUnclaimedExpired:            wakeReaper,
						OnCloudGuardrailBlocked:       func(ev map[string]any) { encodeEvent(ev) },
						OnConcurrencyGuardrailBlocked: func(ev map[string]any) { encodeEvent(ev) },
						OnBranchIsolationEvent:        func(ev map[string]any) { encodeEvent(ev) },
						OnTerraformQuarantined:        func(ev map[string]any) { encodeEvent(ev) },
					}, st, ovStack.provisioner, deps.metadata, ovBootstrapper, ovObserver, ovPolicy)
					if err != nil {
						return nil, err
					}
					tier.handler = ovHandler
					ovProv := ovCfg.Provider
					ovLoc := ovCfg.topology.Location
					ovCap := tier.slots
					ovStackRef := ovStack
					ovCfgRef := ovCfg
					restrictDispatch := store.IsCloudProvider(strings.ToLower(strings.TrimSpace(ctrlCfg.Provider))) && !ctrlCfg.AllowNonCloudDispatchOverflow
					eligibleFn := buildOverflowJobEligibilityWithHIL(ovProv, fleetHILMatcher, ovHILMatcher, restrictDispatch)
					hybridTiers = append(hybridTiers, &overflowTier{
						provider: ovProv,
						priority: tier.priority,
						slots:    ovCap,
						handler:  ovHandler,
						parallel: providerSupportsParallel(ovProv),
						eligible: eligibleFn,
						availableSlots: func(callCtx context.Context) (int, error) {
							return countAvailableOverflowSlotsForRepo(callCtx, ovStackRef, ovCfgRef, ovCap, st, ovProv, ovLoc, repoSlug, scaleSetID, ovCfgRef.MaxPerRepoVMs)
						},
					})
				}
				leaseSeconds := make([]int, 0, 1+len(overflowTiers))
				leaseSeconds = append(leaseSeconds, ctrlCfg.UnclaimedLeaseSeconds)
				for _, tier := range overflowTiers {
					if tier != nil {
						leaseSeconds = append(leaseSeconds, tier.cfg.UnclaimedLeaseSeconds)
					}
				}
				var checkBranchConflict func(context.Context, github.Job) error
				if st != nil {
					checkBranchConflict = newHybridBranchConflictChecker(
						st,
						hilAllowedRefs,
						repoSlug,
						scaleSetID,
						maxBranchIsolationAge(leaseSeconds...),
						nil,
						encodeEvent,
						wakeReaper,
					)
				}
				hybrid := &hybridControllerHandler{
					mu:              &lifecycleMu,
					primaryProvider: ctrlCfg.Provider,
					primary:         handler,
					overflowTiers:   hybridTiers,
					lookupExistingProvider: func(callCtx context.Context, job github.Job) (string, bool, error) {
						for _, candidateID := range resolveHybridLookupJobIDs(callCtx, deps.metadata, job) {
							vm, lookupErr := st.GetRunnerVMByRepoJob(callCtx, repoSlug, scaleSetID, candidateID)
							if errors.Is(lookupErr, store.ErrNotFound) {
								continue
							}
							if lookupErr != nil {
								return "", false, lookupErr
							}
							if vm.State == "released" && vm.ClaimedAt == nil {
								continue
							}
							return vm.Provider, true, nil
						}
						return "", false, nil
					},
					reapFailedReservation: func(callCtx context.Context, prov string, job github.Job) error {
						var (
							vm    store.RunnerVM
							found bool
						)
						for _, candidateID := range resolveHybridLookupJobIDs(callCtx, deps.metadata, job) {
							row, lookupErr := st.GetActiveRunnerVMByRepoJob(callCtx, repoSlug, scaleSetID, candidateID)
							if errors.Is(lookupErr, store.ErrNotFound) {
								continue
							}
							if lookupErr != nil {
								return lookupErr
							}
							vm = row
							found = true
							break
						}
						if !found || vm.Provider != prov {
							return nil
						}
						if store.UnclaimedReservation(vm) && !vm.UnknownOutcome {
							if !store.UnclaimedGuestExists(vm) && vm.ExternalRunnerID <= 0 {
								releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(callCtx), 10*time.Second)
								_, relErr := st.ReleaseUnclaimedRunnerVM(releaseCtx, ctrlCfg.Actor, vm.ID)
								cancel()
								if relErr != nil && !errors.Is(relErr, store.ErrConflict) && !errors.Is(relErr, store.ErrNotFound) {
									return relErr
								}
								return nil
							}
							expireCtx, cancel := context.WithTimeout(context.WithoutCancel(callCtx), 10*time.Second)
							_, expired, expireErr := st.ExpireUnclaimedRunnerVM(expireCtx, ctrlCfg.Actor, vm.ID)
							cancel()
							if expireErr != nil {
								return expireErr
							}
							if expired {
								wakeReaper()
							}
						}
						return nil
					},
					hilAllowedRefs:        hilAllowedRefs,
					checkBranchConflict:   checkBranchConflict,
					primaryAvailableSlots: primaryAvailableSlots,
					primaryEligibleForJob: combinePrimaryEligibilityProbes(
						hilPrimaryEligibilityProbe(ctrlCfg.Provider, primaryHILMatcher, fleetHILMatcher),
						nightlyPrimaryEligibilityProbe(ctrlCfg, ctrlCfg.NightlyBudgetThresholdPercent, func(callCtx context.Context) (store.CloudSpendSummary, error) {
							return st.CloudSpendSummary(callCtx, time.Time{})
						}, stack.checkBudget, encodeEvent),
					),
					encodeEvent: encodeEvent,
				}
				activeHybrid = hybrid
				return hybrid, nil
			}
			return &serializedControllerHandler{mu: &lifecycleMu, parallelProcess: providerSupportsParallel(ctrlCfg.Provider), inner: handler}, nil
		})
	if err != nil {
		return err
	}
	if len(hilAllowedRefs) > 0 {
		leaseSeconds := make([]int, 0, 1+len(overflowTiers))
		leaseSeconds = append(leaseSeconds, ctrlCfg.UnclaimedLeaseSeconds)
		for _, tier := range overflowTiers {
			if tier != nil {
				leaseSeconds = append(leaseSeconds, tier.cfg.UnclaimedLeaseSeconds)
			}
		}
		var pendingCheck func(github.Job) error
		if activeHybrid != nil {
			pendingCheck = activeHybrid.CheckPendingBranchConflict
		}
		controllerSession.SetAcquireGate(newControllerAcquireGate(
			st,
			hilAllowedRefs,
			repoSlug,
			int64(sessionCfg.ScaleSetID),
			maxBranchIsolationAge(leaseSeconds...),
			nil,
			pendingCheck,
			encodeEvent,
			wakeReaper,
		))
	}
	if err := wireControllerDemand(controllerSession, demandRegistry, deps.metadata, encodeEvent); err != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = activeSession.Close(closeCtx)
		cancel()
		return err
	}
	var reapFn func(context.Context) (scaler.UnclaimedReport, error)
	if deps.reapInterval > 0 || monitor != nil {
		tierCfgs := make([]*controllerConfig, 0, 1+len(overflowTiers))
		tierCfgs = append(tierCfgs, &ctrlCfg)
		for _, tier := range overflowTiers {
			if tier != nil {
				tierCfgs = append(tierCfgs, &tier.cfg)
			}
		}
		ownedRunnerNames := collectConfiguredRunnerNames(tierCfgs...)
		reaper, err := newControllerUnclaimedReaper(ctrlCfg.Actor, activeSession, activeHandler, st, ownedRunnerNames...)
		if err != nil {
			closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = activeSession.Close(closeCtx)
			cancel()
			return err
		}
		var ovReapers []*scaler.UnclaimedReaper
		for _, tier := range overflowTiers {
			if tier.handler == nil {
				continue
			}
			ovReaper, rErr := newControllerUnclaimedReaper(tier.cfg.Actor, activeSession, tier.handler, st, ownedRunnerNames...)
			if rErr != nil {
				closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = activeSession.Close(closeCtx)
				cancel()
				return rErr
			}
			ovReapers = append(ovReapers, ovReaper)
		}
		reapFn = func(callCtx context.Context) (scaler.UnclaimedReport, error) {
			rep, rErr := reaper.Reap(callCtx)
			for _, ovReaper := range ovReapers {
				ovRep, ovErr := ovReaper.Reap(callCtx)
				rep = mergeUnclaimedReports(rep, ovRep)
				rErr = errors.Join(rErr, ovErr)
			}
			return rep, rErr
		}
	}
	var draining, switched atomic.Bool
	provider := ctrlCfg.Provider
	location := ctrlCfg.topology.Location
	if deps.maxConcurrentVMs > 0 || monitor != nil || hasCloudGuardrailCaps(ctrlCfg) || len(overflowTiers) > 0 {
		globalCap := deps.maxConcurrentVMs
		scaleSetID := int64(sessionCfg.ScaleSetID)
		maxRunners := sessionCfg.MaxRunners
		controllerSession.SetCapacityFunc(func(callCtx context.Context) (int, error) {
			if draining.Load() {
				return 0, nil
			}
			myActive, err := st.CountActiveRunnerVMsForRepoScaleSet(callCtx, repoSlug, scaleSetID)
			if err != nil {
				return 0, err
			}
			var capNow int
			if primaryAvailableSlots != nil {
				avail, availErr := primaryAvailableSlots(callCtx)
				if availErr != nil {
					return 0, availErr
				}
				capNow = min(maxRunners, myActive+max(0, avail))
			} else if globalCap <= 0 {
				capNow = maxRunners
			} else {
				totalActive, err := st.CountActiveRunnerVMs(callCtx, provider, location)
				if err != nil {
					return 0, err
				}
				capNow = effectiveScaleSetCapacity(maxRunners, globalCap, totalActive, myActive)
			}
			for _, tier := range overflowTiers {
				if tier.slots <= 0 {
					continue
				}
				ovFree, ovErr := countAvailableOverflowSlotsForRepo(callCtx, tier.stack, tier.cfg, tier.slots, st, tier.cfg.Provider, tier.cfg.topology.Location, repoSlug, scaleSetID, tier.cfg.MaxPerRepoVMs)
				if ovErr == nil && ovFree > 0 {
					capNow = min(maxRunners, capNow+ovFree)
				}
			}
			return capNow, nil
		})
	}
	demandAdapters := demand.DefaultAdapters()
	if demandRegistry != nil {
		demandAdapters = demandRegistry.Adapters()
	}
	listening := map[string]any{
		"status":          "listening",
		"provider":        ctrlCfg.Provider,
		"owner":           sessionCfg.Owner,
		"repository":      ctrlCfg.Policy.Repository,
		"scale_set_id":    sessionCfg.ScaleSetID,
		"max_runners":     sessionCfg.MaxRunners,
		"demand_adapters": demandAdapters,
	}
	if len(overflowTiers) > 0 {
		listening["overflow_provider"] = overflowTiers[0].cfg.Provider
		listening["overflow_slots"] = overflowTiers[0].slots
		tierSummaries := make([]map[string]any, 0, len(overflowTiers))
		for _, tier := range overflowTiers {
			tierSummaries = append(tierSummaries, map[string]any{
				"provider": tier.cfg.Provider,
				"priority": tier.priority,
				"slots":    tier.slots,
			})
		}
		listening["overflow_tiers"] = tierSummaries
	}
	if deps.maxConcurrentVMs > 0 {
		listening["max_concurrent_vms"] = deps.maxConcurrentVMs
	}
	if ctrlCfg.MaxCloudVMs > 0 {
		listening["max_cloud_vms"] = ctrlCfg.MaxCloudVMs
	}
	if ctrlCfg.HourlyCostUSD > 0 {
		listening["hourly_cost_usd"] = ctrlCfg.HourlyCostUSD
	}
	if ctrlCfg.DailySpendCapUSD > 0 {
		listening["daily_spend_cap_usd"] = ctrlCfg.DailySpendCapUSD
	}
	if ctrlCfg.MonthlySpendCapUSD > 0 {
		listening["monthly_spend_cap_usd"] = ctrlCfg.MonthlySpendCapUSD
	}
	if deps.reapInterval > 0 {
		listening["reap_interval"] = deps.reapInterval.String()
	}
	encodeEvent(listening)

	sessionCtx, cancelSession := context.WithCancel(ctx)
	defer cancelSession()
	var monitorWG sync.WaitGroup
	if monitor != nil && monitor.interval > 0 && monitor.check != nil {
		monitorWG.Add(1)
		go func() {
			defer monitorWG.Done()
			runMonitorLoop(sessionCtx, cancelSession, monitor, &draining, &switched, func(c context.Context) (int, error) {
				return st.CountActiveRunnerVMs(c, provider, location)
			})
		}()
	}
	var overflowBudgetChecks []overflowBudgetCheck
	for _, tier := range overflowTiers {
		if tier != nil && tier.stack != nil && tier.stack.checkBudget != nil {
			overflowBudgetChecks = append(overflowBudgetChecks, overflowBudgetCheck{
				provider: tier.cfg.Provider,
				check:    tier.stack.checkBudget,
			})
		}
	}
	overflowRefreshInterval := defaultBudgetCheckInterval
	if monitor != nil && monitor.interval > 0 {
		overflowRefreshInterval = monitor.interval
	}
	startOverflowBudgetRefresher(sessionCtx, &monitorWG, overflowRefreshInterval, overflowBudgetChecks, encodeEvent)

	var orphanReapers []providerOrphanReaper
	if stack != nil && stack.reapOrphans != nil {
		orphanReapers = append(orphanReapers, providerOrphanReaper{
			provider: ctrlCfg.Provider,
			reap:     stack.reapOrphans,
		})
	}
	for _, tier := range overflowTiers {
		if tier != nil && tier.stack != nil && tier.stack.reapOrphans != nil {
			orphanReapers = append(orphanReapers, providerOrphanReaper{
				provider: tier.cfg.Provider,
				reap:     tier.stack.reapOrphans,
			})
		}
	}
	orphanReapInterval := defaultPeriodicOrphanReapInterval
	if deps.reapInterval > orphanReapInterval {
		orphanReapInterval = deps.reapInterval
	}
	startPeriodicOrphanReaper(sessionCtx, &monitorWG, orphanReapInterval, defaultOrphanReapMaxAge, orphanReapers, encodeEvent)

	reapReporter := func(report scaler.UnclaimedReport, reapErr error) {
		if reapErr != nil && ctx.Err() != nil && isOnlyContextCanceled(reapErr) {
			return
		}
		if payload, ok := formatReapUnclaimedEvent(sessionCfg.ScaleSetID, report, reapErr); ok {
			encodeEvent(payload)
		}
	}
	runErr := runControllerWithReap(sessionCtx, controllerSession, &lifecycleMu, deps.reapInterval, defaultReapPassTimeout, reapWake, reapFn, reapReporter)
	cancelSession()
	monitorWG.Wait()

	if (switched.Load() || isFailoverTriggerError(runErr)) && ctx.Err() == nil {
		if reapFn != nil {
			drainCtx, drainCancel := context.WithTimeout(context.Background(), 30*time.Second)
			runOneUnclaimedReapPass(drainCtx, &lifecycleMu, 30*time.Second, reapFn, reapReporter)
			drainCancel()
		}
		if switched.Load() {
			return errControllerSwitch
		}
	}
	return runErr
}

const (
	defaultPeriodicOrphanReapInterval = 15 * time.Minute
	defaultOrphanReapPassTimeout      = 2 * time.Minute
)

type providerOrphanReaper struct {
	provider string
	reap     func(context.Context, time.Duration) (any, error)
}

func startPeriodicOrphanReaper(
	ctx context.Context,
	wg *sync.WaitGroup,
	interval time.Duration,
	maxAge time.Duration,
	reapers []providerOrphanReaper,
	encodeEvent func(any),
) {
	if ctx == nil || wg == nil || interval <= 0 || maxAge <= 0 || len(reapers) == 0 {
		return
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, r := range reapers {
					if r.reap == nil || ctx.Err() != nil {
						continue
					}
					callCtx, cancel := context.WithTimeout(ctx, defaultOrphanReapPassTimeout)
					report, err := r.reap(callCtx, maxAge)
					cancel()
					if ctx.Err() != nil && isOnlyContextCanceled(err) {
						continue
					}
					if encodeEvent != nil && (err != nil || report != nil) {
						payload := map[string]any{
							"status":   "reap_orphans",
							"provider": r.provider,
							"max_age":  maxAge.String(),
						}
						if report != nil {
							payload["report"] = report
						}
						if err != nil {
							payload["error"] = err.Error()
						}
						encodeEvent(payload)
					}
				}
			}
		}
	}()
}

// resolveHybridLookupJobIDs returns the candidate job IDs under which a
// reservation for job may be stored in runner_vms. For direct assignments
// (RunnerRequestID == 0), scaler.Handler.canonicalDirectJob rewrites job.JobID
// to "actions:<ActionsJobID>" before persisting, so hybrid lookup and stale
// reservation reaping must probe both the raw opaque ID and the canonical ID.
func resolveHybridLookupJobIDs(ctx context.Context, metadata scaler.MetadataResolver, job github.Job) []string {
	ids := make([]string, 0, 2)
	if job.JobID != "" {
		ids = append(ids, job.JobID)
	}
	if job.RunnerRequestID == 0 && metadata != nil {
		md, err := metadata.Resolve(ctx, job)
		if err == nil && md.ActionsJobID > 0 {
			actionsID := "actions:" + strconv.FormatInt(md.ActionsJobID, 10)
			if actionsID != job.JobID {
				ids = append(ids, actionsID)
			}
		}
	}
	return ids
}
