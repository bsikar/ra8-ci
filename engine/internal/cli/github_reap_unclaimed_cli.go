// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/envnames"
	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/scaler"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

const (
	envAllowMultiRunner    = "RA8_CI_ALLOW_MULTI_RUNNER"
	defaultSingleRunnerCap = 1
)

type failClosedUnclaimedGuestDestroyer struct{}

func (failClosedUnclaimedGuestDestroyer) DestroyUnclaimedGuest(_ context.Context, vm store.RunnerVM) error {
	return fmt.Errorf("cannot destroy unclaimed guest instance %s (%s) without an active provisioner controller session", vm.InstanceID, vm.ID)
}

type refusingUnclaimedBootstrapper struct{}

func (refusingUnclaimedBootstrapper) Prepare(context.Context, store.RunnerVM) (scaler.BootstrapReceipt, error) {
	return scaler.BootstrapReceipt{}, errors.New("unclaimed reaper never bootstraps guests")
}

func validateReapSessionConfig(config github.SessionConfig, lookup func(string) string) error {
	if config.MaxRunners > defaultSingleRunnerCap && environmentValue(lookup, envAllowMultiRunner) != "1" {
		return fmt.Errorf("refusing %s=%d on single-host provider node; set %s=1 or set %s=1 to override",
			github.EnvMaxRunners, config.MaxRunners, github.EnvMaxRunners, envAllowMultiRunner)
	}
	return nil
}

func openReapStore(ctx context.Context, dsn, controllerCfgPath string) (*store.Store, *controllerConfig, error) {
	if controllerCfgPath == "" {
		st, err := store.Open(ctx, dsn)
		if err != nil {
			return nil, nil, fmt.Errorf("open store for unclaimed reaper: %w", err)
		}
		return st, nil, nil
	}
	ctrlCfg, err := loadControllerConfig(controllerCfgPath)
	if err != nil {
		return nil, nil, err
	}
	stateKey, err := loadTerraformStateKey(envnames.GetVariable(envTerraformStateKeyFile))
	if err != nil {
		return nil, nil, err
	}
	st, err := store.OpenWithTerraformStateKey(ctx, dsn, stateKey)
	clear(stateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("open store for unclaimed reaper: %w", err)
	}
	return st, &ctrlCfg, nil
}

func buildReapGuestDestroyer(ctx context.Context, config github.SessionConfig, st *store.Store,
	session *github.Session, revoker *github.RegistrationRevoker, ctrlCfg *controllerConfig, policy *github.Policy) (scaler.GuestDestroyer, func(), error) {
	if ctrlCfg == nil {
		return failClosedUnclaimedGuestDestroyer{}, func() {}, nil
	}
	metadata, err := github.NewMetadataResolver(github.MetadataConfig{
		AppClientID:    config.AppClientID,
		InstallationID: config.InstallationID,
		PrivateKeyFile: config.PrivateKeyFile,
		Owner:          config.Owner,
		Repository:     ctrlCfg.Policy.Repository,
	})
	if err != nil {
		return nil, nil, err
	}
	runnerObserver, err := scaler.NewGitHubRunnerObserver(int64(config.ScaleSetID), ctrlCfg.instanceNames, ctrlCfg.runnerNames, session)
	if err != nil {
		return nil, nil, err
	}
	stack, err := openControllerStack(ctx, config, st, *ctrlCfg)
	if err != nil {
		return nil, nil, err
	}
	var hilAllowedRefs []string
	if ctrlCfg.HILArtifactUpload != nil {
		hilAllowedRefs = ctrlCfg.HILArtifactUpload.AllowedWorkflowRefs
	}
	handler, err := scaler.NewHandler(scaler.Options{
		Actor:                  ctrlCfg.Actor,
		Repository:             config.Owner + "/" + ctrlCfg.Policy.Repository,
		ScaleSetID:             int64(config.ScaleSetID),
		Provider:               ctrlCfg.Provider,
		InstanceIDs:            ctrlCfg.topology.InstanceIDs,
		InstanceNames:          ctrlCfg.instanceNames,
		RunnerNames:            ctrlCfg.runnerNames,
		Location:               ctrlCfg.topology.Location,
		Scope:                  ctrlCfg.topology.Scope,
		Storage:                ctrlCfg.topology.Storage,
		TemplateID:             ctrlCfg.topology.TemplateID,
		TemplateName:           ctrlCfg.topology.TemplateName,
		TemplateDigest:         stack.templateDigest,
		CleanupApprovalID:      ctrlCfg.CleanupApprovalID,
		UnclaimedLease:         time.Duration(ctrlCfg.UnclaimedLeaseSeconds) * time.Second,
		PostBootIdleTimeout:    time.Duration(ctrlCfg.PostBootIdleTimeoutSeconds) * time.Second,
		HILAllowedWorkflowRefs: hilAllowedRefs,
	}, st, stack.provisioner, metadata, refusingUnclaimedBootstrapper{}, runnerObserver, policy)
	if err != nil {
		stack.Close()
		return nil, nil, err
	}
	destroyer, err := scaler.NewUnclaimedDestroyer(handler, revoker)
	if err != nil {
		stack.Close()
		return nil, nil, err
	}
	return destroyer, stack.Close, nil
}

func githubReapUnclaimed(ctx context.Context, out io.Writer) error {
	if ctx == nil || out == nil {
		return errors.New("github reap-unclaimed requires a context and output writer")
	}
	config, enabled, err := github.LoadSessionConfigFromEnv()
	if err != nil {
		return err
	}
	if !enabled {
		return errors.New("GitHub scale-set integration is not configured")
	}
	if err := validateReapSessionConfig(config, envnames.GetVariable); err != nil {
		return err
	}
	dsn := envnames.Get("DATABASE_URL")
	if strings.TrimSpace(dsn) == "" {
		return errors.New("ra8-ci github reap-unclaimed requires RA8_CI_DATABASE_URL")
	}
	ctrlCfgPath := strings.TrimSpace(envnames.GetVariable(envControllerConfigFile))
	st, ctrlCfg, err := openReapStore(ctx, dsn, ctrlCfgPath)
	if err != nil {
		return err
	}
	defer st.Close()
	var policy *github.Policy
	if ctrlCfg != nil {
		policy, err = ctrlCfg.Policy.newPolicy(config.Owner)
		if err != nil {
			return err
		}
	}
	session, err := github.OpenSession(ctx, config)
	if err != nil {
		return err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = session.Close(closeCtx)
	}()
	revoker, err := github.NewRegistrationRevoker(session, github.WithOwnedRunnerNames(collectConfiguredRunnerNames(ctrlCfg)...))
	if err != nil {
		return err
	}
	destroyer, closeStack, err := buildReapGuestDestroyer(ctx, config, st, session, revoker, ctrlCfg, policy)
	if err != nil {
		return err
	}
	defer closeStack()
	leaseGuard, err := scaler.NewUnclaimedLeaseGuard(st)
	if err != nil {
		return err
	}
	revocation, err := scaler.NewUnclaimedRevocation(
		"github-unclaimed-reaper", revoker, destroyer, leaseGuard, st,
	)
	if err != nil {
		return err
	}
	reapRepo := ""
	if ctrlCfg != nil {
		reapRepo = config.Owner + "/" + ctrlCfg.Policy.Repository
	}
	reaper, err := scaler.NewUnclaimedReaper(scaler.UnclaimedReaperConfig{
		Repository: reapRepo,
		ScaleSetID: int64(config.ScaleSetID),
		BatchSize:  50,
	}, st, revocation)
	if err != nil {
		return err
	}
	report, reapErr := reaper.Reap(ctx)
	encodeErr := json.NewEncoder(out).Encode(map[string]any{
		"scale_set_id": config.ScaleSetID,
		"scanned":      report.Scanned,
		"reaped":       report.Reaped,
		"claimed":      report.Claimed,
		"partial":      report.Partial,
		"steps":        report.Steps,
	})
	if encodeErr != nil && reapErr == nil {
		return encodeErr
	}
	return reapErr
}

func collectConfiguredRunnerNames(cfgs ...*controllerConfig) []string {
	seen := make(map[string]struct{})
	var names []string
	for _, cfg := range cfgs {
		if cfg == nil {
			continue
		}
		for _, name := range cfg.runnerNames {
			if name == "" {
				continue
			}
			if _, ok := seen[name]; ok {
				continue
			}
			seen[name] = struct{}{}
			names = append(names, name)
		}
	}
	return names
}
