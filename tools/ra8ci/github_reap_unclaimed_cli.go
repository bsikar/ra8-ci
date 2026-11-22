// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/bsikar/ra8ci/internal/github"
	"github.com/bsikar/ra8ci/internal/scaler"
	"github.com/bsikar/ra8ci/internal/store"
)

const (
	envAllowMultiRunner = "RA8CI_ALLOW_MULTI_RUNNER"
	pveSingleRunnerCap  = 1
)

type failClosedUnclaimedGuestDestroyer struct{}

func (failClosedUnclaimedGuestDestroyer) DestroyUnclaimedGuest(_ context.Context, vm store.RunnerVM) error {
	return fmt.Errorf("cannot destroy unclaimed guest VM %d (%s) without an active provisioner controller session", vm.VMID, vm.ID)
}

func validateReapSessionConfig(config github.SessionConfig, lookup func(string) string) error {
	if config.MaxRunners > pveSingleRunnerCap && environmentValue(lookup, envAllowMultiRunner) != "1" {
		return fmt.Errorf("refusing %s=%d on single-host Proxmox node; set %s=1 or set %s=1 to override",
			github.EnvMaxRunners, config.MaxRunners, github.EnvMaxRunners, envAllowMultiRunner)
	}
	return nil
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
	if err := validateReapSessionConfig(config, os.Getenv); err != nil {
		return err
	}
	dsn := os.Getenv("RA8CI_DATABASE_URL")
	if strings.TrimSpace(dsn) == "" {
		return errors.New("ra8ci github reap-unclaimed requires RA8CI_DATABASE_URL")
	}
	st, err := store.Open(ctx, dsn)
	if err != nil {
		return fmt.Errorf("open store for unclaimed reaper: %w", err)
	}
	defer st.Close()
	session, err := github.OpenSession(ctx, config)
	if err != nil {
		return err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = session.Close(closeCtx)
	}()
	revoker, err := github.NewRegistrationRevoker(session)
	if err != nil {
		return err
	}
	leaseGuard, err := scaler.NewUnclaimedLeaseGuard(st)
	if err != nil {
		return err
	}
	revocation, err := scaler.NewUnclaimedRevocation(
		"github-unclaimed-reaper", revoker, failClosedUnclaimedGuestDestroyer{}, leaseGuard, st,
	)
	if err != nil {
		return err
	}
	reaper, err := scaler.NewUnclaimedReaper(scaler.UnclaimedReaperConfig{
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
