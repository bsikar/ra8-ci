// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/github"
	"github.com/bsikar/ra8ci/internal/store"
)

func TestValidateReapSessionConfigEnforcesSingleRunnerCap(t *testing.T) {
	cfg := github.SessionConfig{MaxRunners: 1}
	if err := validateReapSessionConfig(cfg, func(string) string { return "" }); err != nil {
		t.Fatalf("single runner rejected: %v", err)
	}
	cfg.MaxRunners = 2
	err := validateReapSessionConfig(cfg, func(string) string { return "" })
	if err == nil || !strings.Contains(err.Error(), github.EnvMaxRunners) {
		t.Fatalf("multi runner without override = %v, want cap refusal", err)
	}
	if err := validateReapSessionConfig(cfg, func(k string) string {
		if k == envAllowMultiRunner {
			return "1"
		}
		return ""
	}); err != nil {
		t.Fatalf("explicit multi runner override rejected: %v", err)
	}
}

func TestGithubReapUnclaimedRefusesUnconfiguredSession(t *testing.T) {
	withoutTheGitHubEnvironment(t)
	var out bytes.Buffer
	err := githubReapUnclaimed(context.Background(), &out)
	if err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("githubReapUnclaimed unconfigured = %v", err)
	}
}

func TestGithubReapUnclaimedRefusesMissingDatabaseURL(t *testing.T) {
	withoutTheGitHubEnvironment(t)
	t.Setenv(github.EnvConfigURL, "https://github.com/fixture-owner/ra8ci")
	t.Setenv(github.EnvAppClientID, "Iv1.0000000000000000")
	t.Setenv(github.EnvInstallationID, "1")
	t.Setenv(github.EnvPrivateKeyFile, "/nonexistent/key.pem")
	t.Setenv(github.EnvOwner, "fixture-owner")
	t.Setenv(github.EnvScaleSetID, "1")
	t.Setenv(github.EnvMaxRunners, "1")
	t.Setenv("RA8CI_DATABASE_URL", "")
	var out bytes.Buffer
	err := githubReapUnclaimed(context.Background(), &out)
	if err == nil || !strings.Contains(err.Error(), "RA8CI_DATABASE_URL") {
		t.Fatalf("githubReapUnclaimed missing dsn = %v", err)
	}
}

func TestFailClosedUnclaimedGuestDestroyerRefusesClonedGuest(t *testing.T) {
	d := failClosedUnclaimedGuestDestroyer{}
	err := d.DestroyUnclaimedGuest(context.Background(), store.RunnerVM{
		ID:            "019a0000-0000-7000-8000-000000000001",
		RunnerVMInput: store.RunnerVMInput{VMID: 9020},
		UpdatedAt:     time.Now(),
	})
	if err == nil || errors.Is(err, store.ErrNotFound) || !strings.Contains(err.Error(), "9020") {
		t.Fatalf("failClosedUnclaimedGuestDestroyer = %v", err)
	}
}
