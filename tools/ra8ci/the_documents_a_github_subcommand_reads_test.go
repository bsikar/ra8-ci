// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/github"
)

// githubCommand reads os.Stdin directly, so the only way to drive a
// subcommand the way an operator types it is to hand the process a different
// stdin. Everything below goes through githubCommand rather than calling the
// inner function, because the seam under test is the dispatch table: a
// subcommand wired to the wrong function, or to a nil one, is invisible to a
// test that calls the function itself.

// withoutTheGitHubEnvironment leaves every GitHub variable genuinely unset
// rather than set to an empty string. The difference decides which refusal is
// reached: unset is "not configured", while set-but-empty is a configuration
// the loader refuses as incomplete.
func withoutTheGitHubEnvironment(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		github.EnvShadowCorrespondenceFile, github.EnvCheckRunMode,
		github.EnvCheckRunRepository, github.EnvConfigURL, github.EnvAppClientID,
		github.EnvInstallationID, github.EnvPrivateKeyFile, github.EnvOwner,
		github.EnvScaleSetID, github.EnvMaxRunners, github.EnvScaleSetName,
		envControllerConfigFile, envTerraformStateKeyFile,
	} {
		t.Setenv(name, "placeholder")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTheGitHubCheckSubcommandSaysTheIntegrationIsNotConfigured(t *testing.T) {
	withoutTheGitHubEnvironment(t)
	// check is the one subcommand that opens a session rather than reading a
	// document, and with nothing configured it has to refuse before it dials.
	spoke, err := spoken(t, func() error {
		return githubCommand(context.Background(), []string{"check"})
	})
	if err == nil {
		t.Fatalf("github check answered with no integration configured: %q", spoke)
	}
	if !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("refusal=%v; want the integration named as unconfigured", err)
	}
}
