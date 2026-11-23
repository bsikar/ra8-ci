// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"context"
	"os"
	"strings"
	"testing"
)

func unsetScaleSetRegistrationEnv(t *testing.T) {
	t.Helper()
	for _, name := range scaleSetRegistrationEnvironmentNames {
		t.Setenv(name, "placeholder")
		if err := os.Unsetenv(name); err != nil {
			t.Fatalf("clear %s: %v", name, err)
		}
	}
}

func setValidScaleSetRegistrationEnv(t *testing.T) {
	t.Helper()
	t.Setenv(EnvConfigURL, "https://github.com/fixture-owner/ra8ci")
	t.Setenv(EnvAppClientID, "Iv23li00000000000000")
	t.Setenv(EnvInstallationID, "184709218")
	t.Setenv(EnvPrivateKeyFile, "/etc/ra8ci/github-app.pem")
	t.Setenv(EnvOwner, "fixture-owner")
	t.Setenv(EnvScaleSetName, "ra8ci-linux-amd64")
}

func TestLoadScaleSetRegistrationConfigDisabledWhenUnset(t *testing.T) {
	unsetScaleSetRegistrationEnv(t)
	_, enabled, err := LoadScaleSetRegistrationConfigFromEnv()
	if err != nil || enabled {
		t.Fatalf("enabled=%v err=%v, want disabled with nil err", enabled, err)
	}
}

func TestLoadScaleSetRegistrationConfigValidation(t *testing.T) {
	setValidScaleSetRegistrationEnv(t)
	cfg, enabled, err := LoadScaleSetRegistrationConfigFromEnv()
	if err != nil || !enabled {
		t.Fatalf("valid registration env failed: enabled=%v err=%v", enabled, err)
	}
	if cfg.ScaleSetName != "ra8ci-linux-amd64" || cfg.InstallationID != 184709218 {
		t.Fatalf("unexpected registration config: %+v", cfg)
	}

	t.Run("missing variable", func(t *testing.T) {
		setValidScaleSetRegistrationEnv(t)
		_ = os.Unsetenv(EnvScaleSetName)
		_, _, err := LoadScaleSetRegistrationConfigFromEnv()
		if !IsEnvConfigError(err) || !strings.Contains(err.Error(), EnvScaleSetName) {
			t.Fatalf("err=%v, want EnvConfigError naming %s", err, EnvScaleSetName)
		}
	})

	t.Run("whitespace rejected", func(t *testing.T) {
		setValidScaleSetRegistrationEnv(t)
		t.Setenv(EnvScaleSetName, "ra8ci linux")
		_, _, err := LoadScaleSetRegistrationConfigFromEnv()
		if !IsEnvConfigError(err) || !strings.Contains(err.Error(), "whitespace") {
			t.Fatalf("err=%v, want whitespace EnvConfigError", err)
		}
	})

	t.Run("invalid name rejected", func(t *testing.T) {
		setValidScaleSetRegistrationEnv(t)
		t.Setenv(EnvScaleSetName, "-bad-name")
		_, _, err := LoadScaleSetRegistrationConfigFromEnv()
		if !IsEnvConfigError(err) || !strings.Contains(err.Error(), EnvScaleSetName) {
			t.Fatalf("err=%v, want invalid name EnvConfigError", err)
		}
	})
}

func TestEnsureAndDeleteScaleSetRejectInvalidInputsBeforeNetwork(t *testing.T) {
	if _, err := EnsureScaleSet(nil, ScaleSetRegistrationConfig{}); err == nil {
		t.Fatal("nil context accepted")
	}
	if _, err := EnsureScaleSet(context.Background(), ScaleSetRegistrationConfig{
		GitHubConfigURL: "https://github.com/fixture-owner/ra8ci",
		AppClientID:     "Iv23li00000000000000",
		InstallationID:  1,
		PrivateKeyFile:  "/nonexistent/key.pem",
		Owner:           "fixture-owner",
		ScaleSetName:    "invalid name",
	}); err == nil {
		t.Fatal("invalid scale-set name accepted")
	}
	if err := DeleteScaleSet(context.Background(), SessionConfig{
		GitHubConfigURL: "https://github.com/fixture-owner/ra8ci",
		AppClientID:     "Iv23li00000000000000",
		InstallationID:  1,
		PrivateKeyFile:  "/nonexistent/key.pem",
		Owner:           "fixture-owner",
		ScaleSetID:      0,
	}); err == nil {
		t.Fatal("zero scale-set ID accepted")
	}
}
