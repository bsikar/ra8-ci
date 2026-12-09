// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/actions/scaleset"

	"github.com/bsikar/ra8-ci/engine/internal/envnames"
)

// EnvScaleSetName configures the GitHub runner scale-set name for creation and
// idempotent lookup.
const EnvScaleSetName = "RA8_CI_GITHUB_SCALE_SET_NAME"

var scaleSetRegistrationEnvironmentNames = []string{
	EnvConfigURL,
	EnvAppClientID,
	EnvInstallationID,
	EnvPrivateKeyFile,
	EnvOwner,
	EnvScaleSetName,
}

// ScaleSetRegistrationConfig contains identity for creating or ensuring a
// GitHub runner scale set via the GitHub App installation.
type ScaleSetRegistrationConfig struct {
	GitHubConfigURL string
	AppClientID     string
	InstallationID  int64
	PrivateKeyFile  string
	Owner           string
	ScaleSetName    string
}

// ScaleSetRecord summarizes a resolved or newly created runner scale set.
type ScaleSetRecord struct {
	ID            int    `json:"scale_set_id"`
	Name          string `json:"name"`
	RunnerGroupID int    `json:"runner_group_id"`
	Created       bool   `json:"created"`
}

// LoadScaleSetRegistrationConfigFromEnv reads the six variables required to
// create or look up a scale set by name. Returns enabled=false when none are
// present.
func LoadScaleSetRegistrationConfigFromEnv() (ScaleSetRegistrationConfig, bool, error) {
	values := make(map[string]string, len(scaleSetRegistrationEnvironmentNames))
	present := make(map[string]bool, len(scaleSetRegistrationEnvironmentNames))
	anyPresent := false
	for _, name := range scaleSetRegistrationEnvironmentNames {
		value, ok := envnames.LookupVariable(name)
		values[name], present[name] = value, ok
		anyPresent = anyPresent || ok
	}
	if !anyPresent {
		return ScaleSetRegistrationConfig{}, false, nil
	}
	for _, name := range scaleSetRegistrationEnvironmentNames {
		if !present[name] {
			return ScaleSetRegistrationConfig{}, false, &EnvConfigError{
				Variable: name,
				Problem:  "required when GitHub scale-set registration is configured",
			}
		}
		if values[name] == "" {
			return ScaleSetRegistrationConfig{}, false, &EnvConfigError{Variable: name, Problem: "must not be empty"}
		}
		if strings.IndexFunc(values[name], unicode.IsSpace) >= 0 {
			return ScaleSetRegistrationConfig{}, false, &EnvConfigError{Variable: name, Problem: "must not contain whitespace"}
		}
	}
	installationID, err := parseEnvironmentInt(EnvInstallationID, values[EnvInstallationID], 1, int64(^uint64(0)>>1))
	if err != nil {
		return ScaleSetRegistrationConfig{}, false, err
	}
	if !runnerIdentityName.MatchString(values[EnvScaleSetName]) {
		return ScaleSetRegistrationConfig{}, false, &EnvConfigError{
			Variable: EnvScaleSetName,
			Problem:  "must match [A-Za-z0-9][A-Za-z0-9-]{0,63}",
		}
	}
	return ScaleSetRegistrationConfig{
		GitHubConfigURL: values[EnvConfigURL],
		AppClientID:     values[EnvAppClientID],
		InstallationID:  installationID,
		PrivateKeyFile:  values[EnvPrivateKeyFile],
		Owner:           values[EnvOwner],
		ScaleSetName:    values[EnvScaleSetName],
	}, true, nil
}

// EnsureScaleSet resolves the default runner group and either returns the
// existing named scale set or creates a new one configured with DisableUpdate.
func EnsureScaleSet(ctx context.Context, cfg ScaleSetRegistrationConfig) (ScaleSetRecord, error) {
	if ctx == nil || !ownerName.MatchString(cfg.Owner) || !runnerIdentityName.MatchString(cfg.ScaleSetName) {
		return ScaleSetRecord{}, errors.New("invalid GitHub scale-set registration configuration")
	}
	api, err := newScaleSetAppClient(cfg.GitHubConfigURL, cfg.Owner, cfg.AppClientID,
		cfg.InstallationID, cfg.PrivateKeyFile, 0, "admin")
	if err != nil {
		return ScaleSetRecord{}, err
	}
	group, err := api.GetRunnerGroupByName(ctx, scaleset.DefaultRunnerGroup)
	if err != nil {
		return ScaleSetRecord{}, fmt.Errorf("resolve default runner group: %w", err)
	}
	if group == nil || group.ID <= 0 {
		return ScaleSetRecord{}, errors.New("GitHub returned an invalid default runner group")
	}
	existing, err := api.GetRunnerScaleSet(ctx, group.ID, cfg.ScaleSetName)
	if err != nil {
		return ScaleSetRecord{}, fmt.Errorf("look up runner scale set %q: %w", cfg.ScaleSetName, err)
	}
	if existing != nil {
		if existing.ID <= 0 || existing.Name != cfg.ScaleSetName {
			return ScaleSetRecord{}, errors.New("GitHub returned a mismatched runner scale set")
		}
		return ScaleSetRecord{
			ID:            existing.ID,
			Name:          existing.Name,
			RunnerGroupID: existing.RunnerGroupID,
			Created:       false,
		}, nil
	}
	created, err := api.CreateRunnerScaleSet(ctx, &scaleset.RunnerScaleSet{
		Name:          cfg.ScaleSetName,
		RunnerGroupID: group.ID,
		Labels:        []scaleset.Label{{Type: "System", Name: cfg.ScaleSetName}},
		RunnerSetting: scaleset.RunnerSetting{DisableUpdate: true},
	})
	if err != nil {
		return ScaleSetRecord{}, fmt.Errorf("create runner scale set %q: %w", cfg.ScaleSetName, err)
	}
	if created == nil || created.ID <= 0 || created.Name != cfg.ScaleSetName {
		return ScaleSetRecord{}, errors.New("GitHub returned an invalid created runner scale set")
	}
	return ScaleSetRecord{
		ID:            created.ID,
		Name:          created.Name,
		RunnerGroupID: created.RunnerGroupID,
		Created:       true,
	}, nil
}

// DeleteScaleSet verifies and deletes the configured GitHub runner scale set.
func DeleteScaleSet(ctx context.Context, cfg SessionConfig) error {
	if ctx == nil || !ownerName.MatchString(cfg.Owner) || cfg.ScaleSetID <= 0 ||
		cfg.MaxRunners < 0 || cfg.MaxRunners > 10000 {
		return errors.New("invalid GitHub scale-set deletion configuration")
	}
	api, err := newScaleSetAppClient(cfg.GitHubConfigURL, cfg.Owner, cfg.AppClientID,
		cfg.InstallationID, cfg.PrivateKeyFile, cfg.ScaleSetID, "admin")
	if err != nil {
		return err
	}
	set, err := api.GetRunnerScaleSetByID(ctx, cfg.ScaleSetID)
	if err != nil {
		return fmt.Errorf("verify GitHub scale set %d: %w", cfg.ScaleSetID, err)
	}
	if set == nil || set.ID != cfg.ScaleSetID {
		return errors.New("GitHub returned a mismatched runner scale set")
	}
	if err := api.DeleteRunnerScaleSet(ctx, cfg.ScaleSetID); err != nil {
		return fmt.Errorf("delete GitHub scale set %d: %w", cfg.ScaleSetID, err)
	}
	return nil
}
