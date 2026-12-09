// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/bsikar/ra8-ci/engine/internal/github"
)

func githubEnsureScaleSet(ctx context.Context, out io.Writer) error {
	if ctx == nil || out == nil {
		return errors.New("github ensure-scale-set requires a context and output writer")
	}
	cfg, enabled, err := github.LoadScaleSetRegistrationConfigFromEnv()
	if err != nil {
		return err
	}
	if !enabled {
		return errors.New("GitHub scale-set registration is not configured")
	}
	record, err := github.EnsureScaleSet(ctx, cfg)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(record)
}

func githubDeleteScaleSet(ctx context.Context, out io.Writer) error {
	if ctx == nil || out == nil {
		return errors.New("github delete-scale-set requires a context and output writer")
	}
	cfg, enabled, err := github.LoadSessionConfigFromEnv()
	if err != nil {
		return err
	}
	if !enabled {
		return errors.New("GitHub scale-set integration is not configured")
	}
	if err := github.DeleteScaleSet(ctx, cfg); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{
		"deleted":      true,
		"scale_set_id": cfg.ScaleSetID,
	})
}
