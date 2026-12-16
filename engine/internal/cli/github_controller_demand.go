// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/bsikar/ra8-ci/engine/internal/demand"
	"github.com/bsikar/ra8-ci/engine/internal/github"
)

func validateDemandAdapters(adapters []string) error {
	for _, raw := range adapters {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed != raw || len(trimmed) > 64 || strings.ContainsAny(trimmed, " \t\r\n") {
			return errors.New("controller demand_adapters entries must be non-empty adapter names of at most 64 characters without whitespace")
		}
	}
	return nil
}

func buildDemandRegistry(recorder demand.EventRecorder, configured []string) (*demand.Registry, error) {
	return demand.NewRegistry(recorder, configured...)
}

func wireControllerDemand(
	session *github.ControllerSession,
	registry *demand.Registry,
	metadata github.MetadataSource,
	encodeEvent func(any),
) error {
	if session == nil || registry == nil || !registry.Enabled(demand.ScaleSetAdapter) {
		return nil
	}
	if metadata == nil {
		return fmt.Errorf("scale-set demand adapter %q requires a metadata resolver", demand.ScaleSetAdapter)
	}
	source, err := github.NewScaleSetSource(registry, metadata)
	if err != nil {
		return err
	}
	return session.ObserveDemand(source, func(report github.ScaleSetReport, obsErr error) {
		if encodeEvent == nil {
			return
		}
		if obsErr == nil && report.Recorded == 0 && report.Failed == 0 {
			return
		}
		ev := map[string]any{
			"event":    "demand_observed",
			"adapter":  demand.ScaleSetAdapter,
			"scanned":  report.Scanned,
			"recorded": report.Recorded,
			"failed":   report.Failed,
		}
		if obsErr != nil {
			ev["error"] = obsErr.Error()
		}
		encodeEvent(ev)
	})
}
