// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

func TestRetentionPolicyTelemetryRawValidation(t *testing.T) {
	p := DefaultRetentionPolicy()
	if p.TelemetryRaw != 90*24*time.Hour {
		t.Fatalf("DefaultRetentionPolicy().TelemetryRaw = %v, want 90d", p.TelemetryRaw)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("DefaultRetentionPolicy().Validate() error = %v", err)
	}
	p.TelemetryRaw = 0
	if err := p.Validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Validate with zero TelemetryRaw err = %v, want ErrInvalid", err)
	}
}

func TestIngestTelemetryRejectsInvalidInputs(t *testing.T) {
	st := &Store{}
	ctx := context.Background()
	validReq := telemetry.IngestRequest{
		SchemaVersion: telemetry.SchemaVersion,
		Repository:    "bsikar/ra8-firmware",
		Branch:        "dev",
		CommitSHA:     strings.Repeat("a", 40),
		Samples: []telemetry.Sample{{
			Source: telemetry.SourceFirmware,
			Target: "ek_ra8d2::blink",
		}},
	}
	if _, err := st.IngestTelemetry(ctx, "actor-1", validReq); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil pool error = %v, want ErrInvalid", err)
	}
}

func TestTelemetryPruneSQLCoversRollups(t *testing.T) {
	sqlCommit := telemetryPruneSQL(pruneTarget{table: "commit_telemetry"})
	if !strings.Contains(sqlCommit, "INSERT INTO telemetry_daily_rollups") || !strings.Contains(sqlCommit, "ON CONFLICT") {
		t.Fatalf("commit_telemetry prune SQL missing rollup upsert: %s", sqlCommit)
	}
	sqlCost := telemetryPruneSQL(pruneTarget{table: "pr_cost_telemetry"})
	if !strings.Contains(sqlCost, "INSERT INTO telemetry_provider_daily_rollups") || !strings.Contains(sqlCost, "ON CONFLICT") {
		t.Fatalf("pr_cost_telemetry prune SQL missing rollup upsert: %s", sqlCost)
	}
}
