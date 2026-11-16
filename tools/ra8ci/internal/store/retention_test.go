// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/board"
)

func TestDefaultRetentionPolicy(t *testing.T) {
	policy := DefaultRetentionPolicy()
	if err := policy.Validate(); err != nil {
		t.Fatalf("DefaultRetentionPolicy() failed validation: %v", err)
	}

	if policy.TerminalEvidence != 90*24*time.Hour {
		t.Fatalf("TerminalEvidence: got %v, want 90d", policy.TerminalEvidence)
	}
	if policy.Processed != 90*24*time.Hour {
		t.Fatalf("Processed: got %v, want 90d", policy.Processed)
	}
	if policy.YieldSamples != 60*24*time.Hour {
		t.Fatalf("YieldSamples: got %v, want 60d", policy.YieldSamples)
	}
	if policy.HILObservations != 180*24*time.Hour {
		t.Fatalf("HILObservations: got %v, want 180d", policy.HILObservations)
	}
	if policy.BatchSize != 5000 {
		t.Fatalf("BatchSize: got %d, want 5000", policy.BatchSize)
	}
}

type rejectionCase struct {
	name      string
	modify    func(p *RetentionPolicy)
	fieldName string
}

func rejectionCases() []rejectionCase {
	return []rejectionCase{
		{
			name:      "zero TerminalEvidence",
			modify:    func(p *RetentionPolicy) { p.TerminalEvidence = 0 },
			fieldName: "TerminalEvidence",
		},
		{
			name:      "zero Processed",
			modify:    func(p *RetentionPolicy) { p.Processed = 0 },
			fieldName: "Processed",
		},
		{
			name:      "zero YieldSamples",
			modify:    func(p *RetentionPolicy) { p.YieldSamples = 0 },
			fieldName: "YieldSamples",
		},
		{
			name:      "under MaxHandoffSampleAge YieldSamples",
			modify:    func(p *RetentionPolicy) { p.YieldSamples = board.MaxHandoffSampleAge - time.Nanosecond },
			fieldName: "YieldSamples",
		},
		{
			name:      "zero HILObservations",
			modify:    func(p *RetentionPolicy) { p.HILObservations = 0 },
			fieldName: "HILObservations",
		},
		{
			name:      "zero BatchSize",
			modify:    func(p *RetentionPolicy) { p.BatchSize = 0 },
			fieldName: "BatchSize",
		},
		{
			name:      "over 50000 BatchSize",
			modify:    func(p *RetentionPolicy) { p.BatchSize = 50001 },
			fieldName: "BatchSize",
		},
	}
}

func TestRetentionPolicyValidateRejections(t *testing.T) {
	for _, tc := range rejectionCases() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			p := DefaultRetentionPolicy()
			tc.modify(&p)
			err := p.Validate()
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("expected error wrapping ErrInvalid, got: %v", err)
			}
			if !strings.Contains(err.Error(), tc.fieldName) {
				t.Fatalf("expected error to name field %q, got: %v", tc.fieldName, err)
			}
		})
	}
}

func TestRetentionPolicyValidateAcceptances(t *testing.T) {
	p1 := DefaultRetentionPolicy()
	p1.BatchSize = 1
	if err := p1.Validate(); err != nil {
		t.Fatalf("BatchSize=1 should be valid, got: %v", err)
	}

	p50k := DefaultRetentionPolicy()
	p50k.BatchSize = 50000
	if err := p50k.Validate(); err != nil {
		t.Fatalf("BatchSize=50000 should be valid, got: %v", err)
	}
}

func TestPruneTargetsOrderAndTables(t *testing.T) {
	expected := []string{
		"log_chunks",
		"agent_artifact_chunks",
		"resource_samples",
		"github_scaleset_inbox",
		"demand_deliveries",
		"idempotency_keys",
		"board_yield_samples",
		"hil_observations",
	}

	if len(pruneTargets) != len(expected) {
		t.Fatalf("pruneTargets length: got %d, want %d", len(pruneTargets), len(expected))
	}

	for i, wantTable := range expected {
		if gotTable := pruneTargets[i].table; gotTable != wantTable {
			t.Errorf("pruneTargets[%d]: got table %q, want %q", i, gotTable, wantTable)
		}
	}
}

func TestPruneRejectsNilPool(t *testing.T) {
	ctx := context.Background()
	policy := DefaultRetentionPolicy()
	now := time.Now().UTC()

	if _, err := Prune(ctx, nil, policy, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Prune with nil pool: got %v, want ErrInvalid", err)
	}
	if _, err := PruneDryRun(ctx, nil, policy, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("PruneDryRun with nil pool: got %v, want ErrInvalid", err)
	}
}
