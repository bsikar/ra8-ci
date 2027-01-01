// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
)

func TestBoardActorTelemetryPermissionsAndReleasePolicyBinding(t *testing.T) {
	cases := []struct {
		name string
		a    BoardActor
		want bool
	}{
		{"board_agent allowed", BoardActor{id: "ba-1", kind: "board_agent", role: "board_agent"}, true},
		{"human operator allowed", BoardActor{id: "op-1", kind: "human", role: "operator"}, true},
		{"board_human denied", BoardActor{id: "h-1", kind: "human", role: "board_human"}, false},
		{"ci submitter denied", BoardActor{id: "ci-1", kind: "github_app", role: "submitter"}, false},
		{"ai agent denied", BoardActor{id: "ai-1", kind: "agent", role: "submitter"}, false},
		{"empty actor denied", BoardActor{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.a.CanPublishTelemetry(); got != tc.want {
				t.Fatalf("CanPublishTelemetry() = %v, want %v", got, tc.want)
			}
			if tc.a.Kind() != tc.a.kind || tc.a.Role() != tc.a.role {
				t.Fatalf("accessors mismatch: kind=%q role=%q", tc.a.Kind(), tc.a.Role())
			}
		})
	}

	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	snap := board.Snapshot{
		BoardID:        "ek-ra8d2",
		Phase:          board.YieldRequested,
		Generation:     1,
		AgentHighWater: 1,
		Version:        3,
		NextSequence:   2,
		Lease: &board.Lease{
			ID:                "lease-ci",
			WaiterID:          "wait-ci",
			Holder:            "ci-1",
			Class:             board.ClassCI,
			Reason:            "hil",
			Generation:        1,
			GrantedAt:         now,
			ExpiresAt:         now.Add(10 * time.Minute),
			RequestedDuration: 10 * time.Minute,
			DeadlineVersion:   1,
			YieldRequestedAt:  now.Add(time.Minute),
		},
		Queue: []board.Waiter{{
			ID:            "wait-h",
			LeaseID:       "lease-h",
			Holder:        "alice",
			Class:         board.ClassHuman,
			Reason:        "inspect",
			Duration:      20 * time.Minute,
			Sequence:      2,
			QueuedAt:      now.Add(time.Minute),
			RestorePolicy: board.RestorePolicyHaltPreservedHuman,
		}},
	}
	actor := BoardActor{id: "ci-1", kind: "github_app", role: "submitter", boardID: "ek-ra8d2"}
	bound, err := authorizeAndBindCommand(actor, snap, board.Release{
		LeaseID:       "lease-ci",
		Generation:    1,
		RestorePolicy: board.RestorePolicyHaltPreservedHuman,
	}, "sha256:verified")
	if err != nil {
		t.Fatalf("authorizeAndBindCommand: %v", err)
	}
	rel, ok := bound.(board.Release)
	if !ok {
		t.Fatalf("bound type = %T, want board.Release", bound)
	}
	if rel.Actor != "ci-1" || rel.NeutralReceipt != "sha256:verified" || rel.RestorePolicy != board.RestorePolicyHaltPreservedHuman {
		t.Fatalf("unexpected bound release: %+v", rel)
	}
}
