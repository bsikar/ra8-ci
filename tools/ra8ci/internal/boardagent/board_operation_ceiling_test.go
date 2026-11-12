// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardagent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/board"
	"github.com/bsikar/ra8ci/internal/boardclient"
	"github.com/bsikar/ra8ci/internal/catalog"
)

func longLeasedSegmentAgent(t *testing.T) (*Agent, *testSegmentControlClient, boardclient.LeaseToken) {
	t.Helper()
	agent, client, token := newActiveSegmentAgent(t)
	client.state.Lease.Class = board.ClassHuman
	client.state.Lease.RequestedDuration = 3 * time.Hour
	client.state.Lease.ExpiresAt = client.state.Lease.GrantedAt.Add(3 * time.Hour)
	token.ExpiresAt = client.state.Lease.ExpiresAt
	if _, err := agent.Reconcile(context.Background()); err != nil {
		t.Fatalf("refresh fence for long lease: %v", err)
	}
	return agent, client, token
}

func TestRunSegmentMaxBoardOperationAtLimitAndOnePast(t *testing.T) {
	const attemptID = "01996f90-3415-7cfe-8ff1-600058131aff"
	agent, client, token := longLeasedSegmentAgent(t)
	if _, err := agent.RunSegment(context.Background(), token, attemptID, "bound-at-max",
		maxBoardOperation, maxBoardOperation, func(context.Context) error { return nil }); err != nil {
		t.Fatalf("segment at maxBoardOperation (%s) refused: %v", maxBoardOperation, err)
	}
	if client.begins != 1 {
		t.Fatalf("begins = %d, want 1", client.begins)
	}
	if _, err := agent.RunSegment(context.Background(), token, attemptID, "bound-one-past",
		maxBoardOperation+1, 0, func(context.Context) error { return nil }); !errors.Is(err, ErrInvalidAgent) {
		t.Fatalf("bound of maxBoardOperation+1 (%s) got %v, want ErrInvalidAgent", maxBoardOperation+1, err)
	}
	if _, err := agent.RunSegment(context.Background(), token, attemptID, "margin-one-past",
		time.Second, maxBoardOperation+1, func(context.Context) error { return nil }); !errors.Is(err, ErrInvalidAgent) {
		t.Fatalf("margin of maxBoardOperation+1 (%s) got %v, want ErrInvalidAgent", maxBoardOperation+1, err)
	}
	if client.begins != 1 {
		t.Fatalf("over-ceiling segment reached BeginSegment: begins=%d", client.begins)
	}
}

func TestMaxBoardOperationHelpersAndHILAttemptAtLimitAndOnePast(t *testing.T) {
	if err := checkReservedRecoveryIsOperable(maxBoardOperation, 0); err != nil {
		t.Fatalf("reserved recovery at maxBoardOperation refused: %v", err)
	}
	if err := checkReservedRecoveryIsOperable(maxBoardOperation+1, 0); !errors.Is(err, ErrInvalidAgent) {
		t.Fatalf("reserved recovery at maxBoardOperation+1 got %v, want ErrInvalidAgent", err)
	}
	if err := checkStepBoundsAreOperable(maxBoardOperation, maxBoardOperation, 24*time.Hour); err != nil {
		t.Fatalf("step bounds at maxBoardOperation refused: %v", err)
	}
	if err := checkStepBoundsAreOperable(maxBoardOperation+1, maxBoardOperation, 24*time.Hour); !errors.Is(err, ErrInvalidAgent) {
		t.Fatalf("task deadline at maxBoardOperation+1 got %v, want ErrInvalidAgent", err)
	}
	if err := checkStepBoundsAreOperable(maxBoardOperation, maxBoardOperation+1, 24*time.Hour); !errors.Is(err, ErrInvalidAgent) {
		t.Fatalf("validity window at maxBoardOperation+1 got %v, want ErrInvalidAgent", err)
	}

	agent, _, token := newActiveSegmentAgent(t)
	assignment := hilAttemptAssignment(token.BoardID)
	noop := func(context.Context, string, catalog.Task, catalog.Step) (int, error) { return 0, nil }
	_, err := agent.RunHILAttempt(context.Background(), token, hilAttemptRoot(t), assignment, 20*time.Second, maxBoardOperation, noop)
	if errors.Is(err, ErrInvalidAgent) {
		t.Fatalf("RunHILAttempt margin at maxBoardOperation rejected by entry check: %v", err)
	}
	_, err = agent.RunHILAttempt(context.Background(), token, hilAttemptRoot(t), assignment, 20*time.Second, maxBoardOperation+1, noop)
	if !errors.Is(err, ErrInvalidAgent) {
		t.Fatalf("RunHILAttempt margin at maxBoardOperation+1 got %v, want ErrInvalidAgent", err)
	}
}
