// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardagent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/boardclient"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type fakeBoardControlClient struct {
	statusFn     func(context.Context, string) (board.Snapshot, error)
	ackFn        func(context.Context, boardclient.LeaseToken) (board.Snapshot, error)
	observeGenFn func(context.Context, string, uint64) (board.Snapshot, error)
	heartbeatFn  func(context.Context, boardclient.LeaseToken) (board.Snapshot, boardclient.HolderLiveness, error)
	beginSegFn   func(context.Context, boardclient.LeaseToken, string, string, time.Duration, time.Duration) (store.BoardSegment, error)
	finishSegFn  func(context.Context, boardclient.LeaseToken, string, string, string) error
	observedHW   []uint64
	ackedTokens  []boardclient.LeaseToken
	finishedOut  []string
}

func (f *fakeBoardControlClient) Status(ctx context.Context, boardID string) (board.Snapshot, error) {
	return f.statusFn(ctx, boardID)
}
func (f *fakeBoardControlClient) AcknowledgeGrant(ctx context.Context, tok boardclient.LeaseToken) (board.Snapshot, error) {
	f.ackedTokens = append(f.ackedTokens, tok)
	if f.ackFn != nil {
		return f.ackFn(ctx, tok)
	}
	return board.Snapshot{}, nil
}
func (f *fakeBoardControlClient) ObserveAgentGeneration(ctx context.Context, boardID string, hw uint64) (board.Snapshot, error) {
	f.observedHW = append(f.observedHW, hw)
	if f.observeGenFn != nil {
		return f.observeGenFn(ctx, boardID, hw)
	}
	return board.Snapshot{BoardID: boardID, Phase: board.Quarantined, AgentHighWater: hw}, nil
}
func (f *fakeBoardControlClient) Heartbeat(ctx context.Context, tok boardclient.LeaseToken) (board.Snapshot, boardclient.HolderLiveness, error) {
	return f.heartbeatFn(ctx, tok)
}
func (f *fakeBoardControlClient) BeginSegment(ctx context.Context, tok boardclient.LeaseToken, attemptID, key string, bound, margin time.Duration) (store.BoardSegment, error) {
	if f.beginSegFn != nil {
		return f.beginSegFn(ctx, tok, attemptID, key, bound, margin)
	}
	return store.BoardSegment{ID: "01945000-0000-7000-8000-000000000010"}, nil
}
func (f *fakeBoardControlClient) FinishSegment(ctx context.Context, tok boardclient.LeaseToken, attemptID, segID, outcome string) error {
	f.finishedOut = append(f.finishedOut, outcome)
	if f.finishSegFn != nil {
		return f.finishSegFn(ctx, tok, attemptID, segID, outcome)
	}
	return nil
}

func TestAgentReconcileDisconnectAndDBRestoreFencing(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	hw, err := NewFileHighWater(filepath.Join(dir, "ek-ra8d2.state"), "ek-ra8d2")
	if err != nil {
		t.Fatalf("NewFileHighWater() error = %v", err)
	}

	now := time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC)
	leaseID := "01945000-0000-7000-8000-000000000001"
	waiterID := "01945000-0000-7000-8000-000000000002"
	attemptID := "01945000-0000-7000-8000-000000000003"

	client := &fakeBoardControlClient{
		statusFn: func(context.Context, string) (board.Snapshot, error) {
			return board.Snapshot{
				BoardID:    "ek-ra8d2",
				Phase:      board.GrantPending,
				Generation: 2,
				Lease: &board.Lease{
					ID:              leaseID,
					WaiterID:        waiterID,
					Holder:          "star-hil",
					Generation:      2,
					ExpiresAt:       now.Add(15 * time.Minute),
					DeadlineVersion: 1,
				},
			}, nil
		},
		ackFn: func(_ context.Context, tok boardclient.LeaseToken) (board.Snapshot, error) {
			return board.Snapshot{
				BoardID:        "ek-ra8d2",
				Phase:          board.Active,
				Generation:     tok.Generation,
				AgentHighWater: tok.Generation,
				Lease: &board.Lease{
					ID:              tok.LeaseID,
					WaiterID:        tok.RequestID,
					Holder:          "star-hil",
					Generation:      tok.Generation,
					ExpiresAt:       now.Add(15 * time.Minute),
					DeadlineVersion: 1,
				},
			}, nil
		},
	}

	agent, err := New("ek-ra8d2", client, hw, 250*time.Millisecond)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	agent.clock = func() time.Time { return now }

	// Step 1: Reconcile persists durable generation 2, acknowledges grant, and seeds deadline fence.
	snap, err := agent.Reconcile(context.Background())
	if err != nil || snap.Phase != board.Active {
		t.Fatalf("Reconcile(grant) = (%+v, %v), want Active", snap, err)
	}
	persistedGen, err := hw.Load()
	if err != nil || persistedGen != 2 {
		t.Fatalf("persisted high-water = (%d, %v), want 2", persistedGen, err)
	}

	// Step 2: Transport disconnect during Run exits without advancing high-water.
	disconnectErr := errors.New("connection reset by peer")
	client.statusFn = func(context.Context, string) (board.Snapshot, error) {
		return board.Snapshot{}, disconnectErr
	}
	if err := agent.Run(context.Background()); !errors.Is(err, disconnectErr) {
		t.Fatalf("Run(disconnect) error = %v, want %v", err, disconnectErr)
	}
	if afterDisconnect, _ := hw.Load(); afterDisconnect != 2 {
		t.Fatalf("high-water changed during disconnect: %d", afterDisconnect)
	}

	// Step 3: Restored database behind agent high-water (Generation 1 < local 2) triggers ObserveAgentGeneration.
	client.statusFn = func(context.Context, string) (board.Snapshot, error) {
		return board.Snapshot{BoardID: "ek-ra8d2", Phase: board.Ready, Generation: 1, AgentHighWater: 0}, nil
	}
	obsSnap, err := agent.Reconcile(context.Background())
	if err != nil || obsSnap.Phase != board.Quarantined {
		t.Fatalf("Reconcile(DB restore) = (%+v, %v), want Quarantined", obsSnap, err)
	}
	if len(client.observedHW) != 1 || client.observedHW[0] != 2 {
		t.Fatalf("observed high-water calls = %v, want [2]", client.observedHW)
	}

	// Step 4: RunSegment refuses when local deadline fence is absent (RecoveryNecessary).
	agent.clearDeadlineFence()
	tok := boardclient.LeaseToken{BoardID: "ek-ra8d2", RequestID: waiterID, LeaseID: leaseID, Generation: 2}
	_, segErr := agent.RunSegment(context.Background(), tok, attemptID, "flash", time.Minute, 10*time.Second, func(context.Context) error {
		t.Fatal("operation must not execute without deadline fence")
		return nil
	})
	if !board.IsCode(segErr, board.RecoveryNecessary) {
		t.Fatalf("RunSegment(no fence) error = %v, want RecoveryNecessary", segErr)
	}
}

func TestAgentKeepAliveRidesOutDisconnectAndStopsOnStaleLease(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	hw, err := NewFileHighWater(filepath.Join(dir, "fpb-ra8e1.state"), "fpb-ra8e1")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 6, 30, 0, 0, time.UTC)
	leaseID := "01945000-0000-7000-8000-000000000021"
	tok := boardclient.LeaseToken{BoardID: "fpb-ra8e1", LeaseID: leaseID, Generation: 4}

	call := 0
	client := &fakeBoardControlClient{
		heartbeatFn: func(_ context.Context, _ boardclient.LeaseToken) (board.Snapshot, boardclient.HolderLiveness, error) {
			call++
			switch call {
			case 1:
				// First beat establishes 250ms cadence and due stamp.
				return board.Snapshot{
					BoardID: "fpb-ra8e1",
					Phase:   board.Active,
					Lease:   &board.Lease{ID: leaseID, Holder: "star-hil", Generation: 4, ExpiresAt: now.Add(10 * time.Minute)},
				}, boardclient.HolderLiveness{
					Held:       true,
					LeaseID:    leaseID,
					Holder:     "star-hil",
					Interval:   minHeartbeatInterval,
					LastSeenAt: now,
					NextBeatBy: now.Add(minHeartbeatInterval),
					Beat:       true,
				}, nil
			case 2:
				// Transient transport disconnect: KeepAlive rides it out using saved cadence/due stamp.
				return board.Snapshot{}, boardclient.HolderLiveness{}, errors.New("temporary dial timeout")
			case 3:
				// Recovered beat.
				return board.Snapshot{
					BoardID: "fpb-ra8e1",
					Phase:   board.Active,
					Lease:   &board.Lease{ID: leaseID, Holder: "star-hil", Generation: 4, ExpiresAt: now.Add(10 * time.Minute)},
				}, boardclient.HolderLiveness{
					Held:       true,
					LeaseID:    leaseID,
					Holder:     "star-hil",
					Interval:   minHeartbeatInterval,
					LastSeenAt: now,
					NextBeatBy: now.Add(minHeartbeatInterval),
					Beat:       true,
				}, nil
			default:
				// Lease superseded on server -> ErrStaleLease stops KeepAlive.
				return board.Snapshot{
					BoardID: "fpb-ra8e1",
					Phase:   board.RecoveryRequired,
					Lease:   &board.Lease{ID: leaseID, Holder: "star-hil", Generation: 5},
				}, boardclient.HolderLiveness{Held: false}, nil
			}
		},
	}

	agent, err := New("fpb-ra8e1", client, hw, 250*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	agent.clock = func() time.Time { return now }

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = agent.KeepAlive(ctx, tok)
	if !errors.Is(err, boardclient.ErrStaleLease) {
		t.Fatalf("KeepAlive() error = %v, want ErrStaleLease", err)
	}
	if call != 4 {
		t.Fatalf("KeepAlive heartbeat calls = %d, want 4", call)
	}
}
