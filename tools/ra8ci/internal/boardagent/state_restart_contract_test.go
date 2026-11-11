// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardagent

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/board"
	"github.com/bsikar/ra8ci/internal/boardclient"
	"github.com/bsikar/ra8ci/internal/testprivatefile"
)

type grantCrashControl struct {
	snapshot board.Snapshot
	ackFail  error
	acks     int
	observed []uint64
}

func (c *grantCrashControl) Status(context.Context, string) (board.Snapshot, error) {
	return c.snapshot, nil
}

func (c *grantCrashControl) AcknowledgeGrant(_ context.Context, token boardclient.LeaseToken) (board.Snapshot, error) {
	c.acks++
	if c.ackFail != nil {
		return board.Snapshot{}, c.ackFail
	}
	active := c.snapshot
	active.Phase = board.Active
	active.AgentHighWater = token.Generation
	return active, nil
}

func (c *grantCrashControl) ObserveAgentGeneration(_ context.Context, _ string, highWater uint64) (board.Snapshot, error) {
	c.observed = append(c.observed, highWater)
	quarantined := c.snapshot
	quarantined.Phase = board.Quarantined
	quarantined.Lease = nil
	quarantined.AgentHighWater = highWater
	c.snapshot = quarantined
	return quarantined, nil
}

func openBoardStatePath(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	if err := testprivatefile.OwnerOnly(directory); err != nil {
		t.Fatalf("make %s owner-only: %v", directory, err)
	}
	return filepath.Join(directory, "board-state")
}

func newDiskAgent(t *testing.T, statePath string, control ControlClient) (*Agent, *FileHighWater) {
	t.Helper()
	state, err := NewFileHighWater(statePath, "ek-ra8d2")
	if err != nil {
		t.Fatal(err)
	}
	agent, err := New("ek-ra8d2", control, state, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return agent, state
}

func TestBoardAgentRestartContractResumesGrantAfterCrashBetweenWriteAndAck(t *testing.T) {
	statePath := openBoardStatePath(t)
	expiry := time.Now().Add(time.Hour).UTC()
	dropped := errors.New("connection lost before grant acknowledgement completed")
	control := &grantCrashControl{
		snapshot: grantPendingSnapshot(7, 7, expiry),
		ackFail:  dropped,
	}

	firstAgent, _ := newDiskAgent(t, statePath, control)
	if _, err := firstAgent.Reconcile(context.Background()); !errors.Is(err, dropped) {
		t.Fatalf("first Reconcile = %v, want %v", err, dropped)
	}

	control.ackFail = nil
	resumedAgent, resumedState := newDiskAgent(t, statePath, control)
	if held, err := resumedState.Load(); err != nil || held != 7 {
		t.Fatalf("reloaded durable generation = %d, err = %v, want 7", held, err)
	}
	snapshot, err := resumedAgent.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("resumed Reconcile = %v", err)
	}
	if snapshot.Phase != board.Active || snapshot.AgentHighWater != 7 || control.acks != 2 || len(control.observed) != 0 {
		t.Fatalf("snapshot=%+v acks=%d observed=%v", snapshot, control.acks, control.observed)
	}
	resumedAgent.fenceMu.Lock()
	fence := resumedAgent.fence
	resumedAgent.fenceMu.Unlock()
	if fence == nil || fence.Generation != 7 {
		t.Fatalf("resumed deadline fence = %+v, want generation 7", fence)
	}
}

func TestBoardAgentRestartContractQuarantinesServerRollbackAfterDurableWrite(t *testing.T) {
	statePath := openBoardStatePath(t)
	expiry := time.Now().Add(time.Hour).UTC()
	dropped := errors.New("connection lost after durable generation write")
	control := &grantCrashControl{
		snapshot: grantPendingSnapshot(7, 7, expiry),
		ackFail:  dropped,
	}

	firstAgent, _ := newDiskAgent(t, statePath, control)
	if _, err := firstAgent.Reconcile(context.Background()); !errors.Is(err, dropped) {
		t.Fatalf("first Reconcile = %v, want %v", err, dropped)
	}

	control.ackFail = nil
	control.snapshot = grantPendingSnapshot(6, 6, expiry)
	resumedAgent, _ := newDiskAgent(t, statePath, control)
	snapshot, err := resumedAgent.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("resumed Reconcile = %v", err)
	}
	if snapshot.Phase != board.Quarantined || control.acks != 1 || len(control.observed) != 1 || control.observed[0] != 7 {
		t.Fatalf("snapshot=%+v acks=%d observed=%v", snapshot, control.acks, control.observed)
	}
	resumedAgent.fenceMu.Lock()
	fence := resumedAgent.fence
	resumedAgent.fenceMu.Unlock()
	if fence != nil {
		t.Fatalf("quarantined board seeded a fence: %+v", fence)
	}
}
