// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardagent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/boardclient"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type w37HighWater struct {
	mu         sync.Mutex
	val        uint64
	loadErr    error
	advanceErr error
	loadHook   func()
}

func (h *w37HighWater) Load() (uint64, error) {
	h.mu.Lock()
	hook := h.loadHook
	val := h.val
	err := h.loadErr
	h.mu.Unlock()
	if hook != nil {
		hook()
	}
	return val, err
}

func (h *w37HighWater) Advance(gen uint64) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.advanceErr != nil {
		return h.advanceErr
	}
	if gen > h.val {
		h.val = gen
	}
	return nil
}

type w37MinimalControlClient struct {
	mu           sync.Mutex
	statusFn     func(context.Context, string) (board.Snapshot, error)
	ackFn        func(context.Context, boardclient.LeaseToken) (board.Snapshot, error)
	observeFn    func(context.Context, string, uint64) (board.Snapshot, error)
	observeCalls int
	ackCalls     int
}

func (c *w37MinimalControlClient) Status(ctx context.Context, boardID string) (board.Snapshot, error) {
	c.mu.Lock()
	fn := c.statusFn
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx, boardID)
	}
	return board.Snapshot{BoardID: boardID, Phase: board.Ready}, nil
}

func (c *w37MinimalControlClient) AcknowledgeGrant(ctx context.Context, tok boardclient.LeaseToken) (board.Snapshot, error) {
	c.mu.Lock()
	c.ackCalls++
	fn := c.ackFn
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx, tok)
	}
	return board.Snapshot{BoardID: tok.BoardID, Phase: board.Active}, nil
}

func (c *w37MinimalControlClient) ObserveAgentGeneration(ctx context.Context, boardID string, hw uint64) (board.Snapshot, error) {
	c.mu.Lock()
	c.observeCalls++
	fn := c.observeFn
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx, boardID, hw)
	}
	return board.Snapshot{BoardID: boardID, Phase: board.RecoveryRequired, AgentHighWater: hw}, nil
}

type w37FullClient struct {
	w37MinimalControlClient
	mu             sync.Mutex
	beginFn        func(context.Context, boardclient.LeaseToken, string, string, time.Duration, time.Duration) (store.BoardSegment, error)
	finishOutcomes []string
	finishErr      error
	claimErr       error
	claimRes       *store.BoardHILAssignment
	completeErr    error
	completeCalls  int
}

func (c *w37FullClient) BeginSegment(ctx context.Context, tok boardclient.LeaseToken, attemptID, key string, bound, margin time.Duration) (store.BoardSegment, error) {
	c.mu.Lock()
	fn := c.beginFn
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx, tok, attemptID, key, bound, margin)
	}
	return store.BoardSegment{ID: "01234567-89ab-7def-8123-456789abcdef"}, nil
}

func (c *w37FullClient) FinishSegment(_ context.Context, _ boardclient.LeaseToken, _, _, outcome string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.finishOutcomes = append(c.finishOutcomes, outcome)
	return c.finishErr
}

func (c *w37FullClient) ClaimNextHILAttempt(_ context.Context, _, _, _ string, _ int, _ int64, _ float64, _ json.RawMessage) (*store.BoardHILAssignment, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.claimRes, c.claimErr
}

func (c *w37FullClient) CompleteHILAttempt(_ context.Context, _ boardclient.LeaseToken, _ store.BoardHILAssignment, _ store.BoardHILCompletion) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.completeCalls++
	return c.completeErr
}

func w37ActiveSnap(boardID, leaseID string, gen, dlVer uint64, expiresAt time.Time) board.Snapshot {
	return board.Snapshot{
		BoardID:        boardID,
		Phase:          board.Active,
		Generation:     gen,
		AgentHighWater: gen,
		Version:        1,
		Lease: &board.Lease{
			ID:              leaseID,
			WaiterID:        "01234567-89ab-7def-8123-456789abcde1",
			Holder:          "star-hil",
			Generation:      gen,
			DeadlineVersion: dlVer,
			ExpiresAt:       expiresAt,
		},
	}
}

func TestW37BoardAgentNewValidationAndRunLoop(t *testing.T) {
	hw := &w37HighWater{}
	cli := &w37MinimalControlClient{}

	badIDs := []string{"", " bad", "bad/id", "bad:id"}
	for _, id := range badIDs {
		if _, err := New(id, cli, hw, time.Second); !errors.Is(err, errInvalidAgent) {
			t.Errorf("New(%q) err = %v, want errInvalidAgent", id, err)
		}
	}
	if _, err := New("ek-ra8d2", nil, hw, time.Second); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("New(nil client) err = %v, want errInvalidAgent", err)
	}
	if _, err := New("ek-ra8d2", cli, nil, time.Second); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("New(nil hw) err = %v, want errInvalidAgent", err)
	}
	if _, err := New("ek-ra8d2", cli, hw, 100*time.Millisecond); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("New(short interval) err = %v, want errInvalidAgent", err)
	}
	if _, err := New("ek-ra8d2", cli, hw, 31*time.Second); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("New(long interval) err = %v, want errInvalidAgent", err)
	}

	var nilAgent *Agent
	var nilCtx context.Context
	if _, err := nilAgent.Reconcile(context.Background()); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("nilAgent.Reconcile err = %v, want errInvalidAgent", err)
	}
	if err := nilAgent.Run(context.Background()); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("nilAgent.Run err = %v, want errInvalidAgent", err)
	}
	if err := nilAgent.enterSegment(context.Background()); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("nilAgent.enterSegment err = %v, want errInvalidAgent", err)
	}

	agent, err := New("ek-ra8d2", cli, hw, 250*time.Millisecond)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	if _, err := agent.Reconcile(nilCtx); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("Reconcile(nil) err = %v, want errInvalidAgent", err)
	}
	if err := agent.Run(nilCtx); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("Run(nil) err = %v, want errInvalidAgent", err)
	}

	// Run exits cleanly when context is canceled while idle.
	ctx, cancel := context.WithCancel(context.Background())
	cli.statusFn = func(_ context.Context, boardID string) (board.Snapshot, error) {
		cancel()
		return board.Snapshot{BoardID: boardID, Phase: board.Ready}, nil
	}
	if err := agent.Run(ctx); err != nil {
		t.Fatalf("Run(canceled after reconcile) err = %v, want nil", err)
	}

	// Run returns nil when Reconcile fails with a canceled context.
	ctx2, cancel2 := context.WithCancel(context.Background())
	cli.statusFn = func(_ context.Context, _ string) (board.Snapshot, error) {
		cancel2()
		return board.Snapshot{}, context.Canceled
	}
	if err := agent.Run(ctx2); err != nil {
		t.Fatalf("Run(canceled inside status) err = %v, want nil", err)
	}

	// Run returns non-context transport error immediately.
	transportErr := errors.New("server unreachable")
	cli.statusFn = func(_ context.Context, _ string) (board.Snapshot, error) {
		return board.Snapshot{}, transportErr
	}
	if err := agent.Run(context.Background()); !errors.Is(err, transportErr) {
		t.Fatalf("Run(transport error) err = %v, want %v", err, transportErr)
	}
}

func TestW37BoardAgentReconcileAndFenceTransitions(t *testing.T) {
	now := time.Date(2026, 12, 25, 11, 20, 0, 0, time.UTC)
	hw := &w37HighWater{val: 2}
	cli := &w37MinimalControlClient{}
	agent, err := New("ek-ra8d2", cli, hw, time.Second)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	agent.clock = func() time.Time { return now }

	// Load error propagates.
	hw.loadErr = errors.New("disk unreadable")
	if _, err := agent.Reconcile(context.Background()); err == nil {
		t.Fatal("expected Reconcile error on highWater.Load failure")
	}
	hw.loadErr = nil

	// Local high-water behind server AgentHighWater triggers ObserveAgentGeneration.
	cli.statusFn = func(_ context.Context, boardID string) (board.Snapshot, error) {
		return board.Snapshot{BoardID: boardID, Phase: board.Active, Generation: 5, AgentHighWater: 4}, nil
	}
	if _, err := agent.Reconcile(context.Background()); err != nil {
		t.Fatalf("Reconcile(behind AgentHighWater) err = %v", err)
	}
	if cli.observeCalls != 1 {
		t.Fatalf("observeCalls = %d, want 1", cli.observeCalls)
	}

	// GrantPending with nil lease returns ErrStaleLease.
	cli.statusFn = func(_ context.Context, boardID string) (board.Snapshot, error) {
		return board.Snapshot{BoardID: boardID, Phase: board.GrantPending, Generation: 3, AgentHighWater: 2}, nil
	}
	if _, err := agent.Reconcile(context.Background()); !errors.Is(err, boardclient.ErrStaleLease) {
		t.Fatalf("GrantPending nil lease err = %v, want ErrStaleLease", err)
	}

	// GrantPending with Advance error propagates.
	hw.advanceErr = errors.New("readonly fs")
	cli.statusFn = func(_ context.Context, boardID string) (board.Snapshot, error) {
		return board.Snapshot{
			BoardID: boardID, Phase: board.GrantPending, Generation: 3, AgentHighWater: 2,
			Lease: &board.Lease{ID: "01234567-89ab-7def-8123-456789abcdef", Generation: 3, DeadlineVersion: 1, ExpiresAt: now.Add(10 * time.Minute)},
		}, nil
	}
	if _, err := agent.Reconcile(context.Background()); err == nil {
		t.Fatal("expected error on highWater.Advance failure")
	}
	hw.advanceErr = nil

	// GrantPending ack error propagates.
	ackErr := errors.New("ack rejected")
	cli.ackFn = func(_ context.Context, _ boardclient.LeaseToken) (board.Snapshot, error) {
		return board.Snapshot{}, ackErr
	}
	if _, err := agent.Reconcile(context.Background()); !errors.Is(err, ackErr) {
		t.Fatalf("ack error = %v, want %v", err, ackErr)
	}

	// GrantPending ack succeeds and seeds deadline fence, then refreshes deadline version, then rejects regression.
	leaseID := "01234567-89ab-7def-8123-456789abcdef"
	cli.ackFn = func(_ context.Context, _ boardclient.LeaseToken) (board.Snapshot, error) {
		return w37ActiveSnap("ek-ra8d2", leaseID, 3, 1, now.Add(10*time.Minute)), nil
	}
	if _, err := agent.Reconcile(context.Background()); err != nil {
		t.Fatalf("GrantPending happy path err = %v", err)
	}

	// Active snapshot with same deadline version is a no-op; higher version refreshes; lower version fails with StaleGeneration.
	if err := agent.refreshDeadlineFence(w37ActiveSnap("ek-ra8d2", leaseID, 3, 1, now.Add(10*time.Minute))); err != nil {
		t.Fatalf("same-version refreshDeadlineFence err = %v", err)
	}
	if err := agent.refreshDeadlineFence(w37ActiveSnap("ek-ra8d2", leaseID, 3, 2, now.Add(15*time.Minute))); err != nil {
		t.Fatalf("next-version refreshDeadlineFence err = %v", err)
	}
	if err := agent.refreshDeadlineFence(w37ActiveSnap("ek-ra8d2", leaseID, 3, 1, now.Add(10*time.Minute))); err == nil {
		t.Fatal("expected StaleGeneration on regressed deadline version")
	}
	if err := agent.refreshDeadlineFence(board.Snapshot{BoardID: "ek-ra8d2", Phase: board.Ready}); err == nil {
		t.Fatal("expected RecoveryNecessary on non-active snapshot")
	}

	// YieldRequested with mismatched AgentHighWater calls ObserveAgentGeneration.
	cli.statusFn = func(_ context.Context, boardID string) (board.Snapshot, error) {
		s := w37ActiveSnap(boardID, leaseID, 3, 2, now.Add(15*time.Minute))
		s.Phase = board.YieldRequested
		s.AgentHighWater = 2
		return s, nil
	}
	if _, err := agent.Reconcile(context.Background()); err != nil {
		t.Fatalf("YieldRequested mismatch reconcile err = %v", err)
	}
	if cli.observeCalls != 2 {
		t.Fatalf("observeCalls = %d, want 2", cli.observeCalls)
	}

	// Idle phase clears deadline fence.
	cli.statusFn = func(_ context.Context, boardID string) (board.Snapshot, error) {
		return board.Snapshot{BoardID: boardID, Phase: board.Ready, Generation: 3, AgentHighWater: 3}, nil
	}
	if _, err := agent.Reconcile(context.Background()); err != nil {
		t.Fatalf("Idle reconcile err = %v", err)
	}
	if agent.fence != nil {
		t.Fatal("expected fence cleared when board transitions to Idle")
	}
}

func TestW37BoardAgentRunSegmentClaimCompleteAndFileState(t *testing.T) {
	now := time.Date(2026, 12, 25, 11, 25, 0, 0, time.UTC)
	leaseID := "01234567-89ab-7def-8123-456789abcdef"
	attemptID := "01234567-89ab-7def-8123-456789abcde2"
	token := boardclient.LeaseToken{BoardID: "ek-ra8d2", LeaseID: leaseID, Generation: 4}

	// Minimal client does not implement segment/claim/complete interfaces.
	minHW := &w37HighWater{val: 4}
	minAgent, err := New("ek-ra8d2", &w37MinimalControlClient{}, minHW, time.Second)
	if err != nil {
		t.Fatalf("New(minimal) err = %v", err)
	}
	if _, err := minAgent.ClaimNextHILAttempt(context.Background(), token, "star", 4, 1024, 0.1, nil); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("ClaimNextHILAttempt on minimal client err = %v, want errInvalidAgent", err)
	}
	if _, err := minAgent.RunSegment(context.Background(), token, attemptID, "k", time.Second, 0, func(context.Context) error { return nil }); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("RunSegment on minimal client err = %v, want errInvalidAgent", err)
	}
	_, validTask, _, _, _ := makeValidHILFixture(t, "ek-ra8d2", now)
	assignment := store.BoardHILAssignment{
		Attempt: store.Attempt{ID: attemptID},
		Task:    validTask,
	}
	completion := store.BoardHILCompletion{
		AttemptID:  attemptID,
		LeaseID:    leaseID,
		Generation: 4,
	}
	if err := minAgent.CompleteHILAttempt(context.Background(), token, assignment, completion); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("CompleteHILAttempt on minimal client err = %v, want errInvalidAgent", err)
	}

	// Full client: test argument guards, BeginSegment failure, elapsed bound, high-water drift, and yielded/failed outcomes.
	fullCli := &w37FullClient{}
	fullCli.statusFn = func(_ context.Context, boardID string) (board.Snapshot, error) {
		return w37ActiveSnap(boardID, leaseID, 4, 1, now.Add(15*time.Minute)), nil
	}
	hw := &w37HighWater{val: 4}
	agent, err := New("ek-ra8d2", fullCli, hw, time.Second)
	if err != nil {
		t.Fatalf("New(full) err = %v", err)
	}
	var clockMu sync.Mutex
	curTime := now
	agent.clock = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	// Invalid RunSegment bounds/args.
	if _, err := agent.RunSegment(context.Background(), token, attemptID, "k", 0, 0, func(context.Context) error { return nil }); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("RunSegment bound=0 err = %v, want errInvalidAgent", err)
	}
	if _, err := agent.RunSegment(context.Background(), token, attemptID, "k", maxBoardOperation+time.Second, 0, func(context.Context) error { return nil }); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("RunSegment bound>max err = %v, want errInvalidAgent", err)
	}
	if _, err := agent.RunSegment(context.Background(), token, attemptID, "k", time.Second, -time.Second, func(context.Context) error { return nil }); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("RunSegment negative margin err = %v, want errInvalidAgent", err)
	}
	if _, err := agent.RunSegment(context.Background(), token, attemptID, "k", time.Second, 0, nil); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("RunSegment nil op err = %v, want errInvalidAgent", err)
	}

	// CanStartSegment invalid token & high-water mismatch.
	if err := agent.CanStartSegment(context.Background(), boardclient.LeaseToken{BoardID: "other"}, time.Second, 0); err == nil {
		t.Fatal("expected CanStartSegment error for mismatched boardID")
	}

	// BeginSegment error propagates cleanly without FinishSegment.
	beginSentinel := errors.New("begin rejected")
	fullCli.beginFn = func(_ context.Context, _ boardclient.LeaseToken, _, _ string, _, _ time.Duration) (store.BoardSegment, error) {
		return store.BoardSegment{}, beginSentinel
	}
	if _, err := agent.RunSegment(context.Background(), token, attemptID, "k", 5*time.Second, time.Second, func(context.Context) error { return nil }); !errors.Is(err, beginSentinel) {
		t.Fatalf("BeginSegment err = %v, want %v", err, beginSentinel)
	}

	// Bound exhausted during BeginSegment triggers DeadlineExceeded + FinishSegment("failed").
	fullCli.beginFn = func(_ context.Context, _ boardclient.LeaseToken, _, _ string, _, _ time.Duration) (store.BoardSegment, error) {
		clockMu.Lock()
		curTime = curTime.Add(10 * time.Second)
		clockMu.Unlock()
		return store.BoardSegment{ID: "01234567-89ab-7def-8123-456789abcde3"}, nil
	}
	if _, err := agent.RunSegment(context.Background(), token, attemptID, "k", 5*time.Second, time.Second, func(context.Context) error { return nil }); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("elapsed bound err = %v, want DeadlineExceeded", err)
	}
	clockMu.Lock()
	curTime = now
	clockMu.Unlock()

	// HighWater drift during BeginSegment triggers ErrStaleLease + FinishSegment("failed").
	fullCli.beginFn = func(_ context.Context, _ boardclient.LeaseToken, _, _ string, _, _ time.Duration) (store.BoardSegment, error) {
		_ = hw.Advance(5)
		return store.BoardSegment{ID: "01234567-89ab-7def-8123-456789abcde4"}, nil
	}
	if _, err := agent.RunSegment(context.Background(), token, attemptID, "k", 5*time.Second, time.Second, func(context.Context) error { return nil }); !errors.Is(err, boardclient.ErrStaleLease) {
		t.Fatalf("hw drift err = %v, want ErrStaleLease", err)
	}
	hw.mu.Lock()
	hw.val = 4
	hw.mu.Unlock()

	// Parent context canceled inside operation marks segment outcome "yielded".
	fullCli.beginFn = nil
	fullCli.finishOutcomes = nil
	opCtx, opCancel := context.WithCancel(context.Background())
	_, err = agent.RunSegment(opCtx, token, attemptID, "k", 5*time.Second, time.Second, func(_ context.Context) error {
		opCancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("yielded op err = %v, want context.Canceled", err)
	}
	if len(fullCli.finishOutcomes) != 1 || fullCli.finishOutcomes[0] != "yielded" {
		t.Fatalf("finishOutcomes = %v, want [yielded]", fullCli.finishOutcomes)
	}

	// ClaimNextHILAttempt & CompleteHILAttempt invalid args + happy paths.
	if _, err := agent.ClaimNextHILAttempt(context.Background(), boardclient.LeaseToken{BoardID: "ek-ra8d2", LeaseID: "bad"}, "star", 4, 1024, 0.1, nil); !errors.Is(err, errInvalidAgent) {
		t.Fatalf("ClaimNextHILAttempt invalid lease err = %v", err)
	}
	if _, err := agent.ClaimNextHILAttempt(context.Background(), token, "star", 4, 1024, 0.1, nil); err != nil {
		t.Fatalf("ClaimNextHILAttempt happy err = %v", err)
	}
	if err := agent.CompleteHILAttempt(context.Background(), token, assignment, completion); err != nil {
		t.Fatalf("CompleteHILAttempt happy err = %v", err)
	}

	// FileHighWater validation & rollback/idempotent advance.
	stateDir := newPrivateStateDir(t)
	if _, err := NewFileHighWater("", "ek-ra8d2"); !errors.Is(err, errUnsafeState) {
		t.Fatalf("NewFileHighWater empty path err = %v", err)
	}
	if _, err := NewFileHighWater(filepath.Join(stateDir, "s"), "bad/id"); !errors.Is(err, errUnsafeState) {
		t.Fatalf("NewFileHighWater bad board err = %v", err)
	}
	fhw, err := NewFileHighWater(filepath.Join(stateDir, "gen.state"), "ek-ra8d2")
	if err != nil {
		t.Fatalf("NewFileHighWater err = %v", err)
	}
	if err := fhw.Advance(0); !errors.Is(err, errGenerationInvalid) {
		t.Fatalf("Advance(0) err = %v, want errGenerationInvalid", err)
	}
	if err := fhw.Advance(7); err != nil {
		t.Fatalf("Advance(7) err = %v", err)
	}
	if err := fhw.Advance(7); err != nil {
		t.Fatalf("idempotent Advance(7) err = %v", err)
	}
	if err := fhw.Advance(6); !errors.Is(err, errGenerationRollback) {
		t.Fatalf("rollback Advance(6) err = %v, want errGenerationRollback", err)
	}
	// Replace file with directory to exercise non-regular path check.
	dirPath := filepath.Join(stateDir, "not-a-file")
	if err := os.Mkdir(dirPath, 0o700); err != nil {
		t.Fatalf("mkdir err = %v", err)
	}
	if _, err := NewFileHighWater(dirPath, "ek-ra8d2"); !errors.Is(err, errUnsafeState) {
		t.Fatalf("NewFileHighWater(dir) err = %v, want errUnsafeState", err)
	}
}

func TestW37BoardAgentConcurrentReconcileAndRunSegmentRace(t *testing.T) {
	now := time.Date(2026, 12, 25, 11, 30, 0, 0, time.UTC)
	leaseID := "01234567-89ab-7def-8123-456789abcdef"
	attemptID := "01234567-89ab-7def-8123-456789abcde9"
	token := boardclient.LeaseToken{BoardID: "ek-ra8d2", LeaseID: leaseID, Generation: 9}

	cli := &w37FullClient{}
	cli.statusFn = func(_ context.Context, boardID string) (board.Snapshot, error) {
		return w37ActiveSnap(boardID, leaseID, 9, 1, now.Add(20*time.Minute)), nil
	}
	hw := &w37HighWater{val: 9}
	agent, err := New("ek-ra8d2", cli, hw, time.Second)
	if err != nil {
		t.Fatalf("New() err = %v", err)
	}
	agent.clock = func() time.Time { return now }

	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				if (id+i)%2 == 0 {
					if _, rErr := agent.Reconcile(context.Background()); rErr != nil {
						errCh <- rErr
						return
					}
				} else {
					if _, sErr := agent.RunSegment(context.Background(), token, attemptID, "seg", 2*time.Second, time.Second, func(context.Context) error {
						return nil
					}); sErr != nil {
						errCh <- sErr
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent boardagent error: %v", err)
	}
}

func FuzzBoardAgentIDAndFenceTransitionsW37(f *testing.F) {
	f.Add("ek-ra8d2", uint64(1), uint64(1), uint64(2))
	f.Add("bad/board", uint64(2), uint64(3), uint64(1))
	f.Add("fpb_ra8e1.revA", uint64(5), uint64(1), uint64(1))
	f.Fuzz(func(t *testing.T, boardID string, gen, verA, verB uint64) {
		ok := validBoardID(boardID)
		if ok && (len(boardID) == 0 || len(boardID) > 128) {
			t.Fatalf("validBoardID accepted invalid length %d", len(boardID))
		}
		if !ok || gen == 0 {
			return
		}
		now := time.Date(2026, 12, 25, 11, 35, 0, 0, time.UTC)
		agent, err := New(boardID, &w37MinimalControlClient{}, &w37HighWater{val: gen}, time.Second)
		if err != nil {
			t.Fatalf("New(%q) unexpected error: %v", boardID, err)
		}
		agent.clock = func() time.Time { return now }
		leaseID := "01234567-89ab-7def-8123-456789abcdef"
		if verA > 0 {
			_ = agent.refreshDeadlineFence(w37ActiveSnap(boardID, leaseID, gen, verA, now.Add(10*time.Minute)))
		}
		if verB > 0 {
			errB := agent.refreshDeadlineFence(w37ActiveSnap(boardID, leaseID, gen, verB, now.Add(12*time.Minute)))
			if verA > 0 && verB < verA && errB == nil {
				t.Fatalf("expected regression error for verA=%d -> verB=%d", verA, verB)
			}
		}
	})
}
