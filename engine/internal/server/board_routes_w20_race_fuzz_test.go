// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/boardapi"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type fakeBoardStoreW20 struct {
	mu           sync.Mutex
	actor        store.BoardActor
	authErr      error
	snap         board.Snapshot
	getErr       error
	applyErr     error
	challenge    store.NeutralChallenge
	challengeErr error
	segErr       error
	lastCmd      board.Command
	deniedCalls  int
}

func (f *fakeBoardStoreW20) AuthorizeBoardPeer(context.Context, *tls.ConnectionState, string, string) (store.BoardActor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.actor, f.authErr
}

func (f *fakeBoardStoreW20) GetBoard(context.Context, string) (board.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snap, f.getErr
}

func (f *fakeBoardStoreW20) ApplyBoardCommand(_ context.Context, _ store.BoardActor, cmd board.Command, _ uint64, _ *store.NeutralSubmission, _ store.NeutralReceiptVerifier, _ time.Time) (board.Snapshot, []board.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastCmd = cmd
	if f.applyErr != nil {
		return board.Snapshot{}, nil, f.applyErr
	}
	return f.snap, []board.Event{{Kind: "applied"}}, nil
}

func (f *fakeBoardStoreW20) IssueBoardNeutralChallenge(context.Context, store.BoardActor, uint64, string) (store.NeutralChallenge, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.challenge, f.challengeErr
}

func (f *fakeBoardStoreW20) AuditDenied(context.Context, string, string, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deniedCalls++
	return nil
}

func (f *fakeBoardStoreW20) BeginBoardSegment(_ context.Context, _ store.BoardActor, _ uint64, token board.Token, attemptID, key string, bound, recoveryMargin time.Duration) (store.BoardSegment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.segErr != nil {
		return store.BoardSegment{}, f.segErr
	}
	now := time.Now().UTC()
	return store.BoardSegment{
		ID:               "0195b6a0-0000-7000-8000-000000000099",
		BoardID:          token.BoardID,
		LeaseID:          token.LeaseID,
		Generation:       token.Generation,
		AttemptID:        attemptID,
		Key:              key,
		StartedAt:        now,
		DeadlineAt:       now.Add(bound),
		RecoveryMarginMS: uint64(recoveryMargin / time.Millisecond),
	}, nil
}

func (f *fakeBoardStoreW20) FinishBoardSegment(context.Context, store.BoardActor, string, board.Token, string, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.segErr
}

type fakeNeutralVerifierW20 struct{}

func (fakeNeutralVerifierW20) VerifyNeutralReceipt(context.Context, store.NeutralChallenge, []byte) error {
	return nil
}

type fakeYieldBudgetStoreW20 struct {
	cohort  board.YieldCohort
	bounds  board.DeclaredHandoffBounds
	samples []board.YieldSample
	workErr error
	histErr error
}

func (f *fakeYieldBudgetStoreW20) HeldYieldWork(context.Context, board.Snapshot) (board.YieldCohort, board.DeclaredHandoffBounds, error) {
	return f.cohort, f.bounds, f.workErr
}

func (f *fakeYieldBudgetStoreW20) YieldHistory(context.Context, board.YieldCohort, time.Time) ([]board.YieldSample, error) {
	return f.samples, f.histErr
}

func doBoardHTTP(mux *http.ServeMux, method, path string, body any) *httptest.ResponseRecorder {
	var rdr *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = bytes.NewReader(raw)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestServerRegisterBoardRoutesAndYieldBudget(t *testing.T) {
	st := &fakeBoardStoreW20{}
	if err := registerBoardRoutes(nil, st, nil, "bsikar/ra8-ci"); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("nil mux = %v", err)
	}
	if err := registerBoardRoutes(http.NewServeMux(), nil, nil, "bsikar/ra8-ci"); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("nil store = %v", err)
	}
	if err := registerBoardRoutes(http.NewServeMux(), st, nil, " bsikar/ra8-ci "); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("untrimmed repo = %v", err)
	}
	if err := registerBoardRoutes(http.NewServeMux(), st, nil, ""); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("empty repo without policy map = %v", err)
	}
	if err := registerBoardRoutes(http.NewServeMux(), st, nil, "bsikar/ra8-ci", boardAuthPolicy{}, boardAuthPolicy{}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("two policies = %v", err)
	}
	if err := registerBoardRoutes(http.NewServeMux(), st, nil, "", boardAuthPolicy{Repositories: map[string]string{"bad/id": "bsikar/ra8-ci"}}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("bad board id in policy = %v", err)
	}
	if err := registerBoardRoutes(http.NewServeMux(), st, nil, "bsikar/ra8-ci", boardAuthPolicy{HeartbeatInterval: -time.Second}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("negative heartbeat interval = %v", err)
	}

	if newStoreYieldBudget(nil) != nil {
		t.Fatal("newStoreYieldBudget(nil) should return nil")
	}
	var nilBudget *storeYieldBudget
	if _, err := nilBudget.HandoffBudget(context.Background(), board.Snapshot{}); !errors.Is(err, store.ErrUnavailable) {
		t.Fatalf("nil storeYieldBudget = %v", err)
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	ybStore := &fakeYieldBudgetStoreW20{
		cohort: board.YieldCohort{BoardID: "ek-ra8d2", BoardModel: "ek-ra8d2", FixtureRevision: "rev-1", TaskName: "hil-test", CatalogDigest: strings.Repeat("a", 64), ImageSHA256: strings.Repeat("b", 64)},
		bounds: board.DeclaredHandoffBounds{SafeStepBound: 10 * time.Second, RestoreProbeBound: 5 * time.Second},
	}
	yb := newStoreYieldBudget(ybStore)
	if yb.clock().IsZero() {
		t.Fatal("default clock returned zero time")
	}
	yb.now = func() time.Time { return now }
	gotBudget, err := yb.HandoffBudget(context.Background(), board.Snapshot{BoardID: "ek-ra8d2"})
	if err != nil || gotBudget.Cohort.BoardModel != "ek-ra8d2" || gotBudget.Bounds.SafeStepBound != 10*time.Second {
		t.Fatalf("HandoffBudget valid = (%+v, %v)", gotBudget, err)
	}
	ybStore.workErr = store.ErrNotFound
	if _, err := yb.HandoffBudget(context.Background(), board.Snapshot{}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("HandoffBudget workErr = %v", err)
	}
	ybStore.workErr = nil
	ybStore.histErr = store.ErrUnavailable
	if _, err := yb.HandoffBudget(context.Background(), board.Snapshot{}); !errors.Is(err, store.ErrUnavailable) {
		t.Fatalf("HandoffBudget histErr = %v", err)
	}
}

func TestServerBoardRoutesEndToEndAndRace(t *testing.T) {
	now := time.Now().UTC()
	reqID, _ := store.NewID()
	leaseID, _ := store.NewID()
	challID, _ := store.NewID()
	attemptID, _ := store.NewID()
	segID, _ := store.NewID()
	waiterHumanID, _ := store.NewID()
	waiterCIID, _ := store.NewID()
	waiterHumanLeaseID, _ := store.NewID()
	waiterCILeaseID, _ := store.NewID()

	st := &fakeBoardStoreW20{
		snap: board.Snapshot{
			BoardID:        "ek-ra8d2",
			Phase:          board.Active,
			Version:        3,
			Generation:     2,
			AgentHighWater: 2,
			NextSequence:   3,
			Lease: &board.Lease{
				ID:                leaseID,
				WaiterID:          reqID,
				Holder:            "holder-1",
				Class:             board.ClassCI,
				Generation:        2,
				DeadlineVersion:   1,
				Reason:            "ci-run",
				GrantedAt:         now,
				RequestedDuration: 10 * time.Minute,
				ExpiresAt:         now.Add(10 * time.Minute),
			},
			Queue: []board.Waiter{
				{ID: waiterHumanID, LeaseID: waiterHumanLeaseID, Holder: "h1", Class: board.ClassHuman, Sequence: 1, QueuedAt: now, Duration: 5 * time.Minute, Reason: "debug"},
				{ID: waiterCIID, LeaseID: waiterCILeaseID, Holder: "ci", Class: board.ClassCI, Sequence: 2, QueuedAt: now, Duration: 5 * time.Minute, Reason: "pr"},
			},
		},
		challenge: store.NeutralChallenge{ID: challID, BoardID: "ek-ra8d2", Purpose: "release"},
	}

	if yieldDispatch(st.snap, waiterHumanID) != board.YieldOperator {
		t.Fatal("human waiter should map to YieldOperator")
	}
	if yieldDispatch(st.snap, waiterCIID) != board.YieldAutomatic || yieldDispatch(st.snap, "missing") != board.YieldAutomatic {
		t.Fatal("non-human/unknown waiter should map to YieldAutomatic")
	}

	ybStore := &fakeYieldBudgetStoreW20{
		cohort: board.YieldCohort{BoardID: "ek-ra8d2", BoardModel: "ek-ra8d2", FixtureRevision: "rev-1", TaskName: "hil-test", CatalogDigest: strings.Repeat("a", 64), ImageSHA256: strings.Repeat("b", 64)},
		bounds: board.DeclaredHandoffBounds{SafeStepBound: 10 * time.Second, RestoreProbeBound: 5 * time.Second},
	}
	mux := http.NewServeMux()
	if err := registerBoardRoutes(mux, st, fakeNeutralVerifierW20{}, "bsikar/ra8-ci", boardAuthPolicy{
		YieldBudget:       newStoreYieldBudget(ybStore),
		HeartbeatInterval: 30 * time.Second,
	}); err != nil {
		t.Fatalf("registerBoardRoutes = %v", err)
	}

	// Status & liveness
	if rec := doBoardHTTP(mux, http.MethodGet, "/v1/boards/ek-ra8d2", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d %s", rec.Code, rec.Body.String())
	}
	if rec := doBoardHTTP(mux, http.MethodGet, "/v1/boards/ek-ra8d2/liveness", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET liveness = %d %s", rec.Code, rec.Body.String())
	}

	// Take valid & invalid
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/take", boardapi.TakeRequest{
		ExpectedVersion: 3, RequestID: reqID, LeaseID: leaseID, Class: "human", Why: "debug", DurationSeconds: 60,
	}); rec.Code != http.StatusOK {
		t.Fatalf("POST take valid = %d %s", rec.Code, rec.Body.String())
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/take", boardapi.TakeRequest{
		ExpectedVersion: 3, RequestID: reqID, LeaseID: reqID, Class: "bogus", Why: " ", DurationSeconds: 0,
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST take invalid = %d, want 400", rec.Code)
	}

	// Cancel, checkpoint, free, extend, heartbeat, challenge
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/waiters/"+waiterHumanID+"/cancel", boardapi.VersionRequest{ExpectedVersion: 3}); rec.Code != http.StatusOK {
		t.Fatalf("POST cancel = %d", rec.Code)
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/waiters/bad-id/cancel", boardapi.VersionRequest{ExpectedVersion: 3}); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST cancel bad id = %d", rec.Code)
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/checkpoint", boardapi.LeaseCommandRequest{ExpectedVersion: 3, LeaseID: leaseID, Generation: 2}); rec.Code != http.StatusOK {
		t.Fatalf("POST checkpoint = %d", rec.Code)
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/checkpoint", boardapi.LeaseCommandRequest{ExpectedVersion: 3, LeaseID: "bad"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST checkpoint invalid = %d", rec.Code)
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/leases/"+leaseID+"/free", boardapi.FreeRequest{
		ExpectedVersion: 3, Generation: 2, ChallengeID: challID, Receipt: []byte("sig"),
	}); rec.Code != http.StatusOK {
		t.Fatalf("POST free = %d %s", rec.Code, rec.Body.String())
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/leases/"+leaseID+"/free", boardapi.FreeRequest{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST free invalid = %d", rec.Code)
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/leases/"+leaseID+"/extend", boardapi.ExtendRequest{
		ExpectedVersion: 3, Generation: 2, NewExpiry: now.Add(15 * time.Minute), Why: "more time",
	}); rec.Code != http.StatusOK {
		t.Fatalf("POST extend = %d", rec.Code)
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/leases/"+leaseID+"/extend", boardapi.ExtendRequest{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST extend invalid = %d", rec.Code)
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/leases/"+leaseID+"/heartbeat", boardapi.HeartbeatRequest{
		ExpectedVersion: 3, Generation: 2,
	}); rec.Code != http.StatusOK {
		t.Fatalf("POST heartbeat = %d %s", rec.Code, rec.Body.String())
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/leases/bad-id/heartbeat", boardapi.HeartbeatRequest{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST heartbeat invalid = %d", rec.Code)
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/neutral-challenge", boardapi.ChallengeRequest{
		ExpectedVersion: 3, Purpose: "release",
	}); rec.Code != http.StatusCreated {
		t.Fatalf("POST challenge = %d %s", rec.Code, rec.Body.String())
	}

	// Agent ack, observe, unavailable, recovery start/complete, quarantine
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/agent/ack", boardapi.AckRequest{
		ExpectedVersion: 3, Generation: 2, InstalledGeneration: 2, LeaseID: leaseID,
	}); rec.Code != http.StatusOK {
		t.Fatalf("POST agent/ack = %d", rec.Code)
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/agent/observe", boardapi.ObserveRequest{
		ExpectedVersion: 3, HighWater: 2,
	}); rec.Code != http.StatusOK {
		t.Fatalf("POST agent/observe = %d", rec.Code)
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/agent/unavailable", boardapi.ReasonRequest{
		ExpectedVersion: 3, Why: "lost usb",
	}); rec.Code != http.StatusOK {
		t.Fatalf("POST agent/unavailable = %d", rec.Code)
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/recovery/start", boardapi.RecoveryStartRequest{
		ExpectedVersion: 3, PlanID: segID, Why: "reset",
	}); rec.Code != http.StatusOK {
		t.Fatalf("POST recovery/start = %d", rec.Code)
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/recovery/complete", boardapi.RecoveryCompleteRequest{
		ExpectedVersion: 3, ChallengeID: challID, Receipt: []byte("sig"),
	}); rec.Code != http.StatusOK {
		t.Fatalf("POST recovery/complete = %d", rec.Code)
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/quarantine", boardapi.ReasonRequest{
		ExpectedVersion: 3, Why: "faulty power",
	}); rec.Code != http.StatusOK {
		t.Fatalf("POST quarantine = %d", rec.Code)
	}

	// Yield (version mismatch 409 + valid 200)
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/yield", boardapi.YieldRequest{
		ExpectedVersion: 99, WaiterID: waiterHumanID,
	}); rec.Code != http.StatusConflict {
		t.Fatalf("POST yield stale version = %d, want 409", rec.Code)
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/yield", boardapi.YieldRequest{
		ExpectedVersion: 3, WaiterID: waiterHumanID,
	}); rec.Code != http.StatusOK {
		t.Fatalf("POST yield valid = %d %s", rec.Code, rec.Body.String())
	}

	// Segments begin & finish
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/segments/begin", boardapi.SegmentBeginRequest{
		ExpectedVersion: 3, LeaseID: leaseID, AttemptID: attemptID, Generation: 2, Key: "flash", BoundMilliseconds: 5000, RecoveryMarginMS: 1000,
	}); rec.Code != http.StatusCreated {
		t.Fatalf("POST segments/begin = %d %s", rec.Code, rec.Body.String())
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/segments/begin", boardapi.SegmentBeginRequest{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST segments/begin invalid = %d", rec.Code)
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/segments/"+segID+"/finish", boardapi.SegmentFinishRequest{
		LeaseID: leaseID, AttemptID: attemptID, Generation: 2, Outcome: "completed",
	}); rec.Code != http.StatusOK {
		t.Fatalf("POST segments/finish = %d %s", rec.Code, rec.Body.String())
	}
	if rec := doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/segments/not-uuid/finish", boardapi.SegmentFinishRequest{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST segments/finish bad id = %d", rec.Code)
	}

	// Unconfigured verifier / yield budget 503 checks
	bareMux := http.NewServeMux()
	if err := registerBoardRoutes(bareMux, st, nil, "bsikar/ra8-ci"); err != nil {
		t.Fatalf("registerBoardRoutes bare = %v", err)
	}
	if rec := doBoardHTTP(bareMux, http.MethodPost, "/v1/boards/ek-ra8d2/leases/"+leaseID+"/free", boardapi.FreeRequest{}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("bare free = %d, want 503", rec.Code)
	}
	if rec := doBoardHTTP(bareMux, http.MethodPost, "/v1/boards/ek-ra8d2/neutral-challenge", boardapi.ChallengeRequest{}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("bare challenge = %d, want 503", rec.Code)
	}
	if rec := doBoardHTTP(bareMux, http.MethodPost, "/v1/boards/ek-ra8d2/yield", boardapi.YieldRequest{WaiterID: waiterHumanID}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("bare yield = %d, want 503", rec.Code)
	}

	// Concurrent -race sweep across live mux
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = doBoardHTTP(mux, http.MethodGet, "/v1/boards/ek-ra8d2", nil)
			_ = doBoardHTTP(mux, http.MethodGet, "/v1/boards/ek-ra8d2/liveness", nil)
			_ = doBoardHTTP(mux, http.MethodPost, "/v1/boards/ek-ra8d2/leases/"+leaseID+"/heartbeat", boardapi.HeartbeatRequest{ExpectedVersion: 3, Generation: 2})
		}()
	}
	wg.Wait()
}

func FuzzServerBoardIDAndTakeClassW20(f *testing.F) {
	f.Add("ek-ra8d2", "human")
	f.Add("bad/board", "agent")
	f.Add("", "ci")

	f.Fuzz(func(t *testing.T, boardID, class string) {
		if validHTTPBoardID(boardID) && (boardID == "" || len(boardID) > 128 || strings.ContainsAny(boardID, "/ \t\r\n")) {
			t.Fatalf("validHTTPBoardID accepted invalid %q", boardID)
		}
		c := takeClass(class)
		if c != 0 && class != "human" && class != "ci" && class != "agent" {
			t.Fatalf("takeClass accepted unknown %q", class)
		}
	})
}
