// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/boardapi"
	"github.com/bsikar/ra8-ci/engine/internal/neutral"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type phase3BoardStore struct {
	mu           sync.Mutex
	boards       map[string]board.Snapshot
	authErrByID  map[string]error
	allowPublish bool
	auditErr     error
	auditCalls   []string
	listErr      error
	getErrByID   map[string]error
	challenges   map[string]store.NeutralChallenge
	lastCommand  board.Command
	challengeSeq int
}

func newPhase3BoardStore() *phase3BoardStore {
	return &phase3BoardStore{
		boards:      make(map[string]board.Snapshot),
		authErrByID: make(map[string]error),
		getErrByID:  make(map[string]error),
		challenges:  make(map[string]store.NeutralChallenge),
	}
}

func (s *phase3BoardStore) AuthorizeBoardPeer(_ context.Context, _ *tls.ConnectionState, _, boardID string) (store.BoardActor, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err, ok := s.authErrByID[boardID]; ok {
		return store.BoardActor{}, err
	}
	return store.BoardActor{}, nil
}

func (s *phase3BoardStore) CanPublishBoardTelemetry(store.BoardActor) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.allowPublish
}

func (s *phase3BoardStore) GetBoard(_ context.Context, boardID string) (board.Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err, ok := s.getErrByID[boardID]; ok {
		return board.Snapshot{}, err
	}
	snap, ok := s.boards[boardID]
	if !ok {
		return board.Snapshot{}, store.ErrNotFound
	}
	return snap, nil
}

func (s *phase3BoardStore) ListBoards(_ context.Context) ([]board.Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listErr != nil {
		return nil, s.listErr
	}
	out := make([]board.Snapshot, 0, len(s.boards))
	for _, snap := range s.boards {
		out = append(out, snap)
	}
	return out, nil
}

func (s *phase3BoardStore) ApplyBoardCommand(_ context.Context, _ store.BoardActor, cmd board.Command, expectedVersion uint64, sub *store.NeutralSubmission, verifier store.NeutralReceiptVerifier, now time.Time) (board.Snapshot, []board.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastCommand = cmd
	// Find the single active board or ek-ra8d2.
	boardID := "ek-ra8d2"
	snap, ok := s.boards[boardID]
	if !ok {
		var err error
		snap, err = board.New(boardID)
		if err != nil {
			return board.Snapshot{}, nil, err
		}
	}
	if snap.Version != expectedVersion {
		return snap, nil, store.ErrConflict
	}
	switch c := cmd.(type) {
	case board.Enqueue:
		c.Actor = "actor-test"
		if c.Waiter.Holder == "" {
			c.Waiter.Holder = "actor-test"
		}
		cmd = c
	case board.Release:
		c.Actor = "actor-test"
		if sub != nil && verifier != nil {
			ch, ok := s.challenges[sub.ChallengeID]
			if !ok {
				return snap, nil, store.ErrDenied
			}
			expectedPolicy := "full_reset"
			if board.HaltPreservedHandoffEligible(snap) {
				expectedPolicy = board.RestorePolicyHaltPreservedHuman
			}
			if ch.RestorePolicy != expectedPolicy {
				return snap, nil, store.ErrDenied
			}
			if err := verifier.VerifyNeutralReceipt(context.Background(), ch, sub.Receipt); err != nil {
				return snap, nil, store.ErrDenied
			}
			c.NeutralReceipt = "sha256:verified"
		}
		cmd = c
	case board.Extend:
		c.Actor = "actor-test"
		cmd = c
	case board.HolderHeartbeat:
		c.Actor = "actor-test"
		cmd = c
	}
	after, events, err := board.Apply(snap, cmd, now)
	if err != nil {
		return snap, events, err
	}
	s.boards[boardID] = after
	return after, events, nil
}

func (s *phase3BoardStore) IssueBoardNeutralChallenge(_ context.Context, _ store.BoardActor, expectedVersion uint64, purpose string) (store.NeutralChallenge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.challengeSeq++
	snap := s.boards["ek-ra8d2"]
	policy := "full_reset"
	if purpose == "release" && board.HaltPreservedHandoffEligible(snap) {
		policy = board.RestorePolicyHaltPreservedHuman
	}
	leaseID := ""
	if snap.Lease != nil {
		leaseID = snap.Lease.ID
	}
	now := time.Now().UTC()
	ch := store.NeutralChallenge{
		ID:              "01950000-0000-7000-8000-00000000000" + string(rune('0'+s.challengeSeq)),
		Nonce:           strings.Repeat("a", 64),
		BoardID:         snap.BoardID,
		Purpose:         purpose,
		LeaseID:         leaseID,
		Generation:      snap.Generation,
		SnapshotVersion: expectedVersion,
		AgentHighWater:  snap.AgentHighWater,
		FixtureRevision: "rev1",
		ProfileSHA256:   strings.Repeat("b", 64),
		RestorePolicy:   policy,
		IssuedAt:        now,
		ExpiresAt:       now.Add(30 * time.Second),
	}
	s.challenges[ch.ID] = ch
	return ch, nil
}

func (s *phase3BoardStore) AuditDenied(_ context.Context, _, action, target string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.auditCalls = append(s.auditCalls, action+"|"+target)
	return s.auditErr
}

type staticObserver struct {
	now time.Time
}

func (o staticObserver) ObserveNeutral(_ context.Context, c store.NeutralChallenge) (neutral.Observation, error) {
	obsNow := time.Now().UTC()
	return neutral.Observation{
		ChallengeID:     c.ID,
		Nonce:           c.Nonce,
		BoardID:         c.BoardID,
		LeaseID:         c.LeaseID,
		Generation:      c.Generation,
		AgentHighWater:  c.AgentHighWater,
		FixtureRevision: c.FixtureRevision,
		ProfileSHA256:   c.ProfileSHA256,
		Neutral:         true,
		ObservedAt:      obsNow,
		Evidence:        []byte("verified-neutral-evidence"),
	}, nil
}

func activeCISnapshot(now time.Time, withHumanInspect bool) board.Snapshot {
	snap := board.Snapshot{
		BoardID:        "ek-ra8d2",
		Phase:          board.Active,
		Generation:     1,
		AgentHighWater: 1,
		Version:        2,
		NextSequence:   1,
		Lease: &board.Lease{
			ID:                "01950000-0000-7000-8000-000000000010",
			WaiterID:          "01950000-0000-7000-8000-000000000011",
			Holder:            "ci-runner",
			Class:             board.ClassCI,
			Reason:            "ci hil job",
			Generation:        1,
			GrantedAt:         now.Add(-2 * time.Minute),
			ExpiresAt:         now.Add(18 * time.Minute),
			RequestedDuration: 20 * time.Minute,
			DeadlineVersion:   1,
		},
	}
	if withHumanInspect {
		snap.Phase = board.YieldRequested
		snap.Lease.YieldRequestedAt = now.Add(-30 * time.Second)
		snap.Lease.HandoffTarget = 45 * time.Second
		snap.Lease.HandoffCohort = board.YieldCohort{
			BoardID:         "ek-ra8d2",
			BoardModel:      "ek-ra8d2",
			FixtureRevision: "rev1",
			TaskName:        "hil-smoke",
			CatalogDigest:   strings.Repeat("c", 64),
		}
		snap.NextSequence = 2
		snap.Queue = []board.Waiter{{
			ID:            "01950000-0000-7000-8000-000000000020",
			LeaseID:       "01950000-0000-7000-8000-000000000021",
			Holder:        "alice",
			Class:         board.ClassHuman,
			Reason:        "inspect crash",
			Duration:      20 * time.Minute,
			Sequence:      2,
			QueuedAt:      now.Add(-30 * time.Second),
			RestorePolicy: board.RestorePolicyHaltPreservedHuman,
		}}
	}
	return snap
}

func activeHumanSnapshot(now time.Time) board.Snapshot {
	return board.Snapshot{
		BoardID:        "ek-ra8d2",
		Phase:          board.Active,
		Generation:     2,
		AgentHighWater: 2,
		Version:        4,
		NextSequence:   2,
		Lease: &board.Lease{
			ID:                "01950000-0000-7000-8000-000000000021",
			WaiterID:          "01950000-0000-7000-8000-000000000020",
			Holder:            "alice",
			Class:             board.ClassHuman,
			Reason:            "inspect crash",
			Generation:        2,
			GrantedAt:         now.Add(-2 * time.Minute),
			ExpiresAt:         now.Add(18 * time.Minute),
			RequestedDuration: 20 * time.Minute,
			DeadlineVersion:   1,
			RestorePolicy:     board.RestorePolicyHaltPreservedHuman,
		},
	}
}

func postJSON(t *testing.T, handler http.Handler, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestListBoardsAndOverviewEndpoints(t *testing.T) {
	now := time.Now().UTC()
	st := newPhase3BoardStore()
	st.boards["ek-ra8d2"] = activeCISnapshot(now, true)
	st.authErrByID["secret-board"] = store.ErrDenied

	mux := http.NewServeMux()
	h, err := registerBoardRoutesWithHandler(mux, st, nil, "", boardAuthPolicy{
		Repositories: map[string]string{
			"ek-ra8d2":     "bsikar/ra8-firmware",
			"fpb-ra8e1":    "bsikar/ra8-firmware",
			"secret-board": "bsikar/ra8-firmware",
		},
	})
	if err != nil {
		t.Fatalf("registerBoardRoutesWithHandler: %v", err)
	}
	h.telemetryHub.publish("ek-ra8d2", BoardTelemetryFrame{Channel: "vcom", Data: "boot ok\n"})

	// GET /v1/boards returns authorized boards (synthesizing ready for uninitialized fpb-ra8e1, filtering secret-board).
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/boards", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/boards status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var listResp boardListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	if len(listResp.Boards) != 2 {
		t.Fatalf("len(boards) = %d, want 2", len(listResp.Boards))
	}
	if listResp.Boards[0].BoardID != "ek-ra8d2" || !listResp.Boards[0].HaltPreservedHandoffEligible || listResp.Boards[0].Lease == nil || listResp.Boards[0].Lease.Class != "ci" {
		t.Fatalf("unexpected ek-ra8d2 summary: %+v", listResp.Boards[0])
	}
	if listResp.Boards[1].BoardID != "fpb-ra8e1" || listResp.Boards[1].Phase != board.Ready {
		t.Fatalf("unexpected fpb-ra8e1 summary: %+v", listResp.Boards[1])
	}

	// GET /v1/boards/{id}/overview returns full snapshot + liveness + waiters + yield + telemetry readiness.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/boards/ek-ra8d2/overview", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/boards/ek-ra8d2/overview status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var ov boardOverviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &ov); err != nil {
		t.Fatalf("decode overview response: %v", err)
	}
	if ov.BoardID != "ek-ra8d2" || !ov.Yield.Active || !ov.Yield.HaltPreservedHandoffEligible {
		t.Fatalf("unexpected yield overview: %+v", ov.Yield)
	}
	if ov.Yield.NextWaiterClass != "human_inspect" || ov.Yield.ExpectedNeutralAt == nil {
		t.Fatalf("expected human_inspect waiter and ExpectedNeutralAt, got %+v", ov.Yield)
	}
	if len(ov.Waiters) != 1 || ov.Waiters[0].Class != "human_inspect" || ov.Waiters[0].RestorePolicy != board.RestorePolicyHaltPreservedHuman {
		t.Fatalf("unexpected waiters: %+v", ov.Waiters)
	}
	if !ov.Telemetry.Ready || ov.Telemetry.FramesPublished != 1 || ov.Telemetry.LastFrameAt == nil ||
		ov.Telemetry.StreamURL != "/v1/boards/ek-ra8d2/telemetry/stream" ||
		ov.Telemetry.EventsStreamURL != "/v1/boards/ek-ra8d2/events/stream" {
		t.Fatalf("unexpected telemetry overview: %+v", ov.Telemetry)
	}

	// Denied board on overview returns 404.
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/boards/secret-board/overview", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("denied board overview status = %d, want 404", rec.Code)
	}

	// Empty grant map denies GET /v1/boards with 404 and audits denial.
	emptyMux := http.NewServeMux()
	emptyStore := newPhase3BoardStore()
	if err := registerBoardRoutes(emptyMux, emptyStore, nil, "", boardAuthPolicy{Repositories: map[string]string{}}); err != nil {
		t.Fatalf("register empty grant map: %v", err)
	}
	rec = httptest.NewRecorder()
	emptyMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/boards", nil))
	if rec.Code != http.StatusNotFound || len(emptyStore.auditCalls) != 1 {
		t.Fatalf("empty grant map list status=%d audits=%v, want 404 + 1 audit", rec.Code, emptyStore.auditCalls)
	}

	// Audit failure fails closed with 503.
	emptyStore.auditErr = store.ErrUnavailable
	rec = httptest.NewRecorder()
	emptyMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/boards", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("audit failure list status = %d, want 503", rec.Code)
	}

	// Single-repository fallback uses boardLister.
	listerMux := http.NewServeMux()
	listerStore := newPhase3BoardStore()
	listerStore.boards["ek-ra8d2"] = activeHumanSnapshot(now)
	if err := registerBoardRoutes(listerMux, listerStore, nil, "bsikar/ra8-firmware"); err != nil {
		t.Fatalf("register lister routes: %v", err)
	}
	rec = httptest.NewRecorder()
	listerMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/boards", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("lister GET /v1/boards status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var listerResp boardListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &listerResp); err != nil {
		t.Fatalf("decode lister response: %v", err)
	}
	if len(listerResp.Boards) != 1 || listerResp.Boards[0].Lease.Class != "human_inspect" {
		t.Fatalf("unexpected lister boards: %+v", listerResp.Boards)
	}
	listerStore.listErr = store.ErrUnavailable
	rec = httptest.NewRecorder()
	listerMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/boards", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("lister unavailable status = %d, want 503", rec.Code)
	}

	// Auth unavailable during listBoards fails closed with 503.
	st.authErrByID["ek-ra8d2"] = store.ErrUnavailable
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/boards", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("auth unavailable list status = %d, want 503", rec.Code)
	}
}

func TestHaltPreservedHumanHTTPEnforcementAndEd25519Receipt(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Now().UTC()
	keyringPath := filepath.Join(t.TempDir(), "keyring.json")
	keyringBytes, _ := json.Marshal(map[string]any{
		"schema_version": 1,
		"agents": []map[string]string{{
			"key_id":            "bench-key",
			"public_key_base64": base64.StdEncoding.EncodeToString(pub),
		}},
	})
	if err := os.WriteFile(keyringPath, keyringBytes, 0o600); err != nil {
		t.Fatalf("write keyring: %v", err)
	}
	verifier, err := neutral.LoadVerifierFile(keyringPath)
	if err != nil {
		t.Fatalf("LoadVerifierFile: %v", err)
	}
	producer, err := neutral.NewProducer("bench-key", priv, staticObserver{now: now}, nil)
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}

	st := newPhase3BoardStore()
	st.boards["ek-ra8d2"] = activeCISnapshot(now, false)
	mux := http.NewServeMux()
	if err := registerBoardRoutes(mux, st, verifier, "", boardAuthPolicy{
		Repositories: map[string]string{"ek-ra8d2": "bsikar/ra8-firmware"},
	}); err != nil {
		t.Fatalf("registerBoardRoutes: %v", err)
	}

	// 1. Reject halt_preserved_human on CI/agent class and invalid restore policies.
	badTake := postJSON(t, mux, "/v1/boards/ek-ra8d2/take", boardapi.TakeRequest{
		ExpectedVersion: 2, RequestID: "01950000-0000-7000-8000-000000000090",
		LeaseID: "01950000-0000-7000-8000-000000000091", Class: "ci",
		Why: "bad", DurationSeconds: 300, RestorePolicy: board.RestorePolicyHaltPreservedHuman,
	})
	if badTake.Code != http.StatusBadRequest {
		t.Fatalf("CI take with halt_preserved_human status = %d, want 400", badTake.Code)
	}
	badTake2 := postJSON(t, mux, "/v1/boards/ek-ra8d2/take", boardapi.TakeRequest{
		ExpectedVersion: 2, RequestID: "01950000-0000-7000-8000-000000000092",
		LeaseID: "01950000-0000-7000-8000-000000000093", Class: "human_inspect",
		Why: "conflict", DurationSeconds: 300, RestorePolicy: "neutral",
	})
	if badTake2.Code != http.StatusBadRequest {
		t.Fatalf("human_inspect take with neutral policy status = %d, want 400", badTake2.Code)
	}

	// 2. Human takes with class: "human_inspect" (matching ra8-emulator lease_ops.zig:46).
	takeRec := postJSON(t, mux, "/v1/boards/ek-ra8d2/take", boardapi.TakeRequest{
		ExpectedVersion: 2, RequestID: "01950000-0000-7000-8000-000000000020",
		LeaseID: "01950000-0000-7000-8000-000000000021", Class: "human_inspect",
		Why: "inspect hardfault", DurationSeconds: 1200,
	})
	if takeRec.Code != http.StatusOK {
		t.Fatalf("human_inspect take status = %d, want 200: %s", takeRec.Code, takeRec.Body.String())
	}
	enq, ok := st.lastCommand.(board.Enqueue)
	if !ok || enq.Waiter.Class != board.ClassHuman || enq.Waiter.RestorePolicy != board.RestorePolicyHaltPreservedHuman {
		t.Fatalf("unexpected Enqueue command: %+v", st.lastCommand)
	}

	// 3. Issue halt_preserved_human release challenge for CI -> human_inspect handoff.
	chRec := postJSON(t, mux, "/v1/boards/ek-ra8d2/neutral-challenge", boardapi.ChallengeRequest{
		ExpectedVersion: 3, Purpose: "release", RestorePolicy: board.RestorePolicyHaltPreservedHuman,
	})
	if chRec.Code != http.StatusCreated {
		t.Fatalf("CI->human_inspect challenge status = %d, want 201: %s", chRec.Code, chRec.Body.String())
	}
	var ch store.NeutralChallenge
	if err := json.Unmarshal(chRec.Body.Bytes(), &ch); err != nil {
		t.Fatalf("decode challenge: %v", err)
	}
	if ch.RestorePolicy != board.RestorePolicyHaltPreservedHuman {
		t.Fatalf("challenge.RestorePolicy = %q, want %q", ch.RestorePolicy, board.RestorePolicyHaltPreservedHuman)
	}

	// Recovery challenge must reject halt_preserved_human.
	recovCh := postJSON(t, mux, "/v1/boards/ek-ra8d2/neutral-challenge", boardapi.ChallengeRequest{
		ExpectedVersion: 3, Purpose: "recovery", RestorePolicy: board.RestorePolicyHaltPreservedHuman,
	})
	if recovCh.Code != http.StatusBadRequest {
		t.Fatalf("recovery challenge with halt_preserved_human status = %d, want 400", recovCh.Code)
	}

	// 4. Sign real Ed25519 receipt for CI->human_inspect and free the CI lease.
	receipt, err := producer.ProduceNeutralReceipt(context.Background(), ch)
	if err != nil {
		t.Fatalf("ProduceNeutralReceipt: %v", err)
	}
	freeRec := postJSON(t, mux, "/v1/boards/ek-ra8d2/leases/01950000-0000-7000-8000-000000000010/free", boardapi.FreeRequest{
		ExpectedVersion: 3, Generation: 1, ChallengeID: ch.ID, Receipt: receipt,
		RestorePolicy: board.RestorePolicyHaltPreservedHuman,
	})
	if freeRec.Code != http.StatusOK {
		t.Fatalf("CI->human_inspect free status = %d, want 200: %s", freeRec.Code, freeRec.Body.String())
	}

	// 5. Switch to active human lease: ClassHuman -> Ready MUST DENY halt_preserved_human!
	st.mu.Lock()
	st.boards["ek-ra8d2"] = activeHumanSnapshot(now)
	st.mu.Unlock()

	humanChDeny := postJSON(t, mux, "/v1/boards/ek-ra8d2/neutral-challenge", boardapi.ChallengeRequest{
		ExpectedVersion: 4, Purpose: "release", RestorePolicy: board.RestorePolicyHaltPreservedHuman,
	})
	if humanChDeny.Code != http.StatusForbidden {
		t.Fatalf("Human->Ready challenge with halt_preserved_human status = %d, want 403", humanChDeny.Code)
	}
	humanFreeDeny := postJSON(t, mux, "/v1/boards/ek-ra8d2/leases/01950000-0000-7000-8000-000000000021/free", boardapi.FreeRequest{
		ExpectedVersion: 4, Generation: 2, ChallengeID: ch.ID, Receipt: receipt,
		RestorePolicy: board.RestorePolicyHaltPreservedHuman,
	})
	if humanFreeDeny.Code != http.StatusForbidden {
		t.Fatalf("Human->Ready free with halt_preserved_human status = %d, want 403", humanFreeDeny.Code)
	}

	// 6. Human -> Ready with forged/non-Ed25519 receipt is denied; real Ed25519 full neutral receipt succeeds!
	humanChOK := postJSON(t, mux, "/v1/boards/ek-ra8d2/neutral-challenge", boardapi.ChallengeRequest{
		ExpectedVersion: 4, Purpose: "release",
	})
	if humanChOK.Code != http.StatusCreated {
		t.Fatalf("Human->Ready full challenge status = %d, want 201", humanChOK.Code)
	}
	var fullCh store.NeutralChallenge
	if err := json.Unmarshal(humanChOK.Body.Bytes(), &fullCh); err != nil {
		t.Fatalf("decode full challenge: %v", err)
	}
	if fullCh.RestorePolicy != "full_reset" {
		t.Fatalf("Human->Ready challenge RestorePolicy = %q, want full_reset", fullCh.RestorePolicy)
	}
	forgedFree := postJSON(t, mux, "/v1/boards/ek-ra8d2/leases/01950000-0000-7000-8000-000000000021/free", boardapi.FreeRequest{
		ExpectedVersion: 4, Generation: 2, ChallengeID: fullCh.ID, Receipt: []byte("forged"),
	})
	if forgedFree.Code != http.StatusNotFound {
		t.Fatalf("Human->Ready forged receipt status = %d, want 404 denied", forgedFree.Code)
	}
	fullReceipt, err := producer.ProduceNeutralReceipt(context.Background(), fullCh)
	if err != nil {
		t.Fatalf("ProduceNeutralReceipt(full): %v", err)
	}
	fullFreeOK := postJSON(t, mux, "/v1/boards/ek-ra8d2/leases/01950000-0000-7000-8000-000000000021/free", boardapi.FreeRequest{
		ExpectedVersion: 4, Generation: 2, ChallengeID: fullCh.ID, Receipt: fullReceipt,
	})
	if fullFreeOK.Code != http.StatusOK {
		t.Fatalf("Human->Ready full Ed25519 free status = %d, want 200: %s", fullFreeOK.Code, fullFreeOK.Body.String())
	}

	// 7. ExtendRequest with duration_seconds (ra8-emulator protocol.zig contract).
	st.mu.Lock()
	st.boards["ek-ra8d2"] = activeHumanSnapshot(now)
	st.mu.Unlock()
	extRec := postJSON(t, mux, "/v1/boards/ek-ra8d2/leases/01950000-0000-7000-8000-000000000021/extend", boardapi.ExtendRequest{
		ExpectedVersion: 4, Generation: 2, DurationSeconds: 900,
	})
	if extRec.Code != http.StatusOK {
		t.Fatalf("extend with duration_seconds status = %d, want 200: %s", extRec.Code, extRec.Body.String())
	}
}

func TestBoardEventsAndTelemetrySSEStreamsWithRaceAndSlowClients(t *testing.T) {
	now := time.Now().UTC()
	st := newPhase3BoardStore()
	st.boards["ek-ra8d2"] = activeCISnapshot(now, false)
	st.allowPublish = true

	mux := http.NewServeMux()
	h, err := registerBoardRoutesWithHandler(mux, st, nil, "", boardAuthPolicy{
		Repositories:    map[string]string{"ek-ra8d2": "bsikar/ra8-firmware"},
		StreamKeepalive: 30 * time.Millisecond,
		StreamBuffer:    2,
	})
	if err != nil {
		t.Fatalf("registerBoardRoutesWithHandler: %v", err)
	}
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// 1. Events SSE stream: receives initial snapshot, live board_event from HTTP take, keepalive, and clean disconnect.
	evCtx, evCancel := context.WithCancel(context.Background())
	evReq, _ := http.NewRequestWithContext(evCtx, http.MethodGet, ts.URL+"/v1/boards/ek-ra8d2/events/stream", nil)
	evResp, err := ts.Client().Do(evReq)
	if err != nil {
		t.Fatalf("open events stream: %v", err)
	}
	if evResp.StatusCode != http.StatusOK || !strings.HasPrefix(evResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("events stream status=%d content-type=%q", evResp.StatusCode, evResp.Header.Get("Content-Type"))
	}
	evLines := make(chan string, 64)
	go func() {
		defer close(evLines)
		sc := bufio.NewScanner(evResp.Body)
		for sc.Scan() {
			evLines <- sc.Text()
		}
	}()

	waitForLine := func(ch <-chan string, substr string) string {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case line, ok := <-ch:
				if !ok {
					t.Fatalf("stream closed before seeing %q", substr)
				}
				if strings.Contains(line, substr) {
					return line
				}
			case <-deadline:
				t.Fatalf("timed out waiting for SSE line containing %q", substr)
			}
		}
	}

	waitForLine(evLines, "event: snapshot")
	waitForLine(evLines, `"BoardID":"ek-ra8d2"`)

	// Trigger a take transition over HTTP and confirm event fan-out!
	takeRec := postJSON(t, mux, "/v1/boards/ek-ra8d2/take", boardapi.TakeRequest{
		ExpectedVersion: 2, RequestID: "01950000-0000-7000-8000-000000000020",
		LeaseID: "01950000-0000-7000-8000-000000000021", Class: "human_inspect",
		Why: "stream test", DurationSeconds: 600,
	})
	if takeRec.Code != http.StatusOK {
		t.Fatalf("take for stream test status = %d: %s", takeRec.Code, takeRec.Body.String())
	}
	waitForLine(evLines, "event: board_event")
	waitForLine(evLines, `"halt_preserved_handoff_eligible":true`)
	waitForLine(evLines, ": keepalive")

	evCancel()
	evResp.Body.Close()
	for range evLines {
	}
	deadline := time.Now().Add(2 * time.Second)
	for h.eventsHub.subscriberCount("ek-ra8d2") != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := h.eventsHub.subscriberCount("ek-ra8d2"); got != 0 {
		t.Fatalf("events subscriber leaked: count = %d", got)
	}

	// 2. Telemetry SSE stream + POST /telemetry role enforcement + slow client non-blocking test.
	telCtx, telCancel := context.WithCancel(context.Background())
	telReq, _ := http.NewRequestWithContext(telCtx, http.MethodGet, ts.URL+"/v1/boards/ek-ra8d2/telemetry/stream", nil)
	telResp, err := ts.Client().Do(telReq)
	if err != nil {
		t.Fatalf("open telemetry stream: %v", err)
	}
	telLines := make(chan string, 64)
	go func() {
		defer close(telLines)
		sc := bufio.NewScanner(telResp.Body)
		for sc.Scan() {
			telLines <- sc.Text()
		}
	}()
	waitForLine(telLines, "event: ready")
	waitForLine(telLines, `"read_only":true`)

	// Register a stalled (never-reading) slow subscriber on the bounded buffer (size 2).
	_, slowUnsub, ok := h.telemetryHub.subscribe("ek-ra8d2")
	if !ok {
		t.Fatal("failed to add slow subscriber")
	}
	defer slowUnsub()

	// Publish 6 frames via POST /telemetry (more than slow subscriber's buffer of 2); must NEVER block!
	for i := 0; i < 6; i++ {
		pubRec := postJSON(t, mux, "/v1/boards/ek-ra8d2/telemetry", boardapi.TelemetryFrameRequest{
			Channel:  "vcom",
			Encoding: "utf8",
			Data:     "uart line\n",
		})
		if pubRec.Code != http.StatusAccepted {
			t.Fatalf("POST /telemetry #%d status = %d: %s", i, pubRec.Code, pubRec.Body.String())
		}
	}
	waitForLine(telLines, "event: telemetry")
	waitForLine(telLines, `"channel":"vcom"`)

	// Base64 telemetry payload accepted; invalid base64 and bad channel rejected.
	b64Rec := postJSON(t, mux, "/v1/boards/ek-ra8d2/telemetry", boardapi.TelemetryFrameRequest{
		Channel:  "rtt",
		Encoding: "base64",
		Data:     base64.StdEncoding.EncodeToString([]byte{0xde, 0xad, 0xbe, 0xef}),
	})
	if b64Rec.Code != http.StatusAccepted {
		t.Fatalf("base64 telemetry status = %d, want 202", b64Rec.Code)
	}
	badB64 := postJSON(t, mux, "/v1/boards/ek-ra8d2/telemetry", boardapi.TelemetryFrameRequest{
		Encoding: "base64", Data: "!!!not-base64!!!",
	})
	if badB64.Code != http.StatusBadRequest {
		t.Fatalf("invalid base64 status = %d, want 400", badB64.Code)
	}
	badChan := postJSON(t, mux, "/v1/boards/ek-ra8d2/telemetry", boardapi.TelemetryFrameRequest{
		Channel: "BAD CHANNEL!", Data: "x",
	})
	if badChan.Code != http.StatusBadRequest {
		t.Fatalf("invalid channel status = %d, want 400", badChan.Code)
	}

	// Verify dropped counter incremented for stalled slow subscriber without blocking.
	stats := h.telemetryHub.boardStats("ek-ra8d2")
	if stats.FramesPublished != 7 || stats.FramesDropped == 0 {
		t.Fatalf("expected published=7 and dropped>0 for slow subscriber, got %+v", stats)
	}

	// Unprivileged caller denied on POST /telemetry (403 + AuditDenied).
	st.mu.Lock()
	st.allowPublish = false
	st.mu.Unlock()
	deniedPub := postJSON(t, mux, "/v1/boards/ek-ra8d2/telemetry", boardapi.TelemetryFrameRequest{Data: "nope"})
	if deniedPub.Code != http.StatusForbidden {
		t.Fatalf("unprivileged POST /telemetry status = %d, want 403", deniedPub.Code)
	}
	st.mu.Lock()
	st.auditErr = errors.New("audit down")
	st.mu.Unlock()
	auditDownPub := postJSON(t, mux, "/v1/boards/ek-ra8d2/telemetry", boardapi.TelemetryFrameRequest{Data: "nope"})
	if auditDownPub.Code != http.StatusServiceUnavailable {
		t.Fatalf("audit-down POST /telemetry status = %d, want 503", auditDownPub.Code)
	}

	telCancel()
	telResp.Body.Close()
	for range telLines {
	}

	// Nil-safe Server helpers.
	var nilSrv *Server
	nilSrv.PublishBoardEvents("ek-ra8d2", board.Snapshot{}, nil)
	if _, n := nilSrv.PublishBoardTelemetry("ek-ra8d2", BoardTelemetryFrame{Data: "x"}); n != 0 {
		t.Fatalf("nil Server PublishBoardTelemetry delivered = %d, want 0", n)
	}
	srvWithHandler := &Server{boardHandler: h}
	srvWithHandler.PublishBoardEvents("ek-ra8d2", st.boards["ek-ra8d2"], nil)
	if frame, _ := srvWithHandler.PublishBoardTelemetry("ek-ra8d2", BoardTelemetryFrame{Data: "direct"}); frame.Channel != "vcom" || frame.Encoding != "utf8" {
		t.Fatalf("unexpected direct published frame: %+v", frame)
	}
}
