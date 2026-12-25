// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type stubNeutralProducer struct {
	receipt []byte
	err     error
}

func (s stubNeutralProducer) ProduceNeutralReceipt(_ context.Context, _ store.NeutralChallenge) ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.receipt, nil
}

func TestBoardClientInvariantsAndHelpers(t *testing.T) {
	boardID := "ek-ra8d2-01"
	reqID := "0195f000-0000-7000-8000-000000000101"
	leaseID := "0195f000-0000-7000-8000-000000000102"
	attemptID := "0195f000-0000-7000-8000-000000000103"
	segID := "0195f000-0000-7000-8000-000000000104"

	snap := activeSnapshot(boardID, reqID, leaseID, 5, board.Active)
	tok := LeaseToken{
		BoardID:    boardID,
		RequestID:  reqID,
		LeaseID:    leaseID,
		Generation: 5,
		ExpiresAt:  snap.Lease.ExpiresAt,
		Version:    snap.Version,
	}

	// withCorrelationID accepts valid IDs and refuses invalid ones.
	ctx, err := withCorrelationID(context.Background(), "cid-123_ok")
	if err != nil || correlationIDFrom(ctx) != "cid-123_ok" {
		t.Fatalf("withCorrelationID valid failed: err=%v got=%q", err, correlationIDFrom(ctx))
	}
	if _, err := withCorrelationID(context.Background(), "bad\nid"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("invalid correlation id expected ErrInvalidRequest, got %v", err)
	}

	// beatAnswersThisLease.
	goodLive := HolderLiveness{Held: true, LeaseID: leaseID, ExpiresAt: snap.Lease.ExpiresAt}
	if !beatAnswersThisLease(snap, goodLive, tok) {
		t.Fatalf("matching heartbeat must pass beatAnswersThisLease")
	}
	wrongLeaseLive := goodLive
	wrongLeaseLive.LeaseID = "0195f000-0000-7000-8000-000000000999"
	if beatAnswersThisLease(snap, wrongLeaseLive, tok) {
		t.Fatalf("foreign lease must fail beatAnswersThisLease")
	}
	wrongExpLive := goodLive
	wrongExpLive.ExpiresAt = snap.Lease.ExpiresAt.Add(time.Minute)
	if beatAnswersThisLease(snap, wrongExpLive, tok) {
		t.Fatalf("mismatched expiry must fail beatAnswersThisLease")
	}

	// extensionIsLater.
	if !extensionIsLater(snap, snap.Lease.ExpiresAt.Add(time.Minute)) {
		t.Fatalf("later expiry must pass extensionIsLater")
	}
	if extensionIsLater(snap, snap.Lease.ExpiresAt) || extensionIsLater(snap, time.Time{}) || extensionIsLater(board.Snapshot{}, time.Now()) {
		t.Fatalf("non-later/zero/nil-lease expiry must fail extensionIsLater")
	}

	// segmentAnswersTheAsk & usableSegmentKey.
	now := time.Now().UTC()
	goodSeg := store.BoardSegment{
		ID: segID, BoardID: boardID, LeaseID: leaseID, Generation: 5,
		AttemptID: attemptID, Key: "hil.observe", StartedAt: now, DeadlineAt: now.Add(time.Minute),
	}
	if !segmentAnswersTheAsk(goodSeg, tok, attemptID, "hil.observe") {
		t.Fatalf("matching segment must pass segmentAnswersTheAsk")
	}
	badSeg := goodSeg
	badSeg.DeadlineAt = badSeg.StartedAt
	if segmentAnswersTheAsk(badSeg, tok, attemptID, "hil.observe") {
		t.Fatalf("non-positive segment window must fail")
	}
	if !usableSegmentKey("flash.step") || usableSegmentKey("") || usableSegmentKey("bad\nkey") || usableSegmentKey(strings.Repeat("x", maxSegmentKeyBytes+1)) {
		t.Fatalf("usableSegmentKey mismatch")
	}

	// Class helpers & conflict check.
	if takeClassName(board.ClassCI) != "ci" || takeClassName(board.ClassHuman) != "human" || takeClassName(board.ClassAI) != "agent" || takeClassName(board.Class(99)) != "" {
		t.Fatalf("takeClassName mismatch")
	}
	if classDurationLimit(board.ClassCI) <= 0 || classDurationLimit(board.ClassHuman) <= 0 || classDurationLimit(board.ClassAI) <= 0 || classDurationLimit(board.Class(99)) != 0 {
		t.Fatalf("classDurationLimit mismatch")
	}
	if !isConflict(&httpError{Status: http.StatusConflict}) || isConflict(&httpError{Status: http.StatusBadRequest}) {
		t.Fatalf("isConflict mismatch")
	}
	if !visibleTicket(snap, Ticket{RequestID: reqID, LeaseID: leaseID}) {
		t.Fatalf("visibleTicket for active lease must be true")
	}
}

func TestBoardClientLeaseOpsArtifactAndConcurrency(t *testing.T) {
	boardID := "ek-ra8d2-02"
	reqID := "0195f000-0000-7000-8000-000000000201"
	leaseID := "0195f000-0000-7000-8000-000000000202"
	attemptID := "0195f000-0000-7000-8000-000000000203"
	segID := "0195f000-0000-7000-8000-000000000204"
	chalID := "0195f000-0000-7000-8000-000000000205"

	snap := activeSnapshot(boardID, reqID, leaseID, 5, board.Active)
	expSnap := activeSnapshot(boardID, reqID, leaseID, 5, board.Active)
	expSnap.Lease.ExpiresAt = expSnap.Lease.ExpiresAt.Add(5 * time.Minute)
	expSnap.Lease.RequestedDuration = 15 * time.Minute
	expSnap.Lease.DeadlineVersion = 2

	freeSnap := board.Snapshot{BoardID: boardID, Phase: board.Ready, Generation: 5, AgentHighWater: 5, Version: 7, NextSequence: 3}
	recovSnap := board.Snapshot{BoardID: boardID, Phase: board.RecoveryRequired, Generation: 5, AgentHighWater: 5, Version: 7, NextSequence: 3}
	recovRunning := board.Snapshot{BoardID: boardID, Phase: board.Recovering, Generation: 5, AgentHighWater: 5, Version: 8, NextSequence: 4}

	now := time.Now().UTC()
	liveWire := livenessResponse{
		Held: true, LeaseID: leaseID, Holder: "agent-1",
		LastSeenAt: &now, Beat: true, SilenceSeconds: 1.0, IntervalSeconds: 15.0,
		NextBeatBy: &now, ExpiresAt: &snap.Lease.ExpiresAt, Explain: "healthy",
	}

	var mu sync.Mutex
	currentSnap := snap
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cur := currentSnap
		mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/boards/"+boardID:
			_ = json.NewEncoder(w).Encode(cur)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/boards/"+boardID+"/liveness":
			_ = json.NewEncoder(w).Encode(livenessReadResponse{Snapshot: cur, Liveness: liveWire})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/leases/"+leaseID+"/heartbeat":
			_ = json.NewEncoder(w).Encode(heartbeatResponse{Snapshot: cur, Liveness: liveWire})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/checkpoint":
			dr := cur
			dr.Phase = board.Draining
			_ = json.NewEncoder(w).Encode(commandResponse{Snapshot: dr})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/leases/"+leaseID+"/extend":
			_ = json.NewEncoder(w).Encode(commandResponse{Snapshot: expSnap})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/take":
			var body struct {
				RequestID string `json:"request_id"`
				LeaseID   string `json:"lease_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			takeSnap := activeSnapshot(boardID, body.RequestID, body.LeaseID, 5, board.Active)
			_ = json.NewEncoder(w).Encode(commandResponse{Snapshot: takeSnap})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/boards/"+boardID+"/waiters/") && strings.HasSuffix(r.URL.Path, "/cancel"):
			_ = json.NewEncoder(w).Encode(commandResponse{Snapshot: freeSnap})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/segments/begin":
			_ = json.NewEncoder(w).Encode(store.BoardSegment{
				ID: segID, BoardID: boardID, LeaseID: leaseID, Generation: 5,
				AttemptID: attemptID, Key: "hil.observe", StartedAt: now, DeadlineAt: now.Add(time.Minute),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/segments/"+segID+"/finish":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/neutral-challenge":
			var body struct {
				Purpose string `json:"purpose"`
				LeaseID string `json:"lease_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			purpose := body.Purpose
			if purpose == "" {
				purpose = "release"
			}
			_ = json.NewEncoder(w).Encode(store.NeutralChallenge{
				ID: chalID, Nonce: "nonce-1", BoardID: boardID, Purpose: purpose, LeaseID: func() string {
					if purpose == "release" {
						return leaseID
					}
					return ""
				}(), Generation: cur.Generation,
				SnapshotVersion: cur.Version, AgentHighWater: cur.AgentHighWater, FixtureRevision: "rev1",
				ProfileSHA256: strings.Repeat("a", 64), RestorePolicy: "flash-default", RecoveryPlanID: func() string {
					if purpose == "recovery" {
						return "0195f000-0000-7000-8000-000000000206"
					}
					return ""
				}(), IssuedAt: now, ExpiresAt: now.Add(time.Minute),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/leases/"+leaseID+"/free":
			_ = json.NewEncoder(w).Encode(commandResponse{Snapshot: freeSnap})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/recovery/start":
			_ = json.NewEncoder(w).Encode(commandResponse{Snapshot: recovRunning})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/recovery/complete":
			_ = json.NewEncoder(w).Encode(commandResponse{Snapshot: freeSnap})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/boards/"+boardID+"/hil-attempts/"+attemptID+"/artifact":
			if r.URL.Query().Get("path") == "missing.bin" {
				w.Header().Set(correlationHeader, "srv-cid-404")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"code":"not_found","detail":"missing artifact","retryable":false}`))
				return
			}
			_, _ = w.Write([]byte("ELF-FIRMWARE-BYTES"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := newTestBoardClient(t, srv)
	tok := LeaseToken{
		BoardID: boardID, RequestID: reqID, LeaseID: leaseID,
		Generation: 5, ExpiresAt: snap.Lease.ExpiresAt, Version: snap.Version,
	}

	// FetchPinnedArtifact success, 404 problem, and bad path rejection.
	ctx, err := withCorrelationID(context.Background(), "cid-art-1")
	if err != nil {
		t.Fatalf("withCorrelationID: %v", err)
	}
	art, err := client.FetchPinnedArtifact(ctx, boardID, attemptID, "build/fw.elf")
	if err != nil || string(art) != "ELF-FIRMWARE-BYTES" {
		t.Fatalf("FetchPinnedArtifact valid failed: %v %q", err, string(art))
	}
	if _, err := client.FetchPinnedArtifact(ctx, boardID, attemptID, "missing.bin"); err == nil || !strings.Contains(err.Error(), "srv-cid-404") {
		t.Fatalf("FetchPinnedArtifact 404 expected correlated error, got %v", err)
	}
	if _, err := client.FetchPinnedArtifact(ctx, boardID, attemptID, "../escape"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("traversal path expected ErrInvalidConfig, got %v", err)
	}

	// RequestTake & Cancel.
	ticket, err := client.RequestTake(ctx, boardID, board.ClassCI, "hil-run", 5*time.Minute)
	if err != nil || ticket.BoardID != boardID {
		t.Fatalf("RequestTake failed: %v %+v", err, ticket)
	}
	if _, err := client.RequestTake(ctx, boardID, board.ClassCI, "", 5*time.Minute); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("empty why must fail RequestTake")
	}
	if err := client.Cancel(ctx, Ticket{BoardID: boardID, RequestID: reqID, LeaseID: leaseID}); !errors.Is(err, ErrAlreadyGranted) {
		t.Fatalf("Cancel granted ticket expected ErrAlreadyGranted, got %v", err)
	}
	if err := client.Cancel(ctx, Ticket{BoardID: boardID, RequestID: "0195f000-0000-7000-8000-000000000299", LeaseID: "0195f000-0000-7000-8000-000000000298"}); err != nil {
		t.Fatalf("Cancel queued ticket failed: %v", err)
	}

	// CanStartSegment, BeginSegment, FinishSegment, Checkpoint, Liveness, Heartbeat, Extend.
	if err := client.CanStartSegment(ctx, tok, time.Minute, 10*time.Second); err != nil {
		t.Fatalf("CanStartSegment failed: %v", err)
	}
	seg, err := client.BeginSegment(ctx, tok, attemptID, "hil.observe", time.Minute, 10*time.Second)
	if err != nil || seg.ID != segID {
		t.Fatalf("BeginSegment failed: %v %+v", err, seg)
	}
	if err := client.FinishSegment(ctx, tok, attemptID, segID, "completed"); err != nil {
		t.Fatalf("FinishSegment failed: %v", err)
	}
	if _, err := client.Checkpoint(ctx, tok); err == nil || !strings.Contains(err.Error(), "has not requested a yield") {
		t.Fatalf("Checkpoint in Active expected ErrYieldRequested, got %v", err)
	}
	yieldSnap := activeSnapshot(boardID, reqID, leaseID, 5, board.YieldRequested)
	yieldSnap.Lease.YieldRequestedAt = now
	mu.Lock()
	currentSnap = yieldSnap
	mu.Unlock()
	if got, err := client.Checkpoint(ctx, tok); err != nil || got.Phase != board.YieldRequested && got.Phase != board.Draining {
		t.Fatalf("Checkpoint in YieldRequested failed: %v %+v", err, got)
	}
	mu.Lock()
	currentSnap = snap
	mu.Unlock()
	if _, live, err := client.Liveness(ctx, boardID); err != nil || !live.Held || live.LeaseID != leaseID {
		t.Fatalf("Liveness failed: %v %+v", err, live)
	}
	if _, live, err := client.Heartbeat(ctx, tok); err != nil || !live.Held {
		t.Fatalf("Heartbeat failed: %v %+v", err, live)
	}
	if _, err := client.Extend(ctx, tok, snap.Lease.ExpiresAt.Add(5*time.Minute), "longer-capture"); err != nil {
		t.Fatalf("Extend failed: %v", err)
	}
	// Non-increasing Extend refused locally before sending.
	if _, err := client.Extend(ctx, tok, snap.Lease.ExpiresAt.Add(-time.Minute), "earlier"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("earlier Extend expected ErrInvalidRequest, got %v", err)
	}

	// Free (nil producer refused, valid producer succeeds).
	if _, err := client.Free(ctx, tok, nil); !errors.Is(err, ErrNeutralUnavailable) {
		t.Fatalf("nil producer Free expected ErrInvalidRequest, got %v", err)
	}
	prod := stubNeutralProducer{receipt: []byte(`{"signed":true}`)}
	if got, err := client.Free(ctx, tok, prod); err != nil || got.Phase != board.Ready {
		t.Fatalf("Free failed: %v %+v", err, got)
	}

	// StartRecovery & FinishRecovery.
	mu.Lock()
	currentSnap = recovSnap
	mu.Unlock()
	if got, err := client.StartRecovery(ctx, boardID, "0195f000-0000-7000-8000-000000000206", "power-cycle"); err != nil || got.Phase != board.Recovering {
		t.Fatalf("StartRecovery failed: %v %+v", err, got)
	}
	mu.Lock()
	currentSnap = recovRunning
	mu.Unlock()
	if got, err := client.FinishRecovery(ctx, boardID, prod); err != nil || got.Phase != board.Ready {
		t.Fatalf("FinishRecovery failed: %v %+v", err, got)
	}

	// Concurrent FetchPinnedArtifact, Liveness, Heartbeat under -race.
	mu.Lock()
	currentSnap = snap
	mu.Unlock()
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := client.FetchPinnedArtifact(ctx, boardID, attemptID, "build/fw.elf"); err != nil {
				t.Errorf("concurrent FetchPinnedArtifact: %v", err)
			}
			if _, _, err := client.Liveness(ctx, boardID); err != nil {
				t.Errorf("concurrent Liveness: %v", err)
			}
			if _, _, err := client.Heartbeat(ctx, tok); err != nil {
				t.Errorf("concurrent Heartbeat: %v", err)
			}
		}()
	}
	wg.Wait()
}

func FuzzUsableSegmentKeyAndCorrelation(f *testing.F) {
	f.Add("hil.observe", "cid-123")
	f.Add("bad\nkey", "bad\rcid")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, key, cid string) {
		if usableSegmentKey(key) && (key == "" || len(key) > maxSegmentKeyBytes) {
			t.Fatalf("usableSegmentKey accepted out-of-bounds key len %d", len(key))
		}
		_, err := withCorrelationID(context.Background(), cid)
		if (err == nil) != validCorrelationID(cid) {
			t.Fatalf("withCorrelationID mismatch with validCorrelationID for %q", cid)
		}
	})
}
