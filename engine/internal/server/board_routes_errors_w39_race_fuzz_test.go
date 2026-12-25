// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/hilspec"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type stubBoardStoreW39 struct {
	mu            sync.Mutex
	authErr       error
	auditErr      error
	getSnap       board.Snapshot
	getErr        error
	applySnap     board.Snapshot
	applyErr      error
	challengeErr  error
	beginSegErr   error
	finishSegErr  error
	claimHILErr   error
	completeErr   error
	historyErr    error
	historyWork   hilspec.Workload
	historyObs    []hilspec.HistoricalObservation
	artifactBytes []byte
	artifactErr   error
}

func (f *stubBoardStoreW39) AuthorizeBoardPeer(_ context.Context, _ *tls.ConnectionState, _, _ string) (store.BoardActor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.authErr != nil {
		return store.BoardActor{}, f.authErr
	}
	return store.BoardActor{}, nil
}

func (f *stubBoardStoreW39) GetBoard(_ context.Context, boardID string) (board.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.getErr != nil {
		return board.Snapshot{}, f.getErr
	}
	snap := f.getSnap
	if snap.BoardID == "" && f.getSnap.Phase != "" {
		return snap, nil
	}
	if snap.BoardID == "" {
		snap.BoardID = boardID
	}
	return snap, nil
}

func (f *stubBoardStoreW39) ApplyBoardCommand(_ context.Context, _ store.BoardActor, _ board.Command, _ uint64, _ *store.NeutralSubmission, _ store.NeutralReceiptVerifier, _ time.Time) (board.Snapshot, []board.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.applyErr != nil {
		return board.Snapshot{}, nil, f.applyErr
	}
	return f.applySnap, nil, nil
}

func (f *stubBoardStoreW39) IssueBoardNeutralChallenge(_ context.Context, _ store.BoardActor, _ uint64, _ string) (store.NeutralChallenge, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.challengeErr != nil {
		return store.NeutralChallenge{}, f.challengeErr
	}
	return store.NeutralChallenge{ID: "01950000-0000-7000-8000-000000000001"}, nil
}

func (f *stubBoardStoreW39) AuditDenied(_ context.Context, _, _, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.auditErr
}

func (f *stubBoardStoreW39) BeginBoardSegment(_ context.Context, _ store.BoardActor, _ uint64, _ board.Token, _, _ string, _, _ time.Duration) (store.BoardSegment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.beginSegErr != nil {
		return store.BoardSegment{}, f.beginSegErr
	}
	return store.BoardSegment{ID: "01950000-0000-7000-8000-000000000002"}, nil
}

func (f *stubBoardStoreW39) FinishBoardSegment(_ context.Context, _ store.BoardActor, _ string, _ board.Token, _, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.finishSegErr
}

func (f *stubBoardStoreW39) ClaimNextBoardHILAttempt(_ context.Context, _ store.BoardActor, _ string, _ store.StartAttemptInput, _ store.HILDefinitionCatalog, _ string) (*store.BoardHILAssignment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.claimHILErr != nil {
		return nil, f.claimHILErr
	}
	return nil, nil
}

func (f *stubBoardStoreW39) CompleteBoardHILAttempt(_ context.Context, _ store.BoardActor, _ store.BoardHILCompletion, _ store.HILDefinitionCatalog, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.completeErr
}

func (f *stubBoardStoreW39) ReadBoardPinnedArtifact(_ context.Context, _ store.BoardActor, _, _ string, _ store.HILDefinitionCatalog) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.artifactErr != nil {
		return nil, f.artifactErr
	}
	return f.artifactBytes, nil
}

type stubBoardStoreWithHistoryW39 struct {
	*stubBoardStoreW39
}

func (f *stubBoardStoreWithHistoryW39) BoardHILObservations(_ context.Context, _ store.BoardActor, _ catalog.HILTask) (hilspec.Workload, []hilspec.HistoricalObservation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.historyErr != nil {
		return hilspec.Workload{}, nil, f.historyErr
	}
	return f.historyWork, f.historyObs, nil
}

type stubNeutralVerifierW39 struct{}

func (stubNeutralVerifierW39) VerifyNeutralReceipt(_ context.Context, _ store.NeutralChallenge, _ []byte) error {
	return nil
}

type stubYieldBudgetW39 struct {
	mu     sync.Mutex
	budget handoffBudget
	err    error
}

func (b *stubYieldBudgetW39) HandoffBudget(_ context.Context, _ board.Snapshot) (handoffBudget, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return handoffBudget{}, b.err
	}
	return b.budget, nil
}

type stubYieldBudgetStoreW39 struct{}

func (stubYieldBudgetStoreW39) HeldYieldWork(_ context.Context, snap board.Snapshot) (board.YieldCohort, board.DeclaredHandoffBounds, error) {
	return board.YieldCohort{BoardID: snap.BoardID}, board.DeclaredHandoffBounds{}, nil
}

func (stubYieldBudgetStoreW39) YieldHistory(_ context.Context, _ board.YieldCohort, _ time.Time) ([]board.YieldSample, error) {
	return nil, nil
}

func sampleCatalogW39(t *testing.T) *catalog.Catalog {
	t.Helper()
	raw := []byte(`{
		"schema_version": 1,
		"tasks": [
			{
				"name": "build-fw",
				"version": 1,
				"tier": "required",
				"scope": "safe-local-read-only",
				"os": ["linux"],
				"capabilities": [],
				"args_schema": {"positional": [], "flags": []},
				"deadline_seconds": 300,
				"board_policy": "none",
				"steps": [
					{"name": "compile", "program": "zig", "args": ["build", "abi"]},
					{"name": "verify", "program": "zig", "args": ["build", "test"]}
				],
				"outputs": ["examples/ek_ra8d2/hw_validated/hil/blink/build/blink.elf"],
				"retry": {"max_attempts": 1},
				"resource_hints": {}
			},
			{
				"name": "build-opt",
				"version": 1,
				"tier": "required",
				"scope": "safe-local-read-only",
				"os": ["linux"],
				"capabilities": [],
				"args_schema": {
					"positional": [],
					"flags": [],
					"defines": [
						{"name": "profile", "type": "enum", "values": ["debug", "release"]}
					]
				},
				"deadline_seconds": 300,
				"board_policy": "none",
				"steps": [
					{"name": "compile", "program": "zig", "args": ["build", "abi"]}
				],
				"outputs": [],
				"retry": {"max_attempts": 1},
				"resource_hints": {}
			},
			{
				"name": "hil-smoke",
				"version": 1,
				"tier": "optional",
				"scope": "hil",
				"os": ["linux"],
				"capabilities": [],
				"args_schema": {"positional": [], "flags": []},
				"deadline_seconds": 300,
				"board_policy": "exclusive",
				"hil": {
					"board_id": "ek-ra8d2",
					"board_model": "EK-RA8D2",
					"manifest_path": "examples/ek_ra8d2/hw_validated/hil/blink/hil.conf",
					"program_family": "blink",
					"mode": "jlink_memprobe",
					"observation_step": "observe",
					"flash_restore_seconds": 30,
					"timeout_declared": true,
					"timeout_seconds": 30,
					"safety_maximum_seconds": 120,
					"handoff_safe_step_seconds": 45,
					"handoff_restore_probe_seconds": 30,
					"artifact": {
						"from_task": "build-fw",
						"path": "examples/ek_ra8d2/hw_validated/hil/blink/build/blink.elf"
					}
				},
				"steps": [
					{
						"name": "observe",
						"program": "bash",
						"args": [
							"scripts/hil/jlink_memprobe.sh",
							"--hex", "examples/ek_ra8d2/hw_validated/hil/blink/build/blink.elf",
							"--symbol", "g_blink_tick",
							"--min-advance", "5",
							"--seconds", "3",
							"--app-name", "blink"
						]
					}
				],
				"outputs": [],
				"retry": {"max_attempts": 1},
				"resource_hints": {}
			}
		]
	}`)
	canonical, err := catalog.CanonicalJSON(raw)
	if err != nil {
		t.Fatalf("canonicalize catalog w39: %v", err)
	}
	sum := sha256.Sum256(canonical)
	cat, err := catalog.Parse(raw, hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatalf("parse catalog w39: %v", err)
	}
	return cat
}

func TestBoardRoutesAuthBadJSONAndErrorPathsW39(t *testing.T) {
	cat := sampleCatalogW39(t)
	trustedCommit := strings.Repeat("a", 40)
	id1 := "01950000-0000-7000-8000-000000000010"
	id2 := "01950000-0000-7000-8000-000000000011"
	id3 := "01950000-0000-7000-8000-000000000012"

	baseStore := &stubBoardStoreW39{}
	budget := &stubYieldBudgetW39{}
	mux := http.NewServeMux()
	if err := registerBoardRoutes(mux, baseStore, stubNeutralVerifierW39{}, "org/repo", boardAuthPolicy{
		Catalog:       cat,
		TrustedCommit: trustedCommit,
		YieldBudget:   budget,
	}); err != nil {
		t.Fatalf("registerBoardRoutes: %v", err)
	}

	// authorize() error paths: invalid board ID, AuditDenied failure, ErrUnavailable.
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/boards/bad!board", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid board ID status = %d, want 400", rec.Code)
	}

	baseStore.authErr = store.ErrDenied
	baseStore.auditErr = errors.New("audit down")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/boards/ek-ra8d2", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("audit failure status = %d, want 503", rec.Code)
	}

	baseStore.auditErr = nil
	baseStore.authErr = store.ErrUnavailable
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/boards/ek-ra8d2", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("auth unavailable status = %d, want 503", rec.Code)
	}

	// Hit every board handler's !ok auth failure path.
	baseStore.authErr = store.ErrDenied
	allEndpoints := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/boards/ek-ra8d2/liveness"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/take"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/waiters/" + id1 + "/cancel"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/yield"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/checkpoint"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/leases/" + id1 + "/free"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/leases/" + id1 + "/extend"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/leases/" + id1 + "/heartbeat"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/neutral-challenge"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/agent/ack"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/agent/observe"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/agent/unavailable"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/recovery/start"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/recovery/complete"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/quarantine"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/segments/begin"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/segments/" + id1 + "/finish"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/hil-attempts/claim"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/hil-attempts/" + id1 + "/complete"},
		{http.MethodGet, "/v1/boards/ek-ra8d2/hil-attempts/" + id1 + "/artifact?path=fw.bin"},
		{http.MethodPost, "/v1/boards/ek-ra8d2/hil-observations"},
	}
	for _, ep := range allEndpoints {
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(ep.method, ep.path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s denied status = %d, want 404", ep.method, ep.path, rec.Code)
		}
	}

	// Hit every JSON-decoding board handler's !decodeBoardJSON bad-JSON path.
	baseStore.authErr = nil
	jsonEndpoints := []string{
		"/v1/boards/ek-ra8d2/take",
		"/v1/boards/ek-ra8d2/yield",
		"/v1/boards/ek-ra8d2/checkpoint",
		"/v1/boards/ek-ra8d2/leases/" + id1 + "/free",
		"/v1/boards/ek-ra8d2/leases/" + id1 + "/extend",
		"/v1/boards/ek-ra8d2/leases/" + id1 + "/heartbeat",
		"/v1/boards/ek-ra8d2/neutral-challenge",
		"/v1/boards/ek-ra8d2/agent/ack",
		"/v1/boards/ek-ra8d2/agent/observe",
		"/v1/boards/ek-ra8d2/agent/unavailable",
		"/v1/boards/ek-ra8d2/recovery/start",
		"/v1/boards/ek-ra8d2/recovery/complete",
		"/v1/boards/ek-ra8d2/quarantine",
		"/v1/boards/ek-ra8d2/segments/begin",
		"/v1/boards/ek-ra8d2/segments/" + id1 + "/finish",
		"/v1/boards/ek-ra8d2/hil-attempts/claim",
		"/v1/boards/ek-ra8d2/hil-attempts/" + id1 + "/complete",
		"/v1/boards/ek-ra8d2/hil-observations",
	}
	for _, path := range jsonEndpoints {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{bad-json"))
		req.Header.Set("Content-Type", "application/json")
		rec = httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST %s bad JSON status = %d, want 400", path, rec.Code)
		}
	}

	// board_heartbeat.go & board_liveness.go: ApplyBoardCommand err and ObserveHolderLiveness err.
	hbBody := `{"generation":1,"expected_version":1}`
	baseStore.applyErr = store.ErrConflict
	req := httptest.NewRequest(http.MethodPost, "/v1/boards/ek-ra8d2/leases/"+id1+"/heartbeat", strings.NewReader(hbBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("heartbeat apply conflict status = %d, want 409", rec.Code)
	}

	baseStore.applyErr = nil
	baseStore.applySnap = board.Snapshot{BoardID: "", Phase: board.Active}
	req = httptest.NewRequest(http.MethodPost, "/v1/boards/ek-ra8d2/leases/"+id1+"/heartbeat", strings.NewReader(hbBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("heartbeat invalid snapshot status = %d, want 400", rec.Code)
	}

	baseStore.getSnap = board.Snapshot{BoardID: "", Phase: board.Active}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/boards/ek-ra8d2/liveness", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("liveness invalid snapshot status = %d, want 400", rec.Code)
	}
	baseStore.getSnap = board.Snapshot{BoardID: "ek-ra8d2", Phase: board.Ready}

	// board_segments.go: BeginBoardSegment err, invalid finish outcome, FinishBoardSegment err.
	baseStore.beginSegErr = store.ErrConflict
	segBeginBody := `{"expected_version":1,"lease_id":"` + id1 + `","generation":1,"attempt_id":"` + id2 + `","key":"seg-a","bound_milliseconds":10000,"recovery_margin_ms":2000}`
	req = httptest.NewRequest(http.MethodPost, "/v1/boards/ek-ra8d2/segments/begin", strings.NewReader(segBeginBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("segmentBegin conflict status = %d, want 409", rec.Code)
	}

	badOutcomeBody := `{"lease_id":"` + id1 + `","generation":1,"attempt_id":"` + id2 + `","outcome":"bogus"}`
	req = httptest.NewRequest(http.MethodPost, "/v1/boards/ek-ra8d2/segments/"+id3+"/finish", strings.NewReader(badOutcomeBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("segmentFinish bad outcome status = %d, want 400", rec.Code)
	}

	baseStore.finishSegErr = store.ErrUnavailable
	goodOutcomeBody := `{"lease_id":"` + id1 + `","generation":1,"attempt_id":"` + id2 + `","outcome":"completed"}`
	req = httptest.NewRequest(http.MethodPost, "/v1/boards/ek-ra8d2/segments/"+id3+"/finish", strings.NewReader(goodOutcomeBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("segmentFinish store err status = %d, want 503", rec.Code)
	}

	// board_yield.go: GetBoard err, HandoffBudget err, ApplyBoardCommand err; board_yield_budget.go nil clock.
	yieldBody := `{"expected_version":1,"waiter_id":"` + id1 + `"}`
	baseStore.getErr = store.ErrNotFound
	req = httptest.NewRequest(http.MethodPost, "/v1/boards/ek-ra8d2/yield", strings.NewReader(yieldBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("yield GetBoard err status = %d, want 404", rec.Code)
	}

	baseStore.getErr = nil
	baseStore.getSnap = board.Snapshot{
		BoardID: "ek-ra8d2",
		Version: 1,
		Phase:   board.Active,
		Lease: &board.Lease{
			ID:         id2,
			Holder:     "holder-a",
			Class:      board.ClassCI,
			Generation: 1,
			GrantedAt:  time.Now().UTC().Add(-time.Minute),
			ExpiresAt:  time.Now().UTC().Add(time.Hour),
		},
		Queue: []board.Waiter{{ID: id1, Holder: "waiter-a", Class: board.ClassHuman}},
	}
	budget.err = store.ErrUnavailable
	req = httptest.NewRequest(http.MethodPost, "/v1/boards/ek-ra8d2/yield", strings.NewReader(yieldBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("yield budget err status = %d, want 503", rec.Code)
	}

	budget.err = nil
	budget.budget = handoffBudget{
		Cohort: board.YieldCohort{BoardID: "ek-ra8d2"},
		Bounds: board.DeclaredHandoffBounds{SafeStepBound: 30 * time.Second, RestoreProbeBound: 5 * time.Second},
	}
	baseStore.applyErr = store.ErrConflict
	req = httptest.NewRequest(http.MethodPost, "/v1/boards/ek-ra8d2/yield", strings.NewReader(yieldBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("yield apply err status = %d, want 409", rec.Code)
	}

	sb := &storeYieldBudget{store: stubYieldBudgetStoreW39{}}
	if _, err := sb.HandoffBudget(context.Background(), board.Snapshot{BoardID: "ek-ra8d2"}); err != nil {
		t.Fatalf("storeYieldBudget nil clock: %v", err)
	}

	// board_hil_attempts.go: ClaimNextBoardHILAttempt error.
	baseStore.claimHILErr = store.ErrConflict
	claimBody := `{"lease_id":"` + id1 + `","host":"bench-a","host_cores":4,"host_ram_bytes":1024,"host_load":0.5,"host_facts":{"os":"linux"}}`
	req = httptest.NewRequest(http.MethodPost, "/v1/boards/ek-ra8d2/hil-attempts/claim", strings.NewReader(claimBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("claimNextHILAttempt conflict status = %d, want 409", rec.Code)
	}

	// board_hil_history.go: non-durable store (503), store error (503), and success (200).
	histBody := `{"task_name":"hil-smoke"}`
	req = httptest.NewRequest(http.MethodPost, "/v1/boards/ek-ra8d2/hil-observations", strings.NewReader(histBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("hilObservationHistory without history interface status = %d, want 503", rec.Code)
	}

	histStore := &stubBoardStoreWithHistoryW39{stubBoardStoreW39: &stubBoardStoreW39{historyErr: store.ErrUnavailable}}
	muxHist := http.NewServeMux()
	if err := registerBoardRoutes(muxHist, histStore, stubNeutralVerifierW39{}, "org/repo", boardAuthPolicy{
		Catalog:       cat,
		TrustedCommit: trustedCommit,
	}); err != nil {
		t.Fatalf("registerBoardRoutes hist: %v", err)
	}
	req = httptest.NewRequest(http.MethodPost, "/v1/boards/ek-ra8d2/hil-observations", strings.NewReader(histBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	muxHist.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("hilObservationHistory store err status = %d, want 503", rec.Code)
	}

	histStore.historyErr = nil
	histStore.historyWork = hilspec.Workload{BoardModel: "EK-RA8D2", ProgramFamily: "blink"}
	histStore.historyObs = []hilspec.HistoricalObservation{}
	req = httptest.NewRequest(http.MethodPost, "/v1/boards/ek-ra8d2/hil-observations", strings.NewReader(histBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	muxHist.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("hilObservationHistory success status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestBoardRoutesConcurrentRaceW39(t *testing.T) {
	cat := sampleCatalogW39(t)
	histStore := &stubBoardStoreWithHistoryW39{stubBoardStoreW39: &stubBoardStoreW39{
		getSnap:     board.Snapshot{BoardID: "ek-ra8d2", Phase: board.Ready},
		historyWork: hilspec.Workload{BoardModel: "EK-RA8D2", ProgramFamily: "blink"},
	}}
	mux := http.NewServeMux()
	if err := registerBoardRoutes(mux, histStore, stubNeutralVerifierW39{}, "org/repo", boardAuthPolicy{
		Catalog:       cat,
		TrustedCommit: strings.Repeat("e", 40),
	}); err != nil {
		t.Fatalf("registerBoardRoutes concurrent: %v", err)
	}

	var wg sync.WaitGroup
	var okCount atomic.Int64
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				var req *http.Request
				if (worker+i)%2 == 0 {
					req = httptest.NewRequest(http.MethodPost, "/v1/boards/ek-ra8d2/hil-observations", strings.NewReader(`{"task_name":"hil-smoke"}`))
					req.Header.Set("Content-Type", "application/json")
				} else {
					req = httptest.NewRequest(http.MethodGet, "/v1/boards/ek-ra8d2/liveness", nil)
				}
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				if rec.Code == http.StatusOK {
					okCount.Add(1)
				}
			}
		}(g)
	}
	wg.Wait()
	if okCount.Load() != 48 {
		t.Fatalf("concurrent board requests ok=%d, want 48", okCount.Load())
	}
}

func FuzzBoardHILTelemetryW39(f *testing.F) {
	f.Add("ek-ra8d2", "0", "10", `{"task_name":"hil-smoke"}`)
	f.Add("bad!board", "-1", "99999", "{not-json")
	f.Add("fpb-ra8e1", "5", "50", `{"task_name":"unknown"}`)
	f.Fuzz(func(t *testing.T, boardID, afterVal, limitVal, body string) {
		_ = validHTTPBoardID(boardID)
		_, _, _, _ = parseLogQuery(url.Values{
			"attempt_id": {"01950000-0000-7000-8000-000000000021"},
			"after":      {afterVal},
			"limit":      {limitVal},
		})
		_ = exitCodeNamesAChild(len(body)*1000, "fuzz")
		req := httptest.NewRequest(http.MethodPost, "/v1/boards/ek-ra8d2/take", io.NopCloser(strings.NewReader(body)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		var out map[string]any
		_ = decodeBoardJSON(rec, req, &out)
		_ = json.Valid([]byte(body))
	})
}
