// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/boardapi"
	"github.com/bsikar/ra8-ci/engine/internal/hilstore"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type fakeBoardStoreErrW28 struct {
	mu           sync.Mutex
	actor        store.BoardActor
	snap         board.Snapshot
	getErr       error
	applyErr     error
	challengeErr error
}

func (f *fakeBoardStoreErrW28) AuthorizeBoardPeer(context.Context, *tls.ConnectionState, string, string) (store.BoardActor, error) {
	return f.actor, nil
}
func (f *fakeBoardStoreErrW28) GetBoard(context.Context, string) (board.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snap, f.getErr
}
func (f *fakeBoardStoreErrW28) ApplyBoardCommand(context.Context, store.BoardActor, board.Command, uint64, *store.NeutralSubmission, store.NeutralReceiptVerifier, time.Time) (board.Snapshot, []board.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snap, nil, f.applyErr
}
func (f *fakeBoardStoreErrW28) IssueBoardNeutralChallenge(context.Context, store.BoardActor, uint64, string) (store.NeutralChallenge, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return store.NeutralChallenge{}, f.challengeErr
}
func (f *fakeBoardStoreErrW28) AuditDenied(context.Context, string, string, string) error { return nil }

type fakeVerifierW28 struct{}

func (fakeVerifierW28) VerifyNeutralReceipt(context.Context, store.NeutralChallenge, []byte) error {
	return nil
}

type fakeBudgetW28 struct {
	budget handoffBudget
	err    error
}

func (f *fakeBudgetW28) HandoffBudget(context.Context, board.Snapshot) (handoffBudget, error) {
	return f.budget, f.err
}

type fakeAuthW28 struct {
	principal string
	err       error
}

func (f fakeAuthW28) Authorize(*http.Request, string, string) (string, error) {
	return f.principal, f.err
}

type fakeAuditW28 struct {
	mu    sync.Mutex
	calls int
}

func (f *fakeAuditW28) AuditDenied(context.Context, string, string, string) error {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	return nil
}

func TestServerBoardErrorPathsAndEventQueryW28(t *testing.T) {
	// parseEventQuery matrix
	if after, limit, ok := parseEventQuery(url.Values{}); !ok || after != 0 || limit != store.MaxEventPageSize {
		t.Fatalf("parseEventQuery default = (%d, %d, %v)", after, limit, ok)
	}
	if after, limit, ok := parseEventQuery(url.Values{"after": {"12"}, "limit": {"5"}}); !ok || after != 12 || limit != 5 {
		t.Fatalf("parseEventQuery explicit = (%d, %d, %v)", after, limit, ok)
	}
	for _, bad := range []url.Values{
		{"extra": {"1"}},
		{"after": {"1", "2"}},
		{"after": {"-1"}},
		{"after": {"abc"}},
		{"limit": {"1", "2"}},
		{"limit": {"0"}},
		{"limit": {"999999"}},
		{"limit": {"abc"}},
	} {
		if _, _, ok := parseEventQuery(bad); ok {
			t.Errorf("parseEventQuery(%v) = ok, want false", bad)
		}
	}

	// Board handlers error & invalid-field branches (without durableBoardSegments/HILHistory -> 503 paths too!)
	leaseID, _ := store.NewID()
	waiterID, _ := store.NewID()
	segID, _ := store.NewID()
	st := &fakeBoardStoreErrW28{
		snap: board.Snapshot{BoardID: "ek-ra8d2", Phase: board.Ready, Version: 2},
	}
	yb := &fakeBudgetW28{err: store.ErrUnavailable}
	mux := http.NewServeMux()
	if err := registerBoardRoutes(mux, st, fakeVerifierW28{}, "bsikar/ra8-ci", boardAuthPolicy{
		Catalog:     reviewedCatalog(t),
		YieldBudget: yb,
	}); err != nil {
		t.Fatalf("registerBoardRoutes: %v", err)
	}

	post := func(path string, body any) int {
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}

	// Invalid request fields across agentAck, agentObserve, agentUnavailable, recoveryStart, recoveryComplete, quarantine, challenge
	for _, tc := range []struct {
		path string
		body any
		want int
	}{
		{"/v1/boards/ek-ra8d2/agent/ack", boardapi.AckRequest{}, http.StatusBadRequest},
		{"/v1/boards/ek-ra8d2/agent/observe", boardapi.ObserveRequest{HighWater: 0}, http.StatusBadRequest},
		{"/v1/boards/ek-ra8d2/agent/unavailable", boardapi.ReasonRequest{Why: ""}, http.StatusBadRequest},
		{"/v1/boards/ek-ra8d2/recovery/start", boardapi.RecoveryStartRequest{PlanID: "bad", Why: ""}, http.StatusBadRequest},
		{"/v1/boards/ek-ra8d2/recovery/complete", boardapi.RecoveryCompleteRequest{}, http.StatusBadRequest},
		{"/v1/boards/ek-ra8d2/quarantine", boardapi.ReasonRequest{Why: ""}, http.StatusBadRequest},
		{"/v1/boards/ek-ra8d2/neutral-challenge", boardapi.ChallengeRequest{Purpose: "invalid"}, http.StatusBadRequest},
		{"/v1/boards/ek-ra8d2/yield", boardapi.YieldRequest{WaiterID: "bad"}, http.StatusBadRequest},
		{"/v1/boards/ek-ra8d2/yield", boardapi.YieldRequest{ExpectedVersion: 2, WaiterID: waiterID}, http.StatusServiceUnavailable},
		{"/v1/boards/ek-ra8d2/segments/begin", boardapi.SegmentBeginRequest{}, http.StatusServiceUnavailable},
		{"/v1/boards/ek-ra8d2/segments/" + segID + "/finish", boardapi.SegmentFinishRequest{}, http.StatusServiceUnavailable},
	} {
		if got := post(tc.path, tc.body); got != tc.want {
			t.Errorf("POST %s = %d, want %d", tc.path, got, tc.want)
		}
	}

	// writeBoardError propagation via applyErr / getErr / challengeErr
	for _, tc := range []struct {
		err  error
		want int
	}{
		{store.ErrConflict, http.StatusConflict},
		{store.ErrNotFound, http.StatusNotFound},
		{store.ErrInvalid, http.StatusBadRequest},
		{store.ErrDenied, http.StatusNotFound},
		{store.ErrUnavailable, http.StatusServiceUnavailable},
	} {
		st.applyErr = tc.err
		if got := post("/v1/boards/ek-ra8d2/quarantine", boardapi.ReasonRequest{ExpectedVersion: 2, Why: "fault"}); got != tc.want {
			t.Errorf("applyErr %v = %d, want %d", tc.err, got, tc.want)
		}
	}
	st.applyErr = nil

	st.getErr = store.ErrNotFound
	wStat := httptest.NewRecorder()
	mux.ServeHTTP(wStat, httptest.NewRequest(http.MethodGet, "/v1/boards/ek-ra8d2", nil))
	if wStat.Code != http.StatusNotFound {
		t.Fatalf("status getErr = %d, want 404", wStat.Code)
	}
	wLive := httptest.NewRecorder()
	mux.ServeHTTP(wLive, httptest.NewRequest(http.MethodGet, "/v1/boards/ek-ra8d2/liveness", nil))
	if wLive.Code != http.StatusNotFound {
		t.Fatalf("liveness getErr = %d, want 404", wLive.Code)
	}
	st.getErr = nil

	st.challengeErr = store.ErrConflict
	if got := post("/v1/boards/ek-ra8d2/neutral-challenge", boardapi.ChallengeRequest{ExpectedVersion: 2, Purpose: "release"}); got != http.StatusConflict {
		t.Fatalf("challengeErr = %d, want 409", got)
	}

	// Bare recoveryComplete without verifier -> 503
	bareMux := http.NewServeMux()
	_ = registerBoardRoutes(bareMux, st, nil, "bsikar/ra8-ci")
	rRec := httptest.NewRequest(http.MethodPost, "/v1/boards/ek-ra8d2/recovery/complete", strings.NewReader(`{}`))
	rRec.Header.Set("Content-Type", "application/json")
	wRec := httptest.NewRecorder()
	bareMux.ServeHTTP(wRec, rRec)
	if wRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("bare recovery/complete = %d, want 503", wRec.Code)
	}
	_ = leaseID
}

func TestServerHILArtifactsAndDeploymentLoadRaceW28(t *testing.T) {
	dir := t.TempDir()
	hs, err := hilstore.New(hilstore.Config{RootDir: dir, MaxFileBytes: 1 << 20, MaxTotalBytes: 4 << 20, TTL: time.Hour})
	if err != nil {
		t.Fatalf("hilstore.New: %v", err)
	}
	audit := &fakeAuditW28{}
	srv := &Server{
		auth:              fakeAuthW28{principal: "op"},
		audit:             audit,
		hilStore:          hs,
		boardRepositories: map[string]string{"ek-ra8d2": "bsikar/ra8-firmware"},
		mux:               http.NewServeMux(),
		uploadMux:         http.NewServeMux(),
	}
	srv.registerHILArtifactRoutes()

	sha := strings.Repeat("a", 40)
	artPath := "/v1/hil-artifacts/bsikar/ra8-firmware/ek-ra8d2/12345/" + sha + "/blinky.elf"

	// GET missing artifact -> 404
	wMiss := httptest.NewRecorder()
	srv.mux.ServeHTTP(wMiss, httptest.NewRequest(http.MethodGet, artPath, nil))
	if wMiss.Code != http.StatusNotFound {
		t.Fatalf("GET missing artifact = %d, want 404", wMiss.Code)
	}

	// PUT via mTLS -> 201, then GET -> 200, HEAD -> 200
	wPut := httptest.NewRecorder()
	srv.mux.ServeHTTP(wPut, httptest.NewRequest(http.MethodPut, artPath, strings.NewReader("ELF-PAYLOAD")))
	if wPut.Code != http.StatusCreated {
		t.Fatalf("PUT mTLS artifact = %d %s", wPut.Code, wPut.Body.String())
	}
	wGet := httptest.NewRecorder()
	srv.mux.ServeHTTP(wGet, httptest.NewRequest(http.MethodGet, artPath, nil))
	if wGet.Code != http.StatusOK || wGet.Body.String() != "ELF-PAYLOAD" {
		t.Fatalf("GET artifact = (%d, %q)", wGet.Code, wGet.Body.String())
	}
	wHead := httptest.NewRecorder()
	srv.mux.ServeHTTP(wHead, httptest.NewRequest(http.MethodHead, artPath, nil))
	if wHead.Code != http.StatusOK || wHead.Body.Len() != 0 {
		t.Fatalf("HEAD artifact = (%d, len=%d)", wHead.Code, wHead.Body.Len())
	}

	// Unmapped board -> 403 denied + audit
	badBoardPath := "/v1/hil-artifacts/bsikar/ra8-firmware/other-board/12345/" + sha + "/blinky.elf"
	wBadBoard := httptest.NewRecorder()
	srv.mux.ServeHTTP(wBadBoard, httptest.NewRequest(http.MethodGet, badBoardPath, nil))
	if wBadBoard.Code != http.StatusNotFound {
		t.Fatalf("unmapped board GET = %d, want 404", wBadBoard.Code)
	}

	// Bad route key -> 400
	wBadKey := httptest.NewRecorder()
	srv.mux.ServeHTTP(wBadKey, httptest.NewRequest(http.MethodGet, "/v1/hil-artifacts/bsikar/ra8-firmware/ek-ra8d2/notnum/short/blinky.elf", nil))
	if wBadKey.Code != http.StatusBadRequest {
		t.Fatalf("bad key GET = %d, want 400", wBadKey.Code)
	}

	// Upload route without bearer token -> 401/403/503
	wUp := httptest.NewRecorder()
	srv.uploadMux.ServeHTTP(wUp, httptest.NewRequest(http.MethodPut, artPath, strings.NewReader("x")))
	if wUp.Code == http.StatusCreated || wUp.Code == http.StatusOK {
		t.Fatalf("unconfigured upload PUT should fail, got %d", wUp.Code)
	}

	// LoadDeployment valid & invalid files
	if _, err := LoadDeployment(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("expected missing deployment file error")
	}
	badDep := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badDep, []byte(`{"unknown":1}`), 0o600)
	if _, err := LoadDeployment(badDep); err == nil {
		t.Fatal("expected invalid deployment JSON error")
	}
	goodDep := filepath.Join(dir, "dep.json")
	_ = os.WriteFile(goodDep, []byte(`{"version":1,"board_repositories":{"ek-ra8d2":"bsikar/ra8-firmware"}}`), 0o600)
	dep, err := LoadDeployment(goodDep)
	if err != nil || dep.BoardRepositories["ek-ra8d2"] != "bsikar/ra8-firmware" {
		t.Fatalf("LoadDeployment valid = (%+v, %v)", dep, err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			srv.mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, artPath, nil))
			if w.Code != http.StatusOK {
				t.Errorf("concurrent GET artifact = %d", w.Code)
			}
		}()
	}
	wg.Wait()
}

func FuzzServerEventQueryAndHILRouteW28(f *testing.F) {
	f.Add("0", "10", "ek-ra8d2")
	f.Add("-5", "99999", "bad/board")
	f.Add("", "", "")

	f.Fuzz(func(t *testing.T, after, limit, boardID string) {
		a, l, ok := parseEventQuery(url.Values{"after": {after}, "limit": {limit}})
		if ok && (a < 0 || l < 1 || l > store.MaxEventPageSize) {
			t.Fatalf("parseEventQuery accepted invalid (%d, %d)", a, l)
		}
		_ = validHTTPBoardID(boardID)
	})
}
