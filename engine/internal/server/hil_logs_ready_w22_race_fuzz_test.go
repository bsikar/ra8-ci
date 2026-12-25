// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/boardapi"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/hilspec"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type fakeHILBoardStoreW22 struct {
	mu           sync.Mutex
	actor        store.BoardActor
	authErr      error
	assignment   *store.BoardHILAssignment
	claimErr     error
	completeErr  error
	artifactData []byte
	artifactErr  error
	workload     hilspec.Workload
	observations []hilspec.HistoricalObservation
	obsErr       error
}

func (f *fakeHILBoardStoreW22) AuthorizeBoardPeer(context.Context, *tls.ConnectionState, string, string) (store.BoardActor, error) {
	return f.actor, f.authErr
}
func (f *fakeHILBoardStoreW22) GetBoard(context.Context, string) (board.Snapshot, error) {
	return board.Snapshot{BoardID: "ek-ra8d2", Phase: board.Ready}, nil
}
func (f *fakeHILBoardStoreW22) ApplyBoardCommand(context.Context, store.BoardActor, board.Command, uint64, *store.NeutralSubmission, store.NeutralReceiptVerifier, time.Time) (board.Snapshot, []board.Event, error) {
	return board.Snapshot{}, nil, nil
}
func (f *fakeHILBoardStoreW22) IssueBoardNeutralChallenge(context.Context, store.BoardActor, uint64, string) (store.NeutralChallenge, error) {
	return store.NeutralChallenge{}, nil
}
func (f *fakeHILBoardStoreW22) AuditDenied(context.Context, string, string, string) error { return nil }

func (f *fakeHILBoardStoreW22) ClaimNextBoardHILAttempt(context.Context, store.BoardActor, string, store.StartAttemptInput, store.HILDefinitionCatalog, string) (*store.BoardHILAssignment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.assignment, f.claimErr
}

func (f *fakeHILBoardStoreW22) CompleteBoardHILAttempt(context.Context, store.BoardActor, store.BoardHILCompletion, store.HILDefinitionCatalog, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.completeErr
}

func (f *fakeHILBoardStoreW22) ReadBoardPinnedArtifact(context.Context, store.BoardActor, string, string, store.HILDefinitionCatalog) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.artifactData, f.artifactErr
}

func (f *fakeHILBoardStoreW22) BoardHILObservations(context.Context, store.BoardActor, catalog.HILTask) (hilspec.Workload, []hilspec.HistoricalObservation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.workload, f.observations, f.obsErr
}

func doJSONReqW22(mux *http.ServeMux, method, path string, body any) *httptest.ResponseRecorder {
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

func TestServerBoardHILRoutesAndRaceW22(t *testing.T) {
	cat := reviewedCatalog(t)
	var hilTask catalog.Task
	foundHIL := false
	for _, name := range cat.Names() {
		def, ok := cat.Task(name)
		if ok && def.Scope == "hil" && def.HIL != nil && def.HIL.BoardID != "" {
			hilTask = def
			foundHIL = true
			break
		}
	}
	boardID := "ek-ra8d2"
	if foundHIL {
		boardID = hilTask.HIL.BoardID
	}

	leaseID, _ := store.NewID()
	attemptID, _ := store.NewID()
	trustedCommit := strings.Repeat("a", 40)
	st := &fakeHILBoardStoreW22{
		assignment:   &store.BoardHILAssignment{Attempt: store.Attempt{ID: attemptID}, Task: catalog.Task{Name: "hil-smoke"}},
		artifactData: []byte("elf-bytes"),
	}

	mux := http.NewServeMux()
	if err := registerBoardRoutes(mux, st, nil, "bsikar/ra8-ci", boardAuthPolicy{
		Catalog:       cat,
		TrustedCommit: trustedCommit,
	}); err != nil {
		t.Fatalf("registerBoardRoutes = %v", err)
	}

	// Claim HIL attempt: valid non-nil, valid nil, invalid body
	claimReq := boardapi.ClaimHILAttemptRequest{
		LeaseID:      leaseID,
		Host:         "star-hil",
		HostCores:    4,
		HostRAMBytes: 1024,
		HostLoad:     0.2,
		HostFacts:    json.RawMessage(`{"os":"linux"}`),
	}
	if rec := doJSONReqW22(mux, http.MethodPost, "/v1/boards/"+boardID+"/hil-attempts/claim", claimReq); rec.Code != http.StatusOK {
		t.Fatalf("claim valid = %d %s", rec.Code, rec.Body.String())
	}
	st.assignment = nil
	if rec := doJSONReqW22(mux, http.MethodPost, "/v1/boards/"+boardID+"/hil-attempts/claim", claimReq); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"assignment":null`) {
		t.Fatalf("claim nil = %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONReqW22(mux, http.MethodPost, "/v1/boards/"+boardID+"/hil-attempts/claim", boardapi.ClaimHILAttemptRequest{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("claim invalid = %d", rec.Code)
	}

	// Complete HIL attempt: valid, bad attempt ID, bad lease ID, store error
	compReq := boardapi.CompleteHILAttemptRequest{
		LeaseID:          leaseID,
		Generation:       2,
		Result:           "succeeded",
		EvidenceComplete: true,
	}
	if rec := doJSONReqW22(mux, http.MethodPost, "/v1/boards/"+boardID+"/hil-attempts/"+attemptID+"/complete", compReq); rec.Code != http.StatusOK {
		t.Fatalf("complete valid = %d %s", rec.Code, rec.Body.String())
	}
	if rec := doJSONReqW22(mux, http.MethodPost, "/v1/boards/"+boardID+"/hil-attempts/bad-id/complete", compReq); rec.Code != http.StatusBadRequest {
		t.Fatalf("complete bad attempt id = %d", rec.Code)
	}
	if rec := doJSONReqW22(mux, http.MethodPost, "/v1/boards/"+boardID+"/hil-attempts/"+attemptID+"/complete", boardapi.CompleteHILAttemptRequest{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("complete bad lease = %d", rec.Code)
	}
	st.completeErr = store.ErrConflict
	if rec := doJSONReqW22(mux, http.MethodPost, "/v1/boards/"+boardID+"/hil-attempts/"+attemptID+"/complete", compReq); rec.Code != http.StatusConflict {
		t.Fatalf("complete conflict = %d", rec.Code)
	}
	st.completeErr = nil

	// Fetch HIL artifact: valid, bad attempt ID, store not found
	if rec := doJSONReqW22(mux, http.MethodGet, "/v1/boards/"+boardID+"/hil-attempts/"+attemptID+"/artifact?path=fw.elf", nil); rec.Code != http.StatusOK ||
		rec.Header().Get("Content-Type") != "application/octet-stream" ||
		rec.Header().Get("Cache-Control") != "no-store" ||
		rec.Body.String() != "elf-bytes" {
		t.Fatalf("fetch artifact = (%d, %v, %q)", rec.Code, rec.Header(), rec.Body.String())
	}
	if rec := doJSONReqW22(mux, http.MethodGet, "/v1/boards/"+boardID+"/hil-attempts/not-uuid/artifact", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("fetch artifact bad id = %d", rec.Code)
	}
	st.artifactErr = store.ErrNotFound
	if rec := doJSONReqW22(mux, http.MethodGet, "/v1/boards/"+boardID+"/hil-attempts/"+attemptID+"/artifact", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("fetch artifact not found = %d", rec.Code)
	}
	st.artifactErr = nil

	// HIL observation history: invalid task & valid HIL task (when present in catalog)
	if rec := doJSONReqW22(mux, http.MethodPost, "/v1/boards/"+boardID+"/hil-observations", boardapi.HILHistoryRequest{TaskName: "nonexistent"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("hil observations unknown task = %d", rec.Code)
	}
	if foundHIL {
		if rec := doJSONReqW22(mux, http.MethodPost, "/v1/boards/"+boardID+"/hil-observations", boardapi.HILHistoryRequest{TaskName: hilTask.Name}); rec.Code != http.StatusOK {
			t.Fatalf("hil observations valid = %d %s", rec.Code, rec.Body.String())
		}
	}

	// Unconfigured catalog -> 503 across all 4 HIL endpoints
	bareMux := http.NewServeMux()
	if err := registerBoardRoutes(bareMux, st, nil, "bsikar/ra8-ci"); err != nil {
		t.Fatalf("registerBoardRoutes bare = %v", err)
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/v1/boards/" + boardID + "/hil-attempts/claim"},
		{http.MethodPost, "/v1/boards/" + boardID + "/hil-attempts/" + attemptID + "/complete"},
		{http.MethodGet, "/v1/boards/" + boardID + "/hil-attempts/" + attemptID + "/artifact"},
		{http.MethodPost, "/v1/boards/" + boardID + "/hil-observations"},
	} {
		if rec := doJSONReqW22(bareMux, tc.method, tc.path, nil); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("bare %s %s = %d, want 503", tc.method, tc.path, rec.Code)
		}
	}

	// Concurrent -race sweep
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = doJSONReqW22(mux, http.MethodPost, "/v1/boards/"+boardID+"/hil-attempts/claim", claimReq)
			_ = doJSONReqW22(mux, http.MethodGet, "/v1/boards/"+boardID+"/hil-attempts/"+attemptID+"/artifact?path=fw.elf", nil)
		}()
	}
	wg.Wait()
}

type fakeLogReaderW22 struct {
	repo    string
	repoErr error
	page    store.LogPage
	pageErr error
}

func (f *fakeLogReaderW22) LookupRunRepository(context.Context, string) (string, error) {
	return f.repo, f.repoErr
}
func (f *fakeLogReaderW22) AttemptLogs(context.Context, string, string, int64, int) (store.LogPage, error) {
	return f.page, f.pageErr
}

type fakeAuthW22 struct {
	principal string
	err       error
}

func (f fakeAuthW22) Authorize(*http.Request, string, string) (string, error) {
	return f.principal, f.err
}

type fakeAuditW22 struct {
	mu    sync.Mutex
	calls int
}

func (f *fakeAuditW22) AuditDenied(context.Context, string, string, string) error {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	return nil
}

func TestServerRunLogsReadinessAndCertActorRaceW22(t *testing.T) {
	runID, _ := store.NewID()
	attID, _ := store.NewID()
	reader := &fakeLogReaderW22{
		repo: "bsikar/ra8-ci",
		page: store.LogPage{
			AttemptID: attID,
			Chunks:    []store.LogRecord{{Sequence: 2}, {Sequence: 3}},
			NextAfter: 3,
			HasMore:   false,
		},
	}
	audit := &fakeAuditW22{}
	srv := &Server{
		logReader: reader,
		auth:      fakeAuthW22{principal: "p1"},
		audit:     audit,
		mux:       http.NewServeMux(),
		uploadMux: http.NewServeMux(),
	}
	srv.mux.HandleFunc("GET /health/live", srv.live)
	srv.mux.HandleFunc("GET /v1/runs/{id}/logs", srv.getRunLogs)

	// Handler & HILUploadHandler correlation wrappers + live
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health/live", nil))
	if rec.Code != http.StatusOK || rec.Header().Get(correlationHeader) == "" {
		t.Fatalf("live handler = (%d, %v)", rec.Code, rec.Header())
	}
	if srv.checkReadiness(context.Background()) != nil {
		t.Fatal("empty readiness checks should pass")
	}
	srv.readinessChecks = []func(context.Context) error{func(context.Context) error { return errors.New("dep down") }}
	if srv.checkReadiness(context.Background()) == nil {
		t.Fatal("failing readiness check should return error")
	}

	// getRunLogs: valid, bad run id, bad query, denied + audit, inconsistent page, nil reader
	reqOK := httptest.NewRequest(http.MethodGet, "/v1/runs/"+runID+"/logs?attempt_id="+attID+"&after=1&limit=4", nil)
	recOK := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("getRunLogs valid = %d %s", recOK.Code, recOK.Body.String())
	}

	recBadRun := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBadRun, httptest.NewRequest(http.MethodGet, "/v1/runs/not-uuid/logs?attempt_id="+attID, nil))
	if recBadRun.Code != http.StatusBadRequest {
		t.Fatalf("getRunLogs bad run = %d", recBadRun.Code)
	}

	recBadQ := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBadQ, httptest.NewRequest(http.MethodGet, "/v1/runs/"+runID+"/logs?attempt_id=bad", nil))
	if recBadQ.Code != http.StatusBadRequest {
		t.Fatalf("getRunLogs bad query = %d", recBadQ.Code)
	}

	srv.auth = fakeAuthW22{err: store.ErrDenied}
	recDen := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recDen, httptest.NewRequest(http.MethodGet, "/v1/runs/"+runID+"/logs?attempt_id="+attID, nil))
	if recDen.Code != http.StatusNotFound || audit.calls == 0 {
		t.Fatalf("getRunLogs denied = (%d, audit=%d)", recDen.Code, audit.calls)
	}

	srv.auth = fakeAuthW22{principal: "p1"}
	reader.page.AttemptID = "wrong-attempt"
	recInc := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recInc, httptest.NewRequest(http.MethodGet, "/v1/runs/"+runID+"/logs?attempt_id="+attID, nil))
	if recInc.Code != http.StatusServiceUnavailable {
		t.Fatalf("getRunLogs inconsistent page = %d, want 503", recInc.Code)
	}

	srv.logReader = nil
	recNil := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recNil, httptest.NewRequest(http.MethodGet, "/v1/runs/"+runID+"/logs?attempt_id="+attID, nil))
	if recNil.Code != http.StatusServiceUnavailable {
		t.Fatalf("getRunLogs nil reader = %d, want 503", recNil.Code)
	}

	// certificateActor & mtlsAuthorizer error doors
	now := time.Now().UTC()
	liveCert := makeServerTestCert(t, now.Add(-time.Hour), now.Add(time.Hour))
	if certificateActor(nil) != "unverified-peer" || certificateActor(httptest.NewRequest(http.MethodGet, "/", nil)) != "unverified-peer" {
		t.Fatal("nil/no-TLS certificateActor should be unverified-peer")
	}
	reqTLS := httptest.NewRequest(http.MethodGet, "/", nil)
	reqTLS.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{liveCert},
		VerifiedChains:   [][]*x509.Certificate{{liveCert}},
	}
	if got := certificateActor(reqTLS); !strings.HasPrefix(got, "certificate-sha256:") {
		t.Fatalf("verified certificateActor = %q", got)
	}
	if _, err := (mtlsAuthorizer{}).Authorize(reqTLS, "bsikar/ra8-ci", "read"); !errors.Is(err, store.ErrDenied) {
		t.Fatalf("nil-store mtlsAuthorizer.Authorize = %v", err)
	}
	if _, err := (mtlsAuthorizer{}).AuthorizeDashboardRead(reqTLS); !errors.Is(err, store.ErrDenied) {
		t.Fatalf("nil-store AuthorizeDashboardRead = %v", err)
	}
}

func FuzzServerLogQueryAndCertActorW22(f *testing.F) {
	f.Add("0195b6a0-0000-7000-8000-000000000001", "0", "4")
	f.Add("bad-id", "-1", "999")
	f.Add("", "", "")

	f.Fuzz(func(t *testing.T, attID, after, limit string) {
		q := url.Values{"attempt_id": {attID}, "after": {after}, "limit": {limit}}
		id, a, l, ok := parseLogQuery(q)
		if ok && (!store.ValidID(id) || a < 0 || l < 1 || l > store.MaxLogPageSize) {
			t.Fatalf("parseLogQuery accepted invalid (%q, %d, %d)", id, a, l)
		}
	})
}
