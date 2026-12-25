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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
	"github.com/bsikar/ra8-ci/engine/internal/runapi"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

type fakeTelemetryRepoW24 struct {
	mu        sync.Mutex
	inserted  int
	ingestErr error
	trends    store.TelemetryTrendsResult
	trendErr  error
	costs     store.TelemetryCostsResult
	costErr   error
	basePts   []telemetry.Point
	headPts   []telemetry.Point
	ptsErr    error
	ptsCalls  int
}

func (f *fakeTelemetryRepoW24) IngestTelemetry(context.Context, string, telemetry.IngestRequest) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inserted, f.ingestErr
}
func (f *fakeTelemetryRepoW24) QueryTelemetryTrends(context.Context, store.TelemetryTrendQuery) (store.TelemetryTrendsResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.trends, f.trendErr
}
func (f *fakeTelemetryRepoW24) QueryTelemetryCosts(context.Context, store.TelemetryCostQuery) (store.TelemetryCostsResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.costs, f.costErr
}
func (f *fakeTelemetryRepoW24) QueryLatestTargetPoints(_ context.Context, _, _ string, pr int, commit string) ([]telemetry.Point, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ptsCalls++
	if f.ptsErr != nil {
		return nil, f.ptsErr
	}
	if pr == 0 && commit == "" {
		return f.basePts, nil
	}
	return f.headPts, nil
}

type fakeAuthW24 struct {
	principal string
	err       error
}

func (f fakeAuthW24) Authorize(*http.Request, string, string) (string, error) {
	return f.principal, f.err
}

type fakeAuditW24 struct {
	mu    sync.Mutex
	calls int
	err   error
}

func (f *fakeAuditW24) AuditDenied(context.Context, string, string, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.err
}

func TestServerTelemetryRoutesAllPathsAndRaceW24(t *testing.T) {
	sha := strings.Repeat("a", 40)
	repo := &fakeTelemetryRepoW24{
		inserted: 2,
		trends:   store.TelemetryTrendsResult{},
		costs:    store.TelemetryCostsResult{},
		basePts:  []telemetry.Point{{Target: "ek-ra8d2", Source: telemetry.SourceFirmware, ELFSections: telemetry.ELFSections{TextBytes: 1000, FlashBytes: 1000}}},
		headPts:  []telemetry.Point{{Target: "ek-ra8d2", Source: telemetry.SourceFirmware, ELFSections: telemetry.ELFSections{TextBytes: 1100, FlashBytes: 1100}}},
	}
	audit := &fakeAuditW24{}
	srv := &Server{
		telemetryStore: repo,
		auth:           fakeAuthW24{principal: "ci-bot"},
		audit:          audit,
		mux:            http.NewServeMux(),
	}
	srv.registerTelemetryRoutes()

	validIngest := telemetry.IngestRequest{
		SchemaVersion: telemetry.SchemaVersion,
		Repository:    "bsikar/ra8-ci",
		Branch:        "main",
		CommitSHA:     sha,
		Samples: []telemetry.Sample{
			{Target: "ek-ra8d2", Source: telemetry.SourceFirmware, ELFSections: telemetry.ELFSections{TextBytes: 1024, DataBytes: 128, BSSBytes: 384}},
		},
	}
	rawValid, _ := json.Marshal(validIngest)

	doReq := func(method, target, ct string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, bytes.NewReader(body))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		rec := httptest.NewRecorder()
		srv.mux.ServeHTTP(rec, req)
		return rec
	}

	// POST /v1/telemetry/ingest: 201 Created, 200 OK (inserted=0), 415, 400 bad JSON, 400 bad repo, 400 validate, 503 nil repo, store err, denied
	if rec := doReq(http.MethodPost, "/v1/telemetry/ingest", "application/json", rawValid); rec.Code != http.StatusCreated {
		t.Fatalf("ingest 201 = %d %s", rec.Code, rec.Body.String())
	}
	repo.inserted = 0
	if rec := doReq(http.MethodPost, "/v1/telemetry/ingest", "application/json", rawValid); rec.Code != http.StatusOK {
		t.Fatalf("ingest 200 = %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/v1/telemetry/ingest", "text/plain", rawValid); rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("ingest bad CT = %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/v1/telemetry/ingest", "application/json", []byte(`{`)); rec.Code != http.StatusBadRequest {
		t.Fatalf("ingest bad JSON = %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/v1/telemetry/ingest", "application/json", []byte(`{"repository":""}`)); rec.Code != http.StatusBadRequest {
		t.Fatalf("ingest empty repo = %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/v1/telemetry/ingest", "application/json", []byte(`{"schema_version":999,"repository":"bsikar/ra8-ci"}`)); rec.Code != http.StatusBadRequest {
		t.Fatalf("ingest invalid schema = %d", rec.Code)
	}
	repo.ingestErr = store.ErrUnavailable
	if rec := doReq(http.MethodPost, "/v1/telemetry/ingest", "application/json", rawValid); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("ingest store err = %d", rec.Code)
	}
	repo.ingestErr = nil

	// GET /v1/telemetry/trends: 200, missing repo, bad days, bad limit, store err
	if rec := doReq(http.MethodGet, "/v1/telemetry/trends?repository=bsikar/ra8-ci&days=7&limit=10", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("trends 200 = %d %s", rec.Code, rec.Body.String())
	}
	for _, q := range []string{
		"/v1/telemetry/trends",
		"/v1/telemetry/trends?repository=bsikar/ra8-ci&days=999",
		"/v1/telemetry/trends?repository=bsikar/ra8-ci&limit=999",
	} {
		if rec := doReq(http.MethodGet, q, "", nil); rec.Code != http.StatusBadRequest {
			t.Errorf("trends %s = %d, want 400", q, rec.Code)
		}
	}
	repo.trendErr = store.ErrUnavailable
	if rec := doReq(http.MethodGet, "/v1/telemetry/trends?repository=bsikar/ra8-ci", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("trends store err = %d", rec.Code)
	}
	repo.trendErr = nil

	// GET /v1/telemetry/costs: 200, bad params, store err
	if rec := doReq(http.MethodGet, "/v1/telemetry/costs?repository=bsikar/ra8-ci&days=14&limit=20", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("costs 200 = %d", rec.Code)
	}
	for _, q := range []string{
		"/v1/telemetry/costs",
		"/v1/telemetry/costs?repository=bsikar/ra8-ci&days=0",
		"/v1/telemetry/costs?repository=bsikar/ra8-ci&limit=201",
	} {
		if rec := doReq(http.MethodGet, q, "", nil); rec.Code != http.StatusBadRequest {
			t.Errorf("costs %s = %d, want 400", q, rec.Code)
		}
	}
	repo.costErr = store.ErrUnavailable
	if rec := doReq(http.MethodGet, "/v1/telemetry/costs?repository=bsikar/ra8-ci", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("costs store err = %d", rec.Code)
	}
	repo.costErr = nil

	// GET /v1/telemetry/delta: 200, missing repo, bad commit, bad pr, missing selector, store err
	if rec := doReq(http.MethodGet, "/v1/telemetry/delta?repository=bsikar/ra8-ci&pr=42&head_branch=feat", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("delta 200 = %d %s", rec.Code, rec.Body.String())
	}
	for _, q := range []string{
		"/v1/telemetry/delta",
		"/v1/telemetry/delta?repository=bsikar/ra8-ci&head_commit=nothex",
		"/v1/telemetry/delta?repository=bsikar/ra8-ci&pr=-5",
		"/v1/telemetry/delta?repository=bsikar/ra8-ci",
	} {
		if rec := doReq(http.MethodGet, q, "", nil); rec.Code != http.StatusBadRequest {
			t.Errorf("delta %s = %d, want 400", q, rec.Code)
		}
	}
	repo.ptsErr = store.ErrUnavailable
	if rec := doReq(http.MethodGet, "/v1/telemetry/delta?repository=bsikar/ra8-ci&head_commit="+sha, "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("delta store err = %d", rec.Code)
	}
	repo.ptsErr = nil

	// Denied + nil telemetryStore doors
	srv.auth = fakeAuthW24{err: store.ErrDenied}
	for _, tc := range []struct {
		m, p, ct string
		b        []byte
	}{
		{http.MethodPost, "/v1/telemetry/ingest", "application/json", rawValid},
		{http.MethodGet, "/v1/telemetry/trends?repository=bsikar/ra8-ci", "", nil},
		{http.MethodGet, "/v1/telemetry/costs?repository=bsikar/ra8-ci", "", nil},
		{http.MethodGet, "/v1/telemetry/delta?repository=bsikar/ra8-ci&pr=1", "", nil},
	} {
		if rec := doReq(tc.m, tc.p, tc.ct, tc.b); rec.Code != http.StatusNotFound {
			t.Errorf("denied %s %s = %d, want 404", tc.m, tc.p, rec.Code)
		}
	}
	srv.auth = fakeAuthW24{principal: "ci-bot"}
	srv.telemetryStore = nil
	if rec := doReq(http.MethodGet, "/v1/telemetry/trends?repository=bsikar/ra8-ci", "", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil telemetryStore trends = %d", rec.Code)
	}
	srv.telemetryStore = repo

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = doReq(http.MethodGet, "/v1/telemetry/trends?repository=bsikar/ra8-ci", "", nil)
			_ = doReq(http.MethodGet, "/v1/telemetry/costs?repository=bsikar/ra8-ci", "", nil)
			_ = doReq(http.MethodGet, "/v1/telemetry/delta?repository=bsikar/ra8-ci&pr=1", "", nil)
		}()
	}
	wg.Wait()
}

func TestServerCreateRunAgentOfflineCancelEventsAndReportGuardsW24(t *testing.T) {
	cat := reviewedCatalog(t)
	sha := strings.Repeat("a", 40)
	wp, err := store.NewWorkerSourcePolicy(sha, nil)
	if err != nil {
		t.Fatalf("NewWorkerSourcePolicy: %v", err)
	}
	audit := &fakeAuditW24{}
	srv := &Server{
		catalog:       cat,
		auth:          fakeAuthW24{principal: "p1"},
		audit:         audit,
		workerSources: wp,
		mux:           http.NewServeMux(),
	}
	srv.mux.HandleFunc("POST /v1/runs", srv.createRun)
	srv.mux.HandleFunc("GET /v1/runs/{id}", srv.getRun)
	srv.mux.HandleFunc("POST /v1/runs/{id}/cancel", srv.cancelRun)
	srv.mux.HandleFunc("GET /v1/runs/{id}/events", srv.getRunEvents)
	srv.mux.HandleFunc("POST /v1/local-runs/sync", srv.ingestOffline)
	srv.mux.HandleFunc("GET /v1/reports/slow", srv.slowReport)
	srv.mux.HandleFunc("/v1/terraform/runner-states/{reservation_id}", srv.terraformState)
	srv.mux.HandleFunc("POST /v1/agents/me/claim", srv.agentClaim)
	srv.mux.HandleFunc("POST /v1/agents/me/heartbeat", srv.agentHeartbeat)
	srv.mux.HandleFunc("POST /v1/assignments/{assignment_id}/ack", srv.agentAck)
	srv.mux.HandleFunc("POST /v1/attempts/{attempt_id}/logs", srv.agentLog)
	srv.mux.HandleFunc("POST /v1/attempts/{attempt_id}/result", srv.agentResult)
	srv.mux.HandleFunc("POST /v1/attempts/{attempt_id}/artifacts/chunk", srv.agentArtifactChunk)
	srv.mux.HandleFunc("POST /v1/attempts/{attempt_id}/artifacts/manifest", srv.agentArtifactManifest)

	now := time.Now().UTC()
	liveCert := makeServerTestCert(t, now.Add(-time.Hour), now.Add(time.Hour))
	validTLS := &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{liveCert},
		VerifiedChains:   [][]*x509.Certificate{{liveCert}},
	}
	validID, _ := store.NewID()

	// createRun validation & security gates
	reqCT := httptest.NewRequest(http.MethodPost, "/v1/runs", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	srv.mux.ServeHTTP(rec, reqCT)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("createRun bad CT = %d", rec.Code)
	}

	postRun := func(key, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/v1/runs", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		w := httptest.NewRecorder()
		srv.mux.ServeHTTP(w, r)
		return w
	}
	if w := postRun("", `{}`); w.Code != http.StatusBadRequest {
		t.Fatalf("createRun missing key = %d", w.Code)
	}
	if w := postRun("k1", `{bad`); w.Code != http.StatusBadRequest {
		t.Fatalf("createRun bad JSON = %d", w.Code)
	}
	if w := postRun("k1", `{} trailing`); w.Code != http.StatusBadRequest {
		t.Fatalf("createRun trailing = %d", w.Code)
	}
	if w := postRun("k1", `{"source":{"repository":""}}`); w.Code != http.StatusBadRequest {
		t.Fatalf("createRun empty repo = %d", w.Code)
	}
	mismatchBody, _ := json.Marshal(runapi.SubmitRequest{
		Source:        runapi.Source{Repository: "bsikar/ra8-ci"},
		CatalogDigest: "wrong",
	})
	if w := postRun("k1", string(mismatchBody)); w.Code != http.StatusConflict {
		t.Fatalf("createRun catalog mismatch = %d", w.Code)
	}
	unknownTaskBody, _ := json.Marshal(runapi.SubmitRequest{
		Source:        runapi.Source{Repository: "bsikar/ra8-ci"},
		CatalogDigest: cat.Digest(),
		Tasks:         []runapi.Task{{Key: "k1", Name: "nonexistent-task"}},
	})
	if w := postRun("k1", string(unknownTaskBody)); w.Code != http.StatusBadRequest {
		t.Fatalf("createRun unknown task = %d", w.Code)
	}

	// hasUniqueArtifactProducer & persistedTaskArguments
	if !hasUniqueArtifactProducer([]string{"a"}, map[string]string{"a": "build"}, "build") ||
		hasUniqueArtifactProducer([]string{"a", "b"}, map[string]string{"a": "build", "b": "build"}, "build") {
		t.Fatal("unexpected hasUniqueArtifactProducer")
	}
	if raw, err := persistedTaskArguments(catalog.Task{Name: "plain"}, nil); err != nil || len(raw) == 0 {
		t.Fatalf("persistedTaskArguments = (%s, %v)", raw, err)
	}

	// getRun, cancelRun, getRunEvents, slowReport, ingestOffline, terraformState front-door guards
	for _, tc := range []struct {
		m, p, ct, body string
		want           int
	}{
		{http.MethodGet, "/v1/runs/bad-id", "", "", http.StatusBadRequest},
		{http.MethodPost, "/v1/runs/bad-id/cancel", "", "", http.StatusBadRequest},
		{http.MethodPost, "/v1/runs/" + validID + "/cancel", "application/json", `{"x":1}`, http.StatusBadRequest},
		{http.MethodGet, "/v1/runs/bad-id/events", "", "", http.StatusBadRequest},
		{http.MethodGet, "/v1/runs/" + validID + "/events?after=-1", "", "", http.StatusBadRequest},
		{http.MethodGet, "/v1/runs/" + validID + "/events?limit=999999", "", "", http.StatusBadRequest},
		{http.MethodGet, "/v1/runs/" + validID + "/events?unknown=1", "", "", http.StatusBadRequest},
		{http.MethodGet, "/v1/reports/slow", "", "", http.StatusBadRequest},
		{http.MethodGet, "/v1/reports/slow?repository=bsikar/ra8-ci&window_seconds=-5", "", "", http.StatusBadRequest},
		{http.MethodPost, "/v1/local-runs/sync", "text/plain", `{}`, http.StatusUnsupportedMediaType},
		{http.MethodPost, "/v1/local-runs/sync", "application/json", `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/v1/local-runs/sync", "application/json", `{} extra`, http.StatusBadRequest},
		{http.MethodPost, "/v1/local-runs/sync", "application/json", `{"source":{"repository":""}}`, http.StatusBadRequest},
		{http.MethodGet, "/v1/terraform/runner-states/bad-id", "", "", http.StatusBadRequest},
	} {
		r := httptest.NewRequest(tc.m, tc.p, strings.NewReader(tc.body))
		if tc.ct != "" {
			r.Header.Set("Content-Type", tc.ct)
		}
		w := httptest.NewRecorder()
		srv.mux.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s %s = %d, want %d (%s)", tc.m, tc.p, w.Code, tc.want, w.Body.String())
		}
	}

	// Agent routes: missing TLS -> 403/404 deny, valid TLS + bad CT / bad JSON / invalid payload
	for _, p := range []string{
		"/v1/agents/me/claim",
		"/v1/agents/me/heartbeat",
		"/v1/assignments/" + validID + "/ack",
		"/v1/attempts/" + validID + "/logs",
		"/v1/attempts/" + validID + "/result",
		"/v1/attempts/" + validID + "/artifacts/chunk",
		"/v1/attempts/" + validID + "/artifacts/manifest",
	} {
		wNoTLS := httptest.NewRecorder()
		srv.mux.ServeHTTP(wNoTLS, httptest.NewRequest(http.MethodPost, p, strings.NewReader(`{}`)))
		if wNoTLS.Code != http.StatusNotFound {
			t.Errorf("no-TLS %s = %d, want 404", p, wNoTLS.Code)
		}

		rBadCT := httptest.NewRequest(http.MethodPost, p, strings.NewReader(`{}`))
		rBadCT.TLS = validTLS
		rBadCT.Header.Set("Content-Type", "text/plain")
		wBadCT := httptest.NewRecorder()
		srv.mux.ServeHTTP(wBadCT, rBadCT)
		if wBadCT.Code != http.StatusUnsupportedMediaType {
			t.Errorf("bad-CT %s = %d, want 415", p, wBadCT.Code)
		}

		rBadJSON := httptest.NewRequest(http.MethodPost, p, strings.NewReader(`{bad`))
		rBadJSON.TLS = validTLS
		rBadJSON.Header.Set("Content-Type", "application/json")
		wBadJSON := httptest.NewRecorder()
		srv.mux.ServeHTTP(wBadJSON, rBadJSON)
		if wBadJSON.Code != http.StatusBadRequest {
			t.Errorf("bad-JSON %s = %d, want 400", p, wBadJSON.Code)
		}
	}

	// agentClaim disabled workerSources -> 503
	srv.workerSources = store.WorkerSourcePolicy{}
	wDis := httptest.NewRecorder()
	srv.mux.ServeHTTP(wDis, httptest.NewRequest(http.MethodPost, "/v1/agents/me/claim", nil))
	if wDis.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled workerSources claim = %d, want 503", wDis.Code)
	}

	// agentFailure conflict audit error & writeStoreError coverage
	for _, tc := range []struct {
		err  error
		want int
	}{
		{store.ErrConflict, http.StatusConflict},
		{store.ErrInvalid, http.StatusBadRequest},
		{store.ErrNotFound, http.StatusNotFound},
		{store.ErrUnavailable, http.StatusServiceUnavailable},
	} {
		w := httptest.NewRecorder()
		srv.agentFailure(w, httptest.NewRequest(http.MethodPost, "/", nil), "agent.test", "t1", tc.err)
		if w.Code != tc.want {
			t.Errorf("agentFailure(%v) = %d, want %d", tc.err, w.Code, tc.want)
		}
	}
	audit.err = errors.New("audit down")
	wAudErr := httptest.NewRecorder()
	srv.agentFailure(wAudErr, httptest.NewRequest(http.MethodPost, "/", nil), "agent.test", "t1", store.ErrConflict)
	if wAudErr.Code != http.StatusServiceUnavailable {
		t.Fatalf("agentFailure audit error = %d, want 503", wAudErr.Code)
	}
}

func FuzzServerTelemetryAndCreateRunW24(f *testing.F) {
	f.Add("bsikar/ra8-ci", "30", "100", "application/json")
	f.Add("bad\nrepo", "-1", "9999", "text/plain")
	f.Add("", "", "", "")

	f.Fuzz(func(t *testing.T, repo, days, limit, ct string) {
		r := httptest.NewRequest(http.MethodPost, "/v1/runs", nil)
		r.Header.Set("Content-Type", ct)
		_ = isJSONContentType(r)
		_, _ = parseBoundedInt(days, 30, 1, 365)
		_, _ = parseBoundedInt(limit, 50, 1, 200)
		_ = usableRepository(repo)
		_ = protocol.ValidCommit(repo)
	})
}
