// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type recordingAuditor struct {
	calls []string
}

func (a *recordingAuditor) AuditDenied(_ context.Context, _, action, target string) error {
	a.calls = append(a.calls, action+":"+target)
	return nil
}

type failingLogReader struct {
	called bool
	err    error
}

func (f *failingLogReader) LookupRunRepository(context.Context, string) (string, error) {
	f.called = true
	return "", f.err
}

func (f *failingLogReader) AttemptLogs(context.Context, string, string, int64, int) (store.LogPage, error) {
	return store.LogPage{}, f.err
}

type preAuthStubAuthorizer struct {
	verifyErr error
	authErr   error
}

func (a preAuthStubAuthorizer) VerifyPeer(*http.Request) error {
	return a.verifyErr
}

func (a preAuthStubAuthorizer) Authorize(*http.Request, string, string) (string, error) {
	if a.authErr != nil {
		return "", a.authErr
	}
	return "svc:test", nil
}

func TestRunAndTerraformEndpointsVerifyPeerBeforeDBAndHideNotFound(t *testing.T) {
	validID := "01950000-0000-7000-8000-000000000077"
	validAttempt := "01950000-0000-7000-8000-000000000078"

	// 1. Unverified peer must be denied BEFORE touching DB/logReader.
	aud := &recordingAuditor{}
	lr := &failingLogReader{err: store.ErrNotFound}
	srv := &Server{
		logReader: lr,
		audit:     aud,
		auth:      mtlsAuthorizer{Store: &store.Store{}},
		mux:       http.NewServeMux(),
	}
	srv.mux.HandleFunc("GET /v1/runs/{id}", srv.getRun)
	srv.mux.HandleFunc("POST /v1/runs/{id}/cancel", srv.cancelRun)
	srv.mux.HandleFunc("GET /v1/runs/{id}/events", srv.getRunEvents)
	srv.mux.HandleFunc("GET /v1/runs/{id}/logs", srv.getRunLogs)
	srv.mux.HandleFunc("/v1/terraform/runner-states/{reservation_id}", srv.terraformState)

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/runs/" + validID},
		{http.MethodPost, "/v1/runs/" + validID + "/cancel"},
		{http.MethodGet, "/v1/runs/" + validID + "/events"},
		{http.MethodGet, "/v1/runs/" + validID + "/logs?attempt_id=" + validAttempt},
		{http.MethodGet, "/v1/terraform/runner-states/" + validID},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		srv.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s without TLS cert = %d, want 404", tc.method, tc.path, rec.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode problem body: %v", err)
		}
		if body["code"] != "denied" {
			t.Fatalf("%s %s code = %v, want denied", tc.method, tc.path, body["code"])
		}
	}
	if lr.called {
		t.Fatal("logReader.LookupRunRepository was queried before peer certificate verification")
	}

	// 2. Missing run ID returns the exact same 404/denied problem code as an unauthorized existing run.
	lrMissing := &failingLogReader{err: store.ErrNotFound}
	srvMissing := &Server{
		logReader: lrMissing,
		audit:     &recordingAuditor{},
		auth:      preAuthStubAuthorizer{},
		mux:       http.NewServeMux(),
	}
	srvMissing.mux.HandleFunc("GET /v1/runs/{id}/logs", srvMissing.getRunLogs)
	recMissing := httptest.NewRecorder()
	srvMissing.mux.ServeHTTP(recMissing, httptest.NewRequest(http.MethodGet, "/v1/runs/"+validID+"/logs?attempt_id="+validAttempt, nil))
	var missingBody map[string]any
	if err := json.Unmarshal(recMissing.Body.Bytes(), &missingBody); err != nil {
		t.Fatalf("decode missing body: %v", err)
	}
	if recMissing.Code != http.StatusNotFound || missingBody["code"] != "denied" {
		t.Fatalf("missing run response = (%d, %v), want (404, denied)", recMissing.Code, missingBody)
	}
}
