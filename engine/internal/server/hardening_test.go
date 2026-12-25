// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type spyDenialAuditor struct {
	mu      sync.Mutex
	failErr error
	calls   []struct{ actor, action, target string }
}

func (s *spyDenialAuditor) AuditDenied(_ context.Context, actor, action, target string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, struct{ actor, action, target string }{actor, action, target})
	return s.failErr
}

func TestDashboardDenialAuditFailClosedAndConstantTarget(t *testing.T) {
	// 1. Denied request must record constant target "dashboard", never attacker-controlled r.URL.Path.
	spy := &spyDenialAuditor{}
	s := &Server{
		auth:  fakeDashboardAuth{allow: false},
		audit: spy,
		mux:   http.NewServeMux(),
	}
	s.mux.HandleFunc("/dashboard", s.handleDashboard)
	s.mux.HandleFunc("/dashboard/", s.handleDashboard)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/dashboard/"+strings.Repeat("x", 300), nil)
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("denied dashboard status = %d, want 403", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header: %q", rec.Header().Get("X-Content-Type-Options"))
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing no-store header: %q", rec.Header().Get("Cache-Control"))
	}
	if len(spy.calls) != 1 || spy.calls[0].target != "dashboard" || spy.calls[0].action != "dashboard_read" {
		t.Fatalf("unexpected audit call: %+v", spy.calls)
	}

	// 2. Audit write failure must fail closed with 503.
	spy.failErr = errors.New("audit down")
	recFail := httptest.NewRecorder()
	s.Handler().ServeHTTP(recFail, httptest.NewRequest(http.MethodGet, "/dashboard/api/overview", nil))
	if recFail.Code != http.StatusServiceUnavailable {
		t.Fatalf("audit failure status = %d, want 503", recFail.Code)
	}

	// 3. Missing auditor must fail closed with 503.
	s.audit = nil
	recNil := httptest.NewRecorder()
	s.Handler().ServeHTTP(recNil, httptest.NewRequest(http.MethodGet, "/dashboard/api/overview", nil))
	if recNil.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil auditor status = %d, want 503", recNil.Code)
	}
}

func TestAgentEndpointsValidatePathIDBeforeAudit(t *testing.T) {
	spy := &spyDenialAuditor{}
	s := &Server{
		audit: spy,
		mux:   http.NewServeMux(),
	}
	s.mux.HandleFunc("POST /v1/assignments/{assignment_id}/ack", s.agentAck)
	s.mux.HandleFunc("POST /v1/attempts/{attempt_id}/logs", s.agentLog)
	s.mux.HandleFunc("POST /v1/attempts/{attempt_id}/result", s.agentResult)
	s.mux.HandleFunc("POST /v1/attempts/{attempt_id}/artifacts/chunk", s.agentArtifactChunk)
	s.mux.HandleFunc("POST /v1/attempts/{attempt_id}/artifacts/manifest", s.agentArtifactManifest)

	badID := strings.Repeat("Z", 120)
	for _, path := range []string{
		"/v1/assignments/" + badID + "/ack",
		"/v1/attempts/" + badID + "/logs",
		"/v1/attempts/" + badID + "/result",
		"/v1/attempts/" + badID + "/artifacts/chunk",
		"/v1/attempts/" + badID + "/artifacts/manifest",
	} {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST %s = %d, want 400", path, rec.Code)
		}
	}
	if len(spy.calls) != 0 {
		t.Fatalf("invalid path IDs must not reach AuditDenied; got %+v", spy.calls)
	}
}

func TestStrictJSONContentTypeValidation(t *testing.T) {
	for _, tc := range []struct {
		ct   string
		want bool
	}{
		{"application/json", true},
		{"application/json; charset=utf-8", true},
		{"APPLICATION/JSON", true},
		{"application/json-evil", false},
		{"application/jsonp", false},
		{"text/plain", false},
		{"", false},
	} {
		req := httptest.NewRequest(http.MethodPost, "/v1/runs", nil)
		if tc.ct != "" {
			req.Header.Set("Content-Type", tc.ct)
		}
		if got := isJSONContentType(req); got != tc.want {
			t.Fatalf("isJSONContentType(%q) = %v, want %v", tc.ct, got, tc.want)
		}
	}
}
