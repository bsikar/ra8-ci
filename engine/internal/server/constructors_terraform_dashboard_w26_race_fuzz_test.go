// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/protocol"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type failingReaderW26 struct{}

func (failingReaderW26) Read([]byte) (int, error) { return 0, errors.New("boom") }

type fakeDashAuthW26 struct {
	principal string
	err       error
}

func (f fakeDashAuthW26) Authorize(*http.Request, string, string) (string, error) {
	return f.principal, f.err
}
func (f fakeDashAuthW26) AuthorizeDashboardRead(*http.Request) (string, error) {
	return f.principal, f.err
}

type fakeAuditSinkW26 struct {
	mu    sync.Mutex
	calls int
	err   error
}

func (f *fakeAuditSinkW26) AuditDenied(context.Context, string, string, string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.err
}

func TestServerConstructorsReadyAndNilPoolStoreDoorsW26(t *testing.T) {
	cat := reviewedCatalog(t)
	st := &store.Store{}
	sha := strings.Repeat("a", 40)

	// Constructor validation doors
	if _, err := newServer(nil, cat); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("newServer nil store = %v", err)
	}
	if _, err := newServer(st, nil); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("newServer nil catalog = %v", err)
	}
	if _, err := newWithOptions(st, cat, nil, "bad-commit"); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("newWithOptions bad commit = %v", err)
	}
	if _, err := newWithOptions(st, cat, nil, sha, nil); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("newWithOptions nil readiness check = %v", err)
	}

	// Valid construction across all wrapper constructors
	if s, err := newServer(st, cat); err != nil || s == nil {
		t.Fatalf("newServer valid = (%v, %v)", s, err)
	}
	if s, err := newWithBoardVerifier(st, cat, nil); err != nil || s == nil {
		t.Fatalf("newWithBoardVerifier valid = (%v, %v)", s, err)
	}
	if s, err := newWithBoardRepositories(st, cat, nil, sha, map[string]string{"ek-ra8d2": "bsikar/ra8-ci"}); err != nil || s == nil {
		t.Fatalf("newWithBoardRepositories valid = (%v, %v)", s, err)
	}

	srv, err := NewWithDeployment(st, cat, nil, sha, Deployment{
		BoardRepositories: map[string]string{"ek-ra8d2": "bsikar/ra8-ci"},
	}, func(context.Context) error { return nil })
	if err != nil {
		t.Fatalf("NewWithDeployment valid = %v", err)
	}

	// /health/live (200) and /health/ready (503 because nil-pool Health fails)
	wLive := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wLive, httptest.NewRequest(http.MethodGet, "/health/live", nil))
	if wLive.Code != http.StatusOK {
		t.Fatalf("/health/live = %d", wLive.Code)
	}
	wUploadLive := httptest.NewRecorder()
	srv.HILUploadHandler().ServeHTTP(wUploadLive, httptest.NewRequest(http.MethodGet, "/health/live", nil))
	if wUploadLive.Code != http.StatusOK {
		t.Fatalf("upload /health/live = %d", wUploadLive.Code)
	}
	wReady := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wReady, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	if wReady.Code != http.StatusServiceUnavailable {
		t.Fatalf("/health/ready nil pool = %d, want 503", wReady.Code)
	}

	// Nil-pool store doors across getRun, cancelRun, getRunEvents, slowReport, terraformState, ingestOffline
	validID, _ := store.NewID()
	audit := &fakeAuditSinkW26{}
	srv.auth = fakeDashAuthW26{principal: "op"}
	srv.audit = audit

	for _, tc := range []struct {
		m, p, ct, body string
		want           int
	}{
		{http.MethodGet, "/v1/runs/" + validID, "", "", http.StatusServiceUnavailable},
		{http.MethodPost, "/v1/runs/" + validID + "/cancel", "", "", http.StatusServiceUnavailable},
		{http.MethodGet, "/v1/runs/" + validID + "/events", "", "", http.StatusServiceUnavailable},
		{http.MethodGet, "/v1/reports/slow?repository=bsikar/ra8-ci&window_seconds=3600&limit=10", "", "", http.StatusServiceUnavailable},
		{http.MethodGet, "/v1/terraform/runner-states/" + validID, "", "", http.StatusBadRequest},
		{http.MethodPost, "/v1/local-runs/sync", "application/json", `{"source":{"repository":"bsikar/ra8-ci"}}`, http.StatusServiceUnavailable},
	} {
		r := httptest.NewRequest(tc.m, tc.p, strings.NewReader(tc.body))
		if tc.ct != "" {
			r.Header.Set("Content-Type", tc.ct)
		}
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s %s = %d, want %d (%s)", tc.m, tc.p, w.Code, tc.want, w.Body.String())
		}
	}

	// Agent routes with valid TLS + valid JSON hitting protocol.Validate or nil-pool store ErrUnavailable
	now := time.Now().UTC()
	liveCert := makeServerTestCert(t, now.Add(-time.Hour), now.Add(time.Hour))
	validTLS := &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{liveCert},
		VerifiedChains:   [][]*x509.Certificate{{liveCert}},
	}
	postAgent := func(path, body string) int {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.TLS = validTLS
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if code := postAgent("/v1/agents/me/claim", `{}`); code != http.StatusBadRequest {
		t.Fatalf("claim empty payload = %d, want 400", code)
	}
	if code := postAgent("/v1/agents/me/heartbeat", `{}`); code != http.StatusBadRequest {
		t.Fatalf("heartbeat empty payload = %d, want 400", code)
	}
	if code := postAgent("/v1/assignments/"+validID+"/ack", `{}`); code != http.StatusBadRequest {
		t.Fatalf("ack empty payload = %d, want 400", code)
	}
	if code := postAgent("/v1/attempts/"+validID+"/logs", `{}`); code != http.StatusBadRequest {
		t.Fatalf("logs empty payload = %d, want 400", code)
	}
	if code := postAgent("/v1/attempts/"+validID+"/result", `{}`); code != http.StatusBadRequest {
		t.Fatalf("result empty payload = %d, want 400", code)
	}
	if code := postAgent("/v1/attempts/"+validID+"/artifacts/chunk", `{}`); code != http.StatusBadRequest {
		t.Fatalf("chunk empty payload = %d, want 400", code)
	}
	if code := postAgent("/v1/attempts/"+validID+"/artifacts/manifest", `{}`); code != http.StatusBadRequest {
		t.Fatalf("manifest empty payload = %d, want 400", code)
	}

	// Deny branches: nil audit sink, failing audit sink, ErrUnavailable
	srvNoAudit := &Server{}
	wNoAud := httptest.NewRecorder()
	srvNoAudit.deny(wNoAud, httptest.NewRequest(http.MethodGet, "/", nil), "act", "tgt", store.ErrDenied)
	if wNoAud.Code != http.StatusServiceUnavailable {
		t.Fatalf("deny nil audit = %d, want 503", wNoAud.Code)
	}
	audit.err = errors.New("audit down")
	wAudErr := httptest.NewRecorder()
	srv.deny(wAudErr, httptest.NewRequest(http.MethodGet, "/", nil), "act", "tgt", store.ErrDenied)
	if wAudErr.Code != http.StatusServiceUnavailable {
		t.Fatalf("deny audit err = %d, want 503", wAudErr.Code)
	}
	audit.err = nil
	wUnav := httptest.NewRecorder()
	srv.deny(wUnav, httptest.NewRequest(http.MethodGet, "/", nil), "act", "tgt", store.ErrUnavailable)
	if wUnav.Code != http.StatusServiceUnavailable {
		t.Fatalf("deny ErrUnavailable = %d, want 503", wUnav.Code)
	}
}

func TestServerTerraformHelpersAndDashboardRoutesRaceW26(t *testing.T) {
	// readTerraformStateBody valid & unreadable
	w := httptest.NewRecorder()
	body, ok := readTerraformStateBody(w, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte(`{"version":4}`))))
	if !ok || string(body) != `{"version":4}` {
		t.Fatalf("readTerraformStateBody valid = (%q, %v)", body, ok)
	}
	wErr := httptest.NewRecorder()
	if _, ok := readTerraformStateBody(wErr, httptest.NewRequest(http.MethodPost, "/", failingReaderW26{})); ok || wErr.Code != http.StatusBadRequest {
		t.Fatalf("readTerraformStateBody error = (%v, %d)", ok, wErr.Code)
	}

	// writeTerraformLock
	wLock := httptest.NewRecorder()
	writeTerraformLock(wLock, http.StatusLocked, []byte(`{"ID":"lock-1"}`))
	if wLock.Code != http.StatusLocked || wLock.Header().Get("Cache-Control") != "no-store" || wLock.Body.String() != `{"ID":"lock-1"}` {
		t.Fatalf("writeTerraformLock = (%d, %v, %q)", wLock.Code, wLock.Header(), wLock.Body.String())
	}

	// writeTerraformStateError matrix
	for _, tc := range []struct {
		err  error
		want int
	}{
		{store.ErrInvalid, http.StatusBadRequest},
		{store.ErrNotFound, http.StatusNotFound},
		{store.ErrConflict, http.StatusConflict},
		{store.ErrUnavailable, http.StatusServiceUnavailable},
	} {
		rec := httptest.NewRecorder()
		writeTerraformStateError(rec, tc.err)
		if rec.Code != tc.want {
			t.Errorf("writeTerraformStateError(%v) = %d, want %d", tc.err, rec.Code, tc.want)
		}
	}

	// Dashboard routes & handler paths
	audit := &fakeAuditSinkW26{}
	srv := &Server{
		store: &store.Store{},
		auth:  fakeDashAuthW26{principal: "viewer"},
		audit: audit,
		mux:   http.NewServeMux(),
	}
	if err := srv.registerDashboardRoutes(Deployment{}); err != nil {
		t.Fatalf("registerDashboardRoutes = %v", err)
	}

	// Method not allowed (POST -> 405)
	wPost := httptest.NewRecorder()
	srv.mux.ServeHTTP(wPost, httptest.NewRequest(http.MethodPost, "/dashboard/", nil))
	if wPost.Code != http.StatusMethodNotAllowed || wPost.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST /dashboard/ = (%d, Allow=%q)", wPost.Code, wPost.Header().Get("Allow"))
	}

	// /dashboard -> 308 Permanent Redirect to /dashboard/
	wRedir := httptest.NewRecorder()
	srv.mux.ServeHTTP(wRedir, httptest.NewRequest(http.MethodGet, "/dashboard", nil))
	if wRedir.Code != http.StatusPermanentRedirect {
		t.Fatalf("GET /dashboard = %d, want 308", wRedir.Code)
	}

	// Denied -> 403 + audit; auth error -> 503
	srv.auth = fakeDashAuthW26{err: store.ErrDenied}
	wDen := httptest.NewRecorder()
	srv.mux.ServeHTTP(wDen, httptest.NewRequest(http.MethodGet, "/dashboard/", nil))
	if wDen.Code != http.StatusForbidden || audit.calls == 0 {
		t.Fatalf("denied /dashboard/ = (%d, audit=%d)", wDen.Code, audit.calls)
	}
	srv.auth = fakeDashAuthW26{err: store.ErrUnavailable}
	wAuthErr := httptest.NewRecorder()
	srv.mux.ServeHTTP(wAuthErr, httptest.NewRequest(http.MethodGet, "/dashboard/", nil))
	if wAuthErr.Code != http.StatusServiceUnavailable {
		t.Fatalf("auth err /dashboard/ = %d, want 503", wAuthErr.Code)
	}

	// Nil dashboard -> 503
	srv.auth = fakeDashAuthW26{principal: "viewer"}
	savedDash := srv.dashboard
	srv.dashboard = nil
	wNilDash := httptest.NewRecorder()
	srv.mux.ServeHTTP(wNilDash, httptest.NewRequest(http.MethodGet, "/dashboard/", nil))
	if wNilDash.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil dashboard = %d, want 503", wNilDash.Code)
	}
	srv.dashboard = savedDash

	// Concurrent -race sweep
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRecorder()
			srv.mux.ServeHTTP(r, httptest.NewRequest(http.MethodGet, "/dashboard", nil))
			writeTerraformLock(httptest.NewRecorder(), http.StatusLocked, []byte(`{}`))
		}()
	}
	wg.Wait()
}

func FuzzServerTerraformErrorAndDashboardW26(f *testing.F) {
	f.Add("GET", "/dashboard", `{"ID":"lock-1"}`)
	f.Add("POST", "/dashboard/", ``)
	f.Add("LOCK", "/v1/terraform/runner-states/bad", `{}`)

	f.Fuzz(func(t *testing.T, method, path, body string) {
		_ = terraformStateAction(method)
		_ = protocol.ValidCommit(body)
		if method == http.MethodGet || method == http.MethodPost {
			w := httptest.NewRecorder()
			writeTerraformLock(w, http.StatusLocked, []byte(body))
		}
	})
}
