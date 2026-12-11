// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/dashboard"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type fakeDashboardAuth struct {
	allow bool
}

func (f fakeDashboardAuth) Authorize(*http.Request, string, string) (string, error) {
	if f.allow {
		return "observer-1", nil
	}
	return "", store.ErrDenied
}

func (f fakeDashboardAuth) AuthorizeDashboardRead(*http.Request) (string, error) {
	if f.allow {
		return "observer-1", nil
	}
	return "", store.ErrDenied
}

type fakeAuditRecorder struct {
	denials int
}

func (f *fakeAuditRecorder) AuditDenied(context.Context, string, string, string) error {
	f.denials++
	return nil
}

type emptyDashboardReader struct{}

func (emptyDashboardReader) ListDashboardActiveVMs(context.Context) ([]store.DashboardVM, error) {
	return nil, nil
}
func (emptyDashboardReader) ListDashboardRecentCompletedVMs(context.Context, int) ([]store.DashboardVM, error) {
	return nil, nil
}
func (emptyDashboardReader) ListDashboardProviderStats(context.Context) ([]store.DashboardProviderStat, error) {
	return nil, nil
}

func TestServerDashboardAuthorizationAndReadOnly(t *testing.T) {
	dh, err := dashboard.NewHandler(emptyDashboardReader{}, dashboard.Config{})
	if err != nil {
		t.Fatal(err)
	}
	auditRec := &fakeAuditRecorder{}
	s := &Server{
		auth:      fakeDashboardAuth{allow: false},
		audit:     auditRec,
		dashboard: dh,
		mux:       http.NewServeMux(),
	}
	s.mux.HandleFunc("/dashboard", s.handleDashboard)
	s.mux.HandleFunc("/dashboard/", s.handleDashboard)

	// Denied certificate -> 403 + audited.
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/dashboard/api/overview", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("denied GET /dashboard/api/overview = %d, want 403", rec.Code)
	}
	if auditRec.denials != 1 {
		t.Fatalf("expected 1 audited denial, got %d", auditRec.denials)
	}

	// Non-GET refused even before authorization -> 405.
	recPost := httptest.NewRecorder()
	s.Handler().ServeHTTP(recPost, httptest.NewRequest(http.MethodPost, "/dashboard/api/overview", nil))
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /dashboard/api/overview = %d, want 405", recPost.Code)
	}

	// Authorized observer cert -> /dashboard redirects 308 -> /dashboard/, and /dashboard/api/overview -> 200.
	s.auth = fakeDashboardAuth{allow: true}
	recRedir := httptest.NewRecorder()
	s.Handler().ServeHTTP(recRedir, httptest.NewRequest(http.MethodGet, "/dashboard", nil))
	if recRedir.Code != http.StatusPermanentRedirect || recRedir.Header().Get("Location") != "/dashboard/" {
		t.Fatalf("GET /dashboard = (%d, %q), want (308, /dashboard/)", recRedir.Code, recRedir.Header().Get("Location"))
	}

	recOK := httptest.NewRecorder()
	s.Handler().ServeHTTP(recOK, httptest.NewRequest(http.MethodGet, "/dashboard/api/overview", nil))
	if recOK.Code != http.StatusOK {
		t.Fatalf("authorized GET /dashboard/api/overview = %d, want 200", recOK.Code)
	}
}
