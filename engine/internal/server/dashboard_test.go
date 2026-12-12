// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "controller-ra8-firmware-gcp.json"), []byte(`{
		"provider": "gcp",
		"max_concurrent_vms": 6,
		"policy": {"repository": "ra8-firmware"},
		"provider_config": {
			"project_id": "ra8-ci-burst-example",
			"region": "us-central1",
			"machine_type": "c3d-standard-8",
			"provisioning_model": "SPOT"
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	dh, err := dashboard.NewHandler(emptyDashboardReader{}, dashboard.Config{ConfigDir: dir})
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
	var ov dashboard.Overview
	if err := json.Unmarshal(recOK.Body.Bytes(), &ov); err != nil {
		t.Fatalf("decode /dashboard/api/overview: %v", err)
	}
	if len(ov.Providers) != 1 || ov.Providers[0].Provider != "gcp" || ov.Providers[0].ConfiguredCapacity != 6 {
		t.Fatalf("unexpected providers from /dashboard/api/overview: %+v", ov.Providers)
	}

	// Embedded UI HTML/CSS/JS serve cleanly under /dashboard/.
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/dashboard/", "ra8-ci Fleet"},
		{"/dashboard/app.css", "--bg: #0d1117"},
		{"/dashboard/app.js", "providerLabel"},
	} {
		r := httptest.NewRecorder()
		s.Handler().ServeHTTP(r, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if r.Code != http.StatusOK || !strings.Contains(r.Body.String(), tc.want) {
			t.Fatalf("GET %s = (%d, missing %q)", tc.path, r.Code, tc.want)
		}
	}
}
