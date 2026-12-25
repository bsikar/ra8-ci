// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/dashboard"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

// dashboardAuthorizer checks whether a caller may access the read-only fleet
// dashboard surface across repositories.
type dashboardAuthorizer interface {
	AuthorizeDashboardRead(*http.Request) (string, error)
}

func (a mtlsAuthorizer) AuthorizeDashboardRead(r *http.Request) (string, error) {
	if a.Store == nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
		len(r.TLS.VerifiedChains[0]) == 0 || len(r.TLS.PeerCertificates) == 0 ||
		len(r.TLS.PeerCertificates[0].Raw) == 0 {
		return "", store.ErrDenied
	}
	leaf := r.TLS.PeerCertificates[0]
	if r.TLS.VerifiedChains[0][0] == nil || !leaf.Equal(r.TLS.VerifiedChains[0][0]) ||
		time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return "", store.ErrDenied
	}
	return a.Store.AuthorizeAnyRepositoryRead(r.Context(), leaf.Raw)
}

func (s *Server) registerDashboardRoutes(deployment Deployment) error {
	if s.store == nil {
		return nil
	}
	h, err := dashboard.NewHandler(s.store, dashboard.Config{
		ConfigDir:          deployment.DashboardConfigDir,
		GitHubOwner:        deployment.DashboardGitHubOwner,
		EnableProbing:      deployment.DashboardEnableProbes,
		CacheMetricsFile:   deployment.DashboardCacheMetricsFile,
		CacheMetricsURL:    deployment.DashboardCacheMetricsURL,
		CacheMetricsToken:  deployment.DashboardCacheTokenFile,
		CacheMetricsCAFile: deployment.DashboardCacheCAFile,
		MCPHealthURL:       deployment.DashboardMCPHealthURL,
		MCPHealthCAFile:    deployment.DashboardMCPHealthCAFile,
	})
	if err != nil {
		return err
	}
	s.dashboard = h
	s.mux.HandleFunc("/dashboard", s.handleDashboard)
	s.mux.HandleFunc("/dashboard/", s.handleDashboard)
	return nil
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		problem(w, http.StatusMethodNotAllowed, "method_not_allowed", "dashboard is strictly read-only", false)
		return
	}
	if _, err := s.authorizeDashboardRead(r); err != nil {
		if errors.Is(err, store.ErrDenied) {
			s.denyAuditAction(w, r, certificateActor(r), "dashboard_read", "dashboard",
				http.StatusForbidden, "forbidden", "client certificate is not authorized to read fleet dashboard")
			return
		}
		problem(w, http.StatusServiceUnavailable, "unavailable", "dashboard authorization unavailable", true)
		return
	}
	if r.URL.Path == "/dashboard" {
		http.Redirect(w, r, "/dashboard/", http.StatusPermanentRedirect)
		return
	}
	if s.dashboard == nil {
		problem(w, http.StatusServiceUnavailable, "unavailable", "dashboard is not initialized", true)
		return
	}
	stripped := r.Clone(r.Context())
	urlCopy := *r.URL
	urlCopy.Path = strings.TrimPrefix(r.URL.Path, "/dashboard")
	if urlCopy.Path == "" {
		urlCopy.Path = "/"
	}
	stripped.URL = &urlCopy
	s.dashboard.ServeHTTP(w, stripped)
}

func (s *Server) authorizeDashboardRead(r *http.Request) (string, error) {
	if da, ok := s.auth.(dashboardAuthorizer); ok {
		return da.AuthorizeDashboardRead(r)
	}
	return "", store.ErrDenied
}
