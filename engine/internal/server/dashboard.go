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
// dashboard surface.
type dashboardAuthorizer interface {
	AuthorizeDashboardRead(*http.Request) (string, error)
}

// dashboardRepositoryAuthorizer resolves the exact set of repositories a
// caller holds PermissionRead on for the dashboard surface. A "*" entry
// denotes explicit fleet-wide read access across all repositories.
type dashboardRepositoryAuthorizer interface {
	AuthorizeDashboardReadRepositories(*http.Request) (string, []string, error)
}

func verifiedDashboardLeafCert(r *http.Request) ([]byte, bool) {
	if r == nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
		len(r.TLS.VerifiedChains[0]) == 0 || len(r.TLS.PeerCertificates) == 0 ||
		len(r.TLS.PeerCertificates[0].Raw) == 0 {
		return nil, false
	}
	leaf := r.TLS.PeerCertificates[0]
	if r.TLS.VerifiedChains[0][0] == nil || !leaf.Equal(r.TLS.VerifiedChains[0][0]) ||
		time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, false
	}
	return leaf.Raw, true
}

func (a mtlsAuthorizer) AuthorizeDashboardRead(r *http.Request) (string, error) {
	if a.Store == nil {
		return "", store.ErrDenied
	}
	raw, ok := verifiedDashboardLeafCert(r)
	if !ok {
		return "", store.ErrDenied
	}
	return a.Store.AuthorizeAnyRepositoryRead(r.Context(), raw)
}

func (a mtlsAuthorizer) AuthorizeDashboardReadRepositories(r *http.Request) (string, []string, error) {
	if a.Store == nil {
		return "", nil, store.ErrDenied
	}
	raw, ok := verifiedDashboardLeafCert(r)
	if !ok {
		return "", nil, store.ErrDenied
	}
	return a.Store.AuthorizeDashboardReadRepositories(r.Context(), raw)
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
	scope, err := s.authorizeDashboardReadScope(r)
	if err != nil {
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
	defaultOwner := s.dashboard.GitHubOwner()
	if reqRepo := strings.TrimSpace(r.URL.Query().Get("repository")); reqRepo != "" && scope.IsScoped() && !scope.AllowsRepo(reqRepo, defaultOwner) {
		actor := scope.Principal
		if actor == "" {
			actor = certificateActor(r)
		}
		s.denyAuditAction(w, r, actor, "dashboard_read", reqRepo,
			http.StatusForbidden, "forbidden", "client certificate is not authorized to read requested repository")
		return
	}
	stripped := r.Clone(dashboard.WithAuthScope(r.Context(), scope))
	urlCopy := *r.URL
	urlCopy.Path = strings.TrimPrefix(r.URL.Path, "/dashboard")
	if urlCopy.Path == "" {
		urlCopy.Path = "/"
	}
	stripped.URL = &urlCopy
	s.dashboard.ServeHTTP(w, stripped)
}

func (s *Server) authorizeDashboardRead(r *http.Request) (string, error) {
	scope, err := s.authorizeDashboardReadScope(r)
	if err != nil {
		return "", err
	}
	return scope.Principal, nil
}

func (s *Server) authorizeDashboardReadScope(r *http.Request) (dashboard.AuthScope, error) {
	if da, ok := s.auth.(dashboardRepositoryAuthorizer); ok {
		principal, repos, err := da.AuthorizeDashboardReadRepositories(r)
		if err != nil {
			return dashboard.AuthScope{}, err
		}
		scope := dashboard.NewAuthScope(principal, repos)
		if !scope.HasAnyAccess() {
			return dashboard.AuthScope{}, store.ErrDenied
		}
		return scope, nil
	}
	if da, ok := s.auth.(dashboardAuthorizer); ok {
		principal, err := da.AuthorizeDashboardRead(r)
		if err != nil {
			return dashboard.AuthScope{}, err
		}
		// Legacy authorizers without per-repo enumeration must explicitly
		// authorize the fleet-wide "*" scope to prevent cross-repo bypass.
		if _, starErr := s.auth.Authorize(r, "*", store.PermissionRead); starErr == nil {
			return dashboard.FleetAuthScope(principal), nil
		}
		return dashboard.AuthScope{}, store.ErrDenied
	}
	return dashboard.AuthScope{}, store.ErrDenied
}
