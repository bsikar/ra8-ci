// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/dashboard"
)

func TestCheckCatalogRFC0002Tasks(t *testing.T) {
	cat, err := loadLocalCatalog()
	if err != nil {
		t.Fatalf("loadLocalCatalog: %v", err)
	}
	chk := checkCatalogRFC0002Tasks(cat)
	if chk.Status != "PASS" {
		t.Fatalf("expected PASS for current catalog, got %+v", chk)
	}
	if !strings.Contains(chk.Detail, "eil-harness-build") || !strings.Contains(chk.Detail, "emu-cli-canary") {
		t.Fatalf("expected task names in detail, got %q", chk.Detail)
	}

	miss := checkCatalogRFC0002Tasks(&catalog.Catalog{})
	if miss.Status != "WARN" || !strings.Contains(miss.Detail, "missing") {
		t.Fatalf("expected WARN for empty catalog, got %+v", miss)
	}
}

func TestCheckMCPHealthSkipAndPassAndFail(t *testing.T) {
	skip := checkMCPHealth(context.Background(), func(string) string { return "" }, "", dashboard.ProbeMCPHealth)
	if skip.Status != "SKIP" {
		t.Fatalf("expected SKIP when unconfigured, got %+v", skip)
	}

	healthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/oauth-protected-resource" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"resource":"https://mcp.example.com/mcp","authorization_servers":["https://auth.example.com"]}`))
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer healthySrv.Close()

	pass := checkMCPHealth(context.Background(), func(string) string { return "" }, healthySrv.URL, func(ctx context.Context, _ *http.Client, u string, now time.Time) dashboard.MCPHealthOverview {
		return dashboard.ProbeMCPHealth(ctx, healthySrv.Client(), u, now)
	})
	if pass.Status != "PASS" {
		t.Fatalf("expected PASS for healthy MCP server, got %+v", pass)
	}

	faSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://auth.example.com/login", http.StatusFound)
	}))
	defer faSrv.Close()

	fail := checkMCPHealth(context.Background(), func(string) string { return "" }, faSrv.URL, func(ctx context.Context, _ *http.Client, u string, now time.Time) dashboard.MCPHealthOverview {
		return dashboard.ProbeMCPHealth(ctx, faSrv.Client(), u, now)
	})
	if fail.Status != "FAIL" {
		t.Fatalf("expected FAIL when ForwardAuth intercepts MCP, got %+v", fail)
	}
}
