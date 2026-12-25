// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

type stubPipelineTelemetryStore struct {
	byTarget map[string]store.TelemetryTrendsResult
}

func (s *stubPipelineTelemetryStore) ListDashboardActiveVMs(_ context.Context) ([]store.DashboardVM, error) {
	return nil, nil
}

func (s *stubPipelineTelemetryStore) ListDashboardRecentCompletedVMs(_ context.Context, _ int) ([]store.DashboardVM, error) {
	return nil, nil
}

func (s *stubPipelineTelemetryStore) ListDashboardProviderStats(_ context.Context) ([]store.DashboardProviderStat, error) {
	return nil, nil
}

func (s *stubPipelineTelemetryStore) QueryTelemetryTrends(_ context.Context, q store.TelemetryTrendQuery) (store.TelemetryTrendsResult, error) {
	if res, ok := s.byTarget[q.Target]; ok {
		return res, nil
	}
	return store.TelemetryTrendsResult{}, nil
}

func (s *stubPipelineTelemetryStore) QueryTelemetryCosts(_ context.Context, _ store.TelemetryCostQuery) (store.TelemetryCostsResult, error) {
	return store.TelemetryCostsResult{}, nil
}

func TestProbeMCPHealthHealthy(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case mcpWellKnownOAuthPath:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"resource":"https://mcp.example.com/mcp","authorization_servers":["https://auth.example.com/application/o/ra8-mcp/"]}`))
		case mcpStreamableHTTPPath:
			w.Header().Set("Cache-Control", "no-cache, no-transform")
			w.Header().Set("X-Accel-Buffering", "no")
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"`)
			w.WriteHeader(http.StatusUnauthorized)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	now := time.Date(2026, 12, 25, 4, 0, 0, 0, time.UTC)
	got := ProbeMCPHealth(context.Background(), ts.Client(), ts.URL, now)
	if !got.Enabled || !got.Reachable || got.Status != mcpHealthStatusHealthy {
		t.Fatalf("expected healthy MCP probe, got %+v", got)
	}
	if !got.OAuthMetadataOK || got.ForwardAuthDetected || !got.MCPAuthFailClosed || !got.SSEHeadersOK {
		t.Fatalf("unexpected MCP probe flags: %+v", got)
	}
	if alerts := evaluateMCPAlerts(got); len(alerts) != 0 {
		t.Fatalf("expected 0 alerts for healthy MCP, got %+v", alerts)
	}
}

func TestProbeMCPHealthDetectsForwardAuthIntercept(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://auth.example.com/outpost.goauthentik.io/start", http.StatusFound)
	}))
	defer ts.Close()

	got := ProbeMCPHealth(context.Background(), ts.Client(), ts.URL, time.Now().UTC())
	if !got.ForwardAuthDetected || got.Status != mcpHealthStatusDegraded {
		t.Fatalf("expected ForwardAuth detection, got %+v", got)
	}
	alerts := evaluateMCPAlerts(got)
	found := false
	for _, a := range alerts {
		if a.Category == "mcp_forward_auth_intercept" && a.Severity == "critical" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected critical mcp_forward_auth_intercept alert, got %+v", alerts)
	}
}

func TestProbeMCPHealthDetectsMissingSSEHeadersAndAuthBypass(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case mcpWellKnownOAuthPath:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"resource":"https://mcp.example.com/mcp","authorization_servers":["https://auth.example.com"]}`))
		case mcpStreamableHTTPPath:
			// Bad: anonymous 200 OK and missing Cache-Control / X-Accel-Buffering headers.
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer ts.Close()

	got := ProbeMCPHealth(context.Background(), ts.Client(), ts.URL, time.Now().UTC())
	if got.MCPAuthFailClosed {
		t.Fatalf("expected MCPAuthFailClosed=false on anonymous 200, got %+v", got)
	}
	if got.SSEHeadersOK {
		t.Fatalf("expected SSEHeadersOK=false when headers missing, got %+v", got)
	}
	alerts := evaluateMCPAlerts(got)
	var sawBypass, sawSSE bool
	for _, a := range alerts {
		if a.Category == "mcp_auth_bypass" && a.Severity == "critical" {
			sawBypass = true
		}
		if a.Category == "mcp_sse_buffering_risk" && a.Severity == "warning" {
			sawSSE = true
		}
	}
	if !sawBypass || !sawSSE {
		t.Fatalf("expected mcp_auth_bypass and mcp_sse_buffering_risk alerts, got %+v", alerts)
	}
}

func TestDashboardPipelineHealthAndOverviewIntegration(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case mcpWellKnownOAuthPath:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"resource":"https://mcp.example.com/mcp","authorization_servers":["https://auth.example.com"]}`))
		case mcpStreamableHTTPPath:
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("X-Accel-Buffering", "no")
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer ts.Close()

	now := time.Date(2026, 12, 25, 4, 30, 0, 0, time.UTC)
	st := &stubPipelineTelemetryStore{
		byTarget: map[string]store.TelemetryTrendsResult{
			targetEILHarnessBuild: {
				Points: []telemetry.Point{
					{
						Repository:     "bsikar/ra8-firmware",
						Branch:         "dev",
						CommitSHA:      strings.Repeat("a", 40),
						Source:         telemetry.SourceFirmware,
						Target:         targetEILHarnessBuild,
						TestDurationMS: 18_500,
						Provider:       "azure",
						RecordedAt:     now.Add(-2 * time.Hour),
					},
					{
						Repository:     "bsikar/ra8-firmware",
						Branch:         "dev",
						CommitSHA:      strings.Repeat("b", 40),
						Source:         telemetry.SourceFirmware,
						Target:         targetEILHarnessBuild,
						TestDurationMS: 19_500,
						Provider:       "azure",
						RecordedAt:     now.Add(-30 * time.Minute),
					},
				},
			},
			targetEmuCLICanary: {
				Points: []telemetry.Point{
					{
						Repository:     "bsikar/ra8-firmware",
						Branch:         "main",
						CommitSHA:      strings.Repeat("c", 40),
						Source:         telemetry.SourceFirmware,
						Target:         targetEmuCLICanary,
						TestDurationMS: 42_000,
						Provider:       "azure",
						RecordedAt:     now.Add(-15 * time.Minute),
					},
				},
				Alerts: []telemetry.RegressionAlert{
					{
						Severity:   "danger",
						Repository: "bsikar/ra8-firmware",
						Target:     targetEmuCLICanary,
						Metric:     "test_duration_ms",
						Message:    "emu-cli-canary duration regressed +25%",
					},
				},
			},
		},
	}

	h, err := NewHandler(st, Config{
		Now:             func() time.Time { return now },
		MCPHealthURL:    ts.URL,
		MCPHealthClient: ts.Client(),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// Verify /api/pipeline-health returns EILHarness, EmuCLICanary, and MCP status.
	req := httptest.NewRequest(http.MethodGet, "/api/pipeline-health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/pipeline-health status=%d body=%s", rec.Code, rec.Body.String())
	}
	var ph PipelineHealthOverview
	if err := json.NewDecoder(rec.Body).Decode(&ph); err != nil {
		t.Fatalf("decode pipeline-health: %v", err)
	}
	if ph.EILHarness.Status != "healthy" || ph.EILHarness.SampleCount14d != 2 || ph.EILHarness.AvgDurationMS != 19_000 {
		t.Fatalf("unexpected eil-harness-build health: %+v", ph.EILHarness)
	}
	if ph.EmuCLICanary.Status != "regression" || ph.EmuCLICanary.RegressionCount != 1 {
		t.Fatalf("unexpected emu-cli-canary health: %+v", ph.EmuCLICanary)
	}
	if ph.MCP == nil || ph.MCP.Status != mcpHealthStatusHealthy {
		t.Fatalf("unexpected MCP status: %+v", ph.MCP)
	}

	// Verify /api/overview includes PipelineHealth, MCP, and canary regression alert.
	ovReq := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	ovRec := httptest.NewRecorder()
	h.ServeHTTP(ovRec, ovReq)
	if ovRec.Code != http.StatusOK {
		t.Fatalf("GET /api/overview status=%d", ovRec.Code)
	}
	var ov Overview
	if err := json.NewDecoder(ovRec.Body).Decode(&ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if ov.PipelineHealth == nil || ov.MCP == nil {
		t.Fatalf("expected pipeline_health and mcp in overview, got %+v", ov)
	}
	sawCanaryAlert := false
	for _, a := range ov.Alerts {
		if a.Category == "emu_cli_canary_regression" && a.Severity == "critical" {
			sawCanaryAlert = true
		}
	}
	if !sawCanaryAlert {
		t.Fatalf("expected critical emu_cli_canary_regression alert in overview, got %+v", ov.Alerts)
	}
}
