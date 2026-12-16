// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

type fakeTelemetryAuth struct {
	allowSubmit bool
	allowRead   bool
}

func (f fakeTelemetryAuth) Authorize(_ *http.Request, _ string, perm string) (string, error) {
	switch perm {
	case store.PermissionSubmit:
		if f.allowSubmit {
			return "submitter-1", nil
		}
	case store.PermissionRead:
		if f.allowRead {
			return "reader-1", nil
		}
	}
	return "", store.ErrDenied
}

type fakeTelemetryRepo struct {
	ingested []telemetry.IngestRequest
	trends   store.TelemetryTrendsResult
	costs    store.TelemetryCostsResult
	basePts  []telemetry.Point
	headPts  []telemetry.Point
}

func (f *fakeTelemetryRepo) IngestTelemetry(_ context.Context, _ string, req telemetry.IngestRequest) (int, error) {
	f.ingested = append(f.ingested, req)
	return len(req.Samples) + len(req.PRCosts), nil
}

func (f *fakeTelemetryRepo) QueryTelemetryTrends(context.Context, store.TelemetryTrendQuery) (store.TelemetryTrendsResult, error) {
	return f.trends, nil
}

func (f *fakeTelemetryRepo) QueryTelemetryCosts(context.Context, store.TelemetryCostQuery) (store.TelemetryCostsResult, error) {
	return f.costs, nil
}

func (f *fakeTelemetryRepo) QueryLatestTargetPoints(_ context.Context, _ string, branch string, prNumber int, commitSHA string) ([]telemetry.Point, error) {
	if branch == "dev" && prNumber == 0 && commitSHA == "" {
		return f.basePts, nil
	}
	return f.headPts, nil
}

func TestServerTelemetryAuthAndEndpoints(t *testing.T) {
	shaA := strings.Repeat("a", 40)
	shaB := strings.Repeat("b", 40)
	repo := &fakeTelemetryRepo{
		trends: store.TelemetryTrendsResult{
			Points: []telemetry.Point{{Repository: "bsikar/ra8-firmware", Source: telemetry.SourceFirmware, Target: "ek_ra8d2::blink"}},
			Alerts: []telemetry.RegressionAlert{},
		},
		costs: store.TelemetryCostsResult{
			PRCosts:         []store.PRCostSummary{{Repository: "bsikar/ra8-firmware", PRNumber: 12, TotalCostUSD: 0.05}},
			TierUtilization: []store.TierUtilizationStat{{Tier: 1, Provider: "azure", VMRuns: 2}},
		},
		basePts: []telemetry.Point{{
			Source: telemetry.SourceFirmware, Target: "ek_ra8d2::blink", CommitSHA: shaA,
			ELFSections: telemetry.ELFSections{TextBytes: 1000, RodataBytes: 200, DataBytes: 50, BSSBytes: 100},
		}},
		headPts: []telemetry.Point{{
			Source: telemetry.SourceFirmware, Target: "ek_ra8d2::blink", CommitSHA: shaB,
			ELFSections: telemetry.ELFSections{TextBytes: 1200, RodataBytes: 200, DataBytes: 50, BSSBytes: 100},
		}},
	}
	auditor := &fakeAuditRecorder{}
	s := &Server{
		auth:           fakeTelemetryAuth{allowSubmit: false, allowRead: false},
		audit:          auditor,
		telemetryStore: repo,
		mux:            http.NewServeMux(),
	}
	s.registerTelemetryRoutes()

	payload := telemetry.IngestRequest{
		SchemaVersion: telemetry.SchemaVersion,
		Repository:    "bsikar/ra8-firmware",
		Branch:        "dev",
		CommitSHA:     shaA,
		Samples: []telemetry.Sample{{
			Source:      telemetry.SourceFirmware,
			Target:      "ek_ra8d2::blink",
			ELFSections: telemetry.ELFSections{TextBytes: 1000},
		}},
	}
	body, _ := json.Marshal(payload)

	// Denied submit -> 403 + audited.
	reqDenied := httptest.NewRequest(http.MethodPost, "/v1/telemetry/ingest", bytes.NewReader(body))
	reqDenied.Header.Set("Content-Type", "application/json")
	recDenied := httptest.NewRecorder()
	s.Handler().ServeHTTP(recDenied, reqDenied)
	if recDenied.Code != http.StatusNotFound || auditor.denials != 1 {
		t.Fatalf("denied ingest = (%d, denials=%d), want (404, 1)", recDenied.Code, auditor.denials)
	}

	// Authorized submit -> 201 Created.
	s.auth = fakeTelemetryAuth{allowSubmit: true, allowRead: true}
	reqOK := httptest.NewRequest(http.MethodPost, "/v1/telemetry/ingest", bytes.NewReader(body))
	reqOK.Header.Set("Content-Type", "application/json")
	recOK := httptest.NewRecorder()
	s.Handler().ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusCreated || len(repo.ingested) != 1 {
		t.Fatalf("authorized ingest = (%d, %d, %s)", recOK.Code, len(repo.ingested), recOK.Body.String())
	}

	// Unknown JSON field rejected -> 400.
	reqBad := httptest.NewRequest(http.MethodPost, "/v1/telemetry/ingest", strings.NewReader(`{"schema_version":1,"unknown":true}`))
	reqBad.Header.Set("Content-Type", "application/json")
	recBad := httptest.NewRecorder()
	s.Handler().ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("unknown field ingest = %d, want 400", recBad.Code)
	}

	// GET trends, costs, delta -> 200.
	for _, path := range []string{
		"/v1/telemetry/trends?repository=bsikar/ra8-firmware&days=30",
		"/v1/telemetry/costs?repository=bsikar/ra8-firmware&days=30",
		"/v1/telemetry/delta?repository=bsikar/ra8-firmware&base_branch=dev&pr=12",
	} {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d (%s), want 200", path, rec.Code, rec.Body.String())
		}
	}
}
