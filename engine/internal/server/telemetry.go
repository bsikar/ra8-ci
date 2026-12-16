// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"context"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/protocol"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

type telemetryRepository interface {
	IngestTelemetry(ctx context.Context, actor string, req telemetry.IngestRequest) (int, error)
	QueryTelemetryTrends(ctx context.Context, q store.TelemetryTrendQuery) (store.TelemetryTrendsResult, error)
	QueryTelemetryCosts(ctx context.Context, q store.TelemetryCostQuery) (store.TelemetryCostsResult, error)
	QueryLatestTargetPoints(ctx context.Context, repository, branch string, prNumber int, commitSHA string) ([]telemetry.Point, error)
}

var telemetryCommitRE = regexp.MustCompile(`^[0-9a-f]{40}$`)

type ingestTelemetryResponse struct {
	Accepted   bool   `json:"accepted"`
	Inserted   int    `json:"inserted"`
	Repository string `json:"repository"`
	CommitSHA  string `json:"commit_sha"`
}

func (s *Server) telemetryRepo() telemetryRepository {
	if s.telemetryStore != nil {
		return s.telemetryStore
	}
	if s.store != nil {
		return s.store
	}
	return nil
}

func (s *Server) registerTelemetryRoutes() {
	s.mux.HandleFunc("POST /v1/telemetry/ingest", s.ingestTelemetry)
	s.mux.HandleFunc("GET /v1/telemetry/trends", s.getTelemetryTrends)
	s.mux.HandleFunc("GET /v1/telemetry/costs", s.getTelemetryCosts)
	s.mux.HandleFunc("GET /v1/telemetry/delta", s.getTelemetryDelta)
}

func (s *Server) ingestTelemetry(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		problem(w, http.StatusUnsupportedMediaType, "invalid_argument", "content type must be application/json", false)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, protocol.MaxJSONBytes)
	defer r.Body.Close()

	var req telemetry.IngestRequest
	if err := protocol.DecodeStrict(r.Body, &req); err != nil {
		problem(w, http.StatusBadRequest, "invalid_argument", "invalid telemetry payload", false)
		return
	}
	if !usableRepository(req.Repository) {
		problem(w, http.StatusBadRequest, "invalid_argument", "telemetry payload states no usable repository", false)
		return
	}
	principal, err := s.auth.Authorize(r, req.Repository, store.PermissionSubmit)
	if err != nil {
		s.deny(w, r, "telemetry.ingest", req.Repository, err)
		return
	}
	if err := req.Validate(); err != nil {
		problem(w, http.StatusBadRequest, "invalid_argument", err.Error(), false)
		return
	}
	repo := s.telemetryRepo()
	if repo == nil {
		problem(w, http.StatusServiceUnavailable, "unavailable", "telemetry store unavailable", true)
		return
	}
	inserted, err := repo.IngestTelemetry(r.Context(), principal, req)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	status := http.StatusCreated
	if inserted == 0 {
		status = http.StatusOK
	}
	writeJSON(w, status, ingestTelemetryResponse{
		Accepted:   true,
		Inserted:   inserted,
		Repository: req.Repository,
		CommitSHA:  req.CommitSHA,
	})
}

func (s *Server) getTelemetryTrends(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	repository := strings.TrimSpace(q.Get("repository"))
	if !usableRepository(repository) {
		problem(w, http.StatusBadRequest, "invalid_argument", "repository is required", false)
		return
	}
	if _, err := s.auth.Authorize(r, repository, store.PermissionRead); err != nil {
		s.deny(w, r, "telemetry.trends", repository, err)
		return
	}
	days, ok := parseBoundedInt(q.Get("days"), 30, 1, 365)
	if !ok {
		problem(w, http.StatusBadRequest, "invalid_argument", "days must be between 1 and 365", false)
		return
	}
	limit, ok := parseBoundedInt(q.Get("limit"), 200, 1, 500)
	if !ok {
		problem(w, http.StatusBadRequest, "invalid_argument", "limit must be between 1 and 500", false)
		return
	}
	repo := s.telemetryRepo()
	if repo == nil {
		problem(w, http.StatusServiceUnavailable, "unavailable", "telemetry store unavailable", true)
		return
	}
	res, err := repo.QueryTelemetryTrends(r.Context(), store.TelemetryTrendQuery{
		Repository: repository,
		Branch:     strings.TrimSpace(q.Get("branch")),
		Source:     strings.TrimSpace(q.Get("source")),
		Target:     strings.TrimSpace(q.Get("target")),
		Since:      time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour),
		Limit:      limit,
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) getTelemetryCosts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	repository := strings.TrimSpace(q.Get("repository"))
	if !usableRepository(repository) {
		problem(w, http.StatusBadRequest, "invalid_argument", "repository is required", false)
		return
	}
	if _, err := s.auth.Authorize(r, repository, store.PermissionRead); err != nil {
		s.deny(w, r, "telemetry.costs", repository, err)
		return
	}
	days, ok := parseBoundedInt(q.Get("days"), 30, 1, 365)
	if !ok {
		problem(w, http.StatusBadRequest, "invalid_argument", "days must be between 1 and 365", false)
		return
	}
	limit, ok := parseBoundedInt(q.Get("limit"), 50, 1, 200)
	if !ok {
		problem(w, http.StatusBadRequest, "invalid_argument", "limit must be between 1 and 200", false)
		return
	}
	repo := s.telemetryRepo()
	if repo == nil {
		problem(w, http.StatusServiceUnavailable, "unavailable", "telemetry store unavailable", true)
		return
	}
	res, err := repo.QueryTelemetryCosts(r.Context(), store.TelemetryCostQuery{
		Repository: repository,
		Since:      time.Now().UTC().Add(-time.Duration(days) * 24 * time.Hour),
		Limit:      limit,
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) getTelemetryDelta(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	repository := strings.TrimSpace(q.Get("repository"))
	if !usableRepository(repository) {
		problem(w, http.StatusBadRequest, "invalid_argument", "repository is required", false)
		return
	}
	if _, err := s.auth.Authorize(r, repository, store.PermissionRead); err != nil {
		s.deny(w, r, "telemetry.delta", repository, err)
		return
	}
	baseBranch := strings.TrimSpace(q.Get("base_branch"))
	if baseBranch == "" {
		baseBranch = "dev"
	}
	headBranch := strings.TrimSpace(q.Get("head_branch"))
	headCommit := strings.ToLower(strings.TrimSpace(q.Get("head_commit")))
	if headCommit != "" && !telemetryCommitRE.MatchString(headCommit) {
		problem(w, http.StatusBadRequest, "invalid_argument", "head_commit must be 40 hex chars", false)
		return
	}
	prNum := 0
	if rawPR := strings.TrimSpace(q.Get("pr")); rawPR != "" {
		n, err := strconv.Atoi(rawPR)
		if err != nil || n <= 0 {
			problem(w, http.StatusBadRequest, "invalid_argument", "pr must be a positive integer", false)
			return
		}
		prNum = n
	}
	if prNum == 0 && headCommit == "" && headBranch == "" {
		problem(w, http.StatusBadRequest, "invalid_argument", "pr, head_commit, or head_branch is required", false)
		return
	}
	repo := s.telemetryRepo()
	if repo == nil {
		problem(w, http.StatusServiceUnavailable, "unavailable", "telemetry store unavailable", true)
		return
	}
	basePts, err := repo.QueryLatestTargetPoints(r.Context(), repository, baseBranch, 0, "")
	if err != nil {
		writeStoreError(w, err)
		return
	}
	headPts, err := repo.QueryLatestTargetPoints(r.Context(), repository, headBranch, prNum, headCommit)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	report := telemetry.BuildDeltaReport(repository, baseBranch, headBranch, prNum, basePts, headPts)
	writeJSON(w, http.StatusOK, report)
}

func parseBoundedInt(raw string, def, minVal, maxVal int) (int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def, true
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < minVal || v > maxVal {
		return 0, false
	}
	return v, true
}
