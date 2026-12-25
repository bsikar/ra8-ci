// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/executor"
	"github.com/bsikar/ra8-ci/engine/internal/hilstore"
	"github.com/bsikar/ra8-ci/engine/internal/spool"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

type stubAuthW39 struct {
	mu        sync.Mutex
	principal string
	err       error
}

func (a *stubAuthW39) Authorize(_ *http.Request, _, _ string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return "", a.err
	}
	if a.principal == "" {
		return "principal-w39", nil
	}
	return a.principal, nil
}

type stubAuditW39 struct {
	mu    sync.Mutex
	err   error
	calls int
}

func (a *stubAuditW39) AuditDenied(_ context.Context, _, _, _ string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	return a.err
}

type stubRunnerLookupW39 struct {
	mu  sync.Mutex
	vm  store.RunnerVM
	err error
}

func (l *stubRunnerLookupW39) GetRunnerVM(_ context.Context, _ string) (store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return store.RunnerVM{}, l.err
	}
	return l.vm, nil
}

type stubLogReaderW39 struct {
	repoErr error
	repo    string
	logErr  error
	page    store.LogPage
}

func (r *stubLogReaderW39) LookupRunRepository(_ context.Context, _ string) (string, error) {
	if r.repoErr != nil {
		return "", r.repoErr
	}
	return r.repo, nil
}

func (r *stubLogReaderW39) AttemptLogs(_ context.Context, _, _ string, _ int64, _ int) (store.LogPage, error) {
	if r.logErr != nil {
		return store.LogPage{}, r.logErr
	}
	return r.page, nil
}

type stubTelemetryRepoW39 struct {
	mu         sync.Mutex
	queryCalls int
	failSecond bool
}

func (r *stubTelemetryRepoW39) IngestTelemetry(_ context.Context, _ string, _ telemetry.IngestRequest) (int, error) {
	return 1, nil
}

func (r *stubTelemetryRepoW39) QueryTelemetryTrends(_ context.Context, _ store.TelemetryTrendQuery) (store.TelemetryTrendsResult, error) {
	return store.TelemetryTrendsResult{}, nil
}

func (r *stubTelemetryRepoW39) QueryTelemetryCosts(_ context.Context, _ store.TelemetryCostQuery) (store.TelemetryCostsResult, error) {
	return store.TelemetryCostsResult{}, nil
}

func (r *stubTelemetryRepoW39) QueryLatestTargetPoints(_ context.Context, _, _ string, _ int, _ string) ([]telemetry.Point, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queryCalls++
	if r.failSecond && r.queryCalls == 2 {
		return nil, store.ErrUnavailable
	}
	return []telemetry.Point{}, nil
}

func TestHILArtifactsTelemetryLogsAndDeploymentW39(t *testing.T) {
	cat := sampleCatalogW39(t)
	auth := &stubAuthW39{principal: "op-w39"}
	audit := &stubAuditW39{}
	lookup := &stubRunnerLookupW39{}
	uploadKey := bytes.Repeat([]byte{0x42}, 32)
	sha := strings.Repeat("12", 20)

	hsDir := filepath.Join(t.TempDir(), "hil-w39")
	hs, err := hilstore.New(hilstore.Config{
		RootDir:       hsDir,
		MaxFileBytes:  64,
		MaxTotalBytes: 256,
		TTL:           time.Hour,
	})
	if err != nil {
		t.Fatalf("hilstore.New: %v", err)
	}

	s := &Server{
		catalog:           cat,
		auth:              auth,
		audit:             audit,
		runnerLookup:      lookup,
		mux:               http.NewServeMux(),
		uploadMux:         http.NewServeMux(),
		boardRepositories: map[string]string{"ek-ra8d2": "org/repo"},
		hilStore:          hs,
		hilUploadKey:      uploadKey,
	}
	s.registerHILArtifactRoutes()
	s.registerTelemetryRoutes()
	s.mux.HandleFunc("GET /v1/runs/{id}/logs", s.getRunLogs)

	emptyServer := &Server{}
	if emptyServer.checkHILBoardRepository("ek-ra8d2", "org/repo") {
		t.Fatalf("expected false for empty boardRepositories")
	}

	validPath := "/v1/hil-artifacts/org/repo/ek-ra8d2/101/" + sha + "/blink.elf"
	badBoardPath := "/v1/hil-artifacts/org/repo/bad!board/101/" + sha + "/blink.elf"
	unboundPath := "/v1/hil-artifacts/org/repo/other-board/101/" + sha + "/blink.elf"

	// getHILArtifact: auth deny, nil hilStore, and internal open error.
	auth.err = store.ErrDenied
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, validPath, nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("getHILArtifact denied status = %d, want 404", rec.Code)
	}

	auth.err = nil
	s.hilStore = nil
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, validPath, nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("getHILArtifact nil hilStore status = %d, want 503", rec.Code)
	}

	// Replace RootDir with a regular file so Open and Put return non-ErrNotFound internal errors.
	roDir := filepath.Join(t.TempDir(), "hil-ro-w39")
	roStore, err := hilstore.New(hilstore.Config{RootDir: roDir, MaxFileBytes: 64, MaxTotalBytes: 256, TTL: time.Hour})
	if err != nil {
		t.Fatalf("hilstore.New ro: %v", err)
	}
	if err := os.RemoveAll(roDir); err != nil {
		t.Fatalf("remove roDir: %v", err)
	}
	if err := os.WriteFile(roDir, []byte("not-a-dir"), 0o600); err != nil {
		t.Fatalf("write file at roDir: %v", err)
	}
	s.hilStore = roStore
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, validPath, nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("getHILArtifact internal open err status = %d, want 500 (body=%s)", rec.Code, rec.Body.String())
	}

	payload := []byte("firmware-bytes-w39")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	intPath := "/v1/hil-artifacts/org/repo/ek-ra8d2/104/" + sha + "/blink.elf"
	intReq := httptest.NewRequest(http.MethodPut, intPath, bytes.NewReader(payload))
	intReq.Header.Set("X-Artifact-SHA256", hexSum)
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, intReq)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("commitHILArtifactPut internal error status = %d, want 500 (body=%s)", rec.Code, rec.Body.String())
	}
	s.hilStore = hs

	// putHILArtifactMTLS: invalid path, nil hilStore, unbound board.
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, badBoardPath, bytes.NewReader(payload)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("putHILArtifactMTLS invalid path status = %d, want 400", rec.Code)
	}

	s.hilStore = nil
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, validPath, bytes.NewReader(payload)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("putHILArtifactMTLS nil hilStore status = %d, want 503", rec.Code)
	}
	s.hilStore = hs

	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, unboundPath, bytes.NewReader(payload)))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("putHILArtifactMTLS unbound board status = %d, want 404", rec.Code)
	}

	// commitHILArtifactPut error branches: digest mismatch (400), too large (413).
	badDigestPath := "/v1/hil-artifacts/org/repo/ek-ra8d2/102/" + sha + "/blink.elf"
	badDigestReq := httptest.NewRequest(http.MethodPut, badDigestPath, bytes.NewReader(payload))
	badDigestReq.Header.Set("X-Artifact-SHA256", strings.Repeat("0", 64))
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, badDigestReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("commitHILArtifactPut digest mismatch status = %d, want 400", rec.Code)
	}

	oversized := bytes.Repeat([]byte("x"), 128)
	overSum := sha256.Sum256(oversized)
	overPath := "/v1/hil-artifacts/org/repo/ek-ra8d2/103/" + sha + "/blink.elf"
	overReq := httptest.NewRequest(http.MethodPut, overPath, bytes.NewReader(oversized))
	overReq.Header.Set("X-Artifact-SHA256", hex.EncodeToString(overSum[:]))
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, overReq)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("commitHILArtifactPut too large status = %d, want 413", rec.Code)
	}

	// putHILArtifactUpload & authorizeActiveUploadVM branches.
	rec = httptest.NewRecorder()
	s.uploadMux.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, badBoardPath, bytes.NewReader(payload)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("upload invalid path status = %d, want 400", rec.Code)
	}

	reqBadTok := httptest.NewRequest(http.MethodPut, validPath, bytes.NewReader(payload))
	reqBadTok.Header.Set("Authorization", "Bearer invalid.token.here")
	rec = httptest.NewRecorder()
	s.uploadMux.ServeHTTP(rec, reqBadTok)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("upload bad token status = %d, want 401", rec.Code)
	}

	resID := "01950000-0000-7000-8000-000000000099"
	tokValid, err := hilstore.SignUploadToken(uploadKey, hilstore.UploadTokenClaims{
		Version:       1,
		ReservationID: resID,
		Repository:    "org/repo",
		WorkflowRunID: 101,
		CommitSHA:     sha,
		ExpiresAt:     time.Now().UTC().Add(5 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("sign valid upload token: %v", err)
	}

	reqUnbound := httptest.NewRequest(http.MethodPut, unboundPath, bytes.NewReader(payload))
	reqUnbound.Header.Set("Authorization", "Bearer "+tokValid)
	rec = httptest.NewRecorder()
	s.uploadMux.ServeHTTP(rec, reqUnbound)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("upload unbound board status = %d, want 403", rec.Code)
	}

	lookup.err = store.ErrUnavailable
	reqLookupErr := httptest.NewRequest(http.MethodPut, validPath, bytes.NewReader(payload))
	reqLookupErr.Header.Set("Authorization", "Bearer "+tokValid)
	rec = httptest.NewRecorder()
	s.uploadMux.ServeHTTP(rec, reqLookupErr)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("upload lookup unavailable status = %d, want 503", rec.Code)
	}

	lookup.err = store.ErrNotFound
	reqLookupMissing := httptest.NewRequest(http.MethodPut, validPath, bytes.NewReader(payload))
	reqLookupMissing.Header.Set("Authorization", "Bearer "+tokValid)
	rec = httptest.NewRecorder()
	s.uploadMux.ServeHTTP(rec, reqLookupMissing)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("upload lookup not found status = %d, want 403", rec.Code)
	}

	// telemetry.go: non-nil s.store fallback, nil repo on ingest/costs/delta, second delta query err.
	sWithStore := &Server{store: &store.Store{}}
	if sWithStore.telemetryRepo() == nil {
		t.Fatalf("expected non-nil telemetryRepo when s.store != nil")
	}

	ingestPayload := `{"schema_version":1,"repository":"org/repo","branch":"main","commit_sha":"` + strings.Repeat("b", 40) + `","samples":[{"source":"ra8-firmware","target":"ra8d2","elf_sections":{},"test_duration_ms":100}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/telemetry/ingest", strings.NewReader(ingestPayload))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("ingestTelemetry nil repo status = %d, want 503 (body=%s)", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/telemetry/costs?repository=org/repo", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("getTelemetryCosts nil repo status = %d, want 503", rec.Code)
	}

	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/telemetry/delta?repository=org/repo&base_branch=main&head_branch=dev", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("getTelemetryDelta nil repo status = %d, want 503", rec.Code)
	}

	s.telemetryStore = &stubTelemetryRepoW39{failSecond: true}
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/telemetry/delta?repository=org/repo&base_branch=main&head_branch=dev", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("getTelemetryDelta second query err status = %d, want 503", rec.Code)
	}

	// server_logs.go: duplicate after/limit in parseLogQuery, LookupRunRepository err, AttemptLogs err.
	runID := "01950000-0000-7000-8000-000000000020"
	attemptID := "01950000-0000-7000-8000-000000000021"
	if _, _, _, ok := parseLogQuery(url.Values{"attempt_id": {attemptID}, "after": {"0", "1"}}); ok {
		t.Fatalf("expected false for duplicate after query param")
	}
	if _, _, _, ok := parseLogQuery(url.Values{"attempt_id": {attemptID}, "limit": {"1", "2"}}); ok {
		t.Fatalf("expected false for duplicate limit query param")
	}

	s.logReader = &stubLogReaderW39{repoErr: store.ErrNotFound}
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/runs/"+runID+"/logs?attempt_id="+attemptID, nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("getRunLogs repo err status = %d, want 404", rec.Code)
	}

	s.logReader = &stubLogReaderW39{repo: "org/repo", logErr: store.ErrUnavailable}
	rec = httptest.NewRecorder()
	s.mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/runs/"+runID+"/logs?attempt_id="+attemptID, nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("getRunLogs attempt logs err status = %d, want 503", rec.Code)
	}

	// deployment.go: LoadDeployment error & target validation branches.
	tmp := t.TempDir()
	if _, err := LoadDeployment(tmp); err == nil {
		t.Fatalf("expected error loading directory as deployment file")
	}
	bigFile := filepath.Join(tmp, "big.yaml")
	if err := os.WriteFile(bigFile, bytes.Repeat([]byte("a"), (64<<10)+10), 0o600); err != nil {
		t.Fatalf("write big file: %v", err)
	}
	if _, err := LoadDeployment(bigFile); err == nil {
		t.Fatalf("expected error for oversized deployment file")
	}
	noReadFile := filepath.Join(tmp, "noread.yaml")
	if err := os.WriteFile(noReadFile, []byte("version: 1\n"), 0o000); err != nil {
		t.Fatalf("write unreadable file: %v", err)
	}
	if os.Geteuid() != 0 {
		if _, err := LoadDeployment(noReadFile); err == nil {
			t.Fatalf("expected error for unreadable deployment file")
		}
	}
	_ = os.Chmod(noReadFile, 0o600)

	cases := []struct {
		name    string
		yaml    string
		wantErr bool
	}{
		{
			name:    "multi-doc",
			yaml:    "version: 1\nboard_repositories:\n  ek-ra8d2: org/repo\n---\nversion: 1\n",
			wantErr: true,
		},
		{
			name:    "bad-board-id",
			yaml:    "version: 1\nboard_repositories:\n  bad!id: org/repo\n",
			wantErr: true,
		},
		{
			name:    "unbound-target",
			yaml:    "version: 1\nboard_repositories:\n  ek-ra8d2: org/repo\ntargets:\n  other-board:\n    emulator_target: ek-ra8d2\n    probe_serial: \"001086567198\"\n",
			wantErr: true,
		},
		{
			name:    "duplicate-probe-serial",
			yaml:    "version: 1\nboard_repositories:\n  ek-ra8d2: org/repo\n  fpb-ra8e1: org/repo\ntargets:\n  ek-ra8d2:\n    emulator_target: ek-ra8d2\n    probe_serial: \"ABCDEF01\"\n  fpb-ra8e1:\n    emulator_target: fpb-ra8e1\n    probe_serial: \"abcdef01\"\n",
			wantErr: true,
		},
		{
			name:    "valid-targets",
			yaml:    "version: 1\nboard_repositories:\n  ek-ra8d2: org/repo\n  fpb-ra8e1: org/repo\ntargets:\n  ek-ra8d2:\n    emulator_target: ek-ra8d2\n    probe_serial: \"ABCDEF01\"\n  fpb-ra8e1:\n    emulator_target: fpb-ra8e1\n    probe_serial: \"12345678\"\n",
			wantErr: false,
		},
	}
	for _, tc := range cases {
		p := filepath.Join(tmp, tc.name+".yaml")
		if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
			t.Fatalf("write %s: %v", tc.name, err)
		}
		_, err := LoadDeployment(p)
		if tc.wantErr && err == nil {
			t.Fatalf("LoadDeployment(%s) expected error, got nil", tc.name)
		}
		if !tc.wantErr && err != nil {
			t.Fatalf("LoadDeployment(%s) unexpected error: %v", tc.name, err)
		}
	}
}

func TestOfflineInputStepEnvelopeAndInvariantsW39(t *testing.T) {
	cat := sampleCatalogW39(t)
	now := time.Now().UTC().Truncate(time.Second)
	start := now.Add(-20 * time.Second)
	end := now.Add(-5 * time.Second)
	emptySum := sha256.Sum256(nil)
	emptyHex := hex.EncodeToString(emptySum[:])
	nonEmptySum := sha256.Sum256([]byte("ok"))
	nonEmptyHex := hex.EncodeToString(nonEmptySum[:])

	baseEntry := func() spool.Entry {
		fin := end
		return spool.Entry{
			SchemaVersion:   2,
			ID:              "local-w39-1",
			SyncState:       "unsynced",
			CatalogDigest:   cat.Digest(),
			Task:            "build-fw",
			Tier:            "required",
			Scope:           "safe-local-read-only",
			DeadlineSeconds: 300,
			StartedAt:       start,
			FinishedAt:      &fin,
			Source: spool.SourceIdentity{
				Repository:     "org/repo",
				Branch:         "main",
				CommitSHA:      strings.Repeat("c", 40),
				Verification:   "verified",
				SnapshotSHA256: strings.Repeat("d", 64),
			},
			Result: &executor.Result{
				TaskName:  "build-fw",
				StartedAt: start.Add(time.Second),
				EndedAt:   end.Add(-time.Second),
				ExitCode:  0,
				Steps: []executor.StepResult{
					{
						Name:         "compile",
						StartedAt:    start.Add(2 * time.Second),
						EndedAt:      start.Add(4 * time.Second),
						Duration:     2 * time.Second,
						ExitCode:     0,
						StdoutSHA256: emptyHex,
						StderrSHA256: emptyHex,
					},
					{
						Name:         "verify",
						StartedAt:    start.Add(5 * time.Second),
						EndedAt:      start.Add(7 * time.Second),
						Duration:     2 * time.Second,
						ExitCode:     0,
						StdoutSHA256: nonEmptyHex,
						StdoutBytes:  2,
						StderrSHA256: emptyHex,
					},
				},
			},
		}
	}

	if in, err := offlineInput(baseEntry(), cat); err != nil || in.Result != "succeeded" {
		t.Fatalf("baseline offlineInput failed: in=%+v err=%v", in, err)
	}

	if err := checkLocalStepIsStated(executor.StepResult{Name: "compile"}, spool.Entry{}); err == nil {
		t.Fatalf("expected error for missing entry envelope")
	}
	eZeroStep := baseEntry()
	eZeroStep.Result.Steps[0].StartedAt = time.Time{}
	if _, err := offlineInput(eZeroStep, cat); err == nil {
		t.Fatalf("expected error for zero step started_at")
	}
	eBackStep := baseEntry()
	eBackStep.Result.Steps[0].EndedAt = eBackStep.Result.Steps[0].StartedAt.Add(-time.Second)
	if _, err := offlineInput(eBackStep, cat); err == nil {
		t.Fatalf("expected error for step ended before started")
	}

	eNoStart := baseEntry()
	eNoStart.StartedAt = time.Time{}
	if _, err := offlineInput(eNoStart, cat); err == nil {
		t.Fatalf("expected error for zero entry start")
	}

	eBadTask := baseEntry()
	eBadTask.Result.TaskName = "wrong-task"
	if _, err := offlineInput(eBadTask, cat); err == nil {
		t.Fatalf("expected error for mismatched result.TaskName")
	}

	if strconv.IntSize >= 64 {
		wide := widestLocallyReportedExit + 1
		eWideExit := baseEntry()
		eWideExit.Result.ExitCode = int(wide)
		if _, err := offlineInput(eWideExit, cat); err == nil {
			t.Fatalf("expected error for wide exit code")
		}
	}

	eExecErr := baseEntry()
	eExecErr.Error = "local executor error"
	if in, err := offlineInput(eExecErr, cat); err != nil || in.Result != "incomplete_evidence" {
		t.Fatalf("expected incomplete_evidence for entry.Error, got result=%q err=%v", in.Result, err)
	}

	eOutside := baseEntry()
	eOutside.Result.StartedAt = start.Add(-time.Minute)
	if _, err := offlineInput(eOutside, cat); err == nil {
		t.Fatalf("expected error for executor timestamps outside envelope")
	}

	eTooMany := baseEntry()
	eTooMany.Result.Steps = append(eTooMany.Result.Steps, eTooMany.Result.Steps[0])
	if _, err := offlineInput(eTooMany, cat); err == nil {
		t.Fatalf("expected error for too many steps")
	}

	eBadStepName := baseEntry()
	eBadStepName.Result.Steps[0].Name = "unexpected"
	if _, err := offlineInput(eBadStepName, cat); err == nil {
		t.Fatalf("expected error for step name mismatch")
	}

	eBadDigest := baseEntry()
	eBadDigest.Result.Steps[0].StdoutBytes = 5
	if _, err := offlineInput(eBadDigest, cat); err == nil {
		t.Fatalf("expected error for step count/digest disagreement")
	}

	eStepFail := baseEntry()
	eStepFail.Result.Steps[1].ExitCode = 2
	if in, err := offlineInput(eStepFail, cat); err != nil || in.Result != "incomplete_evidence" {
		t.Fatalf("expected incomplete_evidence when step failed, got %q err=%v", in.Result, err)
	}

	eFuture := baseEntry()
	future := time.Now().UTC().Add(20 * time.Minute)
	eFuture.StartedAt = future.Add(-time.Minute)
	eFuture.FinishedAt = &future
	eFuture.Result.StartedAt = future.Add(-30 * time.Second)
	eFuture.Result.EndedAt = future.Add(-10 * time.Second)
	eFuture.Result.Steps = nil
	if _, err := offlineInput(eFuture, cat); err == nil {
		t.Fatalf("expected error for future FinishedAt")
	}
}
