// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type w18RewriteTransport struct {
	base   http.RoundTripper
	target string
}

func (rt *w18RewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = "http"
	clone.URL.Host = rt.target
	return rt.base.RoundTrip(clone)
}

func w18GitHubTestClient(srv *httptest.Server) *http.Client {
	return &http.Client{
		Transport: &w18RewriteTransport{
			base:   srv.Client().Transport,
			target: srv.Listener.Addr().String(),
		},
	}
}

func writeW18AppPrivateKey(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	der := x509.MarshalPKCS1PrivateKey(key)
	keyPath := filepath.Join(t.TempDir(), "app.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return keyPath
}

func TestW18PlanRequiredChecksShadowCorrespondenceAndUnplannedRuns(t *testing.T) {
	// PlanRequiredChecks validation errors
	if _, err := PlanRequiredChecks(CheckRunMode(99), []string{"gate"}, nil); !errors.Is(err, errInvalidCheckRunMode) {
		t.Fatalf("invalid mode expected errInvalidCheckRunMode, got %v", err)
	}
	if _, err := PlanRequiredChecks(ModeAuthoritative, nil, nil); !errors.Is(err, errNoRequiredCheckTasks) {
		t.Fatalf("empty tasks expected errNoRequiredCheckTasks, got %v", err)
	}
	if _, err := PlanRequiredChecks(ModeAuthoritative, []string{"bad task"}, nil); !errors.Is(err, errRequiredCheckTaskInvalid) {
		t.Fatalf("invalid task expected errRequiredCheckTaskInvalid, got %v", err)
	}
	if _, err := PlanRequiredChecks(ModeAuthoritative, []string{"gate", "gate"}, nil); !errors.Is(err, errRequiredCheckSetAmbiguous) {
		t.Fatalf("duplicate task expected errRequiredCheckSetAmbiguous, got %v", err)
	}
	if _, err := PlanRequiredChecks(ModeAuthoritative, []string{"gate"}, []string{" padded "}); !errors.Is(err, errRequiredCheckContextInvalid) {
		t.Fatalf("padded context expected errRequiredCheckContextInvalid, got %v", err)
	}
	if _, err := PlanRequiredChecks(ModeAuthoritative, []string{"gate"}, []string{"ci/build", "ci/build"}); !errors.Is(err, errRequiredCheckSetAmbiguous) {
		t.Fatalf("duplicate context expected errRequiredCheckSetAmbiguous, got %v", err)
	}

	authGate, err := checkRunName(ModeAuthoritative, "gate")
	if err != nil {
		t.Fatal(err)
	}
	authLint, err := checkRunName(ModeAuthoritative, "lint")
	if err != nil {
		t.Fatal(err)
	}
	authOld, err := checkRunName(ModeAuthoritative, "retired")
	if err != nil {
		t.Fatal(err)
	}
	shadowGate, err := checkRunName(modeShadow, "gate")
	if err != nil {
		t.Fatal(err)
	}

	// Shadow mode never adds; removes both shadow and authoritative plane contexts, keeps foreign.
	shadowPlan, err := PlanRequiredChecks(modeShadow, []string{"gate"}, []string{shadowGate, authGate, "actions/gate"})
	if err != nil {
		t.Fatalf("shadow PlanRequiredChecks: %v", err)
	}
	if shadowPlan.NoChange() || len(shadowPlan.Add) != 0 || len(shadowPlan.Remove) != 2 || len(shadowPlan.Foreign) != 1 {
		t.Fatalf("unexpected shadowPlan: %+v", shadowPlan)
	}

	// Authoritative mode adds missing, keeps matching, removes shadow & retired, leaves foreign untouched.
	authPlan, err := PlanRequiredChecks(ModeAuthoritative, []string{"gate", "lint"}, []string{authGate, authOld, shadowGate, "actions/gate"})
	if err != nil {
		t.Fatalf("authoritative PlanRequiredChecks: %v", err)
	}
	if authPlan.NoChange() || len(authPlan.Add) != 1 || authPlan.Add[0] != authLint ||
		len(authPlan.Keep) != 1 || authPlan.Keep[0] != authGate ||
		len(authPlan.Remove) != 2 || len(authPlan.Foreign) != 1 {
		t.Fatalf("unexpected authPlan: %+v", authPlan)
	}

	steadyPlan, err := PlanRequiredChecks(ModeAuthoritative, []string{"gate"}, []string{authGate, "actions/gate"})
	if err != nil || !steadyPlan.NoChange() {
		t.Fatalf("expected NoChange steadyPlan, got %+v, %v", steadyPlan, err)
	}

	// ShadowCorrespondence validation & queries
	if _, err := NewShadowCorrespondence(nil, []string{"gate"}); !errors.Is(err, errShadowCorrespondenceInvalid) {
		t.Fatalf("empty pairs: %v", err)
	}
	if _, err := NewShadowCorrespondence(map[string]string{"gate": "ci-gate"}, nil); !errors.Is(err, errShadowCorrespondenceInvalid) {
		t.Fatalf("empty knownTasks: %v", err)
	}
	if _, err := NewShadowCorrespondence(map[string]string{"bad task": "ci-gate"}, []string{"bad task"}); !errors.Is(err, errShadowCorrespondenceInvalid) {
		t.Fatalf("invalid task name: %v", err)
	}
	if _, err := NewShadowCorrespondence(map[string]string{"unknown": "ci-gate"}, []string{"gate"}); !errors.Is(err, errShadowCorrespondenceInvalid) {
		t.Fatalf("unknown task: %v", err)
	}
	if _, err := NewShadowCorrespondence(map[string]string{"gate": " bad\x01job "}, []string{"gate"}); !errors.Is(err, errShadowCorrespondenceInvalid) {
		t.Fatalf("invalid job name: %v", err)
	}
	if _, err := NewShadowCorrespondence(map[string]string{"gate": "same-job", "lint": "same-job"}, []string{"gate", "lint"}); !errors.Is(err, errShadowCorrespondenceAmbiguous) {
		t.Fatalf("ambiguous job mapping: %v", err)
	}

	corr, err := NewShadowCorrespondence(map[string]string{"lint": "ci-lint", "gate": "ci-gate"}, []string{"gate", "lint", "extra"})
	if err != nil {
		t.Fatalf("NewShadowCorrespondence valid: %v", err)
	}
	if job, ok := corr.Job("gate"); !ok || job != "ci-gate" {
		t.Fatalf("Job(gate) = %q, %v", job, ok)
	}
	if tasks := corr.Tasks(); len(tasks) != 2 || tasks[0] != "gate" || tasks[1] != "lint" {
		t.Fatalf("Tasks() = %v", tasks)
	}

	// UnplannedRuns, publishedByThisPlane, onePublishedCheckRunPerID
	sha := strings.Repeat("a", 40)
	extID, err := checkRunExternalID(TaskCheckRun{Name: authOld, HeadSHA: sha})
	if err != nil {
		t.Fatal(err)
	}
	listing := PublishedCheckRuns{
		HeadSHA: sha,
		Runs: []PublishedCheckRun{
			{ID: 1, Name: authGate, Mode: ModeAuthoritative, Status: "completed"},
			{ID: 2, Name: authOld, Mode: ModeAuthoritative, Status: "completed", ExternalID: extID},
			{ID: 3, Name: shadowGate, Mode: modeShadow, Status: "in_progress"},
		},
	}
	if _, err := UnplannedRuns(listing, nil); !errors.Is(err, errUnplannedPlanEmpty) {
		t.Fatalf("empty plan expected errUnplannedPlanEmpty, got %v", err)
	}
	if _, err := UnplannedRuns(listing, []string{""}); !errors.Is(err, errUnplannedPlanName) {
		t.Fatalf("blank plan name expected errUnplannedPlanName, got %v", err)
	}
	unplanned, err := UnplannedRuns(listing, []string{authGate})
	if err != nil || len(unplanned) != 2 || unplanned[0].ID != 2 || unplanned[1].ID != 3 {
		t.Fatalf("UnplannedRuns = %+v, %v", unplanned, err)
	}
	if !publishedByThisPlane(unplanned[0], sha) || publishedByThisPlane(unplanned[1], sha) || publishedByThisPlane(unplanned[0], "bad-sha") {
		t.Fatal("publishedByThisPlane contract failed")
	}

	deduped := onePublishedCheckRunPerID([]PublishedCheckRun{
		{ID: 0, Name: "zero-id-a"},
		{ID: 10, Name: authGate, Status: "queued"},
		{ID: 20, Name: authLint, Status: "completed"},
		{ID: 10, Name: authGate, Status: "completed", Conclusion: "success"},
		{ID: 0, Name: "zero-id-b"},
	})
	if len(deduped) != 4 || deduped[1].ID != 10 || deduped[1].Status != "completed" || deduped[1].Conclusion != "success" {
		t.Fatalf("onePublishedCheckRunPerID = %+v", deduped)
	}
}

func TestW18CheckRunPublisherReconcilerAndRequiredCheckReader(t *testing.T) {
	keyPath := writeW18AppPrivateKey(t)
	sha := strings.Repeat("b", 40)
	authGate, err := checkRunName(ModeAuthoritative, "gate")
	if err != nil {
		t.Fatal(err)
	}
	shadowLint, err := checkRunName(modeShadow, "lint")
	if err != nil {
		t.Fatal(err)
	}

	var publishMode atomic.Int32
	var protMode atomic.Int32
	var listMode atomic.Int32
	var nextRunID atomic.Int64
	nextRunID.Store(100)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/42/access_tokens":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      "ghs_test_token_1234567890",
				"expires_at": time.Now().UTC().Add(30 * time.Minute).Format(time.RFC3339),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/fw/check-runs":
			var req checkRunRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			switch publishMode.Load() {
			case 0:
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(checkRunResponse{
					ID:         nextRunID.Add(1),
					Name:       req.Name,
					HeadSHA:    strings.ToUpper(req.HeadSHA),
					Status:     req.Status,
					Conclusion: req.Conclusion,
					ExternalID: req.ExternalID,
				})
			case 1:
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(checkRunResponse{
					ID:         200,
					Name:       "wrong-name",
					HeadSHA:    req.HeadSHA,
					Status:     req.Status,
					Conclusion: req.Conclusion,
				})
			case 2:
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(checkRunResponse{
					ID:         201,
					Name:       req.Name,
					HeadSHA:    strings.Repeat("c", 40),
					Status:     req.Status,
					Conclusion: req.Conclusion,
				})
			case 3:
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(checkRunResponse{
					ID:         202,
					Name:       req.Name,
					HeadSHA:    req.HeadSHA,
					Status:     "queued",
					Conclusion: req.Conclusion,
				})
			case 4:
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(checkRunResponse{
					ID:         203,
					Name:       req.Name,
					HeadSHA:    req.HeadSHA,
					Status:     req.Status,
					Conclusion: "failure",
				})
			case 5:
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(checkRunResponse{
					ID:         204,
					Name:       req.Name,
					HeadSHA:    req.HeadSHA,
					Status:     req.Status,
					Conclusion: req.Conclusion,
					ExternalID: "foreign-ext-id",
				})
			default:
				w.WriteHeader(http.StatusUnprocessableEntity)
			}
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/fw/commits/"+sha+"/check-runs":
			switch listMode.Load() {
			case 0:
				page := r.URL.Query().Get("page")
				if page == "1" {
					// Return full page of publishedCheckRunPageSize to exercise multi-page walk + mid-walk duplicate ID.
					runs := make([]map[string]any, 0, publishedCheckRunPageSize)
					runs = append(runs, map[string]any{
						"id": 10, "name": authGate, "head_sha": sha, "status": "queued",
						"output": map[string]any{"title": "t1", "summary": "s1"},
					})
					for i := 1; i < publishedCheckRunPageSize; i++ {
						runs = append(runs, map[string]any{
							"id": 1000 + i, "name": "actions/foreign", "head_sha": sha, "status": "completed", "conclusion": "success",
						})
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"total_count": publishedCheckRunPageSize + 2, "check_runs": runs})
				} else {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"total_count": publishedCheckRunPageSize + 2,
						"check_runs": []map[string]any{
							{"id": 10, "name": authGate, "head_sha": sha, "status": "completed", "conclusion": "success", "output": map[string]any{"title": "t1", "summary": "s2"}},
							{"id": 5, "name": shadowLint, "head_sha": sha, "status": "completed", "conclusion": "neutral", "output": map[string]any{"title": "t2", "summary": "s3"}},
						},
					})
				}
			case 1:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"total_count": 1,
					"check_runs":  []map[string]any{{"id": 9, "name": authGate, "head_sha": strings.Repeat("d", 40), "status": "completed"}},
				})
			default:
				w.WriteHeader(http.StatusForbidden)
			}
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/fw/branches/main/protection":
			switch protMode.Load() {
			case 0:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"required_status_checks": map[string]any{
						"contexts": []string{authGate, "actions/build"},
						"checks": []map[string]any{
							{"context": "actions/build"},
							{"context": authGate},
						},
					},
				})
			case 1:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"required_status_checks": map[string]any{
						"contexts": []string{"actions/legacy"},
					},
				})
			case 2:
				_ = json.NewEncoder(w).Encode(map[string]any{"required_status_checks": nil})
			case 3:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"required_status_checks": map[string]any{
						"contexts": []string{"a"},
						"checks":   []map[string]any{{"context": "b"}},
					},
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 1. CheckRunPublisher construction, shadow guard, live Publish, read-back mismatches, and -race concurrency
	if _, err := NewCheckRunPublisher(CheckRunPublisherConfig{APIBaseURL: "", Mode: CheckRunMode(99)}); !errors.Is(err, errInvalidCheckRunMode) {
		t.Fatalf("bad publisher mode: %v", err)
	}
	if _, err := NewCheckRunPublisher(CheckRunPublisherConfig{APIBaseURL: "", Mode: modeShadow}); err == nil {
		t.Fatal("incomplete publisher config should fail")
	}

	shadowPub, err := NewCheckRunPublisher(CheckRunPublisherConfig{
		APIBaseURL:     "",
		AppClientID:    "Iv1.test",
		InstallationID: 42,
		PrivateKeyFile: keyPath,
		Owner:          "acme",
		Repository:     "fw",
		Mode:           modeShadow,
		httpClient:     w18GitHubTestClient(srv),
	})
	if err != nil {
		t.Fatalf("NewCheckRunPublisher shadow: %v", err)
	}
	authRun := TaskCheckRun{
		Name:       authGate,
		Mode:       ModeAuthoritative,
		HeadSHA:    sha,
		Status:     "completed",
		Conclusion: "success",
		Title:      "gate passed",
	}
	if _, err := shadowPub.Publish(context.Background(), authRun, "summary"); !errors.Is(err, errCheckRunModeNotPermitted) {
		t.Fatalf("shadow publisher should refuse authoritative run, got %v", err)
	}

	authPub, err := NewCheckRunPublisher(CheckRunPublisherConfig{
		APIBaseURL:     "",
		AppClientID:    "Iv1.test",
		InstallationID: 42,
		PrivateKeyFile: keyPath,
		Owner:          "acme",
		Repository:     "fw",
		Mode:           ModeAuthoritative,
		httpClient:     w18GitHubTestClient(srv),
	})
	if err != nil {
		t.Fatalf("NewCheckRunPublisher auth: %v", err)
	}
	if _, err := authPub.Publish(context.Background(), TaskCheckRun{}, "summary"); err == nil {
		t.Fatal("incomplete check run should fail")
	}
	if _, err := authPub.Publish(context.Background(), authRun, ""); !errors.Is(err, errCheckRunOutputUnusable) {
		t.Fatalf("empty summary should fail errCheckRunOutputUnusable, got %v", err)
	}

	// Concurrent Publish under -race
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, pErr := authPub.Publish(context.Background(), authRun, "all checks passed")
			if pErr != nil || id <= 100 {
				t.Errorf("concurrent Publish failed: id=%d err=%v", id, pErr)
			}
		}()
	}
	wg.Wait()

	for _, badMode := range []int32{1, 2, 3, 4, 5, 6} {
		publishMode.Store(badMode)
		if _, err := authPub.Publish(context.Background(), authRun, "all checks passed"); !errors.Is(err, errCheckRunRejected) {
			t.Fatalf("publishMode %d expected errCheckRunRejected, got %v", badMode, err)
		}
	}

	// 2. CheckRunReconciler multi-page dedupe & error handling
	if _, err := NewCheckRunReconciler(CheckRunReconcilerConfig{APIBaseURL: ""}); err == nil {
		t.Fatal("incomplete reconciler config should fail")
	}
	reconciler, err := NewCheckRunReconciler(CheckRunReconcilerConfig{
		APIBaseURL:     "",
		AppClientID:    "Iv1.test",
		InstallationID: 42,
		PrivateKeyFile: keyPath,
		Owner:          "acme",
		Repository:     "fw",
		httpClient:     w18GitHubTestClient(srv),
	})
	if err != nil {
		t.Fatalf("NewCheckRunReconciler: %v", err)
	}
	if _, err := reconciler.PublishedRuns(context.Background(), "bad-sha"); !errors.Is(err, errInvalidCheckRunSHA) {
		t.Fatalf("bad SHA expected errInvalidCheckRunSHA, got %v", err)
	}
	listed, err := reconciler.PublishedRuns(context.Background(), strings.ToUpper(sha))
	if err != nil {
		t.Fatalf("PublishedRuns multi-page: %v", err)
	}
	if listed.HeadSHA != sha || len(listed.Runs) != 2 || len(listed.Named(authGate)) != 1 || listed.Named(authGate)[0].Status != "completed" {
		t.Fatalf("unexpected listed runs: %+v", listed)
	}
	listMode.Store(1)
	if _, err := reconciler.PublishedRuns(context.Background(), sha); !errors.Is(err, errPublishedCheckRunsUnreadable) {
		t.Fatalf("mismatched headSHA expected errPublishedCheckRunsUnreadable, got %v", err)
	}
	listMode.Store(2)
	if _, err := reconciler.PublishedRuns(context.Background(), sha); !errors.Is(err, errPublishedCheckRunsUnreadable) {
		t.Fatalf("HTTP 403 expected errPublishedCheckRunsUnreadable, got %v", err)
	}

	// 3. RequiredCheckReader
	if _, err := NewRequiredCheckReader(RequiredCheckReaderConfig{APIBaseURL: ""}); err == nil {
		t.Fatal("incomplete reader config should fail")
	}
	reader, err := NewRequiredCheckReader(RequiredCheckReaderConfig{
		APIBaseURL:     "",
		AppClientID:    "Iv1.test",
		InstallationID: 42,
		PrivateKeyFile: keyPath,
		Owner:          "acme",
		Repository:     "fw",
		httpClient:     w18GitHubTestClient(srv),
	})
	if err != nil {
		t.Fatalf("NewRequiredCheckReader: %v", err)
	}
	if _, err := reader.RequiredContexts(context.Background(), "../bad"); err == nil {
		t.Fatal("invalid branch ref should fail")
	}
	gotCtx, err := reader.RequiredContexts(context.Background(), "main")
	if err != nil || len(gotCtx) != 2 {
		t.Fatalf("RequiredContexts mode 0 = %v, %v", gotCtx, err)
	}
	protMode.Store(1)
	gotCtx, err = reader.RequiredContexts(context.Background(), "main")
	if err != nil || len(gotCtx) != 1 || gotCtx[0] != "actions/legacy" {
		t.Fatalf("RequiredContexts mode 1 = %v, %v", gotCtx, err)
	}
	protMode.Store(2)
	gotCtx, err = reader.RequiredContexts(context.Background(), "main")
	if err != nil || len(gotCtx) != 0 {
		t.Fatalf("RequiredContexts mode 2 = %v, %v", gotCtx, err)
	}
	protMode.Store(3)
	if _, err := reader.RequiredContexts(context.Background(), "main"); !errors.Is(err, errRequiredCheckSetDisagrees) {
		t.Fatalf("disagreeing checks/contexts expected errRequiredCheckSetDisagrees, got %v", err)
	}
	protMode.Store(4)
	if _, err := reader.RequiredContexts(context.Background(), "main"); !errors.Is(err, errBranchProtectionUnreadable) {
		t.Fatalf("HTTP 404 expected errBranchProtectionUnreadable, got %v", err)
	}
}

func TestW18CheckRunEnvConfigAndPublisherEnv(t *testing.T) {
	// Ensure disabled when unset
	t.Setenv(EnvShadowCorrespondenceFile, "")
	os.Unsetenv(EnvShadowCorrespondenceFile)
	os.Unsetenv(envCheckRunMode)
	os.Unsetenv(EnvCheckRunRepository)

	if _, enabled, err := LoadCheckRunConfigFromEnv([]string{"gate"}); err != nil || enabled {
		t.Fatalf("unset LoadCheckRunConfigFromEnv = enabled:%v err:%v", enabled, err)
	}
	if _, enabled, err := LoadCheckRunPublisherConfigFromEnv(modeShadow); err != nil || enabled {
		t.Fatalf("unset LoadCheckRunPublisherConfigFromEnv = enabled:%v err:%v", enabled, err)
	}

	dir := t.TempDir()
	goodFile := filepath.Join(dir, "corr.json")
	if err := os.WriteFile(goodFile, []byte(`{"gate":"ci-gate","lint":"ci-lint"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	dupFile := filepath.Join(dir, "dup.json")
	if err := os.WriteFile(dupFile, []byte(`{"gate":"ci-a","gate":"ci-b"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	trailFile := filepath.Join(dir, "trail.json")
	if err := os.WriteFile(trailFile, []byte(`{"gate":"ci-a"}{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv(EnvShadowCorrespondenceFile, goodFile)
	cfg, enabled, err := LoadCheckRunConfigFromEnv([]string{"gate", "lint"})
	if err != nil || !enabled || cfg.Mode != modeShadow || cfg.Correspondence == nil {
		t.Fatalf("shadow LoadCheckRunConfigFromEnv = %+v, %v, %v", cfg, enabled, err)
	}

	t.Setenv(envCheckRunMode, "authoritative")
	cfg, enabled, err = LoadCheckRunConfigFromEnv([]string{"gate", "lint"})
	if err != nil || !enabled || cfg.Mode != ModeAuthoritative {
		t.Fatalf("authoritative LoadCheckRunConfigFromEnv = %+v, %v, %v", cfg, enabled, err)
	}

	t.Setenv(envCheckRunMode, "invalid-mode")
	if _, _, err := LoadCheckRunConfigFromEnv([]string{"gate"}); !isEnvConfigError(err) || err.Error() == "" {
		t.Fatalf("invalid mode expected envConfigError, got %v", err)
	}
	t.Setenv(envCheckRunMode, "shadow")
	t.Setenv(EnvShadowCorrespondenceFile, dupFile)
	if _, _, err := LoadCheckRunConfigFromEnv([]string{"gate"}); !errors.Is(err, errCheckRunConfigUnreadable) {
		t.Fatalf("duplicate key file expected errCheckRunConfigUnreadable, got %v", err)
	}
	t.Setenv(EnvShadowCorrespondenceFile, trailFile)
	if _, _, err := LoadCheckRunConfigFromEnv([]string{"gate"}); !errors.Is(err, errCheckRunConfigUnreadable) {
		t.Fatalf("trailing JSON expected errCheckRunConfigUnreadable, got %v", err)
	}

	// Publisher env config
	t.Setenv(EnvCheckRunRepository, "bad/repo")
	if _, _, err := LoadCheckRunPublisherConfigFromEnv(modeShadow); !isEnvConfigError(err) {
		t.Fatalf("owner/repo expected envConfigError, got %v", err)
	}
	t.Setenv(EnvCheckRunRepository, "ra8-firmware")
	if _, _, err := LoadCheckRunPublisherConfigFromEnv(CheckRunMode(99)); !errors.Is(err, errInvalidCheckRunMode) {
		t.Fatalf("invalid mode expected errInvalidCheckRunMode, got %v", err)
	}
	t.Setenv(envAppClientID, "Iv1.abc")
	t.Setenv(envInstallationID, "42")
	t.Setenv(envPrivateKeyFile, "/etc/ra8ci/app.pem")
	t.Setenv(envOwner, "acme")
	pubCfg, enabled, err := LoadCheckRunPublisherConfigFromEnv(ModeAuthoritative)
	if err != nil || !enabled || pubCfg.Repository != "ra8-firmware" || pubCfg.InstallationID != 42 || pubCfg.Mode != ModeAuthoritative {
		t.Fatalf("valid LoadCheckRunPublisherConfigFromEnv = %+v, %v, %v", pubCfg, enabled, err)
	}
}

func FuzzRequiredChecksAndShadowW18(f *testing.F) {
	f.Add("gate", "ci-gate", "ra8-ci / gate", "ra8-ci (shadow) / gate", true)
	f.Add("bad task", "bad\x01job", " padded ", "", false)
	f.Add("lint", "ci-lint", "actions/build", "ra8-ci / lint", true)

	f.Fuzz(func(t *testing.T, task, job, ctx1, ctx2 string, authoritative bool) {
		mode := modeShadow
		if authoritative {
			mode = ModeAuthoritative
		}
		plan, err := PlanRequiredChecks(mode, []string{task}, []string{ctx1, ctx2})
		if err == nil && mode == modeShadow && len(plan.Add) != 0 {
			t.Fatalf("shadow mode planned additions: %+v", plan)
		}
		_ = ownerOfContext(ctx1)
		if !sameContextSet([]string{ctx1, ctx2}, []string{ctx2, ctx1}) {
			t.Fatalf("sameContextSet failed symmetry for %q and %q", ctx1, ctx2)
		}
		_ = validActionsJobName(job)
		_, _ = UnplannedRuns(PublishedCheckRuns{
			Runs: []PublishedCheckRun{{ID: 1, Name: ctx1}, {ID: 1, Name: ctx2}},
		}, []string{ctx1})
		dedup := onePublishedCheckRunPerID([]PublishedCheckRun{{ID: 1, Name: ctx1}, {ID: 1, Name: ctx2}})
		if len(dedup) != 1 || dedup[0].Name != ctx2 {
			t.Fatalf("onePublishedCheckRunPerID failed: %+v", dedup)
		}
	})
}
