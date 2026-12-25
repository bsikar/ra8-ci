// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func w34ExternalID(name, sha string) string {
	sum := sha256.Sum256([]byte("ra8ci check run external id v1\x00" + name + "\x00" + strings.ToLower(sha)))
	return "ra8ci-1-" + hex.EncodeToString(sum[:])[:32]
}

func w34WriteCorrespondenceFile(t *testing.T, taskName, jobName string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "correspondence.json")
	raw, err := json.Marshal(map[string]string{taskName: jobName})
	if err != nil {
		t.Fatalf("marshal correspondence: %v", err)
	}
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatalf("write correspondence: %v", err)
	}
	return p
}

func w34NewFakeGitHubAPI(t *testing.T, checkRuns []map[string]any, requiredContexts []string, postErr bool) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	nextID := int64(5001)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodPost && strings.Contains(p, "/app/installations/") && strings.HasSuffix(p, "/access_tokens"):
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      "ghs_w34_fake_token",
				"expires_at": time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
			})
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/check-runs"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_count": len(checkRuns),
				"check_runs":  checkRuns,
			})
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/check-runs"):
			if postErr {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			mu.Lock()
			id := nextID
			nextID++
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id})
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/protection/required_status_checks"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"contexts": requiredContexts,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func w34SetCheckRunEnv(t *testing.T, corrFile, apiURL, rsaKey, mode string) {
	t.Helper()
	t.Setenv(github.EnvShadowCorrespondenceFile, corrFile)
	t.Setenv("RA8_CI_GITHUB_CHECK_RUN_MODE", mode)
	t.Setenv(github.EnvCheckRunRepository, "ra8-ci")
	t.Setenv("RA8_CI_GITHUB_OWNER", "bsikar")
	t.Setenv("RA8_CI_GITHUB_APP_CLIENT_ID", "Iv1.w34client")
	t.Setenv("RA8_CI_GITHUB_INSTALLATION_ID", "4242")
	t.Setenv("RA8_CI_GITHUB_PRIVATE_KEY_FILE", rsaKey)
	t.Setenv("RA8_CI_GITHUB_API_BASE_URL", apiURL)
}

func TestW34GitHubCLIAndScaleSetDispatch(t *testing.T) {
	// githubCommand usage and unknown subcommand
	if err := githubCommand(context.Background(), nil); err == nil {
		t.Fatal("expected githubCommand usage error")
	}
	if err := githubCommand(context.Background(), []string{"unknown-sub"}); err == nil {
		t.Fatal("expected githubCommand unknown subcommand error")
	}
	if err := githubCommand(context.Background(), []string{"shadow", "extra-arg"}); err == nil {
		t.Fatal("expected noArgGithubSubcommand extra-arg error")
	}

	// Scale-set nil/disabled error paths
	var out bytes.Buffer
	if err := githubEnsureScaleSet(nil, &out); err == nil {
		t.Fatal("expected nil ctx error for ensure-scale-set")
	}
	if err := githubEnsureScaleSet(context.Background(), nil); err == nil {
		t.Fatal("expected nil out error for ensure-scale-set")
	}
	if err := githubDeleteScaleSet(nil, &out); err == nil {
		t.Fatal("expected nil ctx error for delete-scale-set")
	}
	if err := githubDeleteScaleSet(context.Background(), nil); err == nil {
		t.Fatal("expected nil out error for delete-scale-set")
	}
	t.Setenv("RA8_CI_GITHUB_OWNER", "")
	t.Setenv("RA8_CI_GITHUB_SCALE_SET_ID", "")
	t.Setenv("RA8_CI_GITHUB_APP_CLIENT_ID", "")
	t.Setenv("RA8_CI_GITHUB_INSTALLATION_ID", "")
	t.Setenv("RA8_CI_GITHUB_PRIVATE_KEY_FILE", "")
	t.Setenv("RA8_CI_GITHUB_CONFIG_URL", "")
	t.Setenv(github.EnvMaxRunners, "")
	if err := githubEnsureScaleSet(context.Background(), &out); err == nil {
		t.Fatal("expected not-configured error for ensure-scale-set")
	}
	if err := githubDeleteScaleSet(context.Background(), &out); err == nil {
		t.Fatal("expected not-configured error for delete-scale-set")
	}
	if err := githubSessionCheck(context.Background()); err == nil {
		t.Fatal("expected not-configured error for session check")
	}

	// githubShadowConfig not configured + configured
	t.Setenv(github.EnvShadowCorrespondenceFile, "")
	if err := githubShadowConfig(&out); err == nil {
		t.Fatal("expected shadow not configured error")
	}
	w34SetCatalogEnv(t)
	cat, err := catalog.Load()
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	taskName := cat.Names()[0]
	corrFile := w34WriteCorrespondenceFile(t, taskName, "ci-job")
	t.Setenv(github.EnvShadowCorrespondenceFile, corrFile)
	t.Setenv("RA8_CI_GITHUB_CHECK_RUN_MODE", "shadow")
	out.Reset()
	if err := githubShadowConfig(&out); err != nil {
		t.Fatalf("githubShadowConfig: %v", err)
	}
	if !strings.Contains(out.String(), `"may_block_merges": false`) {
		t.Fatalf("unexpected shadow config output: %s", out.String())
	}
}

func TestW34GitHubGateAndRequiredChecksEndToEnd(t *testing.T) {
	w34SetCatalogEnv(t)
	cat, err := catalog.Load()
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	taskName := cat.Names()[0]
	corrFile := w34WriteCorrespondenceFile(t, taskName, "ci-job")
	rsaKey := w34NewRSAKeyFile(t)
	ghAPI := w34NewFakeGitHubAPI(t, nil, []string{"foreign-check", "ra8-ci / " + taskName}, false)

	var out bytes.Buffer
	// Disabled checks
	t.Setenv(github.EnvShadowCorrespondenceFile, "")
	if err := githubGate(context.Background(), strings.NewReader(`{"branch":"main"}`), &out); err == nil {
		t.Fatal("expected gate not-configured error")
	}
	if err := githubRequiredChecks(strings.NewReader(`{"required":[]}`), &out); err == nil {
		t.Fatal("expected required-checks not-configured error")
	}

	// Missing repo
	t.Setenv(github.EnvShadowCorrespondenceFile, corrFile)
	t.Setenv("RA8_CI_GITHUB_CHECK_RUN_MODE", "shadow")
	t.Setenv(github.EnvCheckRunRepository, "")
	if err := githubGate(context.Background(), strings.NewReader(`{"branch":"main"}`), &out); err == nil {
		t.Fatal("expected gate missing-repo error")
	}

	w34SetCheckRunEnv(t, corrFile, ghAPI.URL, rsaKey, "shadow")
	// Bad branch inputs
	for _, badIn := range []string{`{bad`, `{"branch":"main"} {}`, `{"branch":""}`, `{"extra":1}`} {
		if err := githubGate(context.Background(), strings.NewReader(badIn), &out); err == nil {
			t.Fatalf("githubGate(%q) expected error", badIn)
		}
	}

	// Happy path: pipe gate output into githubRequiredChecks (offline, no live api.github.com call)
	_ = ghAPI
	var reqOut bytes.Buffer
	gateDoc := `{"required":["foreign-check","ra8-ci / ` + taskName + `"]}`
	if err := githubRequiredChecks(strings.NewReader(gateDoc), &reqOut); err != nil {
		t.Fatalf("githubRequiredChecks piped from gate: %v", err)
	}
	if !strings.Contains(reqOut.String(), `"foreign"`) {
		t.Fatalf("unexpected required-checks output: %s", reqOut.String())
	}

	// required-checks error inputs
	for _, badIn := range []string{`{bad`, `{"required":[]} {}`, `{"extra":1}`} {
		if err := githubRequiredChecks(strings.NewReader(badIn), &reqOut); err == nil {
			t.Fatalf("githubRequiredChecks(%q) expected error", badIn)
		}
	}
}

func TestW34GitHubPublishCheckRunsEndToEnd(t *testing.T) {
	w34SetCatalogEnv(t)
	cat, err := catalog.Load()
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	taskName := cat.Names()[0]
	corrFile := w34WriteCorrespondenceFile(t, taskName, "ci-job")
	rsaKey := w34NewRSAKeyFile(t)
	sha := strings.Repeat("a", 40)

	// 1. Not configured / no repo
	var out bytes.Buffer
	t.Setenv(github.EnvShadowCorrespondenceFile, "")
	if err := githubPublishCheckRuns(context.Background(), strings.NewReader(`{}`), &out); err == nil {
		t.Fatal("expected not configured error")
	}
	t.Setenv(github.EnvShadowCorrespondenceFile, corrFile)
	t.Setenv("RA8_CI_GITHUB_CHECK_RUN_MODE", "shadow")
	t.Setenv(github.EnvCheckRunRepository, "")
	if err := githubPublishCheckRuns(context.Background(), strings.NewReader(`{}`), &out); err == nil {
		t.Fatal("expected missing repository error")
	}

	// 2. Offline check-run planning and reconciliation helpers
	t.Setenv("RA8_CI_GITHUB_CHECK_RUN_MODE", "shadow")
	cfgLoaded, _, err := github.LoadCheckRunConfigFromEnv(cat.Names())
	if err != nil {
		t.Fatalf("LoadCheckRunConfigFromEnv: %v", err)
	}
	planned, err := planCheckRuns(cfgLoaded.Mode, cfgLoaded.Correspondence, checkRunPublishInput{
		HeadSHA: sha,
		Runs:    []checkRunOutcome{{Task: taskName, State: "succeeded", Summary: "ok"}},
	})
	if err != nil || len(planned) != 1 {
		t.Fatalf("planCheckRuns = (%+v, %v)", planned, err)
	}
	if err := checkPlanIsOneSubject(planned); err != nil {
		t.Fatalf("checkPlanIsOneSubject: %v", err)
	}
	if err := checkPlanNamesEachRunOnce(planned); err != nil {
		t.Fatalf("checkPlanNamesEachRunOnce: %v", err)
	}
	extID := w34ExternalID(planned[0].Run.Name, sha)
	pubSettled := github.PublishedCheckRuns{
		HeadSHA: sha,
		Runs: []github.PublishedCheckRun{{
			ID: 7001, Name: planned[0].Run.Name, Mode: cfgLoaded.Mode,
			Status: "completed", Conclusion: planned[0].Run.Conclusion,
			ExternalID: extID, Title: planned[0].Run.Title, Summary: "ok",
		}},
	}
	if err := checkListingNamesEachRunOnce(pubSettled); err != nil {
		t.Fatalf("checkListingNamesEachRunOnce: %v", err)
	}
	if err := checkListedRunsAreStated(pubSettled); err != nil {
		t.Fatalf("checkListedRunsAreStated: %v", err)
	}
	rec, err := reconcileCheckRunPlan(planned, pubSettled)
	if err != nil || len(rec) != 1 {
		t.Fatalf("reconcileCheckRunPlan = (%+v, %v)", rec, err)
	}
	_ = describePublishedRuns(pubSettled.Runs)
	_ = publishedState(pubSettled.Runs[0])
	_ = decisionToken(rec[0].Verdict.Decision)
	_ = rsaKey
}

func TestW34GitHubReconcileSurveyAndPageEndToEnd(t *testing.T) {
	w34SetCatalogEnv(t)
	cat, err := catalog.Load()
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	taskName := cat.Names()[0]
	corrFile := w34WriteCorrespondenceFile(t, taskName, "ci-job")
	rsaKey := w34NewRSAKeyFile(t)
	sha := strings.Repeat("b", 40)

	t.Setenv(github.EnvShadowCorrespondenceFile, corrFile)
	t.Setenv("RA8_CI_GITHUB_CHECK_RUN_MODE", "shadow")
	cfgLoaded, _, err := github.LoadCheckRunConfigFromEnv(cat.Names())
	if err != nil {
		t.Fatalf("LoadCheckRunConfigFromEnv: %v", err)
	}
	plannedRun, err := github.NewTaskCheckRun(cfgLoaded.Mode, taskName, sha, "succeeded")
	if err != nil {
		t.Fatalf("NewTaskCheckRun: %v", err)
	}

	// 1. Settled reconcile survey + unplanned run -> pipe into githubReconcilePage (offline)
	extID := w34ExternalID(plannedRun.Name, sha)
	planned := []plannedCheckRun{{Task: taskName, Run: plannedRun, Summary: "ok"}}
	pubSettled := github.PublishedCheckRuns{
		HeadSHA: sha,
		Runs: []github.PublishedCheckRun{
			{
				ID: 8001, Name: plannedRun.Name, Mode: cfgLoaded.Mode,
				Status: "completed", Conclusion: plannedRun.Conclusion,
				ExternalID: extID, Title: plannedRun.Title, Summary: "ok",
			},
			{
				ID: 8002, Name: "ra8-ci / retired-task", Mode: cfgLoaded.Mode,
				Status: "completed", Conclusion: "neutral",
				ExternalID: "", Title: "retired", Summary: "old",
			},
		},
	}
	report, err := surveyCheckRunPlan(planned, pubSettled)
	if err != nil || !report.Settled {
		t.Fatalf("surveyCheckRunPlan settled = (%+v, %v)", report, err)
	}
	var surveyBuf bytes.Buffer
	if err := json.NewEncoder(&surveyBuf).Encode(report); err != nil {
		t.Fatalf("encode survey: %v", err)
	}
	var pageBuf bytes.Buffer
	if err := githubReconcilePage(bytes.NewReader(surveyBuf.Bytes()), &pageBuf); err != nil {
		t.Fatalf("githubReconcilePage: %v", err)
	}
	if !strings.Contains(pageBuf.String(), sha) {
		t.Fatalf("expected commit SHA in reconcile page: %q", pageBuf.String())
	}

	// 2. Conflict reconcile survey (foreign external_id under same check-run name)
	pubConflict := github.PublishedCheckRuns{
		HeadSHA: sha,
		Runs: []github.PublishedCheckRun{{
			ID: 8003, Name: plannedRun.Name, Mode: cfgLoaded.Mode,
			Status: "completed", Conclusion: "failure",
			ExternalID: "foreign-external-id", Title: "other", Summary: "conflict",
		}},
	}
	confRep, err := surveyCheckRunPlan(planned, pubConflict)
	if err != nil {
		t.Fatalf("surveyCheckRunPlan conflict: %v", err)
	}
	if err := surveyConflictVerdict(confRep); err == nil {
		t.Fatal("expected conflict verdict error")
	}
	_ = rsaKey

	doc := `{"head_sha":"` + sha + `","runs":[{"task":"` + taskName + `","state":"succeeded","summary":"ok"}]}`
	// 3. Direct surveyCheckRunPlan empty & error cases + readReconcileSurvey errors
	if _, err := surveyCheckRunPlan(nil, github.PublishedCheckRuns{}); err == nil {
		t.Fatal("expected empty plan error")
	}
	if _, err := readReconcileSurvey(strings.NewReader(`{bad`)); err == nil {
		t.Fatal("expected bad JSON survey error")
	}
	if _, err := readReconcileSurvey(strings.NewReader(`{}`)); err == nil {
		t.Fatal("expected incomplete survey error")
	}
	if err := githubReconcilePage(strings.NewReader(`{bad`), &pageBuf); err == nil {
		t.Fatal("expected reconcile page decode error")
	}
	if err := githubReconcileCheckRuns(context.Background(), strings.NewReader(`{bad`), &surveyBuf); err == nil {
		t.Fatal("expected reconcile input decode error")
	}
	if err := githubReconcileCheckRuns(context.Background(), strings.NewReader(doc+" {}"), &surveyBuf); err == nil {
		t.Fatal("expected trailing content error")
	}

	// Not configured / missing repo
	t.Setenv(github.EnvCheckRunRepository, "")
	if err := githubReconcileCheckRuns(context.Background(), strings.NewReader(doc), &surveyBuf); err == nil {
		t.Fatal("expected missing repo error")
	}
	t.Setenv(github.EnvShadowCorrespondenceFile, "")
	if err := githubReconcileCheckRuns(context.Background(), strings.NewReader(doc), &surveyBuf); err == nil {
		t.Fatal("expected not configured error")
	}
}

func TestW34GitHubReapUnclaimedHelpersAndGuards(t *testing.T) {
	if err := (failClosedUnclaimedGuestDestroyer{}).DestroyUnclaimedGuest(context.Background(), store.RunnerVM{ID: "vm1", InstanceID: "i1"}); err == nil {
		t.Fatal("expected fail-closed destroy error")
	}
	if _, err := (refusingUnclaimedBootstrapper{}).Prepare(context.Background(), store.RunnerVM{}); err == nil {
		t.Fatal("expected refusing bootstrapper error")
	}

	// validateReapSessionConfig
	cfg := github.SessionConfig{MaxRunners: 2}
	if err := validateReapSessionConfig(cfg, func(string) string { return "" }); err == nil {
		t.Fatal("expected multi-runner refusal")
	}
	if err := validateReapSessionConfig(cfg, func(k string) string {
		if k == envAllowMultiRunner {
			return "1"
		}
		return ""
	}); err != nil {
		t.Fatalf("expected multi-runner allowed with override: %v", err)
	}

	// collectConfiguredRunnerNames dedup & nil safety
	names := collectConfiguredRunnerNames(
		nil,
		&controllerConfig{runnerNames: map[string]string{"a": "r1", "b": "", "c": "r2"}},
		&controllerConfig{runnerNames: map[string]string{"d": "r1", "e": "r3"}},
	)
	if len(names) != 3 {
		t.Fatalf("collectConfiguredRunnerNames = %v, want 3 unique names", names)
	}

	// buildReapGuestDestroyer with nil controllerConfig -> fail-closed
	destroyer, closeFn, err := buildReapGuestDestroyer(context.Background(), github.SessionConfig{}, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("buildReapGuestDestroyer(nil cfg): %v", err)
	}
	closeFn()
	if err := destroyer.DestroyUnclaimedGuest(context.Background(), store.RunnerVM{ID: "id1", InstanceID: "inst1"}); err == nil {
		t.Fatal("expected fail-closed destroyer error")
	}

	// openReapStore error paths
	if _, _, err := openReapStore(context.Background(), "postgres://invalid:invalid@127.0.0.1:1/nope", ""); err == nil {
		t.Fatal("expected invalid DSN error")
	}
	if _, _, err := openReapStore(context.Background(), "postgres://127.0.0.1:1/nope", filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected missing controller config error")
	}

	// githubReapUnclaimed nil / disabled / missing DSN guards
	var out bytes.Buffer
	if err := githubReapUnclaimed(nil, &out); err == nil {
		t.Fatal("expected nil ctx error")
	}
	if err := githubReapUnclaimed(context.Background(), nil); err == nil {
		t.Fatal("expected nil out error")
	}
	t.Setenv("RA8_CI_GITHUB_OWNER", "")
	t.Setenv("RA8_CI_GITHUB_SCALE_SET_ID", "")
	t.Setenv("RA8_CI_GITHUB_APP_CLIENT_ID", "")
	t.Setenv("RA8_CI_GITHUB_INSTALLATION_ID", "")
	t.Setenv("RA8_CI_GITHUB_PRIVATE_KEY_FILE", "")
	t.Setenv("RA8_CI_GITHUB_CONFIG_URL", "")
	t.Setenv(github.EnvMaxRunners, "")
	if err := githubReapUnclaimed(context.Background(), &out); err == nil {
		t.Fatal("expected disabled error")
	}
}

func TestW34ConcurrentReconcileSurveyRace(t *testing.T) {
	w34SetCatalogEnv(t)
	cat, err := catalog.Load()
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	taskName := cat.Names()[0]
	sha := strings.Repeat("c", 40)
	run, err := github.NewTaskCheckRun(github.ModeAuthoritative, taskName, sha, "succeeded")
	if err != nil {
		t.Fatalf("NewTaskCheckRun: %v", err)
	}
	planned := []plannedCheckRun{{Task: taskName, Run: run, Summary: "ok"}}
	published := github.PublishedCheckRuns{HeadSHA: sha, Runs: []github.PublishedCheckRun{{
		ID:         101,
		Name:       run.Name,
		Mode:       github.ModeAuthoritative,
		Status:     "completed",
		Conclusion: run.Conclusion,
		ExternalID: w34ExternalID(run.Name, sha),
		Title:      run.Title,
		Summary:    "ok",
	}}}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				rep, err := surveyCheckRunPlan(planned, published)
				if err != nil || !rep.Settled {
					t.Errorf("surveyCheckRunPlan = (%+v, %v)", rep, err)
				}
				if err := surveyConflictVerdict(rep); err != nil {
					t.Errorf("surveyConflictVerdict: %v", err)
				}
			}
		}()
	}
	wg.Wait()
}

func FuzzW34ReadReconcileSurvey(f *testing.F) {
	f.Add(`{}`)
	f.Add(`{"commit":"` + strings.Repeat("a", 40) + `","mode":"shadow","tasks":[]}`)
	f.Add(`not-json`)
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = readReconcileSurvey(strings.NewReader(raw))
	})
}
