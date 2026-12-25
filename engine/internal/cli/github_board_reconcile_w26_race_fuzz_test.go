// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/github"
)

func TestCLIGithubGateCheckRunsAndStandingsRaceW26(t *testing.T) {
	// Pure standing & check-run plan helpers
	names := knownStandingNames()
	if len(names) != 5 {
		t.Fatalf("knownStandingNames len = %d, want 5", len(names))
	}

	unplanned := unplannedStandings([]reconcileUnplannedRun{
		{ID: 10, Identifier: github.ExternalIDForeign.String()},
		{ID: 11, Identifier: github.ExternalIDAbsent.String()},
		{ID: 12, Identifier: github.ExternalIDForeign.String()},
		{ID: 13, Identifier: "custom-standing"},
	})
	if len(unplanned) != 3 || unplanned[0].Identifier != github.ExternalIDAbsent.String() ||
		unplanned[1].Identifier != github.ExternalIDForeign.String() || len(unplanned[1].Runs) != 2 ||
		unplanned[2].Identifier != "custom-standing" {
		t.Fatalf("unplannedStandings = %+v", unplanned)
	}

	contested := contestedStandings([]reconcileSurvey{
		{
			Task: "hil-smoke",
			Name: "ra8-ci / hil-smoke",
			Published: []reconcileSurveyedRun{
				{ID: 1, Ours: true, Identifier: github.ExternalIDOurs.String()},
				{ID: 2, Ours: false, Identifier: github.ExternalIDForeign.String()},
				{ID: 3, Ours: false, Identifier: github.ExternalIDAbsent.String()},
			},
		},
	})
	if len(contested) != 2 || contested[0].Identifier != github.ExternalIDAbsent.String() || contested[1].Identifier != github.ExternalIDForeign.String() {
		t.Fatalf("contestedStandings = %+v", contested)
	}

	// Self-contained catalog + shadow correspondence fixture -> githubShadowConfig, githubRequiredChecks, githubGate
	catDir := t.TempDir()
	catRaw := []byte(`{"schema_version":1,"tasks":[{"name":"zig-abi","version":1,"tier":"required","scope":"safe-local-read-only","os":["linux"],"capabilities":[],"args_schema":{"positional":[],"flags":[]},"deadline_seconds":1800,"board_policy":"none","steps":[{"name":"abi","program":"zig","args":["build","abi"]}],"outputs":[],"retry":{"max_attempts":1},"resource_hints":{}}]}`)
	catCanon, err := catalog.CanonicalJSON(catRaw)
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	catSum := sha256.Sum256(catCanon)
	catPath := filepath.Join(catDir, "tasks.json")
	if err := os.WriteFile(catPath, catRaw, 0o600); err != nil {
		t.Fatalf("write tasks.json: %v", err)
	}
	t.Setenv("RA8_CI_CATALOG_FILE", catPath)
	t.Setenv("RA8_CI_CATALOG_SHA256", hex.EncodeToString(catSum[:]))
	cat, err := catalog.Load()
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	taskNames := cat.Names()
	if len(taskNames) == 0 {
		t.Fatal("catalog has no tasks")
	}
	firstTask := taskNames[0]
	corrDir := t.TempDir()
	corrPath := filepath.Join(corrDir, "correspondence.json")
	corrDoc, _ := json.Marshal(map[string]string{firstTask: "gate"})
	if err := os.WriteFile(corrPath, corrDoc, 0o600); err != nil {
		t.Fatalf("write correspondence.json: %v", err)
	}

	// Unconfigured env -> refusal
	t.Setenv(github.EnvShadowCorrespondenceFile, "")
	_ = os.Unsetenv(github.EnvShadowCorrespondenceFile)
	t.Setenv("RA8_CI_GITHUB_CHECK_RUN_MODE", "")
	_ = os.Unsetenv("RA8_CI_GITHUB_CHECK_RUN_MODE")
	t.Setenv(github.EnvCheckRunRepository, "")
	_ = os.Unsetenv(github.EnvCheckRunRepository)
	var out bytes.Buffer
	if err := githubRequiredChecks(strings.NewReader(`{"required":[]}`), &out); err == nil {
		t.Fatal("expected unconfigured githubRequiredChecks error")
	}
	if err := githubGate(context.Background(), strings.NewReader(`{"branch":"main"}`), &out); err == nil {
		t.Fatal("expected unconfigured githubGate error")
	}
	if err := githubShadowConfig(&out); err == nil {
		t.Fatal("expected unconfigured githubShadowConfig error")
	}

	// Configured env -> valid shadow & required-checks JSON plan + bad/trailing input refusals
	t.Setenv(github.EnvShadowCorrespondenceFile, corrPath)
	t.Setenv("RA8_CI_GITHUB_CHECK_RUN_MODE", "shadow")
	out.Reset()
	if err := githubShadowConfig(&out); err != nil || !strings.Contains(out.String(), firstTask) {
		t.Fatalf("configured githubShadowConfig = (%q, %v)", out.String(), err)
	}

	out.Reset()
	if err := githubRequiredChecks(strings.NewReader(`{"required":["gate"]}`), &out); err != nil || !strings.Contains(out.String(), `"mode": "shadow"`) {
		t.Fatalf("githubRequiredChecks valid = (%q, %v)", out.String(), err)
	}
	for _, bad := range []string{`{bad`, `{"unknown":1}`, `{"required":[]} trailing`} {
		out.Reset()
		if err := githubRequiredChecks(strings.NewReader(bad), &out); err == nil {
			t.Errorf("githubRequiredChecks(%s) = nil, want error", bad)
		}
	}

	// githubGate: missing repo env, then bad/trailing branch JSON
	if err := githubGate(context.Background(), strings.NewReader(`{"branch":"main"}`), &out); err == nil {
		t.Fatal("expected missing repository error in githubGate")
	}
	t.Setenv(github.EnvCheckRunRepository, "bsikar/ra8-ci")
	for _, bad := range []string{`{bad`, `{"unknown":1}`, `{"branch":"main"} trailing`} {
		out.Reset()
		if err := githubGate(context.Background(), strings.NewReader(bad), &out); err == nil {
			t.Errorf("githubGate(%s) = nil, want error", bad)
		}
	}

	// planCheckRuns & checkPlanIsOneSubject
	shaA := strings.Repeat("a", 40)
	shaB := strings.Repeat("b", 40)
	cfg, enabled, err := github.LoadCheckRunConfigFromEnv(taskNames)
	if err != nil || !enabled {
		t.Fatalf("LoadCheckRunConfigFromEnv = (%+v, %v, %v)", cfg, enabled, err)
	}
	planned, err := planCheckRuns(cfg.Mode, cfg.Correspondence, checkRunPublishInput{
		HeadSHA: shaA,
		Runs:    []checkRunOutcome{{Task: firstTask, State: "succeeded"}},
	})
	if err != nil || len(planned) != 1 || !strings.Contains(planned[0].Summary, firstTask) {
		t.Fatalf("planCheckRuns valid = (%+v, %v)", planned, err)
	}
	if err := checkPlanIsOneSubject(planned); err != nil {
		t.Fatalf("checkPlanIsOneSubject valid = %v", err)
	}
	mixed := []plannedCheckRun{
		planned[0],
		{Task: firstTask, Run: github.TaskCheckRun{HeadSHA: shaB, Mode: cfg.Mode}},
	}
	if err := checkPlanIsOneSubject(mixed); err == nil {
		t.Fatal("expected error for mixed commit subjects")
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = unplannedStandings([]reconcileUnplannedRun{{ID: 1, Identifier: github.ExternalIDAbsent.String()}})
			_ = contestedStandings([]reconcileSurvey{{Task: firstTask, Name: "n", Published: []reconcileSurveyedRun{{ID: 2, Identifier: github.ExternalIDForeign.String()}}}})
			_, _ = planCheckRuns(cfg.Mode, cfg.Correspondence, checkRunPublishInput{HeadSHA: shaA, Runs: []checkRunOutcome{{Task: firstTask, State: "failed"}}})
		}()
	}
	wg.Wait()
}

func TestCLIBoardSubcommandsAndNeutralProducerDoorsW26(t *testing.T) {
	ctx := context.Background()
	// Clear mTLS client env so newBoardClient fails fast cleanly without dialing
	t.Setenv(envServerURL, "")
	t.Setenv(envServerCA, "")
	t.Setenv(envClientCert, "")
	t.Setenv(envClientKey, "")

	for _, tc := range []struct {
		name string
		fn   func(context.Context, []string) error
		args []string
	}{
		{"status-empty", boardStatusCommand, nil},
		{"status-noenv", boardStatusCommand, []string{"ek-ra8d2"}},
		{"checkpoint-empty", boardCheckpointCommand, nil},
		{"checkpoint-badid", boardCheckpointCommand, []string{"bad/board"}},
		{"checkpoint-noenv", boardCheckpointCommand, []string{"ek-ra8d2"}},
		{"cancel-empty", boardCancelCommand, nil},
		{"take-empty", boardTakeCommand, nil},
		{"take-badflag", boardTakeCommand, []string{"ek-ra8d2", "--bad-flag"}},
		{"take-missing-why", boardTakeCommand, []string{"ek-ra8d2"}},
		{"take-bad-dur", boardTakeCommand, []string{"ek-ra8d2", "--why", "test", "--duration", "bogus"}},
		{"extend-empty", boardExtendCommand, nil},
		{"extend-badflag", boardExtendCommand, []string{"ek-ra8d2", "--bad-flag"}},
		{"recover-empty", boardRecoverCommand, nil},
		{"recover-badflag", boardRecoverCommand, []string{"ek-ra8d2", "--bad-flag"}},
		{"heartbeat-empty", boardHeartbeatCommand, nil},
		{"heartbeat-noenv", boardHeartbeatCommand, []string{"ek-ra8d2"}},
		{"liveness-empty", boardLivenessCommand, nil},
		{"liveness-noenv", boardLivenessCommand, []string{"ek-ra8d2"}},
	} {
		if err := tc.fn(ctx, tc.args); err == nil {
			t.Errorf("%s(%v) = nil, want error", tc.name, tc.args)
		}
	}

	// resolveNeutralProducer error doors
	t.Setenv("RA8_CI_NEUTRAL_RECEIPT_HELPER", "")
	t.Setenv("RA8_CI_NEUTRAL_RECEIPT_FILE", "")
	if _, err := resolveNeutralProducer(os.Getenv); err == nil {
		t.Fatal("expected error when neutral producer env unset")
	}
	t.Setenv("RA8_CI_NEUTRAL_RECEIPT_HELPER", "relative/path")
	if _, err := resolveNeutralProducer(os.Getenv); err == nil {
		t.Fatal("expected error for relative neutral helper path")
	}
}

func FuzzCLIGithubRequiredChecksAndBoardArgsW26(f *testing.F) {
	f.Add("absent", "ek-ra8d2", int64(10))
	f.Add("foreign", "bad/board", int64(0))
	f.Add("", "", int64(-1))

	f.Fuzz(func(t *testing.T, ident, boardID string, id int64) {
		got := unplannedStandings([]reconcileUnplannedRun{{ID: id, Identifier: ident}})
		if len(got) != 1 || got[0].Identifier != ident {
			t.Fatalf("unplannedStandings mismatch for %q", ident)
		}
		_ = validBoardIDArgument(boardID)
	})
}
