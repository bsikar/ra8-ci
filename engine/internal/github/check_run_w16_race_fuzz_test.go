// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/demand"
)

const testW16SHA = "0123456789abcdef0123456789abcdef01234567"

func TestCheckRunNameConclusionTitleAndBlocking(t *testing.T) {
	if modeShadow.String() != "shadow" || ModeAuthoritative.String() != "authoritative" {
		t.Fatalf("unexpected CheckRunMode strings: %q %q", modeShadow.String(), ModeAuthoritative.String())
	}
	if got := CheckRunMode(99).String(); !strings.Contains(got, "99") {
		t.Fatalf("invalid CheckRunMode string = %q", got)
	}
	if _, err := checkRunName(CheckRunMode(99), "lint"); !errors.Is(err, errInvalidCheckRunMode) {
		t.Fatalf("invalid mode checkRunName = %v", err)
	}
	if _, err := checkRunName(modeShadow, "BAD TASK!"); !errors.Is(err, errInvalidCheckRunTask) {
		t.Fatalf("invalid task checkRunName = %v", err)
	}
	if _, err := observedConclusion("running"); !errors.Is(err, errTaskStateNotTerminal) {
		t.Fatalf("non-terminal observedConclusion = %v", err)
	}
	if _, err := observedConclusion("nonexistent-state"); !errors.Is(err, errUnknownTaskState) {
		t.Fatalf("unknown observedConclusion = %v", err)
	}
	if _, err := NewTaskCheckRun(modeShadow, "lint", "short-sha", "succeeded"); !errors.Is(err, errInvalidCheckRunSHA) {
		t.Fatalf("short SHA NewTaskCheckRun = %v", err)
	}

	shadowFail, err := NewTaskCheckRun(modeShadow, "lint", strings.ToUpper(testW16SHA), "failed")
	if err != nil {
		t.Fatalf("shadow NewTaskCheckRun: %v", err)
	}
	if shadowFail.Blocking() || shadowFail.Conclusion != "neutral" || shadowFail.Observed != "failure" || shadowFail.HeadSHA != testW16SHA {
		t.Fatalf("unexpected shadow run: %+v", shadowFail)
	}
	authFail, err := NewTaskCheckRun(ModeAuthoritative, "lint", testW16SHA, "failed")
	if err != nil || !authFail.Blocking() {
		t.Fatalf("authoritative failure run = (%+v, %v), want Blocking=true", authFail, err)
	}
	longTitle := strings.Repeat("a", maxCheckRunTitle+25)
	if cut := boundCheckRunTitle(longTitle); len(cut) != maxCheckRunTitle {
		t.Fatalf("boundCheckRunTitle len = %d, want %d", len(cut), maxCheckRunTitle)
	}
}

func TestReconcilePublishAllDecisionsAndRace(t *testing.T) {
	intended, err := NewTaskCheckRun(modeShadow, "lint", testW16SHA, "succeeded")
	if err != nil {
		t.Fatal(err)
	}
	extID, err := checkRunExternalID(intended)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(PublishNeeded.String(), "publish") && PublishNeeded.String() == "" {
		t.Fatal("empty PublishDecision.String()")
	}
	if err := CheckPublishableOutput("ok", ""); !errors.Is(err, errCheckRunOutputUnusable) {
		t.Fatalf("empty summary CheckPublishableOutput = %v", err)
	}
	if err := CheckPublishableOutput(strings.Repeat("x", maxCheckRunTitle+1), "ok"); !errors.Is(err, errCheckRunOutputUnusable) {
		t.Fatalf("long title CheckPublishableOutput = %v", err)
	}
	if err := CheckPublishableOutput("ok", "clean summary"); err != nil {
		t.Fatalf("valid CheckPublishableOutput = %v", err)
	}

	// Incomplete & mismatch errors.
	if _, err := ReconcilePublish(TaskCheckRun{}, PublishedCheckRuns{HeadSHA: testW16SHA}); !errors.Is(err, errReconcileRunIncomplete) {
		t.Fatalf("incomplete ReconcilePublish = %v", err)
	}
	if _, err := ReconcilePublish(intended, PublishedCheckRuns{HeadSHA: strings.Repeat("a", 40)}); !errors.Is(err, errReconcileCommitMismatch) {
		t.Fatalf("mismatch ReconcilePublish = %v", err)
	}

	// Needed -> InFlight -> Conflicts (unclaimed & title mismatch) -> Settled.
	if rec, err := ReconcilePublish(intended, PublishedCheckRuns{HeadSHA: strings.ToUpper(testW16SHA)}); err != nil || rec.Decision != PublishNeeded {
		t.Fatalf("needed = (%+v, %v)", rec, err)
	}
	unclaimed := PublishedCheckRuns{
		HeadSHA: testW16SHA,
		Runs:    []PublishedCheckRun{{ID: 1, Name: intended.Name, Mode: modeShadow, Status: "completed", Conclusion: intended.Conclusion, Title: intended.Title, ExternalID: "foreign"}},
	}
	if rec, err := ReconcilePublish(intended, unclaimed); err != nil || rec.Decision != PublishConflicts || len(rec.Unclaimed) != 1 {
		t.Fatalf("unclaimed conflict = (%+v, %v)", rec, err)
	}
	inFlight := PublishedCheckRuns{
		HeadSHA: testW16SHA,
		Runs:    []PublishedCheckRun{{ID: 2, Name: intended.Name, Mode: modeShadow, Status: "in_progress", ExternalID: extID}},
	}
	if rec, err := ReconcilePublish(intended, inFlight); err != nil || rec.Decision != PublishInFlight {
		t.Fatalf("in-flight = (%+v, %v)", rec, err)
	}
	titleConflict := PublishedCheckRuns{
		HeadSHA: testW16SHA,
		Runs:    []PublishedCheckRun{{ID: 3, Name: intended.Name, Mode: modeShadow, Status: "completed", Conclusion: intended.Conclusion, Title: "other title", ExternalID: extID}},
	}
	if rec, err := ReconcilePublish(intended, titleConflict); err != nil || rec.Decision != PublishConflicts {
		t.Fatalf("title conflict = (%+v, %v)", rec, err)
	}
	settled := PublishedCheckRuns{
		HeadSHA: testW16SHA,
		Runs:    []PublishedCheckRun{{ID: 4, Name: intended.Name, Mode: modeShadow, Status: "completed", Conclusion: intended.Conclusion, Title: intended.Title, ExternalID: extID}},
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rec, err := ReconcilePublish(intended, settled); err != nil || rec.Decision != PublishSettled {
				t.Errorf("concurrent settled = (%+v, %v)", rec, err)
			}
		}()
	}
	wg.Wait()
}

func TestCheckRunEnvConfigAndCorrespondenceFile(t *testing.T) {
	dir := t.TempDir()
	goodFile := filepath.Join(dir, "corr.json")
	if err := os.WriteFile(goodFile, []byte(`{"lint":"ci-lint","test":"ci-test"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	pairs, err := readCorrespondenceFile(goodFile)
	if err != nil || pairs["lint"] != "ci-lint" || len(pairs) != 2 {
		t.Fatalf("readCorrespondenceFile good = (%+v, %v)", pairs, err)
	}

	dupFile := filepath.Join(dir, "dup.json")
	_ = os.WriteFile(dupFile, []byte(`{"lint":"a","lint":"b"}`), 0o600)
	if _, err := readCorrespondenceFile(dupFile); err == nil {
		t.Fatal("expected duplicate-key refusal from readCorrespondenceFile")
	}
	arrFile := filepath.Join(dir, "arr.json")
	_ = os.WriteFile(arrFile, []byte(`["not","object"]`), 0o600)
	if _, err := readCorrespondenceFile(arrFile); err == nil {
		t.Fatal("expected non-object refusal from readCorrespondenceFile")
	}
	if _, err := readCorrespondenceFile(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("expected missing-file error")
	}

	if mode, err := parseCheckRunMode("", false); err != nil || mode != modeShadow {
		t.Fatalf("unset parseCheckRunMode = (%v, %v)", mode, err)
	}
	if mode, err := parseCheckRunMode("authoritative", true); err != nil || mode != ModeAuthoritative {
		t.Fatalf("authoritative parseCheckRunMode = (%v, %v)", mode, err)
	}
	if _, err := parseCheckRunMode("bogus", true); err == nil {
		t.Fatal("expected error for bogus check run mode")
	}

	if err := usableEnvironmentValue("K", "", false); err == nil {
		t.Fatal("expected missing env error")
	}
	if err := usableEnvironmentValue("K", "a b", true); err == nil {
		t.Fatal("expected whitespace env error")
	}
	if err := usableEnvironmentValue("K", "valid", true); err != nil {
		t.Fatalf("valid usableEnvironmentValue = %v", err)
	}
}

type fakeJITProvider struct {
	mu      sync.Mutex
	runners map[string]RunnerIdentity
}

func (f *fakeJITProvider) GenerateJIT(_ context.Context, name string) (JITRunnerConfig, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := RunnerIdentity{ID: len(f.runners) + 1, Name: name}
	f.runners[name] = id
	return JITRunnerConfig{Runner: id, EncodedConfig: []byte("tok-" + name)}, nil
}

func (f *fakeJITProvider) RunnerByName(_ context.Context, name string) (RunnerIdentity, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.runners[name]
	return r, ok, nil
}

func TestDemandRegistrarRegisterLookupAndRace(t *testing.T) {
	if _, err := newDemandRegistrar(nil); err == nil {
		t.Fatal("expected error for nil jitProvider")
	}
	if _, err := demandRunnerName(demand.Event{JobID: 0, RunAttempt: 1}); !errors.Is(err, demand.ErrInvalid) {
		t.Fatalf("zero JobID demandRunnerName = %v", err)
	}
	prov := &fakeJITProvider{runners: make(map[string]RunnerIdentity)}
	reg, err := newDemandRegistrar(prov)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	ev := demand.Event{
		Adapter:    "github-scaleset",
		DeliveryID: "deliv-w16-1",
		Owner:      "bsikar",
		Repository: "ra8-ci",
		Workflow:   "ci",
		JobName:    "test",
		CommitSHA:  testW16SHA,
		RunID:      10,
		JobID:      42,
		RunAttempt: 1,
		Phase:      demand.PhaseQueued,
		Labels:     []string{"ra8-linux"},
		QueuedAt:   now,
		ObservedAt: now,
	}
	cfg, err := reg.Register(ctx, ev)
	if err != nil || cfg.Runner.Name == "" {
		t.Fatalf("Register = (%+v, %v)", cfg, err)
	}
	defer cfg.Clear()
	if _, err := reg.Register(ctx, ev); !errors.Is(err, errAlreadyRegistered) {
		t.Fatalf("duplicate Register = %v, want errAlreadyRegistered", err)
	}
	evDone := ev
	evDone.Phase = demand.PhaseCompleted
	evDone.Conclusion = "success"
	evDone.StartedAt = now
	evDone.CompletedAt = now
	if _, err := reg.Register(ctx, evDone); !errors.Is(err, errNotRegisterable) {
		t.Fatalf("completed Register = %v, want errNotRegisterable", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r, ok, err := reg.Registered(ctx, ev); err != nil || !ok || r.Name != cfg.Runner.Name {
				t.Errorf("concurrent Registered = (%+v, %v, %v)", r, ok, err)
			}
		}()
	}
	wg.Wait()
}

func FuzzCheckRunAndCorrespondence(f *testing.F) {
	f.Add("lint", testW16SHA, "succeeded", "summary text")
	f.Add("bad task!", "short", "running", "")
	f.Add("test-hil", strings.ToUpper(testW16SHA), "failed", strings.Repeat("x", 300))

	f.Fuzz(func(t *testing.T, task, sha, state, summary string) {
		run, err := NewTaskCheckRun(modeShadow, task, sha, state)
		if err == nil {
			if run.Blocking() {
				t.Fatalf("shadow check run must never be blocking: %+v", run)
			}
			_, _ = checkRunExternalID(run)
		}
		_, _ = NewTaskCheckRun(ModeAuthoritative, task, sha, state)
		_ = boundCheckRunTitle(summary)
		_ = CheckPublishableOutput(task, summary)
		_ = equalCommit(sha, strings.ToUpper(sha))
		_ = usableEnvironmentValue("ENV", task, true)
	})
}
