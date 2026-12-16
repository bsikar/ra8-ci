// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package bisect

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

type fakeGit struct {
	commits []CommitInfo
	goodSHA string
	badSHA  string
}

func (g fakeGit) Resolve(_ context.Context, rev string) (string, error) {
	if rev == "good" {
		return g.goodSHA, nil
	}
	if rev == "bad" {
		return g.badSHA, nil
	}
	return rev, nil
}

func (g fakeGit) VerifyAncestor(_ context.Context, _, _ string) error { return nil }

func (g fakeGit) ListCommits(_ context.Context, _, _ string) ([]CommitInfo, error) {
	return g.commits, nil
}

type fakeRunner struct {
	verdicts map[string]Verdict
	requests []ProbeRequest
}

func (r *fakeRunner) Probe(_ context.Context, req ProbeRequest) (ProbeOutcome, error) {
	r.requests = append(r.requests, req)
	v, ok := r.verdicts[req.CommitSHA]
	if !ok {
		return ProbeOutcome{}, fmt.Errorf("unexpected commit probed: %s", req.CommitSHA)
	}
	return ProbeOutcome{Verdict: v, RunID: fmt.Sprintf("run-%d", req.Step)}, nil
}

func TestDispatcherHandlesSkippedCommitsUnambiguouslyAndAmbiguously(t *testing.T) {
	// Case 1: c0(good) -> c1(good) -> c2(skip) -> c3(good) -> c4(bad) -> c5(bad).
	// Since c3 is good, c2 skip is ruled out and culprit is unambiguously c4.
	commits := []CommitInfo{
		{SHA: "c1", Subject: "prep"},
		{SHA: "c2", Subject: "broken build"},
		{SHA: "c3", Subject: "still good"},
		{SHA: "c4", Subject: "introduce regression"},
		{SHA: "c5", Subject: "head"},
	}
	runner := &fakeRunner{
		verdicts: map[string]Verdict{
			"c0": VerdictGood,
			"c1": VerdictGood,
			"c2": VerdictSkip,
			"c3": VerdictGood,
			"c4": VerdictBad,
			"c5": VerdictBad,
		},
	}
	d := &Dispatcher{
		Git:    fakeGit{commits: commits, goodSHA: "c0", badSHA: "c5"},
		Runner: runner,
	}

	res, err := d.Run(context.Background(), Config{
		SessionID:       "bisect-1",
		Repository:      "bsikar/ra8-firmware",
		GoodRev:         "good",
		BadRev:          "bad",
		Task:            "test-suites",
		Target:          TargetVM,
		VerifyEndpoints: true,
	})
	if err != nil {
		t.Fatalf("Dispatcher.Run: %v", err)
	}
	if res.Culprit == nil || res.Culprit.SHA != "c4" {
		t.Fatalf("expected culprit c4, got %+v (steps=%+v)", res.Culprit, res.Steps)
	}
	if res.AmbiguousSkipped {
		t.Fatal("did not expect AmbiguousSkipped")
	}

	// Case 2: skipped commit immediately precedes first known bad commit -> ambiguous [c2, c3].
	d2 := &Dispatcher{
		Git: fakeGit{commits: commits[:3], goodSHA: "c0", badSHA: "c3"},
		Runner: &fakeRunner{
			verdicts: map[string]Verdict{
				"c1": VerdictGood,
				"c2": VerdictSkip,
				"c3": VerdictBad,
			},
		},
	}
	res2, err := d2.Run(context.Background(), Config{
		Repository: "bsikar/ra8-firmware",
		GoodRev:    "good",
		BadRev:     "bad",
		Task:       "test-suites",
		Target:     TargetVM,
	})
	if err != nil {
		t.Fatalf("Dispatcher.Run ambiguous: %v", err)
	}
	if !res2.AmbiguousSkipped || len(res2.RemainingCandidates) != 2 || res2.RemainingCandidates[0].SHA != "c2" || res2.RemainingCandidates[1].SHA != "c3" {
		t.Fatalf("expected AmbiguousSkipped with [c2, c3], got %+v", res2)
	}
}

func TestDispatcherHILRequiresBoardIDAndTargetsHIL(t *testing.T) {
	commits := []CommitInfo{{SHA: "c1"}, {SHA: "c2"}}
	d := &Dispatcher{
		Git:    fakeGit{commits: commits, goodSHA: "c0", badSHA: "c2"},
		Runner: &fakeRunner{verdicts: map[string]Verdict{"c1": VerdictGood, "c2": VerdictBad}},
	}
	if _, err := d.Run(context.Background(), Config{
		Repository: "bsikar/ra8-firmware",
		GoodRev:    "good",
		BadRev:     "bad",
		Task:       "hil-ek-ra8d2",
		Target:     TargetHIL,
	}); err == nil {
		t.Fatal("expected error when HIL target lacks board-id")
	}

	runner := &fakeRunner{verdicts: map[string]Verdict{"c1": VerdictGood, "c2": VerdictBad}}
	d.Runner = runner
	res, err := d.Run(context.Background(), Config{
		Repository: "bsikar/ra8-firmware",
		GoodRev:    "good",
		BadRev:     "bad",
		Task:       "hil-ek-ra8d2",
		Target:     TargetHIL,
		BoardID:    "ek-ra8d2",
	})
	if err != nil {
		t.Fatalf("HIL bisect failed: %v", err)
	}
	if res.Culprit == nil || res.Culprit.SHA != "c2" {
		t.Fatalf("expected culprit c2, got %+v", res.Culprit)
	}
	if len(runner.requests) == 0 || runner.requests[0].BoardID != "ek-ra8d2" || runner.requests[0].Target != TargetHIL {
		t.Fatalf("expected HIL request metadata, got %+v", runner.requests)
	}
}

func TestExecGitNavigatorAgainstRealRepo(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return string(out)
	}
	run("init", "--quiet")
	var shas []string
	for i := 0; i < 6; i++ {
		if err := os.WriteFile(filepath.Join(dir, "val.txt"), []byte(fmt.Sprintf("%d\n", i)), 0o644); err != nil {
			t.Fatal(err)
		}
		run("add", "val.txt")
		run("commit", "--quiet", "-m", fmt.Sprintf("commit-%d", i))
		sha, err := (ExecGitNavigator{RepoDir: dir}).Resolve(context.Background(), "HEAD")
		if err != nil {
			t.Fatal(err)
		}
		shas = append(shas, sha)
	}

	d := &Dispatcher{
		Git: ExecGitNavigator{RepoDir: dir},
		Runner: &fakeRunner{
			verdicts: map[string]Verdict{
				shas[1]: VerdictGood,
				shas[2]: VerdictGood,
				shas[3]: VerdictBad, // first bad
				shas[4]: VerdictBad,
				shas[5]: VerdictBad,
			},
		},
	}
	res, err := d.Run(context.Background(), Config{
		Repository: "bsikar/ra8-firmware",
		GoodRev:    shas[0],
		BadRev:     shas[5],
		Task:       "zig-test",
		Target:     TargetVM,
	})
	if err != nil {
		t.Fatalf("ExecGitNavigator bisect: %v", err)
	}
	if res.Culprit == nil || res.Culprit.SHA != shas[3] {
		t.Fatalf("expected culprit %s, got %+v", shas[3], res.Culprit)
	}
}
