// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package bisect

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type stubGitW41 struct {
	resolveMap  map[string]string
	resolveErr  error
	ancestorErr error
	commits     []CommitInfo
	listErr     error
}

func (g stubGitW41) Resolve(_ context.Context, rev string) (string, error) {
	if g.resolveErr != nil {
		return "", g.resolveErr
	}
	if sha, ok := g.resolveMap[rev]; ok {
		return sha, nil
	}
	return "", errors.New("unknown rev " + rev)
}

func (g stubGitW41) VerifyAncestor(context.Context, string, string) error {
	return g.ancestorErr
}

func (g stubGitW41) ListCommits(context.Context, string, string) ([]CommitInfo, error) {
	if g.listErr != nil {
		return nil, g.listErr
	}
	return g.commits, nil
}

type stubRunnerW41 struct {
	fn func(ctx context.Context, req ProbeRequest) (ProbeOutcome, error)
}

func (r stubRunnerW41) Probe(ctx context.Context, req ProbeRequest) (ProbeOutcome, error) {
	return r.fn(ctx, req)
}

func initTempGitRepoW41(t *testing.T) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.invalid",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	run("init")
	var shas []string
	for i := 0; i < 4; i++ {
		f := filepath.Join(dir, "file.txt")
		if err := os.WriteFile(f, []byte("step-"+string(rune('0'+i))+"\n"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		run("add", "file.txt")
		run("commit", "-m", "commit "+string(rune('0'+i)))
		shas = append(shas, run("rev-parse", "HEAD"))
	}
	return dir, shas
}

func TestExecGitNavigatorGuardsAndRealRepoW41(t *testing.T) {
	ctx := context.Background()
	dir, shas := initTempGitRepoW41(t)
	nav := ExecGitNavigator{RepoDir: dir}

	// Guardrails: nil ctx, empty RepoDir, invalid rev args.
	if _, err := nav.Resolve(nil, "HEAD"); err == nil {
		t.Fatal("Resolve(nil ctx) expected error")
	}
	if _, err := (ExecGitNavigator{}).Resolve(ctx, "HEAD"); err == nil {
		t.Fatal("Resolve(empty dir) expected error")
	}
	if _, err := nav.Resolve(ctx, "--flag-injection"); err == nil {
		t.Fatal("Resolve(dash rev) expected error")
	}
	if _, err := nav.Resolve(ctx, "bad rev\x00"); err == nil {
		t.Fatal("Resolve(ctrl rev) expected error")
	}
	if _, err := nav.Resolve(ctx, "no-such-ref-w41"); err == nil {
		t.Fatal("Resolve(unknown ref) expected error")
	}

	if err := nav.VerifyAncestor(nil, shas[0], shas[3]); err == nil {
		t.Fatal("VerifyAncestor(nil ctx) expected error")
	}
	if err := (ExecGitNavigator{}).VerifyAncestor(ctx, shas[0], shas[3]); err == nil {
		t.Fatal("VerifyAncestor(empty dir) expected error")
	}
	if err := nav.VerifyAncestor(ctx, "-bad", shas[3]); err == nil {
		t.Fatal("VerifyAncestor(bad rev) expected error")
	}
	if err := nav.VerifyAncestor(ctx, shas[3], shas[0]); err == nil {
		t.Fatal("VerifyAncestor(reversed) expected error")
	}
	if err := nav.VerifyAncestor(ctx, "0000000000000000000000000000000000000000", shas[3]); err == nil {
		t.Fatal("VerifyAncestor(missing sha) expected error")
	}

	if _, err := nav.ListCommits(nil, shas[0], shas[3]); err == nil {
		t.Fatal("ListCommits(nil ctx) expected error")
	}
	if _, err := (ExecGitNavigator{}).ListCommits(ctx, shas[0], shas[3]); err == nil {
		t.Fatal("ListCommits(empty dir) expected error")
	}
	if _, err := nav.ListCommits(ctx, "-bad", shas[3]); err == nil {
		t.Fatal("ListCommits(bad rev) expected error")
	}
	if _, err := nav.ListCommits(ctx, shas[3], shas[3]); err == nil {
		t.Fatal("ListCommits(empty range) expected error")
	}

	// Happy path against real temp repo.
	if got, err := nav.Resolve(ctx, "HEAD"); err != nil || got != shas[3] {
		t.Fatalf("Resolve(HEAD) = %q, %v; want %q", got, err, shas[3])
	}
	if err := nav.VerifyAncestor(ctx, shas[0], shas[3]); err != nil {
		t.Fatalf("VerifyAncestor(valid): %v", err)
	}
	list, err := nav.ListCommits(ctx, shas[0], shas[3])
	if err != nil || len(list) != 3 {
		t.Fatalf("ListCommits(valid) = %d, %v", len(list), err)
	}
}

func TestDispatcherValidationEndpointsSkipAndCancelW41(t *testing.T) {
	ctx := context.Background()
	commits := []CommitInfo{
		{SHA: "1111111111111111111111111111111111111111", Subject: "c1"},
		{SHA: "2222222222222222222222222222222222222222", Subject: "c2"},
		{SHA: "3333333333333333333333333333333333333333", Subject: "c3"},
		{SHA: "4444444444444444444444444444444444444444", Subject: "c4"},
	}
	goodSHA := "0000000000000000000000000000000000000000"
	badSHA := commits[3].SHA
	baseGit := stubGitW41{
		resolveMap: map[string]string{"good": goodSHA, "bad": badSHA},
		commits:    commits,
	}
	okRunner := stubRunnerW41{fn: func(_ context.Context, req ProbeRequest) (ProbeOutcome, error) {
		if req.CommitSHA == goodSHA || req.CommitSHA == commits[0].SHA {
			return ProbeOutcome{Verdict: VerdictGood}, nil
		}
		return ProbeOutcome{Verdict: VerdictBad}, nil
	}}

	// Config validation errors.
	var nilDisp *Dispatcher
	if _, err := nilDisp.Run(ctx, Config{}); err == nil {
		t.Fatal("nil Dispatcher.Run expected error")
	}
	disp := &Dispatcher{Git: baseGit, Runner: okRunner}
	badConfigs := []Config{
		{},
		{Repository: "bsikar/ra8-ci"},
		{Repository: "bsikar/ra8-ci", GoodRev: "good", BadRev: "bad"},
		{Repository: "bsikar/ra8-ci", GoodRev: "good", BadRev: "bad", Task: "t", Target: "bogus"},
		{Repository: "bsikar/ra8-ci", GoodRev: "good", BadRev: "bad", Task: "t", Target: TargetHIL},
		{Repository: "bsikar/ra8-ci", GoodRev: "good", BadRev: "good", Task: "t"},
	}
	for i, cfg := range badConfigs {
		if _, err := disp.Run(ctx, cfg); err == nil {
			t.Fatalf("badConfigs[%d] unexpectedly succeeded", i)
		}
	}

	// Git failure paths.
	validCfg := Config{Repository: "bsikar/ra8-ci", GoodRev: "good", BadRev: "bad", Task: "zig-abi"}
	if _, err := (&Dispatcher{Git: stubGitW41{resolveErr: errors.New("boom")}, Runner: okRunner}).Run(ctx, validCfg); err == nil {
		t.Fatal("Resolve error expected failure")
	}
	if _, err := (&Dispatcher{Git: stubGitW41{resolveMap: map[string]string{"good": goodSHA}}, Runner: okRunner}).Run(ctx, validCfg); err == nil {
		t.Fatal("bad rev Resolve error expected failure")
	}
	if _, err := (&Dispatcher{Git: stubGitW41{resolveMap: baseGit.resolveMap, ancestorErr: errors.New("not ancestor")}, Runner: okRunner}).Run(ctx, validCfg); err == nil {
		t.Fatal("VerifyAncestor error expected failure")
	}
	if _, err := (&Dispatcher{Git: stubGitW41{resolveMap: baseGit.resolveMap, listErr: errors.New("list fail")}, Runner: okRunner}).Run(ctx, validCfg); err == nil {
		t.Fatal("ListCommits error expected failure")
	}
	if _, err := (&Dispatcher{Git: stubGitW41{resolveMap: baseGit.resolveMap, commits: nil}, Runner: okRunner}).Run(ctx, validCfg); err == nil {
		t.Fatal("empty commits expected failure")
	}

	// VerifyEndpoints paths: good error, good returns bad, bad error, bad returns good, and happy path.
	epCfg := validCfg
	epCfg.VerifyEndpoints = true
	if _, err := (&Dispatcher{Git: baseGit, Runner: stubRunnerW41{fn: func(_ context.Context, req ProbeRequest) (ProbeOutcome, error) {
		return ProbeOutcome{}, errors.New("good probe failed")
	}}}).Run(ctx, epCfg); err == nil {
		t.Fatal("VerifyEndpoints good probe err expected failure")
	}
	if _, err := (&Dispatcher{Git: baseGit, Runner: stubRunnerW41{fn: func(_ context.Context, req ProbeRequest) (ProbeOutcome, error) {
		return ProbeOutcome{Verdict: VerdictBad}, nil
	}}}).Run(ctx, epCfg); err == nil {
		t.Fatal("VerifyEndpoints good->bad expected failure")
	}
	if _, err := (&Dispatcher{Git: baseGit, Runner: stubRunnerW41{fn: func(_ context.Context, req ProbeRequest) (ProbeOutcome, error) {
		if req.CommitSHA == goodSHA {
			return ProbeOutcome{Verdict: VerdictGood}, nil
		}
		return ProbeOutcome{}, errors.New("bad probe failed")
	}}}).Run(ctx, epCfg); err == nil {
		t.Fatal("VerifyEndpoints bad probe err expected failure")
	}
	if _, err := (&Dispatcher{Git: baseGit, Runner: stubRunnerW41{fn: func(_ context.Context, req ProbeRequest) (ProbeOutcome, error) {
		return ProbeOutcome{Verdict: VerdictGood}, nil
	}}}).Run(ctx, epCfg); err == nil {
		t.Fatal("VerifyEndpoints bad->good expected failure")
	}
	res, err := disp.Run(ctx, epCfg)
	if err != nil || res.Culprit == nil || res.Culprit.SHA != commits[1].SHA {
		t.Fatalf("VerifyEndpoints happy path = %+v, %v", res, err)
	}

	// Loop edges: cancelled ctx, maxSteps exceeded, probe error, unknown verdict, all skipped -> AmbiguousSkipped.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := disp.Run(cancelCtx, validCfg); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ctx err = %v, want Canceled", err)
	}
	stepCapCfg := validCfg
	stepCapCfg.MaxSteps = 1
	if _, err := disp.Run(ctx, stepCapCfg); err == nil || !strings.Contains(err.Error(), "max steps") {
		t.Fatalf("maxSteps err = %v", err)
	}
	if _, err := (&Dispatcher{Git: baseGit, Runner: stubRunnerW41{fn: func(context.Context, ProbeRequest) (ProbeOutcome, error) {
		return ProbeOutcome{}, errors.New("probe boom")
	}}}).Run(ctx, validCfg); err == nil {
		t.Fatal("mid-loop probe error expected failure")
	}
	if _, err := (&Dispatcher{Git: baseGit, Runner: stubRunnerW41{fn: func(context.Context, ProbeRequest) (ProbeOutcome, error) {
		return ProbeOutcome{Verdict: "weird"}, nil
	}}}).Run(ctx, validCfg); err == nil {
		t.Fatal("unknown verdict expected failure")
	}
	ambRes, err := (&Dispatcher{Git: baseGit, Runner: stubRunnerW41{fn: func(context.Context, ProbeRequest) (ProbeOutcome, error) {
		return ProbeOutcome{Verdict: VerdictSkip}, nil
	}}}).Run(ctx, validCfg)
	if err != nil || !ambRes.AmbiguousSkipped || len(ambRes.RemainingCandidates) != len(commits) {
		t.Fatalf("all-skipped result = %+v, %v", ambRes, err)
	}

	// pickUnskippedMidpoint right-side walk when left side is skipped.
	if idx, ok := pickUnskippedMidpoint(0, 4, map[int]bool{0: true, 1: true, 2: true}); !ok || idx != 3 {
		t.Fatalf("pickUnskippedMidpoint right walk = %d, %v; want 3, true", idx, ok)
	}
}

func TestBisectConcurrentRaceW41(t *testing.T) {
	commits := []CommitInfo{
		{SHA: "1111111111111111111111111111111111111111"},
		{SHA: "2222222222222222222222222222222222222222"},
		{SHA: "3333333333333333333333333333333333333333"},
		{SHA: "4444444444444444444444444444444444444444"},
	}
	disp := &Dispatcher{
		Git: stubGitW41{
			resolveMap: map[string]string{"good": "0000000000000000000000000000000000000000", "bad": commits[3].SHA},
			commits:    commits,
		},
		Runner: stubRunnerW41{fn: func(_ context.Context, req ProbeRequest) (ProbeOutcome, error) {
			if req.CommitSHA == commits[2].SHA || req.CommitSHA == commits[3].SHA {
				return ProbeOutcome{Verdict: VerdictBad}, nil
			}
			return ProbeOutcome{Verdict: VerdictGood}, nil
		}},
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 16; i++ {
				res, err := disp.Run(context.Background(), Config{
					Repository: "bsikar/ra8-ci",
					GoodRev:    "good",
					BadRev:     "bad",
					Task:       "zig-abi",
					Target:     TargetHIL,
					BoardID:    "ek-ra8d2",
				})
				if err != nil || res.Culprit == nil || res.Culprit.SHA != commits[2].SHA {
					t.Errorf("worker %d iter %d Run = %+v, %v", worker, i, res, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func FuzzBisectMidpointAndRevArgW41(f *testing.F) {
	f.Add("HEAD", 0, 10, uint8(0x05))
	f.Add("--option", 2, 7, uint8(0xff))
	f.Add("rev with space", 0, 1, uint8(0x00))

	f.Fuzz(func(t *testing.T, rev string, lo, hi int, mask uint8) {
		_ = validGitRevArg(rev)
		if lo < 0 {
			lo = 0
		}
		if hi <= lo {
			return
		}
		if hi-lo > 32 {
			hi = lo + 32
		}
		skipped := make(map[int]bool)
		for i := 0; i < 8; i++ {
			if (mask & (1 << i)) != 0 {
				skipped[lo+i] = true
			}
		}
		idx, ok := pickUnskippedMidpoint(lo, hi, skipped)
		if ok && (idx < lo || idx >= hi || skipped[idx]) {
			t.Fatalf("invalid midpoint %d for [%d,%d) skipped=%v", idx, lo, hi, skipped)
		}
	})
}
