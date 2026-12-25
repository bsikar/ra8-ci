// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package bisect

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type w36StubGit struct {
	resolveFn  func(ctx context.Context, rev string) (string, error)
	ancestorFn func(ctx context.Context, a, b string) error
	listFn     func(ctx context.Context, g, b string) ([]CommitInfo, error)
}

func (s w36StubGit) Resolve(ctx context.Context, rev string) (string, error) {
	return s.resolveFn(ctx, rev)
}
func (s w36StubGit) VerifyAncestor(ctx context.Context, a, b string) error {
	return s.ancestorFn(ctx, a, b)
}
func (s w36StubGit) ListCommits(ctx context.Context, g, b string) ([]CommitInfo, error) {
	return s.listFn(ctx, g, b)
}

type w36StubRunner struct {
	probeFn func(ctx context.Context, req ProbeRequest) (ProbeOutcome, error)
}

func (r w36StubRunner) Probe(ctx context.Context, req ProbeRequest) (ProbeOutcome, error) {
	return r.probeFn(ctx, req)
}

func w36RunGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=tester",
		"GIT_AUTHOR_EMAIL=tester@example.invalid",
		"GIT_COMMITTER_NAME=tester",
		"GIT_COMMITTER_EMAIL=tester@example.invalid",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestBisectW36ExecGitNavigatorEdgeCasesAndRealRepo(t *testing.T) {
	ctx := context.Background()

	var emptyNav ExecGitNavigator
	//nolint:staticcheck // intentionally testing nil context guard
	if _, err := emptyNav.Resolve(nil, "HEAD"); err == nil {
		t.Fatal("expected error for nil ctx Resolve")
	}
	//nolint:staticcheck // intentionally testing nil context guard
	if err := emptyNav.VerifyAncestor(nil, "a", "b"); err == nil {
		t.Fatal("expected error for nil ctx VerifyAncestor")
	}
	//nolint:staticcheck // intentionally testing nil context guard
	if _, err := emptyNav.ListCommits(nil, "a", "b"); err == nil {
		t.Fatal("expected error for nil ctx ListCommits")
	}
	if _, err := emptyNav.Resolve(ctx, "HEAD"); err == nil {
		t.Fatal("expected error for empty RepoDir Resolve")
	}
	if err := emptyNav.VerifyAncestor(ctx, "a", "b"); err == nil {
		t.Fatal("expected error for empty RepoDir VerifyAncestor")
	}
	if _, err := emptyNav.ListCommits(ctx, "a", "b"); err == nil {
		t.Fatal("expected error for empty RepoDir ListCommits")
	}

	repo := t.TempDir()
	w36RunGit(t, repo, "init", "-b", "main")
	var shas []string
	for i := 0; i < 4; i++ {
		p := filepath.Join(repo, "file.txt")
		if err := os.WriteFile(p, []byte(fmt.Sprintf("v%d\n", i)), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		w36RunGit(t, repo, "add", "file.txt")
		w36RunGit(t, repo, "commit", "-m", fmt.Sprintf("commit %d", i))
		shas = append(shas, w36RunGit(t, repo, "rev-parse", "HEAD"))
	}

	nav := ExecGitNavigator{RepoDir: repo}
	for _, bad := range []string{"", " ", "-flag", "bad rev", "a\nb", "a\x7fb"} {
		if _, err := nav.Resolve(ctx, bad); err == nil {
			t.Fatalf("expected invalid rev rejection for %q", bad)
		}
		if err := nav.VerifyAncestor(ctx, bad, shas[3]); err == nil {
			t.Fatalf("expected invalid ancestor rejection for %q", bad)
		}
		if _, err := nav.ListCommits(ctx, bad, shas[3]); err == nil {
			t.Fatalf("expected invalid ListCommits rejection for %q", bad)
		}
	}

	gotHead, err := nav.Resolve(ctx, "HEAD")
	if err != nil || gotHead != shas[3] {
		t.Fatalf("Resolve HEAD: got=%q want=%q err=%v", gotHead, shas[3], err)
	}
	if _, err := nav.Resolve(ctx, "nonexistentref12345"); err == nil {
		t.Fatal("expected Resolve error on unknown rev")
	}
	if err := nav.VerifyAncestor(ctx, shas[0], shas[3]); err != nil {
		t.Fatalf("VerifyAncestor valid: %v", err)
	}
	if err := nav.VerifyAncestor(ctx, shas[3], shas[0]); err == nil {
		t.Fatal("expected VerifyAncestor failure when reversed")
	}
	if err := nav.VerifyAncestor(ctx, strings.Repeat("0", 40), shas[3]); err == nil {
		t.Fatal("expected VerifyAncestor failure with stderr detail on missing object")
	}

	commits, err := nav.ListCommits(ctx, shas[0], shas[3])
	if err != nil || len(commits) != 3 || commits[0].SHA != shas[1] || commits[2].SHA != shas[3] {
		t.Fatalf("ListCommits unexpected: len=%d err=%v commits=%+v", len(commits), err, commits)
	}
	if _, err := nav.ListCommits(ctx, shas[3], shas[0]); err == nil {
		t.Fatal("expected empty-range ListCommits error")
	}
	if _, err := nav.ListCommits(ctx, strings.Repeat("0", 40), shas[3]); err == nil {
		t.Fatal("expected git failure on unknown commit in ListCommits")
	}
}

func TestBisectW36DispatcherValidationAndErrorPaths(t *testing.T) {
	ctx := context.Background()
	baseGit := w36StubGit{
		resolveFn:  func(_ context.Context, rev string) (string, error) { return rev, nil },
		ancestorFn: func(_ context.Context, _, _ string) error { return nil },
		listFn: func(_ context.Context, _, _ string) ([]CommitInfo, error) {
			return []CommitInfo{{SHA: "c1"}, {SHA: "c2"}, {SHA: "c3"}, {SHA: "c4"}}, nil
		},
	}
	baseRunner := w36StubRunner{
		probeFn: func(_ context.Context, req ProbeRequest) (ProbeOutcome, error) {
			if req.CommitSHA == "c3" || req.CommitSHA == "c4" || req.CommitSHA == "bad" {
				return ProbeOutcome{Verdict: VerdictBad}, nil
			}
			return ProbeOutcome{Verdict: VerdictGood}, nil
		},
	}

	var nilDisp *Dispatcher
	if _, err := nilDisp.Run(ctx, Config{}); err == nil {
		t.Fatal("expected error for nil dispatcher")
	}
	disp := &Dispatcher{Git: baseGit, Runner: baseRunner}
	invalidCfgs := []Config{
		{GoodRev: "g", BadRev: "b", Task: "t"},
		{Repository: "o/r", BadRev: "b", Task: "t"},
		{Repository: "o/r", GoodRev: "g", Task: "t"},
		{Repository: "o/r", GoodRev: "g", BadRev: "b"},
		{Repository: "o/r", GoodRev: "g", BadRev: "b", Task: "t", Target: TargetMode("bogus")},
		{Repository: "o/r", GoodRev: "g", BadRev: "b", Task: "t", Target: TargetHIL},
		{Repository: "o/r", GoodRev: "same", BadRev: "same", Task: "t"},
	}
	for i, c := range invalidCfgs {
		if _, err := disp.Run(ctx, c); err == nil {
			t.Fatalf("invalidCfgs[%d] unexpectedly succeeded", i)
		}
	}

	validCfg := Config{
		SessionID: "sess-w36", Repository: "bsikar/ra8-firmware",
		GoodRev: "good", BadRev: "bad", Task: "gate", Target: TargetHIL, BoardID: "ek-ra8d2",
	}

	errBoom := errors.New("boom")
	badGits := []GitNavigator{
		w36StubGit{resolveFn: func(_ context.Context, _ string) (string, error) { return "", errBoom }},
		w36StubGit{resolveFn: func(_ context.Context, rev string) (string, error) {
			if rev == "bad" {
				return "", errBoom
			}
			return rev, nil
		}},
		w36StubGit{resolveFn: baseGit.resolveFn, ancestorFn: func(_ context.Context, _, _ string) error { return errBoom }},
		w36StubGit{resolveFn: baseGit.resolveFn, ancestorFn: baseGit.ancestorFn, listFn: func(_ context.Context, _, _ string) ([]CommitInfo, error) { return nil, errBoom }},
		w36StubGit{resolveFn: baseGit.resolveFn, ancestorFn: baseGit.ancestorFn, listFn: func(_ context.Context, _, _ string) ([]CommitInfo, error) { return nil, nil }},
	}
	for i, g := range badGits {
		d := &Dispatcher{Git: g, Runner: baseRunner}
		if _, err := d.Run(ctx, validCfg); err == nil {
			t.Fatalf("badGits[%d] unexpectedly succeeded", i)
		}
	}

	epCfg := validCfg
	epCfg.VerifyEndpoints = true
	epRunners := []ProbeRunner{
		w36StubRunner{probeFn: func(_ context.Context, _ ProbeRequest) (ProbeOutcome, error) { return ProbeOutcome{}, errBoom }},
		w36StubRunner{probeFn: func(_ context.Context, _ ProbeRequest) (ProbeOutcome, error) {
			return ProbeOutcome{Verdict: VerdictBad}, nil
		}},
		w36StubRunner{probeFn: func(_ context.Context, req ProbeRequest) (ProbeOutcome, error) {
			if req.CommitSHA == "good" {
				return ProbeOutcome{Verdict: VerdictGood}, nil
			}
			return ProbeOutcome{}, errBoom
		}},
		w36StubRunner{probeFn: func(_ context.Context, _ ProbeRequest) (ProbeOutcome, error) {
			return ProbeOutcome{Verdict: VerdictGood}, nil
		}},
	}
	for i, r := range epRunners {
		d := &Dispatcher{Git: baseGit, Runner: r}
		if _, err := d.Run(ctx, epCfg); err == nil {
			t.Fatalf("epRunners[%d] unexpectedly succeeded", i)
		}
	}

	resOK, err := disp.Run(ctx, epCfg)
	if err != nil || resOK.Culprit == nil || resOK.Culprit.SHA != "c3" {
		t.Fatalf("VerifyEndpoints happy path failed: res=%+v err=%v", resOK, err)
	}

	maxCfg := validCfg
	maxCfg.MaxSteps = 1
	if _, err := disp.Run(ctx, maxCfg); err == nil {
		t.Fatal("expected max steps error")
	}

	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := disp.Run(cctx, validCfg); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	errDisp := &Dispatcher{Git: baseGit, Runner: w36StubRunner{probeFn: func(_ context.Context, _ ProbeRequest) (ProbeOutcome, error) {
		return ProbeOutcome{}, errBoom
	}}}
	if _, err := errDisp.Run(ctx, validCfg); !errors.Is(err, errBoom) {
		t.Fatalf("expected errBoom, got %v", err)
	}
	unkDisp := &Dispatcher{Git: baseGit, Runner: w36StubRunner{probeFn: func(_ context.Context, _ ProbeRequest) (ProbeOutcome, error) {
		return ProbeOutcome{Verdict: Verdict("weird")}, nil
	}}}
	if _, err := unkDisp.Run(ctx, validCfg); err == nil {
		t.Fatal("expected unknown verdict error")
	}

	skipDisp := &Dispatcher{Git: baseGit, Runner: w36StubRunner{probeFn: func(_ context.Context, _ ProbeRequest) (ProbeOutcome, error) {
		return ProbeOutcome{Verdict: VerdictSkip}, nil
	}}}
	resSkip, err := skipDisp.Run(ctx, validCfg)
	if err != nil || !resSkip.AmbiguousSkipped || len(resSkip.RemainingCandidates) != 4 {
		t.Fatalf("unexpected all-skip result: %+v err=%v", resSkip, err)
	}

	idx, ok := pickUnskippedMidpoint(0, 4, map[int]bool{0: true, 1: true, 2: true})
	if !ok || idx != 3 {
		t.Fatalf("pickUnskippedMidpoint right offset: idx=%d ok=%v", idx, ok)
	}
}

func TestBisectW36ConcurrentRunRace(t *testing.T) {
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			culpritIdx := id % 7
			commits := make([]CommitInfo, 8)
			for i := range commits {
				commits[i] = CommitInfo{SHA: fmt.Sprintf("sha-%d-%02d", id, i)}
			}
			var mu sync.Mutex
			calls := 0
			d := &Dispatcher{
				Git: w36StubGit{
					resolveFn:  func(_ context.Context, rev string) (string, error) { return rev, nil },
					ancestorFn: func(_ context.Context, _, _ string) error { return nil },
					listFn:     func(_ context.Context, _, _ string) ([]CommitInfo, error) { return commits, nil },
				},
				Runner: w36StubRunner{probeFn: func(_ context.Context, req ProbeRequest) (ProbeOutcome, error) {
					mu.Lock()
					calls++
					mu.Unlock()
					for i, c := range commits {
						if c.SHA == req.CommitSHA {
							if i >= culpritIdx {
								return ProbeOutcome{Verdict: VerdictBad}, nil
							}
							return ProbeOutcome{Verdict: VerdictGood}, nil
						}
					}
					return ProbeOutcome{Verdict: VerdictGood}, nil
				}},
			}
			res, err := d.Run(context.Background(), Config{
				Repository: "bsikar/ra8-firmware",
				GoodRev:    "good",
				BadRev:     "bad",
				Task:       "gate",
			})
			if err != nil || res.Culprit == nil || res.Culprit.SHA != commits[culpritIdx].SHA {
				t.Errorf("goroutine %d unexpected: res=%+v err=%v", id, res, err)
			}
		}(g)
	}
	wg.Wait()
}

func FuzzBisectPickMidpointAndRunW36(f *testing.F) {
	f.Add(uint8(8), uint8(3), uint16(0b00001000))
	f.Add(uint8(1), uint8(0), uint16(0))
	f.Add(uint8(16), uint8(15), uint16(0xFFFF))

	f.Fuzz(func(t *testing.T, nRaw, culpritRaw uint8, skipMask uint16) {
		n := int(nRaw%16) + 1
		culpritIdx := int(culpritRaw) % n
		commits := make([]CommitInfo, n)
		for i := range commits {
			commits[i] = CommitInfo{SHA: fmt.Sprintf("c%02d", i)}
		}
		d := &Dispatcher{
			Git: w36StubGit{
				resolveFn:  func(_ context.Context, rev string) (string, error) { return rev, nil },
				ancestorFn: func(_ context.Context, _, _ string) error { return nil },
				listFn:     func(_ context.Context, _, _ string) ([]CommitInfo, error) { return commits, nil },
			},
			Runner: w36StubRunner{probeFn: func(_ context.Context, req ProbeRequest) (ProbeOutcome, error) {
				for i, c := range commits {
					if c.SHA == req.CommitSHA {
						if (skipMask & (1 << uint(i%16))) != 0 {
							return ProbeOutcome{Verdict: VerdictSkip}, nil
						}
						if i >= culpritIdx {
							return ProbeOutcome{Verdict: VerdictBad}, nil
						}
						return ProbeOutcome{Verdict: VerdictGood}, nil
					}
				}
				return ProbeOutcome{Verdict: VerdictGood}, nil
			}},
		}
		res, err := d.Run(context.Background(), Config{
			Repository: "bsikar/ra8-firmware",
			GoodRev:    "good",
			BadRev:     "bad",
			Task:       "gate",
		})
		if err != nil {
			t.Fatalf("unexpected Run error: %v", err)
		}
		if !res.AmbiguousSkipped && res.Culprit == nil {
			t.Fatal("expected either Culprit or AmbiguousSkipped")
		}
	})
}
