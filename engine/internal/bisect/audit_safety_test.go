// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package bisect

import (
	"context"
	"testing"
)

type emptyCommitGit struct{}

func (emptyCommitGit) Resolve(_ context.Context, rev string) (string, error) {
	return rev, nil
}

func (emptyCommitGit) VerifyAncestor(_ context.Context, _, _ string) error {
	return nil
}

func (emptyCommitGit) ListCommits(_ context.Context, _, _ string) ([]CommitInfo, error) {
	return nil, nil
}

type noopProbeRunner struct{}

func (noopProbeRunner) Probe(_ context.Context, _ ProbeRequest) (ProbeOutcome, error) {
	return ProbeOutcome{Verdict: VerdictGood}, nil
}

func TestDispatcherRejectsEmptyCommitRangeWithoutPanic(t *testing.T) {
	d := &Dispatcher{
		Git:    emptyCommitGit{},
		Runner: noopProbeRunner{},
	}
	_, err := d.Run(nil, Config{
		Repository: "bsikar/ra8-firmware",
		GoodRev:    "1111111111111111111111111111111111111111",
		BadRev:     "2222222222222222222222222222222222222222",
		Task:       "unit-tests",
	})
	if err == nil {
		t.Fatal("expected error for empty commit slice rather than panic")
	}
}

func TestExecGitNavigatorRejectsFlagInjectionRefs(t *testing.T) {
	nav := ExecGitNavigator{RepoDir: t.TempDir()}
	for _, bad := range []string{"--all", "-n1", "--output=/tmp/pwn", "HEAD\n--all", "rev with space"} {
		if _, err := nav.Resolve(nil, bad); err == nil {
			t.Fatalf("Resolve(%q) should have been rejected", bad)
		}
		if err := nav.VerifyAncestor(nil, bad, "HEAD"); err == nil {
			t.Fatalf("VerifyAncestor(%q, HEAD) should have been rejected", bad)
		}
		if _, err := nav.ListCommits(nil, bad, "HEAD"); err == nil {
			t.Fatalf("ListCommits(%q, HEAD) should have been rejected", bad)
		}
	}
}
