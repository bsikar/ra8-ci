// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package bisect

import (
	"context"
	"testing"
)

func TestExecGitNavigatorRejectsOptionInjectionAndNilCtx(t *testing.T) {
	nav := ExecGitNavigator{RepoDir: t.TempDir()}

	if _, err := nav.Resolve(nil, "HEAD"); err == nil {
		t.Fatal("Resolve accepted nil context")
	}
	for _, bad := range []string{"", "--all", "-n", "HEAD\n--exec", "rev with space"} {
		if _, err := nav.Resolve(context.Background(), bad); err == nil {
			t.Fatalf("Resolve accepted unsafe revision %q", bad)
		}
	}
	if err := nav.VerifyAncestor(nil, "abc1234", "def5678"); err == nil {
		t.Fatal("VerifyAncestor accepted nil context")
	}
	if err := nav.VerifyAncestor(context.Background(), "--all", "def5678"); err == nil {
		t.Fatal("VerifyAncestor accepted flag-like ancestorSHA")
	}
	if _, err := nav.ListCommits(context.Background(), "--exec=evil", "HEAD"); err == nil {
		t.Fatal("ListCommits accepted flag-like goodSHA")
	}
	emptyNav := ExecGitNavigator{}
	if err := emptyNav.VerifyAncestor(context.Background(), "abc1234", "def5678"); err == nil {
		t.Fatal("VerifyAncestor accepted empty RepoDir")
	}
}
