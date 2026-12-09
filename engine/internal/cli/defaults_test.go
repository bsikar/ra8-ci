// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/bsikar/benchci/internal/catalog"
)

func TestFindCheckoutRootFallsBackToGitToplevel(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "nested", "dir")
	if err := os.MkdirAll(sub, 0755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "init", "--quiet", root).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("BENCHCI_CHECKOUT", "")
	// LookupEnv still sees empty string if set above; unset explicitly for fallback test.
	os.Unsetenv("BENCHCI_CHECKOUT")
	t.Setenv("BENCHCI_FIRMWARE_ROOT", "")
	t.Setenv("RA8CI_FIRMWARE_ROOT", "")
	t.Chdir(sub)

	got, err := findCheckoutRoot()
	if err != nil || got != resolved {
		t.Fatalf("findCheckoutRoot() = %q, %v; want %q", got, err, resolved)
	}
}

func TestParseGitRepositorySlug(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"https://github.com/example/widget.git", "example/widget", true},
		{"https://github.com/example/widget/", "example/widget", true},
		{"git@github.com:example/widget.git", "example/widget", true},
		{"ssh://git@github.com/example/widget", "example/widget", true},
		{"/local/path/repo", "", false},
	}
	for _, tc := range cases {
		got, ok := parseGitRepositorySlug(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("parseGitRepositorySlug(%q) = (%q, %t), want (%q, %t)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestLoadLocalCatalogDiscoversFromRepoWhenEnvUnset(t *testing.T) {
	root := t.TempDir()
	if out, err := exec.Command("git", "init", "--quiet", root).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	if out, err := exec.Command("git", "-C", root, "remote", "add", "origin", "https://github.com/example/repo.git").CombinedOutput(); err != nil {
		t.Fatalf("git remote: %v: %s", err, out)
	}
	const tasksJSON = `{"schema_version":1,"tasks":[{"name":"smoke","version":1,"tier":"required","scope":"safe-local-read-only","os":["linux"],"capabilities":[],"args_schema":{"positional":[],"flags":[]},"deadline_seconds":60,"board_policy":"none","steps":[{"name":"newline","program":"ra8ci:final-newline","args":["--selftest"]}],"outputs":[],"retry":{"max_attempts":1},"resource_hints":{}}]}`
	digest, err := catalog.CanonicalDigest([]byte(tasksJSON))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, ".benchci"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".benchci", "tasks.json"), []byte(tasksJSON), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".benchci", "sha256.txt"), []byte(digest+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{
		"BENCHCI_CATALOG_FILE", "RA8CI_CATALOG_FILE",
		"BENCHCI_CATALOG_SHA256", "RA8CI_CATALOG_SHA256",
		"BENCHCI_CHECKOUT", "BENCHCI_FIRMWARE_ROOT", "RA8CI_FIRMWARE_ROOT",
		"BENCHCI_REPOSITORY", "RA8CI_REPOSITORY", "GITHUB_REPOSITORY",
	} {
		if prev, had := os.LookupEnv(k); had {
			t.Cleanup(func() { os.Setenv(k, prev) })
			os.Unsetenv(k)
		} else {
			t.Cleanup(func() { os.Unsetenv(k) })
		}
	}
	t.Chdir(root)

	cat, err := loadLocalCatalog()
	if err != nil || cat == nil || cat.Digest() != digest {
		t.Fatalf("loadLocalCatalog() = (%v, %v), want digest %s", cat, err, digest)
	}
	slug, err := configuredRepositoryForRoot(context.Background(), root)
	if err != nil || slug != "example/repo" {
		t.Fatalf("configuredRepositoryForRoot() = (%q, %v), want example/repo", slug, err)
	}
}
