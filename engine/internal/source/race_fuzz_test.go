// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package source

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func runGitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=RA8 Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=RA8 Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_TERMINAL_PROMPT=0",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func makeTempRepoWithSubmodule(t *testing.T) (rootDir, subOrigin string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available")
	}
	base := t.TempDir()
	subOrigin = filepath.Join(base, "sub-origin")
	rootDir = filepath.Join(base, "root")
	for _, d := range []string{subOrigin, rootDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	runGitTest(t, subOrigin, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(subOrigin, "lib.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatalf("write lib.txt: %v", err)
	}
	runGitTest(t, subOrigin, "add", "lib.txt")
	runGitTest(t, subOrigin, "commit", "-m", "sub v1")

	runGitTest(t, rootDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(rootDir, "main.txt"), []byte("root v1\n"), 0o644); err != nil {
		t.Fatalf("write main.txt: %v", err)
	}
	runGitTest(t, rootDir, "add", "main.txt")
	runGitTest(t, rootDir, "commit", "-m", "root v1")

	runGitTest(t, rootDir, "-c", "protocol.file.allow=always", "submodule", "add", subOrigin, "deps/sub")
	runGitTest(t, rootDir, "commit", "-m", "pin submodule")
	return rootDir, subOrigin
}

func TestSnapshotAndVerifyCleanDirtyAndSubmodules(t *testing.T) {
	rootDir, _ := makeTempRepoWithSubmodule(t)

	// Invalid arguments.
	if _, err := Snapshot(nil, rootDir); !errors.Is(err, errGit) {
		t.Fatalf("nil ctx expected errGit, got %v", err)
	}
	if _, err := Snapshot(context.Background(), ""); !errors.Is(err, errGit) {
		t.Fatalf("empty root expected errGit, got %v", err)
	}

	// Clean snapshot + Verify.
	res, err := Snapshot(context.Background(), rootDir)
	if err != nil {
		t.Fatalf("Snapshot clean repo: %v", err)
	}
	if res.Manifest.Algorithm != Algorithm || len(res.Manifest.Entries) != 2 {
		t.Fatalf("unexpected manifest: %+v", res.Manifest)
	}
	if res.Manifest.Entries[0].Path != "" || res.Manifest.Entries[1].Path != "deps/sub" {
		t.Fatalf("unexpected entry paths: %+v", res.Manifest.Entries)
	}
	if !validObjectID(res.RootCommit) || !validSHA256(res.Digest) {
		t.Fatalf("invalid root commit or digest: %q %q", res.RootCommit, res.Digest)
	}

	if _, err := Verify(context.Background(), rootDir, res.RootCommit, res.Digest); err != nil {
		t.Fatalf("Verify exact match failed: %v", err)
	}
	if _, err := Verify(context.Background(), rootDir, "bad", res.Digest); !errors.Is(err, errSourceMismatch) {
		t.Fatalf("bad commit hex expected errSourceMismatch, got %v", err)
	}
	wrongDigest := strings.Repeat("0", 64)
	if wrongDigest == res.Digest {
		wrongDigest = strings.Repeat("1", 64)
	}
	if _, err := Verify(context.Background(), rootDir, res.RootCommit, wrongDigest); !errors.Is(err, errSourceMismatch) {
		t.Fatalf("wrong digest expected errSourceMismatch, got %v", err)
	}

	// Concurrent Snapshot & Verify under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := Verify(context.Background(), rootDir, res.RootCommit, res.Digest)
			if err != nil {
				t.Errorf("concurrent Verify failed: %v", err)
				return
			}
			if !bytes.Equal(got.ManifestJSON, res.ManifestJSON) {
				t.Errorf("non-deterministic manifest json")
			}
		}()
	}
	wg.Wait()

	// Cancelled context must fail.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Snapshot(ctx, rootDir); !errors.Is(err, errGit) {
		t.Fatalf("cancelled ctx expected errGit, got %v", err)
	}

	// Dirty checkout -> errDirty.
	untracked := filepath.Join(rootDir, "untracked.tmp")
	if err := os.WriteFile(untracked, []byte("dirty"), 0o644); err != nil {
		t.Fatalf("write untracked: %v", err)
	}
	if _, err := Snapshot(context.Background(), rootDir); !errors.Is(err, errDirty) {
		t.Fatalf("dirty root expected errDirty, got %v", err)
	}
	if err := os.Remove(untracked); err != nil {
		t.Fatalf("remove untracked: %v", err)
	}

	// Submodule pin mismatch -> errPinMismatch.
	subDir := filepath.Join(rootDir, "deps", "sub")
	if err := os.WriteFile(filepath.Join(subDir, "lib.txt"), []byte("v2\n"), 0o644); err != nil {
		t.Fatalf("write sub v2: %v", err)
	}
	runGitTest(t, subDir, "add", "lib.txt")
	runGitTest(t, subDir, "commit", "-m", "advance unpinned")
	if _, err := Snapshot(context.Background(), rootDir); !errors.Is(err, errPinMismatch) {
		t.Fatalf("unpinned submodule expected errPinMismatch, got %v", err)
	}

	// Uninitialized submodule (missing .git) -> errUnsafePath.
	if err := os.RemoveAll(subDir); err != nil {
		t.Fatalf("remove subDir: %v", err)
	}
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("recreate empty subDir: %v", err)
	}
	if _, err := Snapshot(context.Background(), rootDir); !errors.Is(err, errUnsafePath) {
		t.Fatalf("uninitialized submodule expected errUnsafePath, got %v", err)
	}

	// Symlink escape out of root -> errUnsafePath.
	outside := t.TempDir()
	if err := os.RemoveAll(subDir); err != nil {
		t.Fatalf("remove subDir for symlink: %v", err)
	}
	if err := os.Symlink(outside, subDir); err == nil {
		if _, err := Snapshot(context.Background(), rootDir); !errors.Is(err, errUnsafePath) {
			t.Fatalf("symlink escape expected errUnsafePath, got %v", err)
		}
	}
}

func TestParseGitlinksValidatorsAndBoundedBuffer(t *testing.T) {
	oid40 := "0123456789abcdef0123456789abcdef01234567"
	oid64 := strings.Repeat("a", 64)
	raw := []byte("100644 blob " + oid40 + "\tREADME.md\x00" +
		"160000 commit " + oid40 + "\tdeps/a\x00" +
		"160000 commit " + oid64 + "\tdeps/b\x00")
	links, err := parseGitlinks(raw)
	if err != nil || len(links) != 2 || links[0].path != "deps/a" || links[1].commit != oid64 {
		t.Fatalf("parseGitlinks valid failed: links=%+v err=%v", links, err)
	}

	for _, bad := range [][]byte{
		[]byte("no-tab-record\x00"),
		[]byte("160000 commit\tdeps/a\x00"),
		[]byte("160000 blob " + oid40 + "\tdeps/a\x00"),
		[]byte("160000 commit nothex\tdeps/a\x00"),
		[]byte("160000 commit " + oid40 + "\t../escape\x00"),
	} {
		if _, err := parseGitlinks(bad); err == nil {
			t.Errorf("parseGitlinks(%q) expected error", string(bad))
		}
	}

	for _, okPath := range []string{"sub", "deps/ra8-hal", "a/b/c.d"} {
		if err := validateRelativePath(okPath); err != nil {
			t.Errorf("validateRelativePath(%q) unexpected error: %v", okPath, err)
		}
	}
	for _, badPath := range []string{
		"", string([]byte{0xff, 0xfe}), `a\b`, "c:foo", "a\x00b", "a\rb", "a\nb",
		"/abs", "./sub", "a/../b", "a//b", ".", "..", "a\x07b", "a\x7fb",
	} {
		if err := validateRelativePath(badPath); !errors.Is(err, errUnsafePath) {
			t.Errorf("validateRelativePath(%q) expected errUnsafePath, got %v", badPath, err)
		}
	}

	if !validObjectID(oid40) || !validObjectID(oid64) || validObjectID("short") || validObjectID(strings.Repeat("A", 40)) {
		t.Fatalf("validObjectID mismatch")
	}
	if !validSHA256(oid64) || validSHA256(oid40) {
		t.Fatalf("validSHA256 mismatch")
	}

	root := t.TempDir()
	child := filepath.Join(root, "sub")
	outside := filepath.Join(filepath.Dir(root), "other-sibling")
	if !inside(root, root) || !inside(root, child) || inside(root, outside) {
		t.Fatalf("inside() boundary check failed")
	}

	var buf boundedBuffer
	if _, err := buf.Write([]byte("hello")); err != nil {
		t.Fatalf("small write failed: %v", err)
	}
	if _, err := buf.Write(make([]byte, maxGitOutput)); !errors.Is(err, errGit) {
		t.Fatalf("overflow write expected errGit, got %v", err)
	}
}

func FuzzParseGitlinks(f *testing.F) {
	oid := "0123456789abcdef0123456789abcdef01234567"
	f.Add([]byte("160000 commit " + oid + "\tdeps/sub\x00"))
	f.Add([]byte("100644 blob " + oid + "\tfile.txt\x00"))
	f.Add([]byte("malformed"))
	f.Fuzz(func(t *testing.T, tree []byte) {
		links, err := parseGitlinks(tree)
		if err == nil {
			for _, link := range links {
				if err := validateRelativePath(link.path); err != nil {
					t.Fatalf("unsafe link path returned: %q (%v)", link.path, err)
				}
				if !validObjectID(link.commit) {
					t.Fatalf("invalid link commit returned: %q", link.commit)
				}
			}
		}
	})
}

func FuzzValidateRelativePath(f *testing.F) {
	f.Add("deps/sub")
	f.Add("../escape")
	f.Add("/etc/passwd")
	f.Add("a\\b")
	f.Fuzz(func(t *testing.T, value string) {
		if err := validateRelativePath(value); err == nil {
			if value == "" || strings.HasPrefix(value, "/") || strings.ContainsAny(value, "\\:\x00\r\n") {
				t.Fatalf("accepted unsafe relative path: %q", value)
			}
		}
	})
}
