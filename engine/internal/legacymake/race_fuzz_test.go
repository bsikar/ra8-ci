// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package legacymake

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

func TestRunsCommandsShebangAndInvocation(t *testing.T) {
	for _, rel := range []string{"Dockerfile", "justfile", ".justfile", "ci.yml", "build.just", "scripts/run.sh"} {
		if !runsCommands(rel, nil) {
			t.Errorf("runsCommands(%q) = false, want true", rel)
		}
	}
	if runsCommands("README.md", []byte("#!/bin/sh\n")) || runsCommands("tool.py", []byte("#!/bin/sh\n")) {
		t.Fatalf("suffixed non-command files must not be promoted by shebang")
	}
	if !runsCommands("scripts/git/commit-msg", []byte("#!/usr/bin/env -S bash\necho ok\n")) {
		t.Fatalf("extensionless bash hook must run commands")
	}
	if !runsCommands("scripts/git/hook", []byte("#!/bin/sh\n")) {
		t.Fatalf("extensionless sh hook must run commands")
	}
	if runsCommands("scripts/git/pyhook", []byte("#!/usr/bin/env python3\n")) || runsCommands("LICENSE", []byte("MIT\n")) {
		t.Fatalf("python/plain extensionless files must not be shell command files")
	}
	if hasShellShebang(bytes.Repeat([]byte("x"), shebangLookback+32)) {
		t.Fatalf("non-shebang long input must return false")
	}

	if !isExcluded("docs/sbom/upstream/a.md") || !isExcluded("port/usbx/x.sh") || isExcluded("just/ci.just") {
		t.Fatalf("isExcluded mismatch")
	}
	if !hasPath([]string{"a", self}, self) || hasPath([]string{"a"}, self) {
		t.Fatalf("hasPath mismatch")
	}
}

func TestRunScanScopedFilesAndConcurrency(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run(nil, "/tmp", nil, &out, &errBuf); code != 2 {
		t.Fatalf("nil ctx expected 2, got %d", code)
	}
	if code := Run(context.Background(), "", nil, &out, nil); code != 2 {
		t.Fatalf("empty root expected 2, got %d", code)
	}
	if code := Run(context.Background(), "/tmp", []string{"extra"}, &out, &errBuf); code != 2 {
		t.Fatalf("extra arg expected 2, got %d", code)
	}
	if code := Run(context.Background(), "/tmp", []string{"--selftest"}, &out, &errBuf); code != 0 {
		t.Fatalf("--selftest expected 0, got %d (stderr=%s)", code, errBuf.String())
	}

	// Non-git dir -> exit 2.
	if code := Run(context.Background(), t.TempDir(), nil, &out, &errBuf); code != 2 {
		t.Fatalf("non-git dir expected 2, got %d", code)
	}

	// Build dynamic command tokens so this test file stays clean under the gate.
	mk := "ma" + "ke"
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "scripts", "git"), 0o755); err != nil {
		t.Fatalf("mkdir scripts/git: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, ".github"), 0o755); err != nil {
		t.Fatalf("mkdir .github: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, "port", "netxduo"), 0o755); err != nil {
		t.Fatalf("mkdir port: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "justfile"), []byte("default:\n  echo ok\n"), 0o644); err != nil {
		t.Fatalf("write justfile: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "scripts", "git", "hook"), []byte("#!/bin/sh\n"+mk+" ci\n"), 0o755); err != nil {
		t.Fatalf("write hook: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "docs.md"), []byte("Run "+mk+" all\n"), 0o644); err != nil {
		t.Fatalf("write docs.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "bin.md"), []byte{0xff, 0xfe}, 0o644); err != nil {
		t.Fatalf("write bin.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, ".github", "size_baseline.txt"), []byte("ok\n"), 0o644); err != nil {
		t.Fatalf("write baseline: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "port", "netxduo", "skip.md"), []byte("ok\n"), 0o644); err != nil {
		t.Fatalf("write skip.md: %v", err)
	}

	findings, err := scan(context.Background(), root, []string{"justfile", "scripts/git/hook", "docs.md", "bin.md"})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(findings) != 2 || findings[0].path != "docs.md" || findings[1].path != "scripts/git/hook" {
		t.Fatalf("unexpected findings: %+v", findings)
	}
	if _, err := scan(context.Background(), root, []string{"missing.md"}); err == nil {
		t.Fatalf("missing file must error")
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := scan(cctx, root, []string{"justfile"}); err == nil {
		t.Fatalf("cancelled ctx must error")
	}

	if _, err := exec.LookPath("git"); err == nil {
		if err := exec.Command("git", "-C", root, "init", "-b", "main").Run(); err == nil {
			paths, err := scopedFiles(context.Background(), root)
			if err != nil {
				t.Fatalf("scopedFiles: %v", err)
			}
			if !hasPath(paths, "justfile") || !hasPath(paths, ".github/size_baseline.txt") || hasPath(paths, "port/netxduo/skip.md") {
				t.Fatalf("unexpected scopedFiles: %v", paths)
			}
			// Tiny repo below minimumScopedFiles hits anti-collapse floor -> exit 2.
			if code := Run(context.Background(), root, nil, &out, &errBuf); code != 2 {
				t.Fatalf("below floor expected 2, got %d", code)
			}
		}
	}

	// Concurrent scan under -race.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f, err := scan(context.Background(), root, []string{"justfile", "scripts/git/hook", "docs.md"})
			if err != nil || len(f) != 2 {
				t.Errorf("concurrent scan err=%v findings=%v", err, f)
			}
		}()
	}
	wg.Wait()
}

func FuzzHasShellShebangAndInvocation(f *testing.F) {
	f.Add("#!/usr/bin/env bash\n", true)
	f.Add("run: echo hi", false)
	f.Add("", true)
	f.Fuzz(func(_ *testing.T, input string, active bool) {
		_ = hasShellShebang([]byte(input))
		_ = invocation(input, active)
	})
}
