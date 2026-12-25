// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package testsreadme

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestFencesDocumentedAndSanitizedEnv(t *testing.T) {
	readme := strings.Join([]string{
		"# tests/",
		"",
		"| Subdirectory | Description |",
		"|---|---|",
		"| `unit/` | unit tests |",
		"   ```markdown",
		"| `example_only/` | inside backtick fence |",
		"```not-a-close",
		"| `still_inside/` | still inside |",
		"````",
		"~~~",
		"| `tilde_example/` | inside tilde fence |",
		"~~~",
		"    ```",
		"| `indented_four/` | 4 spaces is NOT a fence |",
		"| `hil/` | hardware tests |",
		"```",
		"| `unterminated/` | eaten to eof |",
	}, "\n")

	docs := documentedSubdirs(readme)
	for _, want := range []string{"unit", "indented_four", "hil"} {
		if _, ok := docs[want]; !ok {
			t.Errorf("expected %q to be documented, got %v", want, docs)
		}
	}
	for _, skip := range []string{"example_only", "still_inside", "tilde_example", "unterminated"} {
		if _, ok := docs[skip]; ok {
			t.Errorf("fenced row %q must be ignored, got %v", skip, docs)
		}
	}

	env := sanitizedGitEnvironment([]string{
		"PATH=/usr/bin",
		"GIT_DIR=/evil",
		"BASH_FUNC_foo%%=() { :; }",
		"GH_TOKEN=secret",
		"GITHUB_TOKEN=secret",
		"SAFE_VAR=keep",
	})
	joined := strings.Join(env, "\n")
	for _, bad := range []string{"GIT_DIR=/evil", "BASH_FUNC_foo", "GH_TOKEN=secret", "GITHUB_TOKEN=secret"} {
		if strings.Contains(joined, bad) {
			t.Errorf("sanitizedGitEnvironment leaked %q", bad)
		}
	}
	if !strings.Contains(joined, "SAFE_VAR=keep") || !strings.Contains(joined, "GIT_TERMINAL_PROMPT=0") {
		t.Fatalf("sanitizedGitEnvironment missing expected entries")
	}
}

func TestRunSelftestEvaluateAndConcurrency(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run(nil, "/tmp", nil, &out, &errBuf); code != 2 {
		t.Fatalf("nil ctx expected 2, got %d", code)
	}
	if code := Run(context.Background(), "", nil, &out, nil); code != 2 {
		t.Fatalf("empty root expected 2, got %d", code)
	}
	if code := Run(context.Background(), "/tmp", []string{"--bad-flag"}, &out, &errBuf); code != 2 {
		t.Fatalf("bad flag expected 2, got %d", code)
	}

	// Built-in --selftest exercises fixtures + gitignore carve-out.
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), "/tmp", []string{"--selftest"}, &out, &errBuf); code != 0 {
		t.Fatalf("--selftest expected 0, got %d (stderr=%s)", code, errBuf.String())
	}

	// Clean tree with 5 subdirs -> exit 0.
	root := t.TempDir()
	testsDir := filepath.Join(root, "tests")
	if err := os.MkdirAll(testsDir, 0o755); err != nil {
		t.Fatalf("mkdir tests: %v", err)
	}
	subdirs := []string{"a", "b", "c", "d", "e"}
	var rows strings.Builder
	rows.WriteString("# tests\n\n| Dir | Info |\n|---|---|\n")
	for _, d := range subdirs {
		if err := os.Mkdir(filepath.Join(testsDir, d), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
		rows.WriteString("| `" + d + "/` | desc |\n")
	}
	// Hidden dir must be ignored.
	if err := os.Mkdir(filepath.Join(testsDir, ".hidden"), 0o755); err != nil {
		t.Fatalf("mkdir .hidden: %v", err)
	}
	readmePath := filepath.Join(testsDir, "README.md")
	if err := os.WriteFile(readmePath, []byte(rows.String()), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, nil, &out, &errBuf); code != 0 {
		t.Fatalf("clean Run expected 0, got %d (stderr=%s)", code, errBuf.String())
	}

	// Concurrent Runs under -race.
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var o, e bytes.Buffer
			if code := Run(context.Background(), root, nil, &o, &e); code != 0 {
				t.Errorf("concurrent Run got %d: %s", code, e.String())
			}
		}()
	}
	wg.Wait()

	// Drift (extra dir not documented) -> exit 1.
	if err := os.Mkdir(filepath.Join(testsDir, "undoc"), 0o755); err != nil {
		t.Fatalf("mkdir undoc: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), root, nil, &out, &errBuf); code != 1 {
		t.Fatalf("drift Run expected 1, got %d", code)
	}

	// Collapsed scan (< minSubdirs) -> exit 2.
	smallRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(smallRoot, "tests", "onlyone"), 0o755); err != nil {
		t.Fatalf("mkdir small: %v", err)
	}
	if code := Run(context.Background(), smallRoot, nil, &out, &errBuf); code != 2 {
		t.Fatalf("collapsed scan expected 2, got %d", code)
	}

	// Cancelled ctx -> exit 2.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := Run(cctx, root, nil, &out, &errBuf); code != 2 {
		t.Fatalf("cancelled ctx expected 2, got %d", code)
	}
}

func FuzzDocumentedSubdirsAndFences(f *testing.F) {
	f.Add("| `alpha/` | desc |\n```\n| `skip/` | ex |\n```\n")
	f.Add("~~~\n| `tilde/` | ex |\n~~~\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, md string) {
		outside := linesOutsideCodeFences(md)
		if len(outside) > strings.Count(md, "\n")+1 {
			t.Fatalf("outside lines exceeded total lines")
		}
		docs := documentedSubdirs(md)
		for name := range docs {
			if name == "" || strings.Contains(name, "/") {
				t.Fatalf("invalid documented subdir %q", name)
			}
		}
	})
}
