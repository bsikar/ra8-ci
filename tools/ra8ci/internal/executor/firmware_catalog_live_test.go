// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package executor

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/catalog"
	"github.com/bsikar/ra8ci/internal/testfirmwaretree"
)

// knownFirmwareCLintFindings lists the four C-era lint tasks whose detectors
// currently report real findings (exit 1) on un-gated C files in ra8-firmware.
// Their --selftest step must still exit 0, and their scan step may never exit
// with a usage, scope-collapse, or missing-tool error (2, -1, 127).
var knownFirmwareCLintFindings = map[string]bool{
	"assert-casts":  true,
	"gnu-attribute": true,
	"no-null":       true,
	"since":         true,
}

func TestEverySafeLocalReadOnlyCatalogTaskRunsAgainstFirmwareCheckout(t *testing.T) {
	root := testfirmwaretree.Root(t)
	cleanupRoot := recordCleanRootEntries(t, root)

	cacheRoot := t.TempDir()
	t.Setenv("ZIG_GLOBAL_CACHE_DIR", filepath.Join(cacheRoot, "global"))
	t.Setenv("ZIG_LOCAL_CACHE_DIR", filepath.Join(cacheRoot, "local"))

	headBefore, ignoredBefore := snapshotCleanFirmwareCheckout(t, root)
	definitions, err := catalog.Load()
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}

	executed := 0
	for _, name := range definitions.Names() {
		task, found := definitions.Task(name)
		if !found {
			t.Fatalf("catalog task %q vanished", name)
		}
		if task.Scope != "safe-local-read-only" || !task.SupportsOS(runtime.GOOS) {
			continue
		}
		executed++
		t.Run(name, func(t *testing.T) {
			runAndVerifyFirmwareTask(t, root, task)
		})
	}
	if executed == 0 {
		t.Fatalf("no safe-local-read-only tasks supported %s", runtime.GOOS)
	}
	cleanupRoot()
	headAfter, ignoredAfter := snapshotCleanFirmwareCheckout(t, root)
	if headAfter != headBefore || ignoredAfter != ignoredBefore {
		t.Fatalf("firmware checkout state changed: head %s->%s ignored %q->%q",
			headBefore, headAfter, ignoredBefore, ignoredAfter)
	}
}

func runAndVerifyFirmwareTask(t *testing.T, root string, task catalog.Task) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	result, err := Run(context.Background(), root, task, &stdout, &stderr)
	if err != nil {
		t.Fatalf("Run(%s) error: %v\nstdout:\n%s\nstderr:\n%s", task.Name, err, stdout.String(), stderr.String())
	}
	if result.TimedOut || result.Cancelled {
		t.Fatalf("Run(%s) timedOut=%v cancelled=%v", task.Name, result.TimedOut, result.Cancelled)
	}
	if len(result.Steps) != len(task.Steps) {
		t.Fatalf("Run(%s) ran %d/%d steps (exit=%d)\nstdout:\n%s\nstderr:\n%s",
			task.Name, len(result.Steps), len(task.Steps), result.ExitCode, stdout.String(), stderr.String())
	}
	for i, stepResult := range result.Steps {
		declared := task.Steps[i]
		isSelftest := len(declared.Args) == 1 && declared.Args[0] == "--selftest"
		if isSelftest || declared.Program == catalog.DispatchZig || !knownFirmwareCLintFindings[task.Name] {
			if stepResult.ExitCode != 0 {
				t.Fatalf("task %s step %s (%s %v) exit=%d, want 0\nstdout:\n%s\nstderr:\n%s",
					task.Name, stepResult.Name, declared.Program, declared.Args,
					stepResult.ExitCode, stdout.String(), stderr.String())
			}
			continue
		}
		if stepResult.ExitCode != 0 && stepResult.ExitCode != 1 {
			t.Fatalf("task %s C-lint step %s exit=%d, want 0 or 1\nstdout:\n%s\nstderr:\n%s",
				task.Name, stepResult.Name, stepResult.ExitCode, stdout.String(), stderr.String())
		}
	}
}

func snapshotCleanFirmwareCheckout(t *testing.T, root string) (string, string) {
	t.Helper()
	headOut, err := exec.Command("git", "-C", root, "rev-parse", "--verify", "HEAD^{commit}").CombinedOutput()
	if err != nil {
		t.Fatalf("git rev-parse HEAD in %s: %v (%s)", root, err, strings.TrimSpace(string(headOut)))
	}
	statusOut, err := exec.Command(
		"git", "-C", root, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=all",
	).CombinedOutput()
	if err != nil {
		t.Fatalf("git status in %s: %v (%s)", root, err, strings.TrimSpace(string(statusOut)))
	}
	if len(statusOut) != 0 {
		t.Fatalf("firmware checkout %s is dirty: %q", root, string(statusOut))
	}
	ignoredOut, err := exec.Command(
		"git", "-C", root, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored=matching", "--ignore-submodules=all",
	).CombinedOutput()
	if err != nil {
		t.Fatalf("git status --ignored in %s: %v (%s)", root, err, strings.TrimSpace(string(ignoredOut)))
	}
	return strings.TrimSpace(string(headOut)), string(ignoredOut)
}

func recordCleanRootEntries(t *testing.T, root string) func() {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", root, err)
	}
	existing := make(map[string]bool, len(entries))
	for _, entry := range entries {
		existing[entry.Name()] = true
	}
	cleanup := func() {
		after, readErr := os.ReadDir(root)
		if readErr != nil {
			return
		}
		for _, entry := range after {
			if !existing[entry.Name()] {
				_ = os.RemoveAll(filepath.Join(root, entry.Name()))
			}
		}
	}
	t.Cleanup(cleanup)
	return cleanup
}
