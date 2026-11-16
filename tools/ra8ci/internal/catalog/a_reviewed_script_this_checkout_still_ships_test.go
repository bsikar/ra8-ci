// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/bsikar/ra8ci/internal/testfirmwaretree"
)

// Every script on the reviewed list must exist in a live firmware checkout when
// RA8CI_FIRMWARE_ROOT is set. While dispatchableScripts is empty, verify that
// neither the reviewed list nor the shipped catalog names any shell script.
func TestEveryReviewedScriptExistsInFirmwareCheckout(t *testing.T) {
	paths := ReviewedScriptPaths()
	if len(paths) == 0 {
		return
	}
	root := testfirmwaretree.Root(t)
	for _, script := range paths {
		info, err := os.Stat(filepath.Join(root, filepath.FromSlash(script)))
		if err != nil {
			t.Fatalf("reviewed script %q is not in firmware checkout: %v", script, err)
		}
		if !info.Mode().IsRegular() {
			t.Fatalf("reviewed script %q is not a regular file", script)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
			t.Fatalf("reviewed script %q is not executable, so bash dispatch would fail on a runner", script)
		}
		if info.Size() == 0 {
			t.Fatalf("reviewed script %q is empty", script)
		}
	}
}

func TestTheShippedCatalogDispatchesNoDeadShellScripts(t *testing.T) {
	definitions, err := Load()
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	for _, name := range definitions.Names() {
		task, found := definitions.Task(name)
		if !found {
			t.Fatalf("task %q vanished between listing and lookup", name)
		}
		for _, step := range task.Steps {
			if step.Program != DispatchShell || len(step.Args) == 0 {
				continue
			}
			script := step.Args[0]
			if !IsReviewedScriptPath(script) {
				t.Fatalf("task %q step %q dispatches unreviewed script %q", name, step.Name, script)
			}
		}
	}
}
