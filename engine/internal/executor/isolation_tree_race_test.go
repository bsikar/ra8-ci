// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package executor

import (
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
)

func TestCheckoutProgramGuardAndSandboxStep(t *testing.T) {
	root := t.TempDir()
	insideProg := filepath.Join(root, "tools", "evil")
	outsideProg := filepath.Join(t.TempDir(), "system-tool")

	if err := checkProgramIsOutsideTheCheckout(root, insideProg); !errors.Is(err, ErrUnsafeEnvironment) {
		t.Fatalf("program inside checkout expected ErrUnsafeEnvironment, got %v", err)
	}
	if err := checkProgramIsOutsideTheCheckout(root, outsideProg); err != nil {
		t.Fatalf("program outside checkout failed: %v", err)
	}

	// sandboxArgs with and without toolchain.
	argsNoTC := sandboxArgs(root, "")
	joined := strings.Join(argsNoTC, " ")
	if !strings.Contains(joined, "--unshare-net") || !strings.Contains(joined, "--cap-drop ALL") || strings.Contains(joined, sandboxToolchain) {
		t.Fatalf("unexpected sandboxArgs without toolchain: %s", joined)
	}
	argsWithTC := sandboxArgs(root, "/opt/toolchains/zig")
	joinedTC := strings.Join(argsWithTC, " ")
	if !strings.Contains(joinedTC, sandboxToolchain+"/bin:") || !strings.Contains(joinedTC, "--ro-bind /opt/toolchains/zig") {
		t.Fatalf("unexpected sandboxArgs with toolchain: %s", joinedTC)
	}

	// sandboxStep for dispatched gate, shell, zig, and unreviewed program.
	cfg := &sandboxConfig{toolchain: "/opt/toolchains/zig"}
	gateArgv, err := sandboxStep(root, catalog.Step{Program: "ra8ci:runner-clock", Args: []string{"--selftest"}}, cfg)
	if err != nil || !strings.Contains(strings.Join(gateArgv, " "), "exec-gate ra8ci:runner-clock --selftest") {
		t.Fatalf("sandboxStep gate failed: err=%v argv=%v", err, gateArgv)
	}
	shArgv, err := sandboxStep(root, catalog.Step{Program: catalog.DispatchShell, Args: []string{"scripts/ok.sh"}}, cfg)
	if err != nil || !strings.Contains(strings.Join(shArgv, " "), "/usr/bin/env bash scripts/ok.sh") {
		t.Fatalf("sandboxStep bash failed: err=%v argv=%v", err, shArgv)
	}
	zigArgv, err := sandboxStep(root, catalog.Step{Program: catalog.DispatchZig, Args: []string{"version"}}, cfg)
	if err != nil || !strings.Contains(strings.Join(zigArgv, " "), "/usr/bin/env zig version") {
		t.Fatalf("sandboxStep zig failed: err=%v argv=%v", err, zigArgv)
	}
	if _, err := sandboxStep(root, catalog.Step{Program: "curl"}, cfg); !errors.Is(err, ErrUnreviewedTask) {
		t.Fatalf("unreviewed sandbox program expected ErrUnreviewedTask, got %v", err)
	}

	// Concurrent checks under -race.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := checkProgramIsOutsideTheCheckout(root, outsideProg); err != nil {
				t.Errorf("concurrent outside check: %v", err)
			}
			if _, err := sandboxStep(root, catalog.Step{Program: catalog.DispatchShell, Args: []string{"a.sh"}}, cfg); err != nil {
				t.Errorf("concurrent sandboxStep: %v", err)
			}
		}()
	}
	wg.Wait()
}

func FuzzSandboxArgsAndCheckoutGuard(f *testing.F) {
	f.Add("/tmp/root", "/tmp/root/bin/tool")
	f.Add("/tmp/root", "/usr/bin/bash")
	f.Add("", "")
	f.Fuzz(func(_ *testing.T, root, prog string) {
		_ = sandboxArgs(root, prog)
		if root != "" && prog != "" {
			_ = checkProgramIsOutsideTheCheckout(root, prog)
		}
	})
}
