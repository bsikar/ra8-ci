// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"path/filepath"
	"testing"
)

func TestRepositoryCatalogManifestIsValidAndCoversReviewedTools(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	_, _, cat, err := DiscoverLocal(repoRoot)
	if err != nil {
		t.Fatalf("DiscoverLocal(%q): %v", repoRoot, err)
	}

	// Verify test-suites uses zig build test-codecs and does not carry retired test-soup.
	testSuites, ok := cat.Task("test-suites")
	if !ok {
		t.Fatal("catalog missing required task test-suites")
	}
	sawCodecs := false
	for _, step := range testSuites.Steps {
		if step.Program == DispatchZig && len(step.Args) >= 2 && step.Args[0] == "build" {
			if step.Args[1] == "test-codecs" {
				sawCodecs = true
			}
			if step.Args[1] == "test-soup" {
				t.Fatalf("test-suites still dispatches retired alias zig build test-soup in step %q", step.Name)
			}
		}
	}
	if !sawCodecs {
		t.Fatal("test-suites does not dispatch zig build test-codecs")
	}

	// Verify zig-rtos-module-check replaces retired zig-txm-module-check.
	if _, ok := cat.Task("zig-txm-module-check"); ok {
		t.Fatal("catalog still carries retired task zig-txm-module-check")
	}
	rtosTask, ok := cat.Task("zig-rtos-module-check")
	if !ok {
		t.Fatal("catalog missing required task zig-rtos-module-check")
	}
	if len(rtosTask.Steps) != 1 ||
		rtosTask.Steps[0].Name != "rtos-module-check" ||
		rtosTask.Steps[0].Program != DispatchZig ||
		len(rtosTask.Steps[0].Args) != 2 ||
		rtosTask.Steps[0].Args[0] != "build" ||
		rtosTask.Steps[0].Args[1] != "rtos-module-check" {
		t.Fatalf("unexpected zig-rtos-module-check steps: %+v", rtosTask.Steps)
	}

	// Verify runner-clock is wired as a reviewed catalog task with selftest + ci-scan.
	clockTask, ok := cat.Task("runner-clock")
	if !ok {
		t.Fatal("catalog missing runner-clock task")
	}
	if len(clockTask.Steps) != 2 ||
		clockTask.Steps[0].Program != "ra8ci:runner-clock" ||
		len(clockTask.Steps[0].Args) != 1 || clockTask.Steps[0].Args[0] != "--selftest" ||
		clockTask.Steps[1].Program != "ra8ci:runner-clock" ||
		len(clockTask.Steps[1].Args) != 1 || clockTask.Steps[1].Args[0] != "--ci-scan" {
		t.Fatalf("unexpected runner-clock steps: %+v", clockTask.Steps)
	}

	// Verify multiarch-ports is wired as a reviewed catalog task enforcing --require-qemu (RA8FW-1832).
	multiarchTask, ok := cat.Task("multiarch-ports")
	if !ok {
		t.Fatal("catalog missing multiarch-ports task")
	}
	if len(multiarchTask.Steps) != 1 ||
		multiarchTask.Steps[0].Program != DispatchShell ||
		len(multiarchTask.Steps[0].Args) != 2 ||
		multiarchTask.Steps[0].Args[0] != "scripts/checks/check_multiarch_ports.sh" ||
		multiarchTask.Steps[0].Args[1] != "--require-qemu" {
		t.Fatalf("unexpected multiarch-ports steps: %+v", multiarchTask.Steps)
	}

	// Verify compile-once eil-harness-build and emu-cli-canary tasks (RA8CI-377).
	if tHarness, ok := cat.Task("eil-harness-build"); !ok || len(tHarness.Steps) != 1 ||
		tHarness.Steps[0].Program != DispatchZig || len(tHarness.Steps[0].Args) != 5 ||
		tHarness.Steps[0].Args[0] != "build" || tHarness.Steps[0].Args[1] != "--build-file" ||
		tHarness.Steps[0].Args[2] != "tools/eil_harness/build.zig" ||
		tHarness.Steps[0].Args[3] != "install" || tHarness.Steps[0].Args[4] != "-Dcpu=baseline" {
		t.Fatalf("unexpected eil-harness-build task: ok=%v task=%+v", ok, tHarness)
	}
	if tCanary, ok := cat.Task("emu-cli-canary"); !ok || len(tCanary.Steps) != 1 ||
		tCanary.Steps[0].Program != DispatchZig || len(tCanary.Steps[0].Args) != 5 ||
		tCanary.Steps[0].Args[0] != "build" || tCanary.Steps[0].Args[1] != "--build-file" ||
		tCanary.Steps[0].Args[2] != "tools/eil_harness/build.zig" ||
		tCanary.Steps[0].Args[3] != "emu-cli-canary" || tCanary.Steps[0].Args[4] != "-Dbuild-cli=true" {
		t.Fatalf("unexpected emu-cli-canary task: ok=%v task=%+v", ok, tCanary)
	}

	// Verify dead C-era legacy-make task and tool are retired.
	if _, ok := cat.Task("legacy-make"); ok {
		t.Fatal("catalog still carries retired legacy-make task")
	}

	// Verify Zig EIL tasks dispatch zig build eil -Dboard=... (zero smoke.sh).
	for taskName, board := range map[string]string{
		"eil-ek-ra8d2":  "ek-ra8d2",
		"eil-fpb-ra8e1": "fpb-ra8e1",
		"eil-fpb-ra4t1": "fpb-ra4t1",
		"eil-ra8p1":     "ra8p1",
	} {
		task, ok := cat.Task(taskName)
		if !ok || len(task.Steps) < 2 || task.Steps[0].Program != DispatchZig ||
			len(task.Steps[0].Args) != 3 || task.Steps[0].Args[0] != "build" ||
			task.Steps[0].Args[1] != "eil" || task.Steps[0].Args[2] != "-Dboard="+board {
			t.Fatalf("unexpected %s steps: ok=%v task=%+v", taskName, ok, task)
		}
	}

	// Verify HIL tasks reference canonical verify.zon manifests.
	for taskName, wantManifest := range map[string]string{
		"hil-ek-ra8d2":  "examples/ek_ra8d2/blink/verify.zon",
		"hil-fpb-ra8e1": "examples/fpb_ra8e1/blink_fpb_ra8e1/verify.zon",
		"hil-fpb-ra4t1": "examples/fpb_ra4t1/blink_fpb_ra4t1/verify.zon",
	} {
		task, ok := cat.Task(taskName)
		if !ok || task.HIL == nil || task.HIL.ManifestPath != wantManifest {
			t.Fatalf("unexpected %s HIL manifest: ok=%v hil=%+v", taskName, ok, task.HIL)
		}
	}

	// Pin that every reviewed ra8ci:* tool in ReviewedToolPrograms is wired in catalog/tasks.json.
	usedTools := make(map[string]bool)
	for _, name := range cat.Names() {
		task, _ := cat.Task(name)
		for _, step := range task.Steps {
			if IsReviewedToolProgram(step.Program) {
				usedTools[step.Program] = true
			}
		}
	}
	for _, program := range ReviewedToolPrograms() {
		if !usedTools[program] {
			t.Errorf("reviewed tool %q is not wired into any task in catalog/tasks.json", program)
		}
	}
}
