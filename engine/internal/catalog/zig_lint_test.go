// SPDX-License-Identifier: MIT

package catalog

import (
	"errors"
	"testing"
)

func TestReviewedZigLintCommands(t *testing.T) {
	for _, target := range []string{"lint-test", "lint"} {
		step := Step{Name: target, Program: DispatchZig, Args: []string{"build", target, "-j1"}}
		if err := ValidateStepDispatch(step); err != nil {
			t.Fatalf("reviewed lint command rejected: %v", err)
		}
		step.Args[2] = "-j2"
		if err := ValidateStepDispatch(step); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("unreviewed parallelism accepted: %v", err)
		}
	}
	step := Step{Name: "test", Program: DispatchZig, Args: []string{"build", "test", "-j1"}}
	if err := ValidateStepDispatch(step); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("serial option accepted for a different build step: %v", err)
	}
}

func TestReviewedZigBuildStepsRetiresTestSoup(t *testing.T) {
	if !IsReviewedZigBuildStep("test-codecs") {
		t.Fatal("test-codecs must remain a reviewed zig build step")
	}
	codecsStep := Step{Name: "zig-test-codecs", Program: DispatchZig, Args: []string{"build", "test-codecs"}}
	if err := ValidateStepDispatch(codecsStep); err != nil {
		t.Fatalf("zig build test-codecs rejected: %v", err)
	}

	if IsReviewedZigBuildStep("test-soup") {
		t.Fatal("retired alias test-soup must not be a reviewed zig build step")
	}
	soupStep := Step{Name: "zig-test-soup", Program: DispatchZig, Args: []string{"build", "test-soup"}}
	err := ValidateStepDispatch(soupStep)
	if !errors.Is(err, ErrInvalidCatalog) || !errors.Is(err, ErrFrontDoorProgram) {
		t.Fatalf("zig build test-soup error = %v, want ErrInvalidCatalog + ErrFrontDoorProgram", err)
	}
}

func TestReviewedZigBuildStepsRenamesTxmModuleCheckToRtosModuleCheck(t *testing.T) {
	if !IsReviewedZigBuildStep("rtos-module-check") {
		t.Fatal("rtos-module-check must be a reviewed zig build step")
	}
	rtosStep := Step{Name: "rtos-module-check", Program: DispatchZig, Args: []string{"build", "rtos-module-check"}}
	if err := ValidateStepDispatch(rtosStep); err != nil {
		t.Fatalf("zig build rtos-module-check rejected: %v", err)
	}

	if IsReviewedZigBuildStep("txm-module-check") {
		t.Fatal("retired alias txm-module-check must not be a reviewed zig build step")
	}
	txmStep := Step{Name: "txm-module-check", Program: DispatchZig, Args: []string{"build", "txm-module-check"}}
	err := ValidateStepDispatch(txmStep)
	if !errors.Is(err, ErrInvalidCatalog) || !errors.Is(err, ErrFrontDoorProgram) {
		t.Fatalf("zig build txm-module-check error = %v, want ErrInvalidCatalog + ErrFrontDoorProgram", err)
	}
}

func TestReviewedZigSubpackageCommands(t *testing.T) {
	valid := [][]string{
		{"build", "--build-file", "tools/eil_harness/build.zig", "install", "-Dcpu=baseline"},
		{"build", "--build-file", "tools/eil_harness/build.zig", "emu-cli-canary", "-Dbuild-cli=true"},
	}
	for _, args := range valid {
		step := Step{Name: "subpkg", Program: DispatchZig, Args: args}
		if err := ValidateStepDispatch(step); err != nil {
			t.Fatalf("reviewed sub-package command %v rejected: %v", args, err)
		}
	}
	invalid := [][]string{
		{"build", "--build-file"},
		{"build", "--build-file", "../evil/build.zig", "install", "-Dcpu=baseline"},
		{"build", "--build-file", "tools/eil_harness/build.zig", "install"},
		{"build", "--build-file", "tools/eil_harness/build.zig", "emu-cli-canary"},
		{"build", "--build-file", "tools/eil_harness/build.zig", "run", "-Dbuild-cli=true"},
		{"build", "--build-file", "tools/eil_harness/build.zig", "emu-cli-canary", "-Dbuild-cli=true", "-j2"},
	}
	for _, args := range invalid {
		step := Step{Name: "bad-subpkg", Program: DispatchZig, Args: args}
		err := ValidateStepDispatch(step)
		if !errors.Is(err, ErrInvalidCatalog) || !errors.Is(err, ErrFrontDoorProgram) {
			t.Fatalf("sub-package command %v error = %v, want ErrInvalidCatalog + ErrFrontDoorProgram", args, err)
		}
	}
}

func TestReviewedZigEILCommands(t *testing.T) {
	for _, board := range []string{"ek-ra8d2", "fpb-ra8e1", "fpb-ra4t1", "ra8p1"} {
		step := Step{Name: "eil-run", Program: DispatchZig, Args: []string{"build", "eil", "-Dboard=" + board}}
		if err := ValidateStepDispatch(step); err != nil {
			t.Fatalf("reviewed EIL command for %s rejected: %v", board, err)
		}
	}
	for _, args := range [][]string{
		{"build", "eil"},
		{"build", "eil", "-Dboard=unknown"},
		{"build", "eil", "-Dboard=ek-ra8d2", "-j2"},
	} {
		step := Step{Name: "bad-eil", Program: DispatchZig, Args: args}
		err := ValidateStepDispatch(step)
		if !errors.Is(err, ErrInvalidCatalog) || !errors.Is(err, ErrFrontDoorProgram) {
			t.Fatalf("unreviewed EIL args %v error = %v, want ErrInvalidCatalog + ErrFrontDoorProgram", args, err)
		}
	}
}
