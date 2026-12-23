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
