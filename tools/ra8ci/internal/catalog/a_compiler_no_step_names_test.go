// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"errors"
	"strings"
	"testing"
)

// The Zig half of the task contract, stated where every other dispatch rule is
// stated. Bare `zig`, compiler subcommands (`zig cc`, `zig run`, `zig test`),
// bare `zig build`, and unreviewed `zig build <step>` targets remain refused as
// front doors with ErrFrontDoorProgram; only the reviewed build steps of
// ra8-firmware/build.zig are admitted directly.
func TestUnreviewedZigIsRefusedAsAFrontDoor(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"version"},
		{"run", "src/main.zig"},
		{"cc", "src/main.c"},
		{"build"},
		{"build", "-Doptimize=ReleaseSafe"},
		{"build", "unknown-step"},
		{"fmt"},
		{"fmt", "."},
		{"fmt", "--check"},
		{"fmt", "--check", "src"},
		{"test", "src/main.zig"},
	} {
		step := Step{Name: "zig-build", Program: "zig", Args: args}
		err := ValidateStepDispatch(step)
		if !errors.Is(err, ErrFrontDoorProgram) {
			t.Fatalf("zig %v: want ErrFrontDoorProgram, got %v", args, err)
		}
		if !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("zig %v: refusal must stay an invalid-catalog error, got %v", args, err)
		}
		if !strings.Contains(err.Error(), "zig") {
			t.Fatalf("refusal must name the program, got %v", err)
		}
	}
}

// The refusal names the front door and points at the reviewed build steps
// rather than falling through to the generic program arm.
func TestTheZigRefusalNamesTheReviewedBuildSteps(t *testing.T) {
	err := ValidateStepDispatch(Step{Name: "zig-build", Program: "zig", Args: []string{"build"}})
	if err == nil {
		t.Fatal("a step dispatching bare zig build was admitted")
	}
	if !strings.Contains(err.Error(), "reviewed build steps") {
		t.Fatalf("refusal does not name the reviewed build steps: %v", err)
	}
	if strings.Contains(err.Error(), "not \"bash\"") {
		t.Fatalf("refusal fell through to the generic program arm: %v", err)
	}
}

// A Zig build reached through a reviewed script is the shape that IS admitted,
// so the rule above refuses the front door without closing the door the
// contract actually offers. The script path is judged on its shape here; which
// scripts the checkout ships is the reviewed list's own rule.
func TestAScriptIsStillTheWayAZigBuildIsDispatched(t *testing.T) {
	if !ValidScriptPath("scripts/checks/zig_build.sh") {
		t.Fatal("a reviewed zig build script is not a valid dispatch target by shape")
	}
	if IsFrontDoorProgram(DispatchShell) {
		t.Fatalf("%q is held as a front door, which would refuse every reviewed script", DispatchShell)
	}
}
