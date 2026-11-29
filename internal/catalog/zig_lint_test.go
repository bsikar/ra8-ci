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
