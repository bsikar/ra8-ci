// SPDX-License-Identifier: MIT

package catalog

import (
	"errors"
	"testing"
)

func TestRegenDriftRunsTheFullGeneratorSet(t *testing.T) {
	const path = "scripts/checks/check_regen_drift.sh"
	step := Step{Name: "regen", Program: DispatchShell, Args: []string{path}}
	if err := ValidateStepDispatch(step); err != nil {
		t.Fatalf("full regeneration gate was rejected: %v", err)
	}
	step.Args = append(step.Args, "--only")
	if err := ValidateStepDispatch(step); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("empty generator selection must be refused, got %v", err)
	}
}

func TestMultiarchPortsScriptDispatch(t *testing.T) {
	const path = "scripts/checks/check_multiarch_ports.sh"
	step := Step{Name: "check-multiarch-ports", Program: DispatchShell, Args: []string{path, "--require-qemu"}}
	if err := ValidateStepDispatch(step); err != nil {
		t.Fatalf("multiarch-ports --require-qemu was rejected: %v", err)
	}
	bad := Step{Name: "check-multiarch-ports", Program: DispatchShell, Args: []string{path, "--unknown"}}
	if err := ValidateStepDispatch(bad); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("unknown multiarch-ports flag must be refused, got %v", err)
	}
}
