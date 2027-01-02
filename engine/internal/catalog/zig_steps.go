// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"fmt"
	"strings"
)

const (
	// DispatchZig is the Zig toolchain entrypoint admitted only for reviewed
	// `zig build <step>` targets and `zig fmt --check .`.
	DispatchZig = "zig"

	zigBuildSubcommand = "build"
	zigFmtSubcommand   = "fmt"

	reviewedEILHarnessBuildFile = "tools/eil_harness/build.zig"
)

// The reviewed `zig build <step>` targets across the supported build graphs.
//
// Bare `zig`, compiler subcommands (`zig cc`, `zig run`, `zig test`, `zig version`)
// and bare `zig build` remain refused with ErrFrontDoorProgram: an unreviewed
// Zig invocation pins the word "zig" and nothing about what the checkout
// builds. Each step listed here is a named top-level step in build.zig whose
// command graph is reviewed, and a catalog step naming one may pass only
// ["build", "<step>"] on its literal argv, with a fixed serial limit for
// the hosted lint equivalents. Build configuration arrives as typed
// -D<name>=<value> arguments declared in args_schema.defines.
var reviewedZigBuildSteps = []string{
	"abi",
	"arm",
	"eil",
	"eil-harness",
	"emu-cli-canary",
	"host-tests",
	"lint",
	"lint-test",
	"parity",
	"rtos-module-check",
	"shapes",
	"test",
	"test-c",
	"test-codecs",
	"test-zig",
	"tools",
}

// ReviewedZigBuildSteps returns every `zig build <step>` target the catalog
// admits.
func ReviewedZigBuildSteps() []string {
	return append([]string(nil), reviewedZigBuildSteps...)
}

// IsReviewedZigBuildStep reports whether step is an allowlisted `zig build`
// target.
func IsReviewedZigBuildStep(step string) bool {
	for _, candidate := range reviewedZigBuildSteps {
		if step == candidate {
			return true
		}
	}
	return false
}

// IsReviewedZigFmtArgs reports whether args is the exact read-only whole-tree
// formatting check `zig fmt --check .`.
func IsReviewedZigFmtArgs(args []string) bool {
	return len(args) == 3 && args[0] == zigFmtSubcommand && args[1] == "--check" && args[2] == "."
}

func validateZigFmtStepDispatch(step Step) error {
	if len(step.Args) < 2 || step.Args[1] != "--check" {
		return fmt.Errorf("%w: step %q runs %q without \"--check\": %w, only [\"fmt\", \"--check\", \".\"] may be dispatched",
			ErrInvalidCatalog, step.Name, DispatchZig+" "+zigFmtSubcommand, ErrFrontDoorProgram)
	}
	if len(step.Args) < 3 || step.Args[2] != "." {
		return fmt.Errorf("%w: step %q runs \"%s fmt --check\" without \".\": %w, only [\"fmt\", \"--check\", \".\"] may be dispatched",
			ErrInvalidCatalog, step.Name, DispatchZig, ErrFrontDoorProgram)
	}
	if len(step.Args) > 3 {
		return fmt.Errorf("%w: step %q passes extra argument %q to \"%s fmt --check .\"; a reviewed zig fmt step states only [\"fmt\", \"--check\", \".\"]",
			ErrInvalidCatalog, step.Name, step.Args[3], DispatchZig)
	}
	return nil
}

func validateZigStepDispatch(step Step) error {
	if len(step.Args) == 0 {
		return fmt.Errorf("%w: step %q runs bare %q with no subcommand: %w, dispatch a reviewed \"%s build <step>\" target instead",
			ErrInvalidCatalog, step.Name, DispatchZig, ErrFrontDoorProgram, DispatchZig)
	}
	if step.Args[0] == zigFmtSubcommand {
		return validateZigFmtStepDispatch(step)
	}
	if step.Args[0] != zigBuildSubcommand {
		return fmt.Errorf("%w: step %q runs \"%s %s\": %w, only reviewed \"%s build <step>\" targets or [\"fmt\", \"--check\", \".\"] may be dispatched",
			ErrInvalidCatalog, step.Name, DispatchZig, step.Args[0], ErrFrontDoorProgram, DispatchZig)
	}
	if len(step.Args) == 1 {
		return fmt.Errorf("%w: step %q runs bare \"%s build\" with no step: %w, name one of the reviewed build steps (%s)",
			ErrInvalidCatalog, step.Name, DispatchZig, ErrFrontDoorProgram, strings.Join(reviewedZigBuildSteps, ", "))
	}
	if step.Args[1] == "--build-file" {
		return validateZigSubpackageStepDispatch(step)
	}
	target := step.Args[1]
	if !IsReviewedZigBuildStep(target) {
		return fmt.Errorf("%w: step %q runs \"%s build %s\": %w, only reviewed build steps (%s) may be dispatched",
			ErrInvalidCatalog, step.Name, DispatchZig, target, ErrFrontDoorProgram, strings.Join(reviewedZigBuildSteps, ", "))
	}
	if (target == "lint" || target == "lint-test") && len(step.Args) == 3 && step.Args[2] == "-j1" {
		return nil
	}
	if target == "eil" {
		if len(step.Args) == 3 && (step.Args[2] == "-Dboard=ek-ra8d2" ||
			step.Args[2] == "-Dboard=fpb-ra8e1" || step.Args[2] == "-Dboard=fpb-ra4t1" ||
			step.Args[2] == "-Dboard=ra8p1") {
			return nil
		}
		return fmt.Errorf("%w: step %q runs %q with unreviewed EIL arguments %v: %w",
			ErrInvalidCatalog, step.Name, DispatchZig+" build eil", step.Args[2:], ErrFrontDoorProgram)
	}
	if len(step.Args) > 2 {
		return fmt.Errorf("%w: step %q passes extra argument %q to \"%s build %s\"; a reviewed zig step states only [\"build\", %q] and binds any -D options through args_schema.defines",
			ErrInvalidCatalog, step.Name, step.Args[2], DispatchZig, target, target)
	}
	return nil
}

func validateZigSubpackageStepDispatch(step Step) error {
	if len(step.Args) < 4 || step.Args[2] != reviewedEILHarnessBuildFile {
		return fmt.Errorf("%w: step %q runs unreviewed %q --build-file invocation: %w, only reviewed sub-package %q targets may be dispatched",
			ErrInvalidCatalog, step.Name, DispatchZig, ErrFrontDoorProgram, reviewedEILHarnessBuildFile)
	}
	switch step.Args[3] {
	case "install":
		if len(step.Args) == 5 && step.Args[4] == "-Dcpu=baseline" {
			return nil
		}
	case "emu-cli-canary":
		if len(step.Args) == 5 && step.Args[4] == "-Dbuild-cli=true" {
			return nil
		}
	}
	return fmt.Errorf("%w: step %q passes unreviewed sub-package arguments %v to %q: %w",
		ErrInvalidCatalog, step.Name, step.Args[3:], DispatchZig, ErrFrontDoorProgram)
}

// checkZigTaskArguments holds the argument schema and the step program in sync:
// a `zig build` task may bind only typed -D options (never positional operands
// or --flag=value options), `zig fmt --check .` takes no arguments at all, and
// typed -D options may only be declared on a `zig build` task.
func checkZigTaskArguments(task Task) error {
	for _, step := range task.Steps {
		if step.Program == DispatchZig {
			if len(task.ArgsSchema.Positional) != 0 {
				return fmt.Errorf("%w: task %q step %q dispatches %q and declares positional argument %q; a zig task may not bind positional arguments",
					ErrInvalidCatalog, task.Name, step.Name, DispatchZig, task.ArgsSchema.Positional[0])
			}
			if len(task.ArgsSchema.Flags) != 0 {
				return fmt.Errorf("%w: task %q step %q dispatches %q and declares non--D flag %q; a zig task may not bind --flag arguments",
					ErrInvalidCatalog, task.Name, step.Name, DispatchZig, task.ArgsSchema.Flags[0])
			}
			if len(task.ArgsSchema.Defines) != 0 && (len(step.Args) == 0 || step.Args[0] != zigBuildSubcommand) {
				return fmt.Errorf("%w: task %q declares -D option %q on step %q (%q %v); args_schema.defines is only valid for %q build steps",
					ErrInvalidCatalog, task.Name, task.ArgsSchema.Defines[0].Name, step.Name, step.Program, step.Args, DispatchZig)
			}
			continue
		}
		if len(task.ArgsSchema.Defines) != 0 {
			return fmt.Errorf("%w: task %q declares -D option %q on step %q (%q); args_schema.defines is only valid for %q build steps",
				ErrInvalidCatalog, task.Name, task.ArgsSchema.Defines[0].Name, step.Name, step.Program, DispatchZig)
		}
	}
	return nil
}
