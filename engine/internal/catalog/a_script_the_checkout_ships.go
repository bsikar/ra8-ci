// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"fmt"
	"strings"
)

// The shell mirror of checkToolProgramExists, and the door that was missing
// from this branch while six others judged what a step hands a script.
//
// The tool branch settles WHICH program a step names before it judges a single
// argument: checkToolProgramExists refuses an ra8ci: name no runner implements,
// because a name outside the reviewed eighteen fails on every runner as a
// missing tool. The shell branch had no such door. ValidScriptPath judges only
// SHAPE: relative, slash separated, no traversal, no shell metacharacter, .sh,
// inside the checkout. Every one of those holds for scripts/checks/typo.sh, for
// tools/ci/gate.sh, and for a path naming a script that was renamed a year ago.
// Such a step was admitted, digested, shipped under a reviewed digest, and the
// mistake surfaced only on a runner, where bash answers a path it cannot open
// with "No such file or directory" and exit 127, having run nothing, once per
// dispatch, forever, on every runner that takes the task.
//
// That is strictly worse than the tool case it mirrors. A withdrawn tool at
// least leaves a name a reader can search for; a script path is free text that
// looks right until somebody opens the checkout at that revision.
//
// RESTATED, NOT READ OFF DISK, for the same reason every other table on this
// seam is restated: catalog review admits a manifest, and the checkout it is
// admitted against is not the checkout it will run in. Walking the filesystem
// here would judge the reviewer's working tree, which is exactly the fact that
// does not travel with the digest. What travels is the list, and the list is
// the review decision.
//
// THE LIST IS THE REVIEW DECISION. The entries below are the firmware scripts
// the catalog dispatches today: scripts/builders/build_host_tools.sh builds the
// host tools, scripts/builders/all_examples.sh cross-builds the example set,
// scripts/emu/smoke.sh boots the built firmware ELFs on the board emulator
// (the EIL entry point: it owns the app list, the per-app build and the
// summary), and tests/build_tests.sh with tests/run_tests.sh remain
// dispatchable for older checkouts while test-suites runs zig build directly. tools/validation/suites.sh,
// tools/validation/windows_suites.sh, tools/validation/debug_conformance.sh,
// and tools/validation/provisioning.sh run the emulator's validation,
// debug-conformance, and provisioning suites (RA8CI-169, RA8CI-190; the
// wrappers live in the emulator checkout the tasks run against). Adding a
// script is an engine change beside the
// tasks.json change that dispatches it; keeping the two together is what
// stops a reviewed digest from naming a script no runner ships.
var dispatchableScripts = []string{
	"scripts/builders/build_host_tools.sh",
	"scripts/builders/all_examples.sh",
	"scripts/checks/check_multiarch_ports.sh",
	"scripts/checks/check_regen_drift.sh",
	"scripts/emu/smoke.sh",
	"scripts/hil/jlink_memprobe.sh",
	"tests/build_tests.sh",
	"tests/run_tests.sh",
	"tools/validation/debug_conformance.sh",
	"tools/validation/provisioning.sh",
	"tools/validation/suites.sh",
	"tools/validation/windows_suites.sh",
}

// ReviewedScriptPaths returns every script a reviewed step may dispatch.
func ReviewedScriptPaths() []string {
	return append([]string(nil), dispatchableScripts...)
}

// IsReviewedScriptPath reports whether a path is one review has admitted as a
// dispatch target.
func IsReviewedScriptPath(path string) bool {
	for _, candidate := range dispatchableScripts {
		if path == candidate {
			return true
		}
	}
	return false
}

// checkTheScriptIsOneTheCheckoutShips refuses a reviewed step dispatching a
// script outside the reviewed list. It runs before the option doors because a
// script nothing ships has no argument contract to judge: refusing its argv
// first would name the wrong mistake.
//
// Like checkToolProgramExists, this is an ADMISSION rule applied where a
// manifest is read, not a re-check against a task already persisted under a
// reviewed digest. A task admitted while its script existed keeps running if
// the script is later removed, and the removal is what has to re-review it.
func checkTheScriptIsOneTheCheckoutShips(step Step) error {
	script := step.Args[0]
	if IsReviewedScriptPath(script) {
		return nil
	}
	if len(dispatchableScripts) == 0 {
		return fmt.Errorf("%w: step %q dispatches %q, which is not a reviewed script; %s dispatches no reviewed scripts, and an unreviewed path answers %q and exit 127 on every runner, having run nothing",
			ErrInvalidCatalog, step.Name, script, DispatchShell, "No such file or directory")
	}
	return fmt.Errorf("%w: step %q dispatches %q, which is not a reviewed script; %s dispatches %s, and a path outside them answers %q and exit 127 on every runner, having run nothing",
		ErrInvalidCatalog, step.Name, script, DispatchShell,
		strings.Join(dispatchableScripts, " and "), "No such file or directory")
}
