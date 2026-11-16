// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/catalog"
)

const (
	shippedGateScript   = "scripts/ci.sh"
	shippedFormatTree   = "scripts/checks/format_tree.sh"
	unshippedGateScript = "scripts/checks/does_not_exist.sh"
)

// withReviewedScripts installs a temporary reviewed-script allowlist so unit
// tests of the shell-option doors can exercise their own rules while production
// defaults fail closed with an empty list.
func withReviewedScripts(t *testing.T, scripts ...string) {
	t.Helper()
	previous := dispatchableScripts
	dispatchableScripts = append([]string(nil), scripts...)
	t.Cleanup(func() { dispatchableScripts = previous })
}

func shipStep(args ...string) Step {
	return Step{Name: "gate", Program: DispatchShell, Args: args}
}

func TestNoScriptsAreAdmittedByDefault(t *testing.T) {
	if paths := ReviewedScriptPaths(); len(paths) != 0 {
		t.Fatalf("ReviewedScriptPaths() = %v, want empty fail-closed default", paths)
	}
	for _, script := range []string{shippedGateScript, shippedFormatTree, unshippedGateScript} {
		err := ValidateStepDispatch(shipStep(script))
		if err == nil {
			t.Fatalf("%q was admitted with an empty reviewed-script list", script)
		}
		for _, want := range []string{script, "not a reviewed script", "no reviewed scripts", "exit 127"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("refusal for %q must name %q: %v", script, want, err)
			}
		}
	}
}

func TestAReviewedScriptIsAdmittedWhenConfigured(t *testing.T) {
	withReviewedScripts(t, shippedGateScript, shippedFormatTree)
	for _, script := range ReviewedScriptPaths() {
		if err := checkTheScriptIsOneTheCheckoutShips(shipStep(script)); err != nil {
			t.Fatalf("%s is a reviewed script and must be admitted: %v", script, err)
		}
	}
}

func TestAScriptNothingShipsIsRefused(t *testing.T) {
	withReviewedScripts(t, shippedGateScript, shippedFormatTree)
	err := checkTheScriptIsOneTheCheckoutShips(shipStep(unshippedGateScript))
	if err == nil {
		t.Fatal("a script no reviewed list names must be refused")
	}
	for _, want := range []string{unshippedGateScript, "not a reviewed script", "exit 127", shippedGateScript} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the refusal must name %q: %v", want, err)
		}
	}
}

func TestAWellShapedPathIsNotEnough(t *testing.T) {
	step := shipStep(unshippedGateScript)
	if !ValidScriptPath(step.Args[0]) {
		t.Fatal("the fixture must be a well-shaped path, or it proves nothing")
	}
	if err := checkTheScriptIsOneTheCheckoutShips(step); err == nil {
		t.Fatal("a well-shaped path to a script nothing ships must still be refused")
	}
}

func TestAScriptOutsideTheReviewedListIsRefused(t *testing.T) {
	withReviewedScripts(t, shippedGateScript, shippedFormatTree)
	for _, path := range []string{"tools/ci/gate.sh", "scripts/ci/lib/abort.sh", "x.sh"} {
		if err := checkTheScriptIsOneTheCheckoutShips(shipStep(path)); err == nil {
			t.Fatalf("%q is not a reviewed dispatch target and must be refused", path)
		}
	}
}

func TestTheComparisonIsExact(t *testing.T) {
	withReviewedScripts(t, shippedGateScript, shippedFormatTree)
	for _, path := range []string{"./scripts/ci.sh", "scripts//ci.sh", "scripts/ci.SH", "scripts/ci.sh "} {
		if err := checkTheScriptIsOneTheCheckoutShips(shipStep(path)); err == nil {
			t.Fatalf("%q must not pass as %q", path, shippedGateScript)
		}
	}
}

func TestTheDoorStandsOnTheShellBranch(t *testing.T) {
	withReviewedScripts(t, shippedGateScript, shippedFormatTree)
	if err := ValidateStepDispatch(shipStep(unshippedGateScript)); err == nil {
		t.Fatal("ValidateStepDispatch must refuse a step dispatching an unreviewed script")
	}
	if err := ValidateStepDispatch(shipStep(shippedFormatTree)); err != nil {
		t.Fatalf("a reviewed script with no arguments must still pass: %v", err)
	}
}

func TestTheExistenceRefusalComesBeforeTheOptionDoors(t *testing.T) {
	err := ValidateStepDispatch(shipStep(unshippedGateScript, "--not-a-flag-anything-parses"))
	if err == nil {
		t.Fatal("expected a refusal")
	}
	if !strings.Contains(err.Error(), "not a reviewed script") {
		t.Fatalf("the existence door must speak first: %v", err)
	}
}

func TestAMalformedPathKeepsItsOwnRefusal(t *testing.T) {
	for _, path := range []string{"scripts/../ci.sh", "/etc/ci.sh", "-i.sh", "scripts/ci.txt"} {
		err := ValidateStepDispatch(shipStep(path))
		if err == nil {
			t.Fatalf("%q must be refused", path)
		}
		if strings.Contains(err.Error(), "not a reviewed script") {
			t.Fatalf("%q is malformed and must keep the path rule's refusal: %v", path, err)
		}
	}
}

func TestAStepWithNoScriptNeverReachesThisDoor(t *testing.T) {
	err := ValidateStepDispatch(Step{Name: "gate", Program: DispatchShell})
	if err == nil {
		t.Fatal("a shell step naming no script must be refused")
	}
	if strings.Contains(err.Error(), "not a reviewed script") {
		t.Fatalf("an empty argv is the path rule's refusal: %v", err)
	}
}

func TestAToolStepIsNotJudgedByTheScriptDoor(t *testing.T) {
	step := Step{Name: "scan", Program: "ra8ci:ascii", Args: []string{"--all"}}
	if err := ValidateStepDispatch(step); err != nil {
		t.Fatalf("a reviewed tool step must be unaffected: %v", err)
	}
}

func TestEveryReviewedScriptIsAWellShapedPath(t *testing.T) {
	seen := make(map[string]bool, len(dispatchableScripts))
	for _, script := range dispatchableScripts {
		if !ValidScriptPath(script) {
			t.Fatalf("%q is on the reviewed list but is not a well-shaped script path", script)
		}
		if seen[script] {
			t.Fatalf("%q is named twice on the reviewed list", script)
		}
		seen[script] = true
	}
}

func TestReviewedScriptPathsIsACopy(t *testing.T) {
	withReviewedScripts(t, shippedGateScript, shippedFormatTree)
	paths := ReviewedScriptPaths()
	if len(paths) == 0 {
		t.Fatal("expected configured fixture scripts")
	}
	paths[0] = "scripts/tampered.sh"
	if !IsReviewedScriptPath(dispatchableScripts[0]) {
		t.Fatal("editing the returned slice must not reach the door's list")
	}
	if IsReviewedScriptPath("scripts/tampered.sh") {
		t.Fatal("the door must not have taken the edit")
	}
}

func TestTheShippedCatalogDispatchesOnlyReviewedScripts(t *testing.T) {
	var parsed struct {
		Tasks []Task `json:"tasks"`
	}
	if err := json.Unmarshal(catalog.Manifest(), &parsed); err != nil {
		t.Fatalf("reading the shipped catalog: %v", err)
	}
	if len(parsed.Tasks) == 0 {
		t.Fatal("the shipped catalog must carry tasks, or this test proves nothing")
	}
	for _, task := range parsed.Tasks {
		for _, step := range task.Steps {
			if step.Program != DispatchShell || len(step.Args) == 0 {
				continue
			}
			if !IsReviewedScriptPath(step.Args[0]) {
				t.Fatalf("task %q step %q dispatches %q, which is not on the reviewed list",
					task.Name, step.Name, step.Args[0])
			}
		}
	}
}
