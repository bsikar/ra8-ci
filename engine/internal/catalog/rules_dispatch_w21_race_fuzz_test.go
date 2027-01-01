// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func w21BuildValidTask(name string) Task {
	return Task{
		Name:            name,
		Version:         1,
		Tier:            "required",
		Scope:           "safe-local-read-only",
		OS:              []string{"linux", "windows"},
		Capabilities:    []string{},
		ArgsSchema:      ArgsSchema{Positional: []string{}, Flags: []string{}},
		DeadlineSeconds: 60,
		BoardPolicy:     "none",
		Steps: []Step{
			{Name: "clock", Program: "ra8ci:runner-clock", Args: []string{"--selftest"}},
		},
		Outputs:       []string{},
		Retry:         RetryPolicy{MaxAttempts: 1},
		ResourceHints: ResourceHints{},
	}
}

func w21ValidHILTask() Task {
	return Task{
		Name:            "hil-ek-ra8d2-w21",
		Version:         1,
		Tier:            "required",
		Scope:           "hil",
		OS:              []string{"linux"},
		Capabilities:    []string{},
		ArgsSchema:      ArgsSchema{Positional: []string{}, Flags: []string{}},
		DeadlineSeconds: 180,
		BoardPolicy:     "exclusive",
		Steps: []Step{
			{Name: "observe", Program: "ra8ci:runner-clock", Args: []string{"--selftest"}},
		},
		Outputs:       []string{},
		Retry:         RetryPolicy{MaxAttempts: 1},
		ResourceHints: ResourceHints{},
		HIL: &HILTask{
			BoardID:                    "ek-ra8d2-01",
			BoardModel:                 "EK-RA8D2",
			ManifestPath:               "examples/ek_ra8d2/hil.conf",
			ProgramFamily:              "demo",
			ObservationStep:            "observe",
			Mode:                       "alive",
			FlashRestoreSeconds:        30,
			TimeoutDeclared:            true,
			TimeoutSeconds:             60,
			SafetyMaximumSeconds:       120,
			HandoffSafeStepSeconds:     90,
			HandoffRestoreProbeSeconds: 45,
			Artifact: HILArtifact{
				FromTask: "build-ek-ra8d2",
				Path:     "examples/ek_ra8d2/build/ek_ra8d2.elf",
			},
		},
	}
}

func TestCatalogLoadAccessorsAndSchemaEdgesW21(t *testing.T) {
	// HILTask.HandoffSafetyBound: undeclared vs declared.
	var emptyHIL HILTask
	if emptyHIL.HandoffSafetyBound() != 0 {
		t.Fatalf("undeclared HandoffSafetyBound = %v, want 0", emptyHIL.HandoffSafetyBound())
	}
	h := HILTask{HandoffSafeStepSeconds: 40, HandoffRestoreProbeSeconds: 20}
	if h.HandoffSafetyBound() != 60*time.Second {
		t.Fatalf("declared HandoffSafetyBound = %v, want 60s", h.HandoffSafetyBound())
	}

	// Load / LoadExternal env paths.
	t.Setenv("RA8_CI_CATALOG_FILE", "")
	t.Setenv("RA8_CI_CATALOG_SHA256", "")
	if raw, cat, err := LoadExternal(); raw != nil || cat != nil || err != nil {
		t.Fatalf("unset LoadExternal = (%v, %v, %v)", raw, cat, err)
	}
	if _, err := Load(); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("unset Load err = %v, want ErrInvalidCatalog", err)
	}
	t.Setenv("RA8_CI_CATALOG_FILE", "relative/tasks.json")
	t.Setenv("RA8_CI_CATALOG_SHA256", strings.Repeat("a", 64))
	if _, _, err := LoadExternal(); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("relative path LoadExternal err = %v", err)
	}
	t.Setenv("RA8_CI_CATALOG_FILE", filepath.Join(t.TempDir(), "missing.json"))
	t.Setenv("RA8_CI_CATALOG_SHA256", "not-a-digest")
	if _, _, err := LoadExternal(); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("bad digest LoadExternal err = %v", err)
	}
	t.Setenv("RA8_CI_CATALOG_SHA256", strings.Repeat("a", 64))
	if _, _, err := LoadExternal(); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("missing file LoadExternal err = %v", err)
	}

	// Build a valid manifest with a zig task with defines + safe-local task.
	raw := []byte(`{"schema_version":1,"tasks":[` +
		`{"name":"clock-w21","version":1,"tier":"required","scope":"safe-local-read-only","os":["linux","windows"],"capabilities":[],"args_schema":{"positional":[],"flags":[]},"deadline_seconds":30,"board_policy":"none","steps":[{"name":"clock","program":"ra8ci:runner-clock","args":["--selftest"]}],"outputs":[],"retry":{"max_attempts":1},"resource_hints":{}},` +
		`{"name":"zig-build-w21","version":1,"tier":"required","scope":"runner","os":["linux","windows"],"capabilities":[],"args_schema":{"positional":[],"flags":[],"defines":[{"name":"optimize","type":"enum","values":["Debug","ReleaseSafe"]},{"name":"verbose","type":"bool"}]},"deadline_seconds":120,"board_policy":"none","steps":[{"name":"test","program":"zig","args":["build","test"]}],"outputs":[],"retry":{"max_attempts":1},"resource_hints":{}}` +
		`]}`)
	canon, err := CanonicalJSON(raw)
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	sum := sha256.Sum256(canon)
	digest := hex.EncodeToString(sum[:])

	catFile := filepath.Join(t.TempDir(), "tasks.json")
	if err := os.WriteFile(catFile, raw, 0o600); err != nil {
		t.Fatalf("write tasks.json: %v", err)
	}
	t.Setenv("RA8_CI_CATALOG_FILE", catFile)
	t.Setenv("RA8_CI_CATALOG_SHA256", digest)
	cat, err := Load()
	if err != nil {
		t.Fatalf("Load valid: %v", err)
	}
	if cat.Digest() != digest {
		t.Fatalf("Digest = %q, want %q", cat.Digest(), digest)
	}
	names := cat.Names()
	if len(names) != 2 || names[0] != "clock-w21" || names[1] != "zig-build-w21" {
		t.Fatalf("Names = %v", names)
	}
	clockTask, ok := cat.Task("clock-w21")
	if !ok || !clockTask.IsSafeLocal() || !clockTask.SupportsOS("linux") || !clockTask.SupportsCurrentOS() || clockTask.SupportsOS("plan9") {
		t.Fatalf("clockTask accessors failed: %+v", clockTask)
	}
	if _, found := cat.Task("nonexistent"); found {
		t.Fatal("nonexistent task should not be found")
	}
	zigTask, _ := cat.Task("zig-build-w21")
	writeTask := clockTask
	writeTask.Scope = "safe-local-write-working-tree"
	if !clockTask.WorkerScopeAllowed(false) || !clockTask.WorkerScopeAllowed(true) ||
		writeTask.WorkerScopeAllowed(false) || !writeTask.WorkerScopeAllowed(true) ||
		zigTask.WorkerScopeAllowed(false) || zigTask.WorkerScopeAllowed(true) {
		t.Fatal("WorkerScopeAllowed mismatch")
	}

	// Digest mismatch on Parse.
	badDigest := strings.Repeat("0", 64)
	if badDigest == digest {
		badDigest = strings.Repeat("1", 64)
	}
	if _, err := Parse(raw, badDigest); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("Parse digest mismatch = %v, want ErrDigestMismatch", err)
	}

	// Duplicate JSON key, trailing token, missing required fields, bad args_schema defines.
	badManifests := []string{
		`{"schema_version":1,"schema_version":1,"tasks":[]}`,
		`{"schema_version":1,"tasks":[]} trailing`,
		`{"schema_version":1,"tasks":{}}`,
		`{"schema_version":1,"tasks":[{"name":"t"}]}`,
	}
	for i, bad := range badManifests {
		if _, err := CanonicalJSON([]byte(bad)); err == nil && i < 2 {
			t.Fatalf("badManifest[%d] CanonicalJSON expected error", i)
		}
		if err := requireManifestFields([]byte(bad)); err == nil && i >= 2 {
			t.Fatalf("badManifest[%d] requireManifestFields expected error", i)
		}
	}
	badArgsSchemas := []string{
		`not-json`,
		`{"positional":[]}`,
		`{"positional":{},"flags":[]}`,
		`{"positional":[],"flags":[],"defines":{}}`,
		`{"positional":[],"flags":[],"defines":[{"name":"x"}]}`,
		`{"positional":[],"flags":[],"defines":[{"name":"x","type":"enum","values":{}}]}`,
	}
	for i, bs := range badArgsSchemas {
		if err := requireArgsSchemaFields(json.RawMessage(bs)); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("badArgsSchemas[%d] = %v, want ErrInvalidCatalog", i, err)
		}
	}

	// HIL task metadata, handoff bounds, and cloneTask deep copy.
	hilTask := w21ValidHILTask()
	if err := ValidateTask(hilTask); err != nil {
		t.Fatalf("ValidateTask(valid HIL) = %v", err)
	}
	if hilTask.WorkerScopeAllowed(true) {
		t.Fatal("HIL task must not be worker-scope allowed")
	}
	cloned := cloneTask(hilTask)
	cloned.HIL.BoardID = "mutated"
	if hilTask.HIL.BoardID == "mutated" {
		t.Fatal("cloneTask did not deep-copy HIL pointer")
	}
	badHIL := w21ValidHILTask()
	badHIL.HIL.HandoffSafeStepSeconds = 200
	if err := ValidateReviewedTask(badHIL); err == nil {
		t.Fatal("safe step exceeding deadline must fail")
	}
	badHIL2 := w21ValidHILTask()
	badHIL2.HIL.TimeoutSeconds = 200
	if err := ValidateReviewedTask(badHIL2); err == nil {
		t.Fatal("observation timeout exceeding deadline must fail")
	}
	badHIL3 := w21ValidHILTask()
	badHIL3.HIL.HandoffRestoreProbeSeconds = 10
	if err := ValidateReviewedTask(badHIL3); err == nil {
		t.Fatal("restore probe below flash restore must fail")
	}
	badHIL4 := w21ValidHILTask()
	badHIL4.HIL.HandoffSafeStepSeconds = 20
	if err := ValidateReviewedTask(badHIL4); err == nil {
		t.Fatal("safe step below observation timeout must fail")
	}
	badHIL5 := w21ValidHILTask()
	badHIL5.HIL.BoardModel = "bad\nmodel"
	if err := ValidateReviewedTask(badHIL5); err == nil {
		t.Fatal("invalid board model must fail")
	}
	badHIL6 := w21ValidHILTask()
	badHIL6.HIL.ManifestPath = "../escape/hil.conf"
	if err := ValidateReviewedTask(badHIL6); err == nil {
		t.Fatal("traversal manifest path must fail")
	}

	// CanonicalDigest & readRegularBoundedFile error paths.
	if gotDig, err := CanonicalDigest(raw); err != nil || gotDig != digest {
		t.Fatalf("CanonicalDigest(raw) = (%q, %v), want %q", gotDig, err, digest)
	}
	if _, err := CanonicalDigest([]byte(`{invalid`)); err == nil {
		t.Fatal("CanonicalDigest(invalid) must fail")
	}
	if _, err := readRegularBoundedFile(t.TempDir(), 1024); err == nil {
		t.Fatal("readRegularBoundedFile on directory must fail")
	}
	_ = runtime.GOOS
}

func TestCatalogProgramsZigDefinesAndPolicyDoorsW21(t *testing.T) {
	// FrontDoorPrograms & ValidScriptPath.
	fds := FrontDoorPrograms()
	if len(fds) < 5 || !IsFrontDoorProgram("just") || !IsFrontDoorProgram("make") || IsFrontDoorProgram("bash") {
		t.Fatalf("FrontDoorPrograms/IsFrontDoorProgram mismatch: %v", fds)
	}
	invalidScripts := []string{
		"",
		"scripts/ci.py",
		"/scripts/ci.sh",
		"-flag.sh",
		"scripts/a;b.sh",
		"scripts/\x7f.sh",
		strings.Repeat("a/", MaxScriptPathSegments+1) + "b.sh",
		"scripts/../ci.sh",
		"scripts/./ci.sh",
		"scripts//ci.sh",
		"scripts/.sh",
	}
	for _, s := range invalidScripts {
		if ValidScriptPath(s) {
			t.Fatalf("ValidScriptPath(%q) = true, want false", s)
		}
	}
	if !ValidScriptPath("scripts/ci.sh") {
		t.Fatal("ValidScriptPath(scripts/ci.sh) = false")
	}

	// ValidateStepDispatch error branches.
	dispatchCases := []Step{
		{Name: "empty", Program: ""},
		{Name: "space", Program: " bash "},
		{Name: "frontdoor", Program: "make", Args: []string{"all"}},
		{Name: "path", Program: "./scripts/ci.sh"},
		{Name: "unknown", Program: "python3", Args: []string{"-V"}},
		{Name: "unktool", Program: "ra8ci:nonexistent-tool"},
		{Name: "badtoolname", Program: "ra8ci:BAD NAME"},
		{Name: "barebash", Program: "bash"},
		{Name: "badscript", Program: "bash", Args: []string{"../evil.sh"}},
	}
	for _, st := range dispatchCases {
		if err := ValidateStepDispatch(st); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("ValidateStepDispatch(%+v) = %v, want ErrInvalidCatalog", st, err)
		}
	}

	// Zig fmt & zig build step dispatch + checkZigTaskArguments.
	if !IsReviewedZigFmtArgs([]string{"fmt", "--check", "."}) || IsReviewedZigFmtArgs([]string{"fmt", "."}) {
		t.Fatal("IsReviewedZigFmtArgs mismatch")
	}
	zigBadSteps := []Step{
		{Name: "bare", Program: "zig"},
		{Name: "badsub", Program: "zig", Args: []string{"run", "main.zig"}},
		{Name: "barebuild", Program: "zig", Args: []string{"build"}},
		{Name: "badtarget", Program: "zig", Args: []string{"build", "evil-step"}},
		{Name: "extraarg", Program: "zig", Args: []string{"build", "test", "-Dfoo=bar"}},
		{Name: "fmtnocheck", Program: "zig", Args: []string{"fmt", "."}},
		{Name: "fmtnodot", Program: "zig", Args: []string{"fmt", "--check", "src"}},
		{Name: "fmtextra", Program: "zig", Args: []string{"fmt", "--check", ".", "extra"}},
	}
	for _, st := range zigBadSteps {
		if err := ValidateStepDispatch(st); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("zig ValidateStepDispatch(%+v) = %v", st, err)
		}
	}
	if err := ValidateStepDispatch(Step{Name: "lint", Program: "zig", Args: []string{"build", "lint", "-j1"}}); err != nil {
		t.Fatalf("zig build lint -j1 = %v", err)
	}
	if err := ValidateStepDispatch(Step{Name: "fmt", Program: "zig", Args: []string{"fmt", "--check", "."}}); err != nil {
		t.Fatalf("zig fmt --check . = %v", err)
	}

	// checkZigTaskArguments violations.
	zigTaskPos := w21BuildValidTask("zig-pos")
	zigTaskPos.Steps = []Step{{Name: "z", Program: "zig", Args: []string{"build", "test"}}}
	zigTaskPos.ArgsSchema.Positional = []string{"p"}
	if err := checkZigTaskArguments(zigTaskPos); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("zig positional err = %v", err)
	}
	zigTaskFlag := w21BuildValidTask("zig-flag")
	zigTaskFlag.Steps = []Step{{Name: "z", Program: "zig", Args: []string{"build", "test"}}}
	zigTaskFlag.ArgsSchema.Flags = []string{"f"}
	if err := checkZigTaskArguments(zigTaskFlag); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("zig flag err = %v", err)
	}
	zigFmtDef := w21BuildValidTask("zig-fmt-def")
	zigFmtDef.Steps = []Step{{Name: "z", Program: "zig", Args: []string{"fmt", "--check", "."}}}
	zigFmtDef.ArgsSchema.Defines = []DefineOption{{Name: "opt", Type: "bool"}}
	if err := checkZigTaskArguments(zigFmtDef); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("zig fmt defines err = %v", err)
	}
	nonZigDef := w21BuildValidTask("nonzig-def")
	nonZigDef.ArgsSchema.Defines = []DefineOption{{Name: "opt", Type: "bool"}}
	if err := checkZigTaskArguments(nonZigDef); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("non-zig defines err = %v", err)
	}

	// zig_defines helpers.
	if ValidDefineToken("") || ValidDefineToken("-bad") || ValidDefineToken("bad space") || !ValidDefineToken("optimize_mode-1") {
		t.Fatal("ValidDefineToken mismatch")
	}
	enumOpt := DefineOption{Name: "optimize", Type: "enum", Values: []string{"Debug", "ReleaseSafe"}}
	boolOpt := DefineOption{Name: "verbose", Type: "bool"}
	intOpt := DefineOption{Name: "jobs", Type: "int"}
	if ValidDefineValue(enumOpt, "Invalid") || !ValidDefineValue(enumOpt, "ReleaseSafe") ||
		ValidDefineValue(boolOpt, "maybe") || !ValidDefineValue(boolOpt, "true") ||
		ValidDefineValue(intOpt, "-1") || ValidDefineValue(intOpt, "01") || !ValidDefineValue(intOpt, "4") {
		t.Fatal("ValidDefineValue mismatch")
	}
	if n, ok := defineNameArgvClaims("-Dopt=val"); !ok || n != "opt" {
		t.Fatalf("defineNameArgvClaims(-Dopt=val) = (%q, %v)", n, ok)
	}
	if n, ok := defineNameArgvClaims("-Dflag"); !ok || n != "flag" {
		t.Fatalf("defineNameArgvClaims(-Dflag) = (%q, %v)", n, ok)
	}
	if _, ok := defineNameArgvClaims("--not-d"); ok {
		t.Fatal("defineNameArgvClaims(--not-d) should be false")
	}
	badDefs := [][]DefineOption{
		{{Name: "1bad", Type: "bool"}},
		{{Name: "dup", Type: "bool"}, {Name: "dup", Type: "bool"}},
		{{Name: "b", Type: "bool", Values: []string{"true"}}},
		{{Name: "e", Type: "enum"}},
		{{Name: "e", Type: "enum", Values: []string{"A", "A"}}},
		{{Name: "e", Type: "enum", Values: []string{"-bad"}}},
		{{Name: "s", Type: "int", Values: []string{"1"}}},
		{{Name: "u", Type: "unknown"}},
	}
	for i, d := range badDefs {
		if err := validateDeclaredDefines(d, map[string]bool{}); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("badDefs[%d] = %v", i, err)
		}
	}

	// Script mode, companion, option values, reporting modes, and bound script args doors.
	if ignores, ok := ScriptModeIgnoring("scripts/ci.sh", "single-gate"); !ok || len(ignores) != 3 {
		t.Fatalf("ScriptModeIgnoring(single-gate) = (%v, %v)", ignores, ok)
	}
	if _, ok := ScriptModeIgnoring("scripts/unknown.sh", "single-gate"); ok {
		t.Fatal("unknown script should not have ignored modes")
	}
	if _, ok := ScriptModeIgnoring("scripts/ci.sh", "no-such-mode"); ok {
		t.Fatal("unknown mode should return false")
	}
	if ciScriptMode([]string{"--list-gates"}) != "" ||
		ciScriptMode([]string{"--gate", "ascii"}) != "single-gate" ||
		ciScriptMode([]string{"--container"}) != "" ||
		ciScriptMode([]string{"--native", "--gate", "ascii", "--container"}) != "native suite despite a named gate" ||
		ciScriptMode([]string{"--native"}) != "native suite" ||
		ciScriptMode([]string{"--fast"}) != "" {
		t.Fatal("ciScriptMode branch mismatch")
	}
	if err := checkNoScriptOptionIsOneTheModeIgnores(Step{Name: "s", Program: "bash", Args: []string{"scripts/ci.sh", "--gate", "ascii", "--fast"}}); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("ignored option in single-gate err = %v", err)
	}
	if err := checkNoScriptOptionIsOneTheModeIgnores(Step{Name: "s", Program: "bash", Args: []string{"scripts/ci.sh", "--native", "--gate", "ascii", "--container"}}); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("native+gate+container err = %v", err)
	}
	if comp, ok := ScriptOptionCompanion("scripts/ci.sh", "--container"); !ok || comp != "--gate" {
		t.Fatalf("ScriptOptionCompanion = (%q, %v)", comp, ok)
	}
	if err := checkAScriptStepNamesEveryCompanionItNeeds(Step{Name: "s", Program: "bash", Args: []string{"scripts/ci.sh", "--container"}}); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("missing companion err = %v", err)
	}
	if vals, ok := ScriptOptionValues("scripts/ci.sh", "--selftest-abort"); !ok || len(vals) != 3 {
		t.Fatalf("ScriptOptionValues = (%v, %v)", vals, ok)
	}
	if err := checkScriptOptionValuesAreOnesTheScriptAccepts(Step{Name: "s", Program: "bash", Args: []string{"scripts/ci.sh", "--selftest-abort", "bogus"}}); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("bad script option value err = %v", err)
	}
	if err := checkScriptOptionValuesAreOnesTheScriptAccepts(Step{Name: "s", Program: "bash", Args: []string{"scripts/ci.sh", "--selftest-abort=hang"}}); err != nil {
		t.Fatalf("valid script option value = %v", err)
	}
	if err := checkScriptOptionsAreOnesTheScriptParses(Step{Name: "s", Program: "bash", Args: []string{"scripts/ci.sh", "--gate"}}); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("missing value after --gate err = %v", err)
	}
	if err := checkNoScriptOptionIsNamedTwice(Step{Name: "s", Program: "bash", Args: []string{"scripts/ci.sh", "--gate=ascii", "--gate", "ascii"}}); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("duplicate script option err = %v", err)
	}
	if modes, ok := ScriptReportingModes("scripts/ci.sh"); !ok || len(modes) == 0 {
		t.Fatalf("ScriptReportingModes = (%v, %v)", modes, ok)
	}
	if err := checkAScriptStepRunsTheWorkItNames(Step{Name: "s", Program: "bash", Args: []string{"scripts/ci.sh", "--help"}}); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("reporting mode --help err = %v", err)
	}

	// Bound arguments on scripts & tools.
	if ScriptTakesABoundFlag("scripts/ci.sh", "nonexistent") {
		t.Fatal("nonexistent bound flag should be false")
	}
	badBoundTask := w21BuildValidTask("bad-bound-script")
	badBoundTask.Steps = []Step{{Name: "ci", Program: "bash", Args: []string{"scripts/ci.sh"}}}
	badBoundTask.ArgsSchema.Flags = []string{"nonexistent"}
	if err := checkBoundArgumentsAreOnesTheScriptParses(badBoundTask); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("unparsed bound script flag err = %v", err)
	}
	badBoundTask2 := w21BuildValidTask("bad-bound-flag-eq")
	badBoundTask2.Steps = []Step{{Name: "ci", Program: "bash", Args: []string{"scripts/ci.sh"}}}
	badBoundTask2.ArgsSchema.Flags = []string{"fast"}
	if err := checkBoundArgumentsAreOnesTheScriptParses(badBoundTask2); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("bound --fast= spelling err = %v", err)
	}

	// Tool option doors: exclusive, numeric defaults, flag values, target count, duplicate step commands.
	if len(toolsThatReadFileArguments()) == 0 {
		t.Fatal("toolsThatReadFileArguments must be non-empty")
	}
	if excl, ok := ToolOptionStandsAlone("ra8ci:runner-clock", "ci-scan"); !ok || len(excl) != 3 {
		t.Fatalf("ToolOptionStandsAlone = (%v, %v)", excl, ok)
	}
	if _, ok := ToolOptionStandsAlone("ra8ci:assert-casts", "ci-scan"); ok {
		t.Fatal("unexpected ToolOptionStandsAlone for ascii")
	}
	if err := checkNoToolOptionStandsBesideOneItExcludes(Step{Name: "rc", Program: "ra8ci:runner-clock", Args: []string{"--ci-scan", "--hours=0"}}, "ra8ci:runner-clock"); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("ci-scan beside hours err = %v", err)
	}
	if err := checkNoToolOptionStandsBesideOneItExcludes(Step{Name: "rc", Program: "ra8ci:runner-clock", Args: []string{"--ci-scan", "--runs=10"}}, "ra8ci:runner-clock"); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("ci-scan beside non-default runs err = %v", err)
	}
	if err := checkNoToolOptionStandsBesideOneItExcludes(Step{Name: "rc", Program: "ra8ci:runner-clock", Args: []string{"--ci-scan", "--runs", "40"}}, "ra8ci:runner-clock"); err != nil {
		t.Fatalf("ci-scan beside default runs = %v", err)
	}
	if err := checkToolFlagValuesAreOnesTheToolAccepts(Step{Name: "rc", Program: "ra8ci:runner-clock", Args: []string{"--runs=0"}}, "ra8ci:runner-clock"); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("runs=0 err = %v", err)
	}
	if err := checkToolFlagValuesAreOnesTheToolAccepts(Step{Name: "rc", Program: "ra8ci:runner-clock", Args: []string{"--runs=abc"}}, "ra8ci:runner-clock"); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("runs=abc err = %v", err)
	}
	if err := checkToolFlagValuesAreOnesTheToolAccepts(Step{Name: "rc", Program: "ra8ci:runner-clock", Args: []string{"--runs"}}, "ra8ci:runner-clock"); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("bare --runs err = %v", err)
	}
	if flags, ok := ReviewedToolFlags("ra8ci:runner-clock"); !ok || len(flags) == 0 {
		t.Fatal("ReviewedToolFlags(runner-clock) mismatch")
	}
	if _, ok := ReviewedToolFlags("ra8ci:unknown"); ok {
		t.Fatal("ReviewedToolFlags mismatch")
	}
	if d := dashed([]string{"a", "b"}); len(d) != 2 || d[0] != "--a" || d[1] != "--b" {
		t.Fatalf("dashed = %v", d)
	}
	if targetWord(1) != "exactly one" || targetWord(2) != "at most 2" {
		t.Fatal("targetWord mismatch")
	}
	dupStepTask := w21BuildValidTask("dup-steps")
	dupStepTask.Steps = []Step{
		{Name: "a", Program: "ra8ci:runner-clock", Args: []string{"--selftest"}},
		{Name: "b", Program: "ra8ci:runner-clock", Args: []string{"--selftest"}},
	}
	if err := checkNoStepRepeatsAnotherStepsCommand(dupStepTask); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("duplicate step command err = %v", err)
	}

	// 8-goroutine -race stress on validation & dispatch.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			task := w21BuildValidTask("race-w21")
			if err := ValidateReviewedTask(task); err != nil {
				t.Errorf("ValidateReviewedTask: %v", err)
			}
			if err := ValidateTaskDispatch(task); err != nil {
				t.Errorf("ValidateTaskDispatch: %v", err)
			}
			_ = ciScriptMode([]string{"--native", "--gate", "ascii", "--container"})
			_ = toolFlagsAsWritten([]string{"--ci-scan", "--runs", "40"}, "ra8ci:runner-clock")
		}()
	}
	wg.Wait()
}

func FuzzCatalogDispatchAndDefinesW21(f *testing.F) {
	f.Add("ra8ci:runner-clock", "--ci-scan", "--runs=40", "scripts/ci.sh", "opt_a", "ReleaseSafe")
	f.Add("zig", "build", "test", "../evil.sh", "1bad", "-flag")
	f.Add("bash", "scripts/ci.sh", "--gate", "scripts/a;b.sh", "mode", "Debug")
	f.Add("make", "all", "", "", "", "")

	enumOpt := DefineOption{Name: "mode", Type: "enum", Values: []string{"Debug", "ReleaseSafe"}}
	f.Fuzz(func(t *testing.T, prog, arg1, arg2, scriptPath, defTok, defVal string) {
		if len(prog) > 128 || len(arg1) > 128 || len(arg2) > 128 || len(scriptPath) > 256 || len(defTok) > 128 || len(defVal) > 128 {
			return
		}
		_ = ValidScriptPath(scriptPath)
		_ = ValidDefineToken(defTok)
		_ = ValidDefineValue(enumOpt, defVal)
		_ = IsFrontDoorProgram(prog)
		_ = IsReviewedZigFmtArgs([]string{arg1, arg2, "."})
		_ = ciScriptMode([]string{arg1, arg2})
		_ = toolFlagsAsWritten([]string{arg1, arg2}, prog)
		_ = ValidateStepDispatch(Step{Name: "fuzz", Program: prog, Args: []string{arg1, arg2}})
	})
}
