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
	"reflect"
	"runtime"
	"strings"
	"testing"

	embedded "github.com/bsikar/ra8ci/catalog"
)

func TestLoadPinnedExternalCatalog(t *testing.T) {
	var input manifest
	if err := json.Unmarshal(embedded.Manifest(), &input); err != nil {
		t.Fatal(err)
	}
	input.Tasks = input.Tasks[:1]
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := CanonicalJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	filename := filepath.Join(t.TempDir(), "catalog.json")
	if err := os.WriteFile(filename, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RA8CI_CATALOG_FILE", filename)
	t.Setenv("RA8CI_CATALOG_SHA256", hex.EncodeToString(digest[:]))
	configured, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if names := configured.Names(); len(names) != 1 || names[0] != input.Tasks[0].Name {
		t.Fatalf("unexpected external task list: %v", names)
	}
	t.Setenv("RA8CI_CATALOG_SHA256", strings.Repeat("0", 64))
	if _, err := Load(); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("mismatched digest returned %v", err)
	}
	t.Setenv("RA8CI_CATALOG_SHA256", "")
	if _, err := Load(); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("missing digest returned %v", err)
	}
}

func TestLoadReviewedTasks(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	names := c.Names()
	if len(names) != 27 {
		t.Fatalf("catalog has %d tasks, want 27", len(names))
	}
	deadlines := map[string]int{
		"ascii": 1800, "format-check": 900,
		"zig-abi": 1800, "zig-arm": 3600, "zig-parity": 900, "zig-shapes": 900,
		"zig-test": 3600, "zig-test-c": 1800, "zig-test-zig": 1800, "zig-txm-module-check": 1800,
	}
	for name, deadline := range deadlines {
		task, found := c.Task(name)
		if !found || task.DeadlineSeconds != deadline || !task.IsSafeLocal() || !task.SupportsOS("linux") || task.SupportsOS("windows") {
			t.Fatalf("invalid reviewed task %q: %+v (found %t)", name, task, found)
		}
		if task.SupportsCurrentOS() != task.SupportsOS(runtime.GOOS) {
			t.Fatalf("current OS support disagrees for %q", name)
		}
		if err := task.ValidateArguments(nil); err != nil {
			t.Fatalf("task %q rejected empty arguments: %v", name, err)
		}
		if err := task.ValidateArguments([]string{"extra"}); err == nil {
			t.Fatalf("task %q accepted unreviewed arguments", name)
		}
	}
	for _, name := range []string{"hil-all", "bench-lock-selftest", "soup-upstream-refresh", "format", "runner-clock", "unit-tests", "emulator-matrix"} {
		if _, found := c.Task(name); found {
			t.Fatalf("task %q must remain absent from the firmware catalog", name)
		}
	}
	fmtCheck, found := c.Task("format-check")
	if !found || len(fmtCheck.Steps) != 1 || fmtCheck.Steps[0].Program != DispatchZig ||
		!reflect.DeepEqual(fmtCheck.Steps[0].Args, []string{"fmt", "--check", "."}) {
		t.Fatalf("format-check task does not dispatch zig fmt --check .: %+v", fmtCheck)
	}
	for _, step := range ReviewedZigBuildSteps() {
		zigTask, ok := c.Task("zig-" + step)
		if !ok || len(zigTask.Steps) != 1 || zigTask.Steps[0].Program != DispatchZig ||
			!reflect.DeepEqual(zigTask.Steps[0].Args, []string{"build", step}) {
			t.Fatalf("zig-%s task does not preserve exact zig build argv: %+v", step, zigTask)
		}
	}
	if _, found := c.Task("does-not-exist"); found {
		t.Fatal("unknown task was found")
	}
	if c.Digest() != strings.TrimSpace(string(embedded.Digest())) {
		t.Fatal("embedded catalog digest differs from manifest")
	}
}

func TestReviewedCatalogInProcessGateStepShapes(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	noGoto, found := c.Task("no-goto-setjmp")
	if !found || len(noGoto.Steps) != 2 || noGoto.Steps[0].Program != "ra8ci:no-goto-setjmp" ||
		!reflect.DeepEqual(noGoto.Steps[0].Args, []string{"--selftest"}) ||
		noGoto.Steps[1].Program != "ra8ci:no-goto-setjmp" || len(noGoto.Steps[1].Args) != 0 {
		t.Fatalf("no-goto-setjmp task does not preserve selftest-then-scan semantics: %+v", noGoto)
	}
	asmGuard, found := c.Task("driver-asm-guard")
	if !found || len(asmGuard.Steps) != 2 || asmGuard.Steps[0].Program != "ra8ci:driver-asm-guard" ||
		!reflect.DeepEqual(asmGuard.Steps[0].Args, []string{"--selftest"}) ||
		asmGuard.Steps[1].Program != "ra8ci:driver-asm-guard" || len(asmGuard.Steps[1].Args) != 0 {
		t.Fatalf("driver-asm-guard task does not preserve selftest-then-scan semantics: %+v", asmGuard)
	}
	gnuAttr, found := c.Task("gnu-attribute")
	if !found || len(gnuAttr.Steps) != 2 || gnuAttr.Steps[0].Program != "ra8ci:gnu-attribute" ||
		!reflect.DeepEqual(gnuAttr.Steps[0].Args, []string{"--selftest"}) ||
		gnuAttr.Steps[1].Program != "ra8ci:gnu-attribute" || len(gnuAttr.Steps[1].Args) != 0 {
		t.Fatalf("gnu-attribute task does not preserve selftest-then-scan semantics: %+v", gnuAttr)
	}
	assertCasts, found := c.Task("assert-casts")
	if !found || len(assertCasts.Steps) != 2 || assertCasts.Steps[0].Program != "ra8ci:assert-casts" ||
		!reflect.DeepEqual(assertCasts.Steps[0].Args, []string{"--selftest"}) ||
		assertCasts.Steps[1].Program != "ra8ci:assert-casts" || !reflect.DeepEqual(assertCasts.Steps[1].Args, []string{"--all"}) {
		t.Fatalf("assert-casts task does not preserve selftest-then-scan semantics: %+v", assertCasts)
	}
	noNull, found := c.Task("no-null")
	if !found || len(noNull.Steps) != 2 || noNull.Steps[0].Program != "ra8ci:no-null" ||
		!reflect.DeepEqual(noNull.Steps[0].Args, []string{"--selftest"}) ||
		noNull.Steps[1].Program != "ra8ci:no-null" || !reflect.DeepEqual(noNull.Steps[1].Args, []string{"--all"}) {
		t.Fatalf("no-null task does not preserve selftest-then-scan semantics: %+v", noNull)
	}
}

func TestCatalogReturnsCopies(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	names := c.Names()
	originalFirst := names[0]
	names[0] = "mutated"
	task, _ := c.Task("format-check")
	task.OS[0] = "windows"
	task.Steps[0].Args[0] = "elsewhere"
	again, found := c.Task("format-check")
	if !found || again.OS[0] != "linux" || again.Steps[0].Args[0] != "fmt" || c.Names()[0] != originalFirst {
		t.Fatalf("catalog was mutable through accessors: %+v", again)
	}
}

func TestParseRejectsUnknownAndDuplicateFields(t *testing.T) {
	tests := []string{
		`{"schema_version":1,"tasks":[],"surprise":true}`,
		`{"schema_version":1,"schema_version":1,"tasks":[]}`,
		`{"schema_version":1,"tasks":[{"name":"format","name":"format"}]}`,
		`{"schema_version":2,"tasks":[]}`,
		`{"schema_version":1,"tasks":[]}`,
		`{"schema_version":1,"tasks":[]} {}`,
	}
	for _, raw := range tests {
		t.Run(raw, func(t *testing.T) {
			_, err := Parse([]byte(raw), digestOf(t, []byte(raw)))
			if !errors.Is(err, ErrInvalidCatalog) {
				t.Fatalf("Parse error = %v, want invalid catalog", err)
			}
		})
	}
}

func TestParseRejectsDigestMismatch(t *testing.T) {
	_, err := Parse(embedded.Manifest(), strings.Repeat("0", 64))
	if !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("Parse error = %v, want digest mismatch", err)
	}
	_, err = Parse(embedded.Manifest(), "not a digest")
	if !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("Parse malformed digest error = %v", err)
	}
}

func TestCanonicalJSONPreservesLargeInteger(t *testing.T) {
	canonical, err := CanonicalJSON([]byte(`{"z":9007199254740993,"a":1}`))
	if err != nil || string(canonical) != `{"a":1,"z":9007199254740993}` {
		t.Fatalf("canonical = %q, error = %v", canonical, err)
	}
}

func TestParseRequiresEveryDeclaredField(t *testing.T) {
	base := string(embedded.Manifest())
	mutations := []string{
		strings.Replace(base, `"outputs": [],`, ``, 1),
		strings.Replace(base, `"resource_hints": {}`, `"resource_hints": null`, 1),
		strings.Replace(base, `"positional": [],`, ``, 1),
		strings.Replace(base, `"max_attempts": 1`, `"max_attempts": null`, 1),
		strings.Replace(base, `"args": [`, `"args": null`, 1),
	}
	for index, mutation := range mutations {
		t.Run(string(rune('a'+index)), func(t *testing.T) {
			_, err := Parse([]byte(mutation), digestOf(t, []byte(mutation)))
			if !errors.Is(err, ErrInvalidCatalog) {
				t.Fatalf("mutation %d: error = %v", index, err)
			}
		})
	}
}

func TestParseRejectsUnsupportedTaskBehavior(t *testing.T) {
	base := string(embedded.Manifest())
	mutations := []string{
		strings.Replace(base, `"board_policy": "none"`, `"board_policy": "required"`, 1),
		strings.Replace(base, `"max_attempts": 1`, `"max_attempts": 2`, 1),
		strings.Replace(base, `"deadline_seconds": 900`, `"deadline_seconds": 0`, 1),
		strings.Replace(base, `"linux"`, `"darwin"`, 1),
		strings.Replace(base, `"program": "zig"`, `"program": ""`, 1),
		strings.Replace(base, `"tier": "required"`, `"tier": "unknown"`, 1),
		strings.Replace(base, `"scope": "safe-local-read-only"`, `"scope": "unknown"`, 1),
		strings.Replace(base, `"capabilities": []`, `"capabilities": ["board"]`, 1),
	}
	for index, mutation := range mutations {
		t.Run(string(rune('a'+index)), func(t *testing.T) {
			_, err := Parse([]byte(mutation), digestOf(t, []byte(mutation)))
			if !errors.Is(err, ErrInvalidCatalog) {
				t.Fatalf("mutation %d: error = %v", index, err)
			}
		})
	}
}

func TestValidateTaskRejectsUnsafeIdentityAndHints(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	task, _ := c.Task("format-check")
	task.Name = "Format"
	if !errors.Is(ValidateTask(task), ErrInvalidCatalog) {
		t.Fatal("uppercase task name accepted")
	}
	task, _ = c.Task("format-check")
	task.ResourceHints.RAMBytes = -1
	if !errors.Is(ValidateTask(task), ErrInvalidCatalog) {
		t.Fatal("negative RAM hint accepted")
	}
	task, _ = c.Task("format-check")
	task.Steps[0].Args = append(task.Steps[0].Args, "bad\x00argument")
	if !errors.Is(ValidateTask(task), ErrInvalidCatalog) {
		t.Fatal("NUL argument accepted")
	}
}

func TestNilCatalog(t *testing.T) {
	var c *Catalog
	if c.Digest() != "" || c.Names() != nil {
		t.Fatal("nil catalog returned data")
	}
	if _, found := c.Task("format-check"); found {
		t.Fatal("nil catalog found a task")
	}
}

func digestOf(t *testing.T, raw []byte) string {
	t.Helper()
	canonical, err := CanonicalJSON(raw)
	if err != nil {
		return strings.Repeat("0", 64)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

func TestValidateHILTaskRequiresReviewedBoardAndObservationContract(t *testing.T) {
	catalog, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	task, found := catalog.Task("format-check")
	if !found {
		t.Fatal("format-check fixture not found")
	}
	task.Scope = "hil"
	task.BoardPolicy = "exclusive"
	task.Steps = append(task.Steps, Step{Name: "observe", Program: "ra8ci", Args: []string{"internal-observe"}})
	task.HIL = &HILTask{BoardID: "ek-ra8d2", BoardModel: "EK-RA8D2",
		ManifestPath:  "examples/ek_ra8d2/hw_validated/hil/demo/hil.conf",
		ProgramFamily: "uart-demo", Mode: "uart_scrape", ObservationStep: "observe", FlashRestoreSeconds: 10}
	if err := ValidateTask(task); err != nil {
		t.Fatalf("valid HIL definition rejected: %v", err)
	}
	copy := cloneTask(task)
	copy.HIL.Mode = "other"
	if task.HIL.Mode != "uart_scrape" {
		t.Fatal("task accessor exposed mutable HIL metadata")
	}
	invalid := []func(*Task){
		func(task *Task) { task.BoardPolicy = "none" },
		func(task *Task) { task.HIL = nil },
		func(task *Task) { task.HIL.ManifestPath = "docs/hil.conf" },
		func(task *Task) { task.HIL.BoardID = "../board" },
		func(task *Task) { task.HIL.Mode = "unknown" },
		func(task *Task) { task.HIL.ObservationStep = "missing" },
	}
	for index, edit := range invalid {
		broken := cloneTask(task)
		edit(&broken)
		if err := ValidateTask(broken); !errors.Is(err, ErrInvalidCatalog) {
			t.Errorf("invalid HIL mutation %d accepted: %v", index, err)
		}
	}
}
