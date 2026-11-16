// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func zigBuildTask(stepName string, schema ArgsSchema, args ...string) Task {
	return Task{
		Name:            "zig-" + stepName,
		Version:         1,
		Tier:            "required",
		Scope:           "safe-local-read-only",
		OS:              []string{"linux"},
		Capabilities:    []string{},
		ArgsSchema:      schema,
		DeadlineSeconds: 1800,
		BoardPolicy:     "none",
		Steps: []Step{{
			Name:    stepName,
			Program: DispatchZig,
			Args:    args,
		}},
		Outputs: []string{},
		Retry:   RetryPolicy{MaxAttempts: 1},
	}
}

func TestEveryAllowlistedZigBuildStepIsAccepted(t *testing.T) {
	want := []string{
		"abi",
		"arm",
		"parity",
		"shapes",
		"test",
		"test-c",
		"test-zig",
		"txm-module-check",
	}
	got := ReviewedZigBuildSteps()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("ReviewedZigBuildSteps() = %v, want %v", got, want)
	}
	got[0] = "mutated"
	if ReviewedZigBuildSteps()[0] != "abi" {
		t.Fatal("ReviewedZigBuildSteps must return a copy")
	}
	for _, target := range want {
		if !IsReviewedZigBuildStep(target) {
			t.Fatalf("expected %q to be a reviewed zig build step", target)
		}
		task := zigBuildTask(target, ArgsSchema{}, "build", target)
		if err := ValidateReviewedTask(task); err != nil {
			t.Fatalf("allowlisted zig build %q refused: %v", target, err)
		}
	}
}

func TestZigFmtCheckDotIsAcceptedAndMutatingOrPartialFmtIsRefused(t *testing.T) {
	if !IsReviewedZigFmtArgs([]string{"fmt", "--check", "."}) {
		t.Fatal("expected [\"fmt\", \"--check\", \".\"] to be reviewed")
	}
	validFmt := zigBuildTask("fmt-check", ArgsSchema{}, "fmt", "--check", ".")
	if err := ValidateReviewedTask(validFmt); err != nil {
		t.Fatalf("reviewed zig fmt --check . refused: %v", err)
	}
	for name, args := range map[string][]string{
		"bare fmt":           {"fmt"},
		"mutating fmt .":     {"fmt", "."},
		"mutating fmt file":  {"fmt", "build.zig"},
		"fmt check no path":  {"fmt", "--check"},
		"fmt check subpath":  {"fmt", "--check", "src"},
		"fmt check reversed": {"fmt", ".", "--check"},
	} {
		if IsReviewedZigFmtArgs(args) {
			t.Fatalf("%s (%v): IsReviewedZigFmtArgs returned true", name, args)
		}
		err := ValidateTaskDispatch(zigBuildTask("fmt-check", ArgsSchema{}, args...))
		if !errors.Is(err, ErrFrontDoorProgram) || !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("%s (%v): want ErrFrontDoorProgram + ErrInvalidCatalog, got %v", name, args, err)
		}
	}
	extraFmt := zigBuildTask("fmt-check", ArgsSchema{}, "fmt", "--check", ".", "--exclude")
	if err := ValidateReviewedTask(extraFmt); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("zig fmt with extra arg accepted: %v", err)
	}
}

func TestUnreviewedZigAndFrontDoorsRemainRefused(t *testing.T) {
	zigCases := map[string][]string{
		"bare zig":             {},
		"zig version":          {"version"},
		"zig run":              {"run", "src/main.zig"},
		"zig cc":               {"cc", "-c", "src/main.c"},
		"zig fmt mutating":     {"fmt", "."},
		"zig build no step":    {"build"},
		"zig build unknown":    {"build", "unknown-step"},
		"zig build compile-db": {"build", "compile-db"},
		"zig build flag first": {"build", "-Doptimize=ReleaseSafe"},
	}
	for name, args := range zigCases {
		task := zigBuildTask("check", ArgsSchema{}, args...)
		err := ValidateTaskDispatch(task)
		if !errors.Is(err, ErrFrontDoorProgram) || !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("%s (%v): want ErrFrontDoorProgram + ErrInvalidCatalog, got %v", name, args, err)
		}
	}
	for _, frontDoor := range []string{"just", "make", "gmake", "cmake", "ninja"} {
		if !IsFrontDoorProgram(frontDoor) {
			t.Fatalf("expected %q to remain a front-door program", frontDoor)
		}
		step := Step{Name: "gate", Program: frontDoor, Args: []string{"test"}}
		err := ValidateStepDispatch(step)
		if !errors.Is(err, ErrFrontDoorProgram) || !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("front door %q: want ErrFrontDoorProgram + ErrInvalidCatalog, got %v", frontDoor, err)
		}
	}
}

func TestExtraStaticArgumentsOnZigBuildStepAreRefused(t *testing.T) {
	cases := map[string][]string{
		"static -D flag":    {"build", "test", "-Doptimize=ReleaseSafe"},
		"static bare -D":    {"build", "arm", "-Doff-target"},
		"--build-file":      {"build", "test", "--build-file", "other/build.zig"},
		"--build-file=":     {"build", "test", "--build-file=other/build.zig"},
		"--cache-dir":       {"build", "test", "--cache-dir", "/tmp/cache"},
		"-freference-trace": {"build", "test", "-freference-trace"},
		"second build step": {"build", "test", "arm"},
		"end of options --": {"build", "test", "--"},
	}
	for name, args := range cases {
		task := zigBuildTask("check", ArgsSchema{}, args...)
		err := ValidateReviewedTask(task)
		if !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("%s (%v): expected ErrInvalidCatalog, got %v", name, args, err)
		}
	}
}

func TestZigTaskRefusesNonDefineArgumentsAndDefinesRefuseNonZigSteps(t *testing.T) {
	withPositional := zigBuildTask("arm", ArgsSchema{Positional: []string{"target"}}, "build", "arm")
	if err := ValidateReviewedTask(withPositional); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("zig task with positional argument was accepted: %v", err)
	}
	withFlag := zigBuildTask("arm", ArgsSchema{Flags: []string{"cache-dir"}}, "build", "arm")
	if err := ValidateReviewedTask(withFlag); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("zig task with --flag argument was accepted: %v", err)
	}
	defineSchema := ArgsSchema{
		Defines: []DefineOption{{Name: "off-target", Type: DefineTypeBool}},
	}
	fmtWithDefine := zigBuildTask("fmt-check", defineSchema, "fmt", "--check", ".")
	if err := ValidateReviewedTask(fmtWithDefine); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("zig fmt --check . task declaring -D defines was accepted: %v", err)
	}
	toolTask := Task{
		Name: "tool-with-define", Version: 1, Tier: "required", Scope: "safe-local-read-only",
		OS: []string{"linux"}, DeadlineSeconds: 60, BoardPolicy: "none",
		ArgsSchema: defineSchema,
		Steps:      []Step{{Name: "tool", Program: "ra8ci:no-null", Args: []string{"--all"}}},
		Retry:      RetryPolicy{MaxAttempts: 1},
	}
	if err := ValidateReviewedTask(toolTask); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("ra8ci tool task declaring -D defines was accepted: %v", err)
	}
}

func TestParseAdmitsManifestWithZigBuildTaskAndTypedDefines(t *testing.T) {
	task := zigBuildTask("arm", ArgsSchema{
		Positional: []string{},
		Flags:      []string{},
		Defines: []DefineOption{
			{Name: "build-type", Type: DefineTypeEnum, Values: []string{"Debug", "Release", "RelWithDebInfo"}},
			{Name: "off-target", Type: DefineTypeBool},
			{Name: "jobs", Type: DefineTypeInt},
		},
	}, "build", "arm")
	doc, err := json.Marshal(manifest{SchemaVersion: SchemaVersion, Tasks: []Task{task}})
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	cat, err := Parse(doc, digestOf(t, doc))
	if err != nil {
		t.Fatalf("Parse refused valid zig manifest: %v", err)
	}
	loaded, found := cat.Task(task.Name)
	if !found {
		t.Fatalf("task %q missing after Parse", task.Name)
	}
	argv, err := loaded.BindArguments(map[string]string{
		"build-type": "RelWithDebInfo",
		"off-target": "true",
		"jobs":       "4",
	})
	if err != nil {
		t.Fatalf("BindArguments failed: %v", err)
	}
	want := []string{"-Dbuild-type=RelWithDebInfo", "-Doff-target=true", "-Djobs=4"}
	if strings.Join(argv, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("bound argv = %q, want %q", argv, want)
	}
	loaded.ArgsSchema.Defines[0].Values[0] = "Mutated"
	reloaded, _ := cat.Task(task.Name)
	if reloaded.ArgsSchema.Defines[0].Values[0] != "Debug" {
		t.Fatal("Catalog.Task leaked mutable Defines slice")
	}
}
