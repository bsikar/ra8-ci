// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func sampleZigDefinesSchema() ArgsSchema {
	return ArgsSchema{
		Defines: []DefineOption{
			{Name: "build-type", Type: DefineTypeEnum, Values: []string{"Debug", "Release", "RelWithDebInfo"}},
			{Name: "off-target", Type: DefineTypeBool},
			{Name: "record-cap", Type: DefineTypeInt},
		},
	}
}

func TestFreeFormAndMalformedDefineSchemasAreRefused(t *testing.T) {
	cases := map[string]ArgsSchema{
		"free-form string type": {Defines: []DefineOption{{Name: "opt", Type: "string"}}},
		"empty type":            {Defines: []DefineOption{{Name: "opt", Type: ""}}},
		"path type":             {Defines: []DefineOption{{Name: "opt", Type: "path"}}},
		"any type":              {Defines: []DefineOption{{Name: "opt", Type: "any"}}},
		"bool with values":      {Defines: []DefineOption{{Name: "opt", Type: DefineTypeBool, Values: []string{"true"}}}},
		"int with values":       {Defines: []DefineOption{{Name: "opt", Type: DefineTypeInt, Values: []string{"1"}}}},
		"enum with no values":   {Defines: []DefineOption{{Name: "opt", Type: DefineTypeEnum}}},
		"enum duplicate value":  {Defines: []DefineOption{{Name: "opt", Type: DefineTypeEnum, Values: []string{"Debug", "Debug"}}}},
		"enum value with space": {Defines: []DefineOption{{Name: "opt", Type: DefineTypeEnum, Values: []string{"Debug Fast"}}}},
		"enum value leading -":  {Defines: []DefineOption{{Name: "opt", Type: DefineTypeEnum, Values: []string{"-freference-trace"}}}},
		"enum value with =":     {Defines: []DefineOption{{Name: "opt", Type: DefineTypeEnum, Values: []string{"a=b"}}}},
		"enum shell metachar":   {Defines: []DefineOption{{Name: "opt", Type: DefineTypeEnum, Values: []string{"Debug;id"}}}},
		"invalid option name":   {Defines: []DefineOption{{Name: "-build-type", Type: DefineTypeBool}}},
		"duplicate define name": {Defines: []DefineOption{{Name: "opt", Type: DefineTypeBool}, {Name: "opt", Type: DefineTypeInt}}},
		"collides with flag":    {Flags: []string{"opt"}, Defines: []DefineOption{{Name: "opt", Type: DefineTypeBool}}},
		"collides positional":   {Positional: []string{"opt"}, Defines: []DefineOption{{Name: "opt", Type: DefineTypeBool}}},
	}
	for name, schema := range cases {
		if err := ValidateArgsSchema(schema); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("%s: expected ErrInvalidCatalog, got %v", name, err)
		}
	}
}

func TestDefineCeilingsAcceptAtMaxAndRefuseOnePast(t *testing.T) {
	definesAtMax := make([]DefineOption, MaxDefineArguments)
	for i := range definesAtMax {
		definesAtMax[i] = DefineOption{Name: fmt.Sprintf("opt-%d", i), Type: DefineTypeBool}
	}
	if err := ValidateArgsSchema(ArgsSchema{Defines: definesAtMax}); err != nil {
		t.Fatalf("MaxDefineArguments (%d) refused: %v", MaxDefineArguments, err)
	}
	definesPastMax := append(append([]DefineOption(nil), definesAtMax...), DefineOption{
		Name: "opt-overflow", Type: DefineTypeBool,
	})
	if err := ValidateArgsSchema(ArgsSchema{Defines: definesPastMax}); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("MaxDefineArguments+1 (%d) accepted: %v", len(definesPastMax), err)
	}

	valuesAtMax := make([]string, MaxDefineEnumValues)
	for i := range valuesAtMax {
		valuesAtMax[i] = fmt.Sprintf("v%d", i)
	}
	enumAtMax := ArgsSchema{Defines: []DefineOption{{Name: "mode", Type: DefineTypeEnum, Values: valuesAtMax}}}
	if err := ValidateArgsSchema(enumAtMax); err != nil {
		t.Fatalf("MaxDefineEnumValues (%d) refused: %v", MaxDefineEnumValues, err)
	}
	valuesPastMax := append(append([]string(nil), valuesAtMax...), "v-overflow")
	enumPastMax := ArgsSchema{Defines: []DefineOption{{Name: "mode", Type: DefineTypeEnum, Values: valuesPastMax}}}
	if err := ValidateArgsSchema(enumPastMax); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("MaxDefineEnumValues+1 (%d) accepted: %v", len(valuesPastMax), err)
	}
}

func TestBindDefinesRefusesUntypedUndeclaredAndSmuggledValues(t *testing.T) {
	task := zigBuildTask("arm", sampleZigDefinesSchema(), "build", "arm")
	if argv, err := task.BindArguments(nil); err != nil || len(argv) != 0 {
		t.Fatalf("empty values on optional defines = %q, %v", argv, err)
	}
	refused := map[string]map[string]string{
		"undeclared -D":         {"optimize": "ReleaseSafe"},
		"undeclared build-file": {"build-file": "evil.zig"},
		"unreviewed enum":       {"build-type": "Fast"},
		"case mismatch enum":    {"build-type": "debug"},
		"bool given 1":          {"off-target": "1"},
		"bool given yes":        {"off-target": "yes"},
		"int given word":        {"record-cap": "two"},
		"int given negative":    {"record-cap": "-5"},
		"int given plus":        {"record-cap": "+5"},
		"int given leading 0":   {"record-cap": "05"},
		"int given hex":         {"record-cap": "0x10"},
		"semicolon":             {"build-type": "Debug;id"},
		"chain &&":              {"build-type": "Debug&&id"},
		"command sub $()":       {"build-type": "$(id)"},
		"backticks":             {"build-type": "`id`"},
		"space smuggling":       {"build-type": "Debug --build-file=evil.zig"},
		"newline":               {"build-type": "Debug\nid"},
		"NUL byte":              {"build-type": "Debug\x00id"},
		"leading dash":          {"build-type": "-freference-trace"},
		"equals smuggling":      {"build-type": "Debug=1"},
	}
	for name, values := range refused {
		if _, err := task.BindArguments(values); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("%s (%v): expected ErrInvalidCatalog, got %v", name, values, err)
		}
	}
}

func TestValidateArgumentsAndPersistedArgumentsHoldTypedDefines(t *testing.T) {
	task := zigBuildTask("arm", sampleZigDefinesSchema(), "build", "arm")
	values := map[string]string{"build-type": "Release", "record-cap": "0"}
	bound, err := task.BindArguments(values)
	if err != nil {
		t.Fatalf("BindArguments: %v", err)
	}
	want := []string{"-Dbuild-type=Release", "-Drecord-cap=0"}
	if strings.Join(bound, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("bound = %q, want %q", bound, want)
	}
	if err := task.ValidateArguments(bound); err != nil {
		t.Fatalf("ValidateArguments refused bound argv: %v", err)
	}
	if err := task.ValidatePersistedArguments(values, bound); err != nil {
		t.Fatalf("ValidatePersistedArguments refused bound row: %v", err)
	}
	for name, badArgv := range map[string][]string{
		"undeclared -D":     {"-Doptimize=ReleaseSafe"},
		"non--D long flag":  {"--build-file=evil.zig"},
		"compiler flag":     {"-freference-trace"},
		"bare step operand": {"extra-step"},
		"missing = on -D":   {"-Doff-target"},
		"empty -D name":     {"-D=true"},
		"wrong enum value":  {"-Dbuild-type=Fast"},
		"wrong bool value":  {"-Doff-target=1"},
		"wrong int value":   {"-Drecord-cap=01"},
		"repeated -D":       {"-Doff-target=true", "-Doff-target=false"},
		"out of order -D":   {"-Drecord-cap=8", "-Dbuild-type=Debug"},
		"space in -D value": {"-Dbuild-type=Debug Release"},
		"metachar in -D":    {"-Dbuild-type=Debug;id"},
	} {
		if err := task.ValidateArguments(badArgv); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("%s (%q): ValidateArguments accepted invalid argv: %v", name, badArgv, err)
		}
	}
}

func TestMultiStepAndCollisionRulesCoverDefines(t *testing.T) {
	multiStep := zigBuildTask("arm", sampleZigDefinesSchema(), "build", "arm")
	multiStep.Steps = append(multiStep.Steps, Step{Name: "parity", Program: DispatchZig, Args: []string{"build", "parity"}})
	if err := ValidateReviewedTask(multiStep); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("multi-step task declaring defines was accepted: %v", err)
	}
	colliding := Task{
		Name: "colliding-define",
		ArgsSchema: ArgsSchema{
			Defines: []DefineOption{{Name: "off-target", Type: DefineTypeBool}},
		},
		Steps: []Step{{Name: "arm", Program: DispatchZig, Args: []string{"build", "arm", "-Doff-target=false"}}},
	}
	if err := checkBoundArgumentsKeepTheirMeaning(colliding); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("static/bound -D collision was accepted: %v", err)
	}
	manifestBadDefines := manifestHolding(taskWritingAs(t, "args_schema",
		`{"positional": [], "flags": [], "defines": [{"name": "opt"}]}`))
	if err := requireManifestFields(manifestBadDefines); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("define missing type field in raw JSON was accepted: %v", err)
	}
}
