// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"encoding/json"
	"errors"
	"path"
	"slices"
	"strings"
	"testing"
)

type hostileArgCase struct {
	name  string
	value string
}

var hostileArgCorpus = []hostileArgCase{
	{name: "space", value: "space value"},
	{name: "semicolon", value: "semi;id"},
	{name: "and-chain", value: "and&&id"},
	{name: "command-sub", value: "$(id)"},
	{name: "backtick", value: "`id`"},
	{name: "newline", value: "line1\nline2"},
	{name: "carriage-return", value: "cr\rval"},
	{name: "leading-dash", value: "-leading-dash"},
	{name: "flag-smuggle", value: "--flag-smuggle=1"},
	{name: "nul-byte", value: "nul\x00byte"},
}

type argSlotKind string

const (
	slotPositional argSlotKind = "positional"
	slotFlag       argSlotKind = "flag"
	slotDefine     argSlotKind = "define"
)

type declaredSlot struct {
	kind  argSlotKind
	name  string
	index int
}

func (s declaredSlot) boundElement(value string) string {
	switch s.kind {
	case slotFlag:
		return "--" + s.name + "=" + value
	case slotDefine:
		return "-D" + s.name + "=" + value
	default:
		return value
	}
}

func (s declaredSlot) boundIndex(schema ArgsSchema) int {
	if s.kind == slotPositional {
		return s.index
	}
	return len(schema.Positional)
}

func TestPrivilegedArgvInjectionCatalog(t *testing.T) {
	definitions, err := Load()
	if err != nil {
		t.Fatalf("load embedded catalog: %v", err)
	}
	for _, name := range definitions.Names() {
		task, found := definitions.Task(name)
		if !found {
			t.Fatalf("catalog names %q but does not hold it", name)
		}
		if task.IsSafeLocal() {
			continue
		}
		t.Run(task.Name, func(t *testing.T) {
			assertTaskResistsArgvInjection(t, task)
		})
	}
}

func TestPrivilegedArgvInjectionShippedParameterized(t *testing.T) {
	definitions, err := Load()
	if err != nil {
		t.Fatalf("load embedded catalog: %v", err)
	}
	covered := 0
	for _, name := range definitions.Names() {
		task, found := definitions.Task(name)
		if !found {
			t.Fatalf("catalog names %q but does not hold it", name)
		}
		if task.ArgsSchema.Empty() {
			continue
		}
		covered++
		t.Run(task.Name, func(t *testing.T) {
			assertTaskResistsArgvInjection(t, task)
		})
	}
	if covered == 0 {
		t.Fatal("expected at least one shipped catalog task declaring arguments")
	}
}

func TestPrivilegedArgvInjectionRefusesShellAndFrontDoorAdmission(t *testing.T) {
	forbidden := []Step{
		{Name: "bash-c", Program: "bash", Args: []string{"-c", "echo id"}},
		{Name: "sh-c", Program: "sh", Args: []string{"-c", "echo id"}},
		{Name: "cmd-c", Program: "cmd", Args: []string{"/c", "dir"}},
		{Name: "powershell", Program: "powershell", Args: []string{"-Command", "Get-Date"}},
		{Name: "just", Program: "just", Args: []string{"check"}},
		{Name: "make", Program: "make", Args: []string{"all"}},
		{Name: "gmake", Program: "gmake", Args: []string{"all"}},
		{Name: "cmake", Program: "cmake", Args: []string{"--build", "."}},
		{Name: "ninja", Program: "ninja", Args: []string{"-C", "build"}},
	}
	for _, step := range forbidden {
		task := privilegedFixtureTask("runner", "forbidden-"+step.Name, []string{"linux"}, ArgsSchema{}, step)
		if err := ValidateReviewedTask(task); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("privileged step %q (%s %v) was admitted: %v", step.Name, step.Program, step.Args, err)
		}
	}
}

func TestPrivilegedArgvInjectionAdmittedScopes(t *testing.T) {
	tasks := admittedPrivilegedFixtureTasks()
	assertPrivilegedFixtureMatrix(t, tasks)
	parsed := assertParsedManifestAdmitsAll(t, tasks)
	for _, name := range parsed.Names() {
		task, found := parsed.Task(name)
		if !found {
			t.Fatalf("parsed catalog names %q but does not hold it", name)
		}
		if err := ValidateReviewedTask(task); err != nil {
			t.Fatalf("fixture %q failed ValidateReviewedTask: %v", task.Name, err)
		}
		if err := checkTheDeclaredOSReachesTheScopesHosts(task); err != nil {
			t.Fatalf("fixture %q failed scope OS check: %v", task.Name, err)
		}
		if task.IsSafeLocal() {
			t.Fatalf("fixture %q must be privileged, got scope %q", task.Name, task.Scope)
		}
		t.Run(task.Name, func(t *testing.T) {
			assertTaskResistsArgvInjection(t, task)
		})
	}
}

func assertParsedManifestAdmitsAll(t *testing.T, tasks []Task) *Catalog {
	t.Helper()
	doc, err := json.Marshal(manifest{SchemaVersion: SchemaVersion, Tasks: tasks})
	if err != nil {
		t.Fatalf("marshal privileged manifest: %v", err)
	}
	parsed, err := Parse(doc, digestOf(t, doc))
	if err != nil {
		t.Fatalf("Parse refused admitted privileged manifest: %v", err)
	}
	if len(parsed.Names()) != len(tasks) {
		t.Fatalf("parsed %d tasks, want %d", len(parsed.Names()), len(tasks))
	}
	return parsed
}

func admittedPrivilegedFixtureTasks() []Task {
	scopes := []struct {
		scope string
		os    []string
	}{
		{scope: "runner", os: []string{"linux"}},
		{scope: "linux-vm", os: []string{"linux"}},
		{scope: "windows-vm", os: []string{"windows"}},
		{scope: "hil", os: []string{"linux"}},
	}
	tasks := make([]Task, 0, len(scopes)*3)
	for _, entry := range scopes {
		tasks = append(tasks,
			privilegedFixtureTask(entry.scope, "zig-defines", entry.os,
				zigDefinesFixtureSchema(),
				Step{Name: "arm", Program: DispatchZig, Args: []string{"build", "arm"}}),
			privilegedFixtureTask(entry.scope, "tool-positional", entry.os,
				ArgsSchema{Positional: []string{"path"}, Flags: []string{}},
				Step{Name: "rewrite-path", Program: "ra8ci:ascii", Args: []string{"--checkout"}}),
			privilegedFixtureTask(entry.scope, "tool-flags", entry.os,
				ArgsSchema{Positional: []string{}, Flags: []string{"repo", "hours"}},
				Step{Name: "clock", Program: "ra8ci:runner-clock", Args: []string{}}),
		)
	}
	return tasks
}

func zigDefinesFixtureSchema() ArgsSchema {
	return ArgsSchema{
		Positional: []string{},
		Flags:      []string{},
		Defines: []DefineOption{
			{Name: "off-target", Type: DefineTypeBool},
			{Name: "jobs", Type: DefineTypeInt},
			{Name: "build-type", Type: DefineTypeEnum, Values: []string{"Debug", "Release", "RelWithDebInfo"}},
		},
	}
}

func privilegedFixtureTask(scope, suffix string, goos []string, schema ArgsSchema, step Step) Task {
	task := Task{
		Name:            scope + "-" + suffix,
		Version:         1,
		Tier:            "required",
		Scope:           scope,
		OS:              append([]string(nil), goos...),
		Capabilities:    []string{},
		ArgsSchema:      schema,
		DeadlineSeconds: 1800,
		BoardPolicy:     "none",
		Steps:           []Step{step},
		Outputs:         []string{},
		Retry:           RetryPolicy{MaxAttempts: 1},
	}
	if scope == "hil" {
		task.BoardPolicy = "exclusive"
		task.HIL = &HILTask{
			BoardID:             "ek-ra8d2",
			BoardModel:          "EK-RA8D2",
			ManifestPath:        "examples/ek_ra8d2/hil.conf",
			ProgramFamily:       "uart-demo",
			Mode:                "alive",
			ObservationStep:     step.Name,
			FlashRestoreSeconds: 10,
		}
	}
	return task
}

func assertPrivilegedFixtureMatrix(t *testing.T, tasks []Task) {
	t.Helper()
	scopes := map[string]bool{}
	defineTypes := map[DefineOptionType]bool{}
	sawZigBuild, sawToolPositional, sawToolFlags := false, false, false
	for _, task := range tasks {
		scopes[task.Scope] = true
		for _, opt := range task.ArgsSchema.Defines {
			defineTypes[opt.Type] = true
		}
		for _, step := range task.Steps {
			if step.Program == DispatchZig && len(step.Args) >= 2 && step.Args[0] == zigBuildSubcommand {
				sawZigBuild = true
			}
			if _, isTool := ToolProgram(step.Program); isTool {
				if len(task.ArgsSchema.Positional) > 0 {
					sawToolPositional = true
				}
				if len(task.ArgsSchema.Flags) > 0 {
					sawToolFlags = true
				}
			}
		}
	}
	assertFixtureCoverageComplete(t, scopes, defineTypes, sawZigBuild, sawToolPositional, sawToolFlags)
}

func assertFixtureCoverageComplete(
	t *testing.T,
	scopes map[string]bool,
	defineTypes map[DefineOptionType]bool,
	sawZigBuild, sawToolPositional, sawToolFlags bool,
) {
	t.Helper()
	for _, scope := range []string{"runner", "linux-vm", "windows-vm", "hil"} {
		if !scopes[scope] {
			t.Fatalf("missing privileged fixture coverage for scope %q", scope)
		}
	}
	for _, kind := range []DefineOptionType{DefineTypeBool, DefineTypeInt, DefineTypeEnum} {
		if !defineTypes[kind] {
			t.Fatalf("missing zig define fixture coverage for type %q", kind)
		}
	}
	if !sawZigBuild || !sawToolPositional || !sawToolFlags {
		t.Fatalf("incomplete fixture coverage: zig=%t positional=%t flags=%t",
			sawZigBuild, sawToolPositional, sawToolFlags)
	}
}

func assertTaskResistsArgvInjection(t *testing.T, task Task) {
	t.Helper()
	assertTaskNoShellOrFrontDoor(t, task)
	for _, slot := range declaredSlots(task.ArgsSchema) {
		assertDeclaredSlotHostileCorpus(t, task, slot)
	}
	assertUndeclaredKeysRefused(t, task)
}

func assertTaskNoShellOrFrontDoor(t *testing.T, task Task) {
	t.Helper()
	for _, step := range task.Steps {
		if err := ValidateStepDispatch(step); err != nil {
			t.Fatalf("task %q step %q failed reviewed dispatch seam: %v", task.Name, step.Name, err)
		}
		assertStepArgvSafe(t, task.Name, step.Name, step.Program, step.Args)
	}
}

func assertStepArgvSafe(t *testing.T, taskName, stepName, program string, args []string) {
	t.Helper()
	normalized := strings.ReplaceAll(program, "\\", "/")
	base := strings.ToLower(path.Base(normalized))
	trimmed := strings.TrimSuffix(base, ".exe")
	if IsFrontDoorProgram(program) || isFrontDoorBase(trimmed) {
		t.Fatalf("task %q step %q invokes front-door runner %q", taskName, stepName, program)
	}
	switch trimmed {
	case "sh", "cmd", "powershell", "pwsh":
		t.Fatalf("task %q step %q invokes forbidden shell %q", taskName, stepName, program)
	case "bash":
		if len(args) == 0 || strings.EqualFold(args[0], "-c") || !ValidScriptPath(args[0]) {
			t.Fatalf("task %q step %q invokes bash without a reviewed script: %q", taskName, stepName, args)
		}
		for _, arg := range args {
			if strings.EqualFold(arg, "-c") || strings.EqualFold(arg, "/c") {
				t.Fatalf("task %q step %q passes command-string flag %q to bash", taskName, stepName, arg)
			}
		}
	}
}

func isFrontDoorBase(name string) bool {
	switch name {
	case "just", "make", "gmake", "cmake", "ninja":
		return true
	default:
		return false
	}
}

func declaredSlots(schema ArgsSchema) []declaredSlot {
	slots := make([]declaredSlot, 0, len(schema.Positional)+len(schema.Flags)+len(schema.Defines))
	for i, name := range schema.Positional {
		slots = append(slots, declaredSlot{kind: slotPositional, name: name, index: i})
	}
	for _, name := range schema.Flags {
		slots = append(slots, declaredSlot{kind: slotFlag, name: name})
	}
	for _, opt := range schema.Defines {
		slots = append(slots, declaredSlot{kind: slotDefine, name: opt.Name})
	}
	return slots
}

func assertDeclaredSlotHostileCorpus(t *testing.T, task Task, slot declaredSlot) {
	t.Helper()
	for _, tc := range hostileArgCorpus {
		values, otherPos := valuesWithHostileSlot(task.ArgsSchema, slot, tc.value)
		bound, err := task.BindArguments(values)
		directBound, directErr := BindArguments(task.ArgsSchema, values)
		if (err == nil) != (directErr == nil) {
			t.Fatalf("task %q slot %q (%s): Task.BindArguments=%v, BindArguments=%v",
				task.Name, slot.name, tc.name, err, directErr)
		}
		if err != nil {
			if !errors.Is(err, ErrInvalidCatalog) || !errors.Is(directErr, ErrInvalidCatalog) {
				t.Fatalf("task %q slot %q (%s): want ErrInvalidCatalog, got %v / %v",
					task.Name, slot.name, tc.name, err, directErr)
			}
			if len(bound) != 0 || len(directBound) != 0 {
				t.Fatalf("task %q slot %q (%s): refused bind returned argv %q / %q",
					task.Name, slot.name, tc.name, bound, directBound)
			}
			continue
		}
		if !slices.Equal(bound, directBound) {
			t.Fatalf("task %q slot %q (%s): Task.BindArguments=%q != BindArguments=%q",
				task.Name, slot.name, tc.name, bound, directBound)
		}
		assertBoundStepsDiscrete(t, task, slot, tc, values, bound, otherPos)
	}
}

func valuesWithHostileSlot(schema ArgsSchema, slot declaredSlot, hostile string) (map[string]string, int) {
	values := make(map[string]string, len(schema.Positional)+1)
	otherPos := 0
	for _, pos := range schema.Positional {
		if slot.kind == slotPositional && pos == slot.name {
			continue
		}
		values[pos] = "safe-target"
		otherPos++
	}
	values[slot.name] = hostile
	return values, otherPos
}

func assertBoundStepsDiscrete(
	t *testing.T,
	task Task,
	slot declaredSlot,
	tc hostileArgCase,
	values map[string]string,
	bound []string,
	otherPos int,
) {
	t.Helper()
	wantBoundLen := otherPos + 1
	if len(bound) != wantBoundLen {
		t.Fatalf("task %q slot %q (%s): got %d bound element(s), want %d",
			task.Name, slot.name, tc.name, len(bound), wantBoundLen)
	}
	wantIdx := slot.boundIndex(task.ArgsSchema)
	wantElem := slot.boundElement(tc.value)
	assertBoundSliceMatchesSlot(t, task, slot, tc, bound, wantIdx, wantElem)
	if err := task.ValidateArguments(bound); err != nil {
		t.Fatalf("task %q slot %q (%s): ValidateArguments failed: %v", task.Name, slot.name, tc.name, err)
	}
	if err := task.ValidatePersistedArguments(values, bound); err != nil {
		t.Fatalf("task %q slot %q (%s): ValidatePersistedArguments failed: %v", task.Name, slot.name, tc.name, err)
	}
	for _, step := range task.Steps {
		assertStepArgvDiscrete(t, task, step, slot, tc, bound, wantIdx, wantElem, wantBoundLen)
	}
}

func assertBoundSliceMatchesSlot(
	t *testing.T,
	task Task,
	slot declaredSlot,
	tc hostileArgCase,
	bound []string,
	wantIdx int,
	wantElem string,
) {
	t.Helper()
	for i, elem := range bound {
		if i == wantIdx {
			if elem != wantElem {
				t.Fatalf("task %q slot %q (%s): bound[%d] = %q, want %q",
					task.Name, slot.name, tc.name, i, elem, wantElem)
			}
			continue
		}
		if elem != "safe-target" {
			t.Fatalf("task %q slot %q (%s): bound[%d] = %q, want baseline %q",
				task.Name, slot.name, tc.name, i, elem, "safe-target")
		}
	}
}

func assertStepArgvDiscrete(
	t *testing.T,
	task Task,
	step Step,
	slot declaredSlot,
	tc hostileArgCase,
	bound []string,
	wantIdx int,
	wantElem string,
	wantBoundLen int,
) {
	t.Helper()
	origPrefix := append([]string(nil), step.Args...)
	stepArgv, err := StepArgv(step, bound)
	if err != nil {
		t.Fatalf("task %q step %q slot %q (%s): StepArgv failed: %v",
			task.Name, step.Name, slot.name, tc.name, err)
	}
	if !slices.Equal(step.Args, origPrefix) {
		t.Fatalf("task %q step %q: StepArgv mutated reviewed step.Args", task.Name, step.Name)
	}
	wantTotal := len(origPrefix) + wantBoundLen
	if len(stepArgv) != wantTotal {
		t.Fatalf("task %q step %q slot %q (%s): len(stepArgv) = %d, want %d",
			task.Name, step.Name, slot.name, tc.name, len(stepArgv), wantTotal)
	}
	if !slices.Equal(stepArgv[:len(origPrefix)], origPrefix) {
		t.Fatalf("task %q step %q slot %q (%s): reviewed prefix %q != %q",
			task.Name, step.Name, slot.name, tc.name, stepArgv[:len(origPrefix)], origPrefix)
	}
	if stepArgv[len(origPrefix)+wantIdx] != wantElem {
		t.Fatalf("task %q step %q slot %q (%s): element = %q, want %q",
			task.Name, step.Name, slot.name, tc.name, stepArgv[len(origPrefix)+wantIdx], wantElem)
	}
	assertStepArgvSafe(t, task.Name, step.Name, step.Program, stepArgv)
}

func assertUndeclaredKeysRefused(t *testing.T, task Task) {
	t.Helper()
	safeUndeclared := unusedArgumentKey(task.ArgsSchema)
	for _, tc := range hostileArgCorpus {
		candidates := []map[string]string{
			{safeUndeclared: tc.value},
			{tc.value: "safe-value"},
		}
		if len(task.ArgsSchema.Positional) > 0 {
			withPos := baselinePositionals(task.ArgsSchema)
			withPos[safeUndeclared] = tc.value
			candidates = append(candidates, withPos)
		}
		for _, values := range candidates {
			assertBindingRefused(t, task, tc.name, values)
		}
	}
}

func assertBindingRefused(t *testing.T, task Task, caseName string, values map[string]string) {
	t.Helper()
	if argv, err := task.BindArguments(values); !errors.Is(err, ErrInvalidCatalog) || len(argv) != 0 {
		t.Fatalf("task %q (%s): Task.BindArguments accepted %v -> %q, %v",
			task.Name, caseName, values, argv, err)
	}
	if argv, err := BindArguments(task.ArgsSchema, values); !errors.Is(err, ErrInvalidCatalog) || len(argv) != 0 {
		t.Fatalf("task %q (%s): BindArguments accepted %v -> %q, %v",
			task.Name, caseName, values, argv, err)
	}
}

func unusedArgumentKey(schema ArgsSchema) string {
	declared := make(map[string]bool)
	for _, name := range schema.ArgumentNames() {
		declared[name] = true
	}
	for candidate := "undeclared-key"; ; candidate += "-x" {
		if !declared[candidate] {
			return candidate
		}
	}
}

func baselinePositionals(schema ArgsSchema) map[string]string {
	values := make(map[string]string, len(schema.Positional)+1)
	for _, pos := range schema.Positional {
		values[pos] = "safe-target"
	}
	return values
}
