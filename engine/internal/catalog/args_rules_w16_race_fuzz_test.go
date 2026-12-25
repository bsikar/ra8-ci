// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestCatalogBindAndValidateArgumentsAndRace(t *testing.T) {
	if ValidArgumentValue("") || ValidArgumentValue("-flag") || ValidArgumentValue("a;b") || ValidArgumentValue(" lead") || ValidArgumentValue("a\nb") {
		t.Fatal("expected invalid argument value rejection")
	}
	if !ValidArgumentValue("apps/demo/main.zig") {
		t.Fatal("expected valid path argument acceptance")
	}

	schema := ArgsSchema{
		Positional: []string{"target"},
		Flags:      []string{"profile", "filter"},
		Defines: []DefineOption{
			{Name: "optimize", Type: "enum", Values: []string{"Debug", "ReleaseSafe"}},
		},
	}
	names := schema.ArgumentNames()
	if len(names) != 4 || names[0] != "target" {
		t.Fatalf("ArgumentNames = %v", names)
	}
	task := Task{Name: "demo-task", ArgsSchema: schema}
	vals := map[string]string{
		"target":   "ek-ra8d2",
		"profile":  "fast",
		"optimize": "ReleaseSafe",
	}
	bound, err := BindArguments(schema, vals)
	if err != nil {
		t.Fatalf("BindArguments: %v", err)
	}
	if err := task.ValidatePersistedArguments(vals, bound); err != nil {
		t.Fatalf("ValidatePersistedArguments valid: %v", err)
	}
	if err := task.ValidatePersistedArguments(vals, bound[:len(bound)-1]); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("ValidatePersistedArguments len mismatch = %v", err)
	}
	tampered := append([]string(nil), bound...)
	tampered[0] = "other"
	if err := task.ValidatePersistedArguments(vals, tampered); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("ValidatePersistedArguments tampered = %v", err)
	}
	if err := task.ValidateArguments(bound); err != nil {
		t.Fatalf("ValidateArguments valid: %v", err)
	}
	if err := task.ValidateArguments([]string{"ek-ra8d2", "--filter=a", "--profile=b"}); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("out-of-order flags ValidateArguments = %v", err)
	}
	if _, err := BindArguments(schema, map[string]string{"target": "ok", "undeclared": "x"}); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("undeclared arg BindArguments = %v", err)
	}

	emptyTask := Task{Name: "no-args"}
	if err := emptyTask.ValidateArguments(nil); err != nil {
		t.Fatalf("emptyTask ValidateArguments(nil) = %v", err)
	}
	if err := emptyTask.ValidateArguments([]string{"extra"}); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("emptyTask ValidateArguments(extra) = %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			argv, err := BindArguments(schema, vals)
			if err != nil {
				t.Errorf("concurrent BindArguments: %v", err)
				return
			}
			if err := task.ValidateArguments(argv); err != nil {
				t.Errorf("concurrent ValidateArguments: %v", err)
			}
		}()
	}
	wg.Wait()
}

func TestCatalogToolAndScriptPolicyHelpers(t *testing.T) {
	if err := checkRepoValue("bsikar/ra8-ci"); err != nil {
		t.Fatalf("checkRepoValue valid: %v", err)
	}
	for _, bad := range []string{"", "only-one", "a/b/c", "./repo", "owner/..", "owner/bad$repo", strings.Repeat("a", 101) + "/b"} {
		if err := checkRepoValue(bad); err == nil {
			t.Errorf("checkRepoValue(%q) = nil, want error", bad)
		}
	}
	_, _ = HostOSAScopePins("linux-x64")
	_, _ = HostOSAScopePins("windows-x64")
	_, _ = HostOSAScopePins("unknown")
	_, _ = ToolTargetCeiling("zig-build")
	_ = ToolStopsAtTheFirstTarget("zig-build")
	_, _ = ReviewedToolFlags("zig-build")
	_ = ToolFlagTakesAValue("zig-build", "--summary")
	_ = ToolReadsFileArguments("zig-build")
	_, _ = ToolOptionStandsAlone("zig-build", "--summary")
	_ = ToolRequiresAScopeSelector("zig-build")
	_, _ = ScriptOptionValues("scripts/checks/check_file_size.py", "--selftest")
	_ = ScriptOptionCarriesAValue("scripts/checks/check_file_size.py", "--selftest")
	_, _ = ScriptReportingModes("scripts/checks/check_file_size.py")
	_ = ScriptTakesABoundFlag("scripts/checks/check_file_size.py", "--selftest")
	_, _ = ScriptOptionCompanion("scripts/checks/check_file_size.py", "--selftest")
	_ = ReviewedScriptStatesItsOptions("scripts/checks/check_file_size.py")
}

func FuzzCatalogArgsAndRepoValues(f *testing.F) {
	f.Add("ek-ra8d2", "bsikar/ra8-ci", "fast")
	f.Add("-bad", "owner/..", "semi;colon")
	f.Add("", "", "")

	schema := ArgsSchema{Positional: []string{"target"}, Flags: []string{"profile"}}
	task := Task{Name: "fuzz-task", ArgsSchema: schema}
	f.Fuzz(func(t *testing.T, posVal, repoVal, flagVal string) {
		_ = ValidArgumentValue(posVal)
		_ = checkRepoValue(repoVal)
		vals := map[string]string{"target": posVal, "profile": flagVal}
		if argv, err := BindArguments(schema, vals); err == nil {
			if err := task.ValidateArguments(argv); err != nil {
				t.Fatalf("BindArguments produced invalid argv %v: %v", argv, err)
			}
			if err := task.ValidatePersistedArguments(vals, argv); err != nil {
				t.Fatalf("ValidatePersistedArguments rejected own binding: %v", err)
			}
		}
	})
}
