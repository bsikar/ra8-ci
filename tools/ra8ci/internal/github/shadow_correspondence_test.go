// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"errors"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/catalog"
)

func catalogNames(t *testing.T) []string {
	t.Helper()
	loaded, err := catalog.Load()
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	return loaded.Names()
}

func testCorrespondence(t *testing.T, pairs map[string]string) *ShadowCorrespondence {
	t.Helper()
	correspondence, err := NewShadowCorrespondence(pairs, catalogNames(t))
	if err != nil {
		t.Fatalf("NewShadowCorrespondence: %v", err)
	}
	return correspondence
}

// A correspondence is only evidence if it names tasks that exist. Every name
// used in these tests is checked against the embedded catalog by construction,
// so a catalog rename breaks the tests rather than the lab.
func TestCorrespondenceRefusesATaskTheCatalogDoesNotCarry(t *testing.T) {
	_, err := NewShadowCorrespondence(map[string]string{"format-check": "lint", "no-such-task": "other"}, catalogNames(t))
	if !errors.Is(err, ErrShadowCorrespondenceInvalid) {
		t.Fatalf("want ErrShadowCorrespondenceInvalid, got %v", err)
	}
	if !strings.Contains(err.Error(), "no-such-task") {
		t.Fatalf("error should name the task, got %v", err)
	}
}

func TestCorrespondenceRefusesAnUncheckableDeclaration(t *testing.T) {
	names := catalogNames(t)
	cases := []struct {
		name       string
		pairs      map[string]string
		knownTasks []string
	}{
		{"no pairs", map[string]string{}, names},
		{"nil pairs", nil, names},
		{"nothing to check against", map[string]string{"format-check": "lint"}, nil},
		{"task name outside the catalog rule", map[string]string{"Format": "lint"}, names},
		{"empty job", map[string]string{"format-check": ""}, names},
		{"job with surrounding space", map[string]string{"format-check": " lint"}, names},
		{"job with a control character", map[string]string{"format-check": "lint\tjob"}, names},
		{"job over the bound", map[string]string{"format-check": strings.Repeat("j", maxActionsJobName+1)}, names},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if _, err := NewShadowCorrespondence(testCase.pairs, testCase.knownTasks); !errors.Is(err, ErrShadowCorrespondenceInvalid) {
				t.Fatalf("want ErrShadowCorrespondenceInvalid, got %v", err)
			}
		})
	}
}

// One job reports one conclusion. Two tasks under it means a failure cannot be
// attributed, and grading both against it would report a conflict for a task
// that may have passed.
func TestCorrespondenceRefusesOneJobCoveringTwoTasks(t *testing.T) {
	_, err := NewShadowCorrespondence(map[string]string{"format-check": "lint", "zig-test": "lint"}, catalogNames(t))
	if !errors.Is(err, ErrShadowCorrespondenceAmbiguous) {
		t.Fatalf("want ErrShadowCorrespondenceAmbiguous, got %v", err)
	}
}

func TestCorrespondenceReportsWhatItCovers(t *testing.T) {
	correspondence := testCorrespondence(t, map[string]string{"zig-test": "lint-tidy", "format-check": "lint-format"})
	job, covered := correspondence.Job("format-check")
	if !covered || job != "lint-format" {
		t.Fatalf("Job(format-check) = %q %v", job, covered)
	}
	if _, covered := correspondence.Job("ascii"); covered {
		t.Fatal("ascii is not in this correspondence")
	}
	tasks := correspondence.Tasks()
	if len(tasks) != 2 || tasks[0] != "format-check" || tasks[1] != "zig-test" {
		t.Fatalf("Tasks() = %v, want [format-check zig-test]", tasks)
	}
	tasks[0] = "mutated"
	if again := correspondence.Tasks(); again[0] != "format-check" {
		t.Fatal("Tasks() returned the internal slice")
	}
}
