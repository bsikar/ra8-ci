// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestRunnerVMJobIdentityQueriesMatchPartialUniqueSchema(t *testing.T) {
	if !strings.Contains(reserveRunnerVMExistingActiveSQL, "state <> 'released'") {
		t.Fatalf("reserveRunnerVMExistingActiveSQL must filter active rows (state <> 'released'): %s", reserveRunnerVMExistingActiveSQL)
	}
	if !strings.Contains(getActiveRunnerVMByRepoJobSQL, "state <> 'released'") ||
		!strings.Contains(getActiveRunnerVMByRepoJobSQL, "LIMIT 1") {
		t.Fatalf("getActiveRunnerVMByRepoJobSQL must filter active rows with LIMIT 1: %s", getActiveRunnerVMByRepoJobSQL)
	}
	for name, q := range map[string]string{
		"getRunnerVMByJobSQL":                getRunnerVMByJobSQL,
		"getRunnerVMByRepoJobSQL":            getRunnerVMByRepoJobSQL,
		"getRunnerVMByExternalRunnerSQL":     getRunnerVMByExternalRunnerSQL,
		"getRunnerVMByRepoExternalRunnerSQL": getRunnerVMByRepoExternalRunnerSQL,
	} {
		if !strings.Contains(q, "ORDER BY (state <> 'released') DESC") || !strings.Contains(q, "LIMIT 1") {
			t.Fatalf("%s must prefer active (state <> 'released') rows with LIMIT 1: %s", name, q)
		}
	}
}

func TestGetActiveRunnerVMByRepoJobValidation(t *testing.T) {
	ctx := context.Background()
	var nilStore *Store
	if _, err := nilStore.GetActiveRunnerVMByRepoJob(ctx, "bsikar/ra8-ci", 1, "job-1"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil store err = %v, want ErrInvalid", err)
	}
	s := &Store{}
	for _, tc := range []struct {
		name       string
		repo       string
		scaleSetID int64
		jobID      string
	}{
		{"empty repo", "", 1, "job-1"},
		{"non-positive scale set", "bsikar/ra8-ci", 0, "job-1"},
		{"empty job", "bsikar/ra8-ci", 1, ""},
		{"overlong job", "bsikar/ra8-ci", 1, strings.Repeat("x", 129)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.GetActiveRunnerVMByRepoJob(ctx, tc.repo, tc.scaleSetID, tc.jobID); !errors.Is(err, ErrInvalid) {
				t.Fatalf("GetActiveRunnerVMByRepoJob(%q, %d, %q) err = %v, want ErrInvalid", tc.repo, tc.scaleSetID, tc.jobID, err)
			}
		})
	}
}
