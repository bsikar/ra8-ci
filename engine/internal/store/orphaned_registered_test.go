// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestOrphanRegisteredReleaseGuards(t *testing.T) {
	claimed := time.Now().UTC().Add(-10 * time.Minute)
	valid := RunnerVM{
		ID:         "0195a3f1-7b4d-7000-8000-000000001001",
		State:      "registered",
		Generation: 4,
		ClaimedAt:  &claimed,
	}

	if done, err := orphanRegisteredRelease(valid, 4); err != nil || done {
		t.Fatalf("valid registered row: done=%v err=%v, want false nil", done, err)
	}

	released := valid
	released.State = "released"
	if done, err := orphanRegisteredRelease(released, 4); err != nil || !done {
		t.Fatalf("already released row: done=%v err=%v, want true nil", done, err)
	}

	cases := []struct {
		name   string
		mutate func(*RunnerVM)
		gen    int64
	}{
		{name: "wrong state", mutate: func(v *RunnerVM) { v.State = "running" }, gen: 4},
		{name: "unclaimed", mutate: func(v *RunnerVM) { v.ClaimedAt = nil }, gen: 4},
		{name: "unknown outcome", mutate: func(v *RunnerVM) { v.UnknownOutcome = true; v.CurrentOperationID = "op-1" }, gen: 4},
		{name: "cleanup requested", mutate: func(v *RunnerVM) { v.CleanupRequested = true }, gen: 4},
		{name: "generation mismatch", mutate: func(*RunnerVM) {}, gen: 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vm := valid
			tc.mutate(&vm)
			done, err := orphanRegisteredRelease(vm, tc.gen)
			if done || !errors.Is(err, ErrConflict) {
				t.Fatalf("orphanRegisteredRelease() = (%v, %v), want (false, ErrConflict)", done, err)
			}
		})
	}
}

func TestOrphanRegisteredSQLQuotesStateLiterals(t *testing.T) {
	for name, query := range map[string]string{
		"list":      listActiveRegisteredSQL,
		"list_repo": listActiveRegisteredForRepoSQL,
	} {
		if !strings.Contains(query, "state='registered'") {
			t.Fatalf("%s query missing quoted state='registered': %s", name, query)
		}
	}
	if !strings.Contains(releaseOrphanedRegisteredSQL, "SET state='released'") ||
		!strings.Contains(releaseOrphanedRegisteredSQL, "AND state='registered'") {
		t.Fatalf("release query missing quoted state literals: %s", releaseOrphanedRegisteredSQL)
	}
}
