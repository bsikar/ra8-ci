// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"testing"

	"github.com/bsikar/ra8ci/internal/github"
)

// plannedRun builds one planned check run through NewTaskCheckRun, so the
// reconciliation is exercised against runs the publisher would actually post
// rather than hand-set values.
func plannedRun(t *testing.T, mode github.CheckRunMode, task, state string) plannedCheckRun {
	t.Helper()
	run, err := github.NewTaskCheckRun(mode, task, shadowCompareHead, state)
	if err != nil {
		t.Fatalf("build the intended run: %v", err)
	}
	return plannedCheckRun{Task: task, Run: run, Summary: "ra8ci observed " + state}
}

// publishedAs renders one planned run as a run this plane already published,
// carrying the external identifier the publisher posts. Without it the run is
// one somebody else left under our name, which the reconciliation reads as a
// collision; that case has its own test below.
func publishedAs(plan plannedCheckRun, id int64, status, conclusion, title string) github.PublishedCheckRun {
	identifier, _ := github.CheckRunExternalID(plan.Run)
	return github.PublishedCheckRun{
		ID: id, Name: plan.Run.Name, Mode: plan.Run.Mode,
		Status: status, Conclusion: conclusion, Title: title, ExternalID: identifier,
	}
}
