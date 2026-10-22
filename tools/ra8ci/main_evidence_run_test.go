// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/github"
)

// A fork head is reported, not hidden. Job policy distrusts fork pull
// requests, so an operator choosing representative ones has to be able to see
// which they are.
func TestAForkPullRequestIsReportedAsOne(t *testing.T) {
	head := github.PullRequestHead{
		Number: 12, HeadSHA: shadowCompareHead, BaseRef: "ra8ci/dev", State: "open",
		FromFork: true, HeadRepository: "someone/ra8-firmware",
	}
	report := pullRequestRunsFrom(head, github.CommitWorkflowRuns{
		HeadSHA: shadowCompareHead,
		Runs:    []github.CommitWorkflowRun{{ID: 7, Workflow: "checks", Attempt: 1, Status: "completed", Conclusion: "success"}},
	})
	if !report.FromFork || report.HeadRepository != "someone/ra8-firmware" || report.Gradable != 1 {
		t.Fatalf("report = %#v", report)
	}
}

// A document this command cannot read writes nothing and never reaches GitHub.
func TestAPullRequestAskIsRefusedBeforeAnyRead(t *testing.T) {
	cases := map[string]string{
		"not an object":     `["1589"]`,
		"unknown field":     `{"number":1589,"repository":"ra8-firmware"}`,
		"trailing document": `{"number":1589}{"number":1590}`,
		"no number":         `{}`,
		"zero":              `{"number":0}`,
		"negative":          `{"number":-1}`,
	}
	for name, document := range cases {
		t.Run(name, func(t *testing.T) {
			publishCheckRunEnv(t)
			var out strings.Builder
			if err := githubPullRequestRuns(context.Background(), strings.NewReader(document), &out); err == nil {
				t.Fatal("a document that cannot be read was accepted")
			}
			if out.Len() != 0 {
				t.Fatalf("refused ask still wrote %q", out.String())
			}
		})
	}
}

// The command needs the check-run configuration, like every other github
// subcommand that speaks to GitHub.
func TestPullRequestNeedsTheCheckRunConfiguration(t *testing.T) {
	for _, name := range []string{github.EnvShadowCorrespondenceFile, github.EnvCheckRunMode, github.EnvCheckRunRepository} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	err := githubPullRequestRuns(context.Background(), strings.NewReader(`{"number":1}`), io.Discard)
	if err == nil || !strings.Contains(err.Error(), github.EnvShadowCorrespondenceFile) {
		t.Fatalf("error %v, want one naming %s", err, github.EnvShadowCorrespondenceFile)
	}
}

// The subcommand is reachable by name, and the usage line names it.
func TestPullRequestIsOneOfTheGithubSubcommands(t *testing.T) {
	err := githubCommand(context.Background(), []string{"pull-requests"})
	if err == nil {
		t.Fatal("a misspelled subcommand was accepted")
	}
	if !strings.Contains(err.Error(), "pull-request") {
		t.Fatalf("usage %q does not name the subcommand", err)
	}
}

// The selected run travels with enough of the pull request to judge whether it
// is representative evidence.
func TestTheEvidenceRunReportCarriesTheHeadAndTheRun(t *testing.T) {
	head := pullRequestHeadFor(1592, shadowCompareHead, "ra8ci/dev", "open", false, false)
	report := evidenceRunFrom(head, github.CommitWorkflowRun{
		ID: 909, Workflow: "Checks", Attempt: 2, Event: "pull_request",
		Status: "completed", Conclusion: "failure",
	})
	if report.RunID != 909 || report.Attempt != 2 || report.Conclusion != "failure" {
		t.Fatalf("report = %#v", report)
	}
	if report.Number != 1592 || report.HeadSHA != shadowCompareHead || report.BaseRef != "ra8ci/dev" {
		t.Fatalf("report lost the pull request: %#v", report)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	// The status is deliberately absent: a selected run has completed, so
	// reporting it would be a field with one value.
	if strings.Contains(string(encoded), `"status"`) {
		t.Fatalf("the report carries a status: %s", encoded)
	}
	if !strings.Contains(string(encoded), `"run_id":909`) {
		t.Fatalf("encoded as %s", encoded)
	}
}

// A fork pull request is reported as one here too: the run is only evidence if
// the pull request it came from is.
func TestAnEvidenceRunFromAForkSaysSo(t *testing.T) {
	head := github.PullRequestHead{
		Number: 12, HeadSHA: shadowCompareHead, BaseRef: "ra8ci/dev", State: "closed",
		Merged: true, FromFork: true, HeadRepository: "someone/ra8-firmware",
	}
	report := evidenceRunFrom(head, github.CommitWorkflowRun{
		ID: 7, Workflow: "Checks", Attempt: 1, Status: "completed", Conclusion: "success",
	})
	if !report.FromFork || !report.Merged || report.HeadRepository != "someone/ra8-firmware" {
		t.Fatalf("report = %#v", report)
	}
}

// A document this command cannot read writes nothing and never reaches GitHub.
func TestAnEvidenceRunAskIsRefusedBeforeAnyRead(t *testing.T) {
	cases := map[string]string{
		"not an object":     `["1592"]`,
		"unknown field":     `{"number":1592,"workflow":"Checks","run_id":9}`,
		"trailing document": `{"number":1592,"workflow":"Checks"}{"number":1593,"workflow":"Checks"}`,
		"no number":         `{"workflow":"Checks"}`,
		"zero number":       `{"number":0,"workflow":"Checks"}`,
		"negative number":   `{"number":-1,"workflow":"Checks"}`,
		"no workflow":       `{"number":1592}`,
		"blank workflow":    `{"number":1592,"workflow":"   "}`,
	}
	for name, document := range cases {
		t.Run(name, func(t *testing.T) {
			evidenceGateEnv(t)
			var out strings.Builder
			if err := githubEvidenceRun(context.Background(), strings.NewReader(document), &out); err == nil {
				t.Fatal("the ask was not refused")
			}
			if out.String() != "" {
				t.Fatalf("a refused ask wrote %q", out.String())
			}
		})
	}
}

func TestEvidenceRunNeedsTheCheckRunConfiguration(t *testing.T) {
	for _, name := range []string{github.EnvShadowCorrespondenceFile, github.EnvCheckRunMode, github.EnvCheckRunRepository} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	err := githubEvidenceRun(context.Background(), strings.NewReader(`{"number":1,"workflow":"Checks"}`), io.Discard)
	if err == nil || !strings.Contains(err.Error(), github.EnvShadowCorrespondenceFile) {
		t.Fatalf("error %v, want one naming %s", err, github.EnvShadowCorrespondenceFile)
	}
}

func TestEvidenceRunIsOneOfTheGithubSubcommands(t *testing.T) {
	err := githubCommand(context.Background(), []string{"evidence-runs"})
	if err == nil {
		t.Fatal("an unknown subcommand was accepted")
	}
	if !strings.Contains(err.Error(), "evidence-run") {
		t.Fatalf("usage does not name the subcommand: %v", err)
	}
}

// pullRequestEvidenceHeadA and pullRequestEvidenceHeadB are the two commits
// the gathered document is pinned over. They are their own constants because
// the evidence document's whole job is to hold more than one commit.
const (
	pullRequestEvidenceHeadA = "1111111111111111111111111111111111111111"
	pullRequestEvidenceHeadB = "2222222222222222222222222222222222222222"
)

// gatheredFor builds one pull request's gathered half without contacting
// GitHub, so the document shape is pinned on its own.
func gatheredFor(number int, head string, runID int64, attempt int, task, job, conclusion string) gatheredPullRequest {
	return gatheredPullRequest{
		Number: number,
		Outcomes: github.ActionsRunOutcomes{
			RunID: runID, Attempt: attempt, HeadSHA: head,
			Outcomes: []github.ActionsOutcome{{Job: job, HeadSHA: head, Conclusion: conclusion}},
		},
		Plane: []planeOutcomeInput{{Task: task, HeadSHA: head, Observed: "failed"}},
	}
}

// The gathered document is exactly what shadow-evidence reads. It is decoded
// back with unknown fields refused, the way the command downstream reads it,
// so a field added here that shadow-evidence does not know breaks this test
// rather than the pipe.
func TestTheGatheredEvidenceIsWhatShadowEvidenceReads(t *testing.T) {
	document := pullRequestEvidenceDocument(2, []gatheredPullRequest{
		gatheredFor(1589, pullRequestEvidenceHeadA, 771, 1, "build", "build", "failure"),
		gatheredFor(1590, pullRequestEvidenceHeadB, 772, 2, "build", "build", "success"),
	})
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("encode the gathered document: %v", err)
	}
	var read shadowEvidenceInput
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&read); err != nil {
		t.Fatalf("shadow-evidence would refuse the gathered document: %v", err)
	}
	if read.Threshold != 2 {
		t.Fatalf("threshold %d, want the stated 2", read.Threshold)
	}
	if len(read.Commits) != 2 {
		t.Fatalf("%d commits, want one per pull request", len(read.Commits))
	}
}
