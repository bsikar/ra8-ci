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
	"unicode/utf8"

	"github.com/bsikar/ra8ci/internal/github"
)

// surveyHeadA and surveyHeadB are the two commits the survey report is pinned
// over. They are their own constants because the other test files in this
// package each keep their own head and reusing one across them couples tests
// that answer different questions.
const (
	surveyHeadA = "3333333333333333333333333333333333333333"
	surveyHeadB = "4444444444444444444444444444444444444444"
)

// selectableFor is one pull request the survey could pick a run on.
func selectableFor(number int, head string, runID int64, attempt int, conclusion string) surveyedHead {
	return surveyedHead{
		Head: pullRequestHeadFor(number, head, "ra8ci/dev", "open", false, false),
		Selected: github.CommitWorkflowRun{
			ID: runID, Workflow: "Checks", Attempt: attempt, Event: "pull_request",
			Status: "completed", Conclusion: conclusion,
		},
	}
}

// unselectableFor is one pull request the selection refused, carrying the
// refusal github.SelectEvidenceRun would actually return.
func unselectableFor(number int, head string, listed github.CommitWorkflowRuns) surveyedHead {
	_, refusal := github.SelectEvidenceRun(listed, "Checks")
	return surveyedHead{
		Head:    pullRequestHeadFor(number, head, "ra8ci/dev", "open", false, false),
		Refusal: refusal,
	}
}

// The survey answers for every pull request it was asked about, including the
// ones no run can be selected on. Dropping them would hide from the operator
// picking a representative set exactly the candidates that cannot be in it.
func TestTheSurveyAnswersForEveryPullRequestConsidered(t *testing.T) {
	report := pullRequestSurveyFrom("Checks", []surveyedHead{
		selectableFor(1589, surveyHeadA, 771, 1, "failure"),
		unselectableFor(1590, surveyHeadB, github.CommitWorkflowRuns{
			HeadSHA: surveyHeadB,
			Runs: []github.CommitWorkflowRun{{
				ID: 772, Workflow: "Checks", Attempt: 1, Event: "pull_request",
				Status: "in_progress",
			}},
		}),
	})
	if report.Considered != 2 || report.Selectable != 1 || report.Unselectable != 1 {
		t.Fatalf("counts = %#v", report)
	}
	if len(report.PullRequests) != 2 {
		t.Fatalf("report holds %d pull requests", len(report.PullRequests))
	}
	if report.PullRequests[0].Number != 1589 || report.PullRequests[1].Number != 1590 {
		t.Fatalf("the survey reordered the candidates: %#v", report.PullRequests)
	}
	if report.Workflow != "Checks" {
		t.Fatalf("the report lost the workflow: %q", report.Workflow)
	}
}

// The survey names the commits more than one candidate is at. The gather
// refuses that pair, because the readiness threshold counts commits, and
// until the survey says so an operator finds out only after every head and
// workflow run in the set has been read.
func TestTheSurveyNamesTheCommitTwoCandidatesShare(t *testing.T) {
	report := pullRequestSurveyFrom("Checks", []surveyedHead{
		selectableFor(1589, surveyHeadA, 771, 1, "failure"),
		selectableFor(1590, surveyHeadA, 771, 1, "failure"),
		selectableFor(1591, surveyHeadB, 772, 1, "success"),
	})
	if len(report.SharedHeads) != 1 {
		t.Fatalf("shared heads = %#v, want the one commit two candidates are at", report.SharedHeads)
	}
	shared := report.SharedHeads[0]
	if shared.HeadSHA != surveyHeadA {
		t.Fatalf("shared head %s, want %s", shared.HeadSHA, surveyHeadA)
	}
	if len(shared.PullRequests) != 2 || shared.PullRequests[0] != 1589 || shared.PullRequests[1] != 1590 {
		t.Fatalf("shared by %v, want 1589 and 1590 in the order asked", shared.PullRequests)
	}
}

// The candidates at their own commits are not named. A report that listed
// every head would say nothing, and the line exists to be read only when
// there is something wrong with the set.
func TestAnOrdinarySurveyNamesNoSharedCommit(t *testing.T) {
	report := pullRequestSurveyFrom("Checks", []surveyedHead{
		selectableFor(1589, surveyHeadA, 771, 1, "failure"),
		selectableFor(1590, surveyHeadB, 772, 1, "success"),
	})
	if len(report.SharedHeads) != 0 {
		t.Fatalf("shared heads = %#v, want none", report.SharedHeads)
	}
}

// An empty shared-head list encodes as [] and never as null, the convention
// every other list in these reports keeps.
func TestNoSharedCommitsEncodeAsAnEmptyList(t *testing.T) {
	encoded, err := json.Marshal(pullRequestSurveyFrom("Checks", []surveyedHead{
		selectableFor(1589, surveyHeadA, 771, 1, "failure"),
	}))
	if err != nil {
		t.Fatalf("encode the survey: %v", err)
	}
	if !strings.Contains(string(encoded), `"shared_heads": []`) &&
		!strings.Contains(string(encoded), `"shared_heads":[]`) {
		t.Fatalf("shared heads did not encode as an empty list: %s", encoded)
	}
}

// The counts are left alone. Considered and Selectable are true of each pull
// request on its own, and rewriting them for a shared commit would answer a
// different question than the one they have always answered.
func TestASharedCommitDoesNotMoveTheSurveyCounts(t *testing.T) {
	report := pullRequestSurveyFrom("Checks", []surveyedHead{
		selectableFor(1589, surveyHeadA, 771, 1, "failure"),
		selectableFor(1590, surveyHeadA, 771, 1, "failure"),
	})
	if report.Considered != 2 || report.Selectable != 2 || report.Unselectable != 0 {
		t.Fatalf("counts = %#v", report)
	}
	if len(report.PullRequests) != 2 {
		t.Fatalf("the survey dropped a candidate: %#v", report.PullRequests)
	}
}

// Three candidates at one commit are named together, not as two pairs.
func TestThreeCandidatesAtOneCommitAreNamedOnce(t *testing.T) {
	report := pullRequestSurveyFrom("Checks", []surveyedHead{
		selectableFor(1589, surveyHeadA, 771, 1, "failure"),
		selectableFor(1590, surveyHeadA, 771, 1, "failure"),
		selectableFor(1591, surveyHeadA, 771, 1, "failure"),
	})
	if len(report.SharedHeads) != 1 {
		t.Fatalf("shared heads = %#v, want one entry", report.SharedHeads)
	}
	if got := report.SharedHeads[0].PullRequests; len(got) != 3 {
		t.Fatalf("shared by %v, want all three", got)
	}
}

// GitHub's casing of a commit is not a different commit, the rule the gather
// keeps too: a candidate list assembled by hand is where an upper case SHA
// turns up, and it must not read as two separate commits here.
func TestASharedCommitIsFoundWhateverItsCasing(t *testing.T) {
	report := pullRequestSurveyFrom("Checks", []surveyedHead{
		selectableFor(1589, surveyHeadA, 771, 1, "failure"),
		selectableFor(1590, strings.ToUpper(surveyHeadA), 771, 1, "failure"),
	})
	if len(report.SharedHeads) != 1 {
		t.Fatalf("shared heads = %#v, want the commit found across casings", report.SharedHeads)
	}
	if report.SharedHeads[0].HeadSHA != surveyHeadA {
		t.Fatalf("head %s, want it as the first candidate stated it", report.SharedHeads[0].HeadSHA)
	}
}

// Two pull requests with no head commit are two unanswered heads, not a
// shared commit. Grouping them would point an operator at a clash that is
// not there.
func TestCandidatesWithNoHeadCommitAreNotAShare(t *testing.T) {
	report := pullRequestSurveyFrom("Checks", []surveyedHead{
		selectableFor(1589, "", 771, 1, "failure"),
		selectableFor(1590, "", 772, 1, "failure"),
	})
	if len(report.SharedHeads) != 0 {
		t.Fatalf("shared heads = %#v, want none", report.SharedHeads)
	}
}

// The shared commits are named in the order they were first surveyed, so the
// report can be read beside the ask it came from.
func TestSharedCommitsKeepTheOrderTheyWereSurveyedIn(t *testing.T) {
	report := pullRequestSurveyFrom("Checks", []surveyedHead{
		selectableFor(1589, surveyHeadB, 772, 1, "success"),
		selectableFor(1590, surveyHeadA, 771, 1, "failure"),
		selectableFor(1591, surveyHeadB, 772, 1, "success"),
		selectableFor(1592, surveyHeadA, 771, 1, "failure"),
	})
	if len(report.SharedHeads) != 2 {
		t.Fatalf("shared heads = %#v, want both commits", report.SharedHeads)
	}
	if report.SharedHeads[0].HeadSHA != surveyHeadB || report.SharedHeads[1].HeadSHA != surveyHeadA {
		t.Fatalf("shared heads were reordered: %#v", report.SharedHeads)
	}
}

// A selectable pull request names the run the gathering would use.
func TestASelectablePullRequestNamesItsRun(t *testing.T) {
	report := pullRequestSurveyFrom("Checks", []surveyedHead{
		selectableFor(1589, surveyHeadA, 909, 2, "failure"),
	})
	answer := report.PullRequests[0]
	if !answer.Selectable {
		t.Fatalf("answer = %#v", answer)
	}
	if answer.RunID != 909 || answer.Attempt != 2 || answer.Conclusion != "failure" {
		t.Fatalf("answer lost the run: %#v", answer)
	}
	if answer.Event != "pull_request" {
		t.Fatalf("answer lost the event: %#v", answer)
	}
	if answer.Reason != "" {
		t.Fatalf("a selectable pull request carries a reason: %q", answer.Reason)
	}
	if answer.HeadSHA != surveyHeadA || answer.BaseRef != "ra8ci/dev" {
		t.Fatalf("answer lost the head: %#v", answer)
	}
}

// A pull request no run can be selected on carries the refusal in words and
// no run at all: reporting the run fields of a refused selection would hand a
// reader a run ID the gathering will not use.
func TestAnUnselectablePullRequestCarriesTheReasonAndNoRun(t *testing.T) {
	cases := map[string]github.CommitWorkflowRuns{
		"no runs at all": {HeadSHA: surveyHeadB},
		"only another workflow": {HeadSHA: surveyHeadB, Runs: []github.CommitWorkflowRun{{
			ID: 1, Workflow: "Docs", Attempt: 1, Status: "completed", Conclusion: "success",
		}}},
		"still executing": {HeadSHA: surveyHeadB, Runs: []github.CommitWorkflowRun{{
			ID: 2, Workflow: "Checks", Attempt: 1, Status: "in_progress",
		}}},
		"concluded without deciding": {HeadSHA: surveyHeadB, Runs: []github.CommitWorkflowRun{{
			ID: 3, Workflow: "Checks", Attempt: 1, Status: "completed", Conclusion: "cancelled",
		}}},
		"two decided runs": {HeadSHA: surveyHeadB, Runs: []github.CommitWorkflowRun{
			{ID: 4, Workflow: "Checks", Attempt: 1, Status: "completed", Conclusion: "success"},
			{ID: 5, Workflow: "Checks", Attempt: 2, Status: "completed", Conclusion: "success"},
		}},
	}
	for name, listed := range cases {
		t.Run(name, func(t *testing.T) {
			report := pullRequestSurveyFrom("Checks", []surveyedHead{
				unselectableFor(1590, surveyHeadB, listed),
			})
			answer := report.PullRequests[0]
			if answer.Selectable {
				t.Fatalf("answer = %#v", answer)
			}
			if answer.Reason == "" {
				t.Fatal("an unselectable pull request gave no reason")
			}
			if answer.RunID != 0 || answer.Attempt != 0 || answer.Conclusion != "" || answer.Event != "" {
				t.Fatalf("a refused selection carried a run: %#v", answer)
			}
			if report.Selectable != 0 || report.Unselectable != 1 {
				t.Fatalf("counts = %#v", report)
			}
		})
	}
}

// The head's state travels with every answer, selectable or not: whether a
// fork or a merged pull request is representative is the operator's call, and
// they are choosing the set from this report.
func TestTheSurveyReportsWhereEachPullRequestIs(t *testing.T) {
	_, refusal := github.SelectEvidenceRun(github.CommitWorkflowRuns{HeadSHA: surveyHeadB}, "Checks")
	report := pullRequestSurveyFrom("Checks", []surveyedHead{{
		Head: github.PullRequestHead{
			Number: 12, HeadSHA: surveyHeadB, BaseRef: "ra8ci/dev", State: "closed",
			Merged: true, FromFork: true, HeadRepository: "someone/ra8-firmware",
		},
		Refusal: refusal,
	}})
	answer := report.PullRequests[0]
	if !answer.FromFork || !answer.Merged || answer.State != "closed" {
		t.Fatalf("answer = %#v", answer)
	}
	if answer.HeadRepository != "someone/ra8-firmware" {
		t.Fatalf("answer lost the head repository: %#v", answer)
	}
}

// An empty survey encodes as an empty list rather than null, so two reports
// diff against each other.
func TestASurveyOfNothingEncodesAsAnEmptyList(t *testing.T) {
	encoded, err := json.Marshal(pullRequestSurveyFrom("Checks", nil))
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !strings.Contains(string(encoded), `"pull_requests":[]`) {
		t.Fatalf("encoded as %s", encoded)
	}
	if !strings.Contains(string(encoded), `"considered":0`) {
		t.Fatalf("encoded as %s", encoded)
	}
}

// The run named here is the run the gathering would select. Both ask
// github.SelectEvidenceRun, so a survey cannot promise a run
// pull-request-evidence would not use.
func TestTheSurveyNamesTheRunTheGatheringWouldSelect(t *testing.T) {
	listed := github.CommitWorkflowRuns{
		HeadSHA: surveyHeadA,
		Runs: []github.CommitWorkflowRun{
			{ID: 900, Workflow: "Docs", Attempt: 1, Status: "completed", Conclusion: "success"},
			{ID: 901, Workflow: "Checks", Attempt: 3, Event: "pull_request", Status: "completed", Conclusion: "failure"},
		},
	}
	selected, err := github.SelectEvidenceRun(listed, "Checks")
	if err != nil {
		t.Fatalf("select: %v", err)
	}
	report := pullRequestSurveyFrom("Checks", []surveyedHead{{
		Head:     pullRequestHeadFor(1589, surveyHeadA, "ra8ci/dev", "open", false, false),
		Selected: selected,
	}})
	if report.PullRequests[0].RunID != 901 || report.PullRequests[0].Attempt != 3 {
		t.Fatalf("answer = %#v", report.PullRequests[0])
	}
}

// An ask nothing could be surveyed from is refused before a token is minted,
// and writes nothing.
func TestASurveyAskThatIsRefusedWritesNothing(t *testing.T) {
	cases := map[string]string{
		"not an object":     `[1589]`,
		"unknown field":     `{"workflow":"Checks","pull_requests":[1589],"threshold":2}`,
		"trailing document": `{"workflow":"Checks","pull_requests":[1589]}{"workflow":"Checks","pull_requests":[1590]}`,
		"no workflow":       `{"pull_requests":[1589]}`,
		"blank workflow":    `{"workflow":"  ","pull_requests":[1589]}`,
		"no pull requests":  `{"workflow":"Checks","pull_requests":[]}`,
		"a zero number":     `{"workflow":"Checks","pull_requests":[0]}`,
		"a negative number": `{"workflow":"Checks","pull_requests":[-1]}`,
		"one twice":         `{"workflow":"Checks","pull_requests":[1589,1589]}`,
	}
	for name, document := range cases {
		t.Run(name, func(t *testing.T) {
			evidenceGateEnv(t)
			var out strings.Builder
			if err := githubPullRequestSurvey(context.Background(), strings.NewReader(document), &out); err == nil {
				t.Fatal("the ask was not refused")
			}
			if out.String() != "" {
				t.Fatalf("a refused ask wrote %q", out.String())
			}
		})
	}
}

// A pull request named twice is refused by name, so the operator is told what
// to fix rather than shown a count that answered for it twice.
func TestASurveyRefusesARepeatedPullRequestByName(t *testing.T) {
	err := checkPullRequestSurveyAsk(pullRequestSurveyRequest{
		Workflow: "Checks", PullRequests: []int{1589, 1590, 1589},
	})
	if err == nil {
		t.Fatal("a repeated pull request was accepted")
	}
	for _, want := range []string{"1589", "twice"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal %q does not name %q", err, want)
		}
	}
}

// Two different pull requests are surveyed.
func TestTwoDifferentPullRequestsAreSurveyed(t *testing.T) {
	if err := checkPullRequestSurveyAsk(pullRequestSurveyRequest{
		Workflow: "Checks", PullRequests: []int{1589, 1590},
	}); err != nil {
		t.Fatalf("a two pull request survey was refused: %v", err)
	}
}

func TestPullRequestSurveyNeedsTheCheckRunConfiguration(t *testing.T) {
	for _, name := range []string{github.EnvShadowCorrespondenceFile, github.EnvCheckRunMode, github.EnvCheckRunRepository} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	err := githubPullRequestSurvey(context.Background(),
		strings.NewReader(`{"workflow":"Checks","pull_requests":[1589]}`), io.Discard)
	if err == nil || !strings.Contains(err.Error(), github.EnvShadowCorrespondenceFile) {
		t.Fatalf("error %v, want one naming %s", err, github.EnvShadowCorrespondenceFile)
	}
}

func TestPullRequestSurveyIsOneOfTheGithubSubcommands(t *testing.T) {
	err := githubCommand(context.Background(), []string{"pull-request-surveys"})
	if err == nil {
		t.Fatal("an unknown subcommand was accepted")
	}
	if !strings.Contains(err.Error(), "pull-request-survey") {
		t.Fatalf("usage does not name the subcommand: %v", err)
	}
}

// The survey carries each published run's title and summary, because the
// decision beside them deliberately does not read the summary: a run whose
// title agrees while its summary describes other work is settled as far as
// the reconciliation is concerned, and the report is where a person sees it.
func TestTheSurveyReportsWhatEachRunSaid(t *testing.T) {
	task := firstCatalogTask(t)
	plan := plannedRun(t, github.ModeAuthoritative, task, "failed")
	run := publishedAs(plan, 90, "completed", plan.Run.Conclusion, plan.Run.Title)
	run.Summary = "flash write timed out on board ra8d2-07"

	report, err := surveyCheckRunPlan([]plannedCheckRun{plan}, listing(run))
	if err != nil {
		t.Fatalf("survey: %v", err)
	}
	if report.Tasks[0].Decision != "settled" {
		t.Fatalf("decision = %q, want settled", report.Tasks[0].Decision)
	}
	published := report.Tasks[0].Published
	if len(published) != 1 {
		t.Fatalf("published = %d, want 1", len(published))
	}
	if published[0].Title != plan.Run.Title {
		t.Fatalf("title = %q, want %q", published[0].Title, plan.Run.Title)
	}
	if published[0].Summary != "flash write timed out on board ra8d2-07" || published[0].SummaryTruncated {
		t.Fatalf("summary = %q truncated = %v", published[0].Summary, published[0].SummaryTruncated)
	}
}

// A summary longer than the report carries is cut, and the cut says so. An
// excerpt that did not announce itself would be read as the run's own words
// when it is only their beginning.
func TestALongSummaryIsExcerptedAndSaysSo(t *testing.T) {
	task := firstCatalogTask(t)
	plan := plannedRun(t, github.ModeAuthoritative, task, "failed")
	run := publishedAs(plan, 91, "completed", plan.Run.Conclusion, plan.Run.Title)
	run.Summary = strings.Repeat("a", maxReportedCheckRunSummary+50)

	report, err := surveyCheckRunPlan([]plannedCheckRun{plan}, listing(run))
	if err != nil {
		t.Fatalf("survey: %v", err)
	}
	reported := report.Tasks[0].Published[0]
	if len([]rune(reported.Summary)) != maxReportedCheckRunSummary {
		t.Fatalf("summary length = %d, want %d", len([]rune(reported.Summary)), maxReportedCheckRunSummary)
	}
	if !reported.SummaryTruncated {
		t.Fatal("a cut summary did not say it was cut")
	}
}

// The cut is by rune. Halving a multi-byte character would put a replacement
// character into a document meant to be the run's own words as far as it goes.
func TestASummaryIsCutOnACharacterBoundary(t *testing.T) {
	body := strings.Repeat("\u00e9", maxReportedCheckRunSummary+10)
	excerpt, truncated := excerptCheckRunSummary(body)
	if !truncated {
		t.Fatal("an over-long summary was not reported as cut")
	}
	if !utf8.ValidString(excerpt) {
		t.Fatalf("excerpt is not valid UTF-8: %q", excerpt)
	}
	if excerpt != strings.Repeat("\u00e9", maxReportedCheckRunSummary) {
		t.Fatalf("excerpt = %q", excerpt)
	}
}

// An exact-length summary is whole, not cut. The bound is a ceiling, not a
// point the report starts lying at.
func TestASummaryAtTheBoundIsNotCut(t *testing.T) {
	body := strings.Repeat("b", maxReportedCheckRunSummary)
	excerpt, truncated := excerptCheckRunSummary(body)
	if truncated || excerpt != body {
		t.Fatalf("excerpt = %d runes truncated = %v, want the whole summary", len([]rune(excerpt)), truncated)
	}
}

// A run with no output body is reported with an empty summary and no cut,
// which is a different thing from an excerpt that came out empty.
func TestARunWithNoSummaryReportsNoCut(t *testing.T) {
	excerpt, truncated := excerptCheckRunSummary("")
	if excerpt != "" || truncated {
		t.Fatalf("excerpt = %q truncated = %v", excerpt, truncated)
	}
}

// An insufficient task is reported with how far short it is and with the
// commits nobody judged, because those are the pull requests an operator goes
// back to. A name and a count send them through the whole document by hand.
func TestShadowEvidenceNamesTheUnjudgedCommitsAndTheShortfall(t *testing.T) {
	task := shadowCompareEnv(t, "build")
	var out bytes.Buffer
	err := githubShadowEvidence(strings.NewReader(shadowEvidenceInputDocument(3,
		shadowEvidenceCommit(task, evidenceHeadOne, "success", "success"),
		shadowEvidenceCommit(task, evidenceHeadTwo, "success", ""),
		shadowEvidenceCommit(task, evidenceHeadThree, "success", ""))), &out)
	if err == nil {
		t.Fatal("unsettled evidence exited clean")
	}
	report := decodeShadowEvidence(t, out.String())

	tasks, _ := report["tasks"].([]any)
	if len(tasks) != 1 {
		t.Fatalf("tasks %v, want one", report["tasks"])
	}
	first, _ := tasks[0].(map[string]any)
	ungraded, _ := first["indeterminate_commits"].([]any)
	if len(ungraded) != 2 {
		t.Fatalf("indeterminate_commits %v, want two", first["indeterminate_commits"])
	}
	if ungraded[0] != evidenceHeadTwo || ungraded[1] != evidenceHeadThree {
		t.Fatalf("indeterminate_commits %v, want %s then %s",
			ungraded, evidenceHeadTwo, evidenceHeadThree)
	}

	shortfall, _ := report["shortfall"].([]any)
	if len(shortfall) != 1 {
		t.Fatalf("shortfall %v, want one entry", report["shortfall"])
	}
	entry, _ := shortfall[0].(map[string]any)
	if entry["task"] != task {
		t.Fatalf("shortfall names %v, want %s", entry["task"], task)
	}
	if entry["graded"] != float64(1) || entry["remaining"] != float64(2) {
		t.Fatalf("shortfall %v, want graded 1 remaining 2", entry)
	}
	if strings.Contains(out.String(), "null") {
		t.Fatalf("report carries a null field:\n%s", out.String())
	}
}
