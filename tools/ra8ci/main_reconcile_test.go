// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/github"
)

// listing builds the commit listing the reconciliation reads.
func listing(runs ...github.PublishedCheckRun) github.PublishedCheckRuns {
	return github.PublishedCheckRuns{HeadSHA: shadowCompareHead, Runs: runs}
}

func TestReconciledPlanPostsOnlyWhatIsNotAlreadyPublished(t *testing.T) {
	task := firstCatalogTask(t)
	plan := plannedRun(t, github.ModeAuthoritative, task, "failed")
	cases := map[string]struct {
		published github.PublishedCheckRuns
		want      github.PublishDecision
		repeat    bool
	}{
		"nothing on the commit": {listing(), github.PublishNeeded, true},
		"the same run already there": {
			listing(publishedAs(plan, 41, "completed", plan.Run.Conclusion, plan.Run.Title)),
			github.PublishSettled, false,
		},
		"a write still in flight": {
			listing(publishedAs(plan, 42, "in_progress", "", "")),
			github.PublishInFlight, false,
		},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			reconciled, err := reconcileCheckRunPlan([]plannedCheckRun{plan}, test.published)
			if err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			if len(reconciled) != 1 {
				t.Fatalf("reconciled %d runs, want 1", len(reconciled))
			}
			if reconciled[0].Verdict.Decision != test.want {
				t.Fatalf("decision %s, want %s", reconciled[0].Verdict.Decision, test.want)
			}
			if reconciled[0].Verdict.Repeat() != test.repeat {
				t.Fatalf("repeat %v, want %v", reconciled[0].Verdict.Repeat(), test.repeat)
			}
		})
	}
}

func TestOneDisagreeingRunRefusesTheWholeDocument(t *testing.T) {
	task := firstCatalogTask(t)
	disagreeing := plannedRun(t, github.ModeAuthoritative, task, "failed")
	agreeing := plannedRun(t, github.ModeAuthoritative, task, "succeeded")
	published := listing(publishedAs(agreeing, 77, "completed", agreeing.Run.Conclusion, agreeing.Run.Title))
	reconciled, err := reconcileCheckRunPlan([]plannedCheckRun{disagreeing}, published)
	if err == nil {
		t.Fatalf("reconciled %v, want a refusal", reconciled)
	}
	if reconciled != nil {
		t.Fatalf("a refused reconciliation carried %d runs, want none", len(reconciled))
	}
	for _, want := range []string{task, "#77", shadowCompareHead} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q names neither the task, the run nor the commit: want %q", err, want)
		}
	}
}

func TestAShadowRunIsSettledOnlyByItsOwnObservation(t *testing.T) {
	task := firstCatalogTask(t)
	failed := plannedRun(t, github.ModeShadow, task, "failed")
	succeeded := plannedRun(t, github.ModeShadow, task, "succeeded")
	if failed.Run.Conclusion != succeeded.Run.Conclusion {
		t.Fatalf("shadow conclusions differ (%q, %q); this test is about the title carrying the observation",
			failed.Run.Conclusion, succeeded.Run.Conclusion)
	}
	published := listing(publishedAs(succeeded, 9, "completed", succeeded.Run.Conclusion, succeeded.Run.Title))
	if _, err := reconcileCheckRunPlan([]plannedCheckRun{failed}, published); err == nil {
		t.Fatal("a shadow run reporting the opposite observation was settled by it")
	}
	same := listing(publishedAs(failed, 9, "completed", failed.Run.Conclusion, failed.Run.Title))
	reconciled, err := reconcileCheckRunPlan([]plannedCheckRun{failed}, same)
	if err != nil {
		t.Fatalf("reconcile the same observation: %v", err)
	}
	if reconciled[0].Verdict.Decision != github.PublishSettled {
		t.Fatalf("decision %s, want settled", reconciled[0].Verdict.Decision)
	}
}

func TestReconcileNamesTheTaskWhenTheListingIsAboutAnotherCommit(t *testing.T) {
	task := firstCatalogTask(t)
	plan := plannedRun(t, github.ModeAuthoritative, task, "succeeded")
	elsewhere := github.PublishedCheckRuns{HeadSHA: "89abcdef0123456789abcdef0123456789abcdef"}
	_, err := reconcileCheckRunPlan([]plannedCheckRun{plan}, elsewhere)
	if err == nil || !strings.Contains(err.Error(), task) {
		t.Fatalf("error %v, want one naming %s", err, task)
	}
	if !errors.Is(err, github.ErrReconcileCommitMismatch) {
		t.Fatalf("error %v, want a commit mismatch", err)
	}
}

func TestAnEmptyPlanIsRefusedRatherThanPublishedAsNothing(t *testing.T) {
	if _, err := reconcileCheckRunPlan(nil, listing()); err == nil {
		t.Fatal("an empty plan reconciled without complaint")
	}
}

func TestEveryDecisionIsOneWordInTheReport(t *testing.T) {
	for _, decision := range []github.PublishDecision{
		github.PublishNeeded, github.PublishSettled, github.PublishInFlight, github.PublishConflicts,
	} {
		token := decisionToken(decision)
		if token == "" || strings.ContainsAny(token, " \t") {
			t.Fatalf("decision %s renders as %q, which a line-oriented report cannot carry", decision, token)
		}
	}
}

func TestAnUnfinishedRunIsReportedByItsStatus(t *testing.T) {
	task := firstCatalogTask(t)
	plan := plannedRun(t, github.ModeShadow, task, "succeeded")
	queued := publishedAs(plan, 5, "queued", "", "")
	if got := publishedState(queued); got != "queued" {
		t.Fatalf("state %q, want the status of a run with no conclusion", got)
	}
	finished := publishedAs(plan, 5, "completed", plan.Run.Conclusion, plan.Run.Title)
	if got := publishedState(finished); got != plan.Run.Conclusion {
		t.Fatalf("state %q, want the conclusion %q", got, plan.Run.Conclusion)
	}
	if !strings.Contains(describePublishedRuns([]github.PublishedCheckRun{queued}), "#5 queued") {
		t.Fatalf("description %q does not point at the run", describePublishedRuns([]github.PublishedCheckRun{queued}))
	}
}

// A check run name is public, so a run under one of ours may have been posted
// by something else entirely. The refusal has to say so: telling an operator
// the commit disagrees would send them through this deployment's own history
// looking for a run that was never in it.
func TestARunThisPlaneDidNotPublishRefusesTheDocument(t *testing.T) {
	task := firstCatalogTask(t)
	plan := plannedRun(t, github.ModeAuthoritative, task, "failed")
	theirs := publishedAs(plan, 61, "completed", plan.Run.Conclusion, plan.Run.Title)
	theirs.ExternalID = ""
	_, err := reconcileCheckRunPlan([]plannedCheckRun{plan}, listing(theirs))
	if err == nil {
		t.Fatal("a run under our name with no identifier of ours was accepted")
	}
	if !strings.Contains(err.Error(), "did not publish") {
		t.Fatalf("refusal %q does not say who posted the run", err)
	}
	if !strings.Contains(err.Error(), "#61") {
		t.Fatalf("refusal %q does not point at the run", err)
	}
}

// Our own runs disagreeing about one commit is the other conflict, and it
// reads differently: the runs are ours, and what they say is the question.
func TestOurOwnDisagreementStillReadsAsADisagreement(t *testing.T) {
	task := firstCatalogTask(t)
	plan := plannedRun(t, github.ModeAuthoritative, task, "failed")
	_, err := reconcileCheckRunPlan([]plannedCheckRun{plan}, listing(publishedAs(plan, 62, "completed", "success", "")))
	if err == nil {
		t.Fatal("a disagreeing run of ours was accepted")
	}
	if !strings.Contains(err.Error(), "saying something else") {
		t.Fatalf("refusal %q does not read as a disagreement", err)
	}
	if strings.Contains(err.Error(), "did not publish") {
		t.Fatalf("refusal %q blames a stranger for our own run", err)
	}
}

// The survey is the read publish-check-run tells an operator to make when it
// leaves a task to a write already in flight. Every task is reported,
// including the one that conflicts: nothing is posted here, so withholding
// the rest would only hide the picture the read was made for.
func TestTheSurveyReportsEveryTaskIncludingTheConflictingOne(t *testing.T) {
	task := firstCatalogTask(t)
	settled := plannedRun(t, github.ModeAuthoritative, task, "failed")
	stranger := publishedAs(settled, 71, "completed", settled.Run.Conclusion, settled.Run.Title)
	stranger.ExternalID = ""

	report, err := surveyCheckRunPlan([]plannedCheckRun{settled}, listing(stranger))
	if err != nil {
		t.Fatalf("survey: %v", err)
	}
	if report.Conflict != 1 || report.Settled {
		t.Fatalf("report = %+v", report)
	}
	if len(report.Tasks) != 1 || report.Tasks[0].Decision != "conflicts" {
		t.Fatalf("tasks = %+v", report.Tasks)
	}
	if len(report.Tasks[0].Published) != 1 || report.Tasks[0].Published[0].Ours {
		t.Fatalf("published = %+v", report.Tasks[0].Published)
	}
	if report.Commit != settled.Run.HeadSHA || report.Mode != settled.Run.Mode.String() {
		t.Fatalf("report = %+v", report)
	}
}

// A run this plane published and a run it did not read identically in a
// listing. Saying which is which is the whole of why one of them conflicts.
func TestTheSurveySaysWhichRunsAreOurs(t *testing.T) {
	task := firstCatalogTask(t)
	plan := plannedRun(t, github.ModeAuthoritative, task, "failed")
	ours := publishedAs(plan, 72, "completed", plan.Run.Conclusion, plan.Run.Title)
	if ours.ExternalID == "" {
		t.Fatal("a run we published carries no identifier")
	}
	theirs := ours
	theirs.ID = 73
	theirs.ExternalID = "ra8ci-1-" + strings.Repeat("0", 32)

	report, err := surveyCheckRunPlan([]plannedCheckRun{plan}, listing(ours, theirs))
	if err != nil {
		t.Fatalf("survey: %v", err)
	}
	claimed := map[int64]bool{}
	for _, run := range report.Tasks[0].Published {
		claimed[run.ID] = run.Ours
		if run.ExternalID == "" {
			t.Fatalf("run #%d reported without its identifier", run.ID)
		}
	}
	if !claimed[72] || claimed[73] {
		t.Fatalf("claimed = %+v", claimed)
	}
}

// Settled is the whole commit's answer, and it is the strict one: a run still
// to post and a run still in flight are both work not yet done.
func TestTheSurveyIsSettledOnlyWhenNothingIsLeft(t *testing.T) {
	task := firstCatalogTask(t)
	plan := plannedRun(t, github.ModeAuthoritative, task, "failed")
	cases := map[string]struct {
		published github.PublishedCheckRuns
		settled   bool
		decision  string
	}{
		"nothing published yet": {listing(), false, "needed"},
		"a write in flight":     {listing(publishedAs(plan, 74, "queued", "", "")), false, "in-flight"},
		"already published": {
			listing(publishedAs(plan, 75, "completed", plan.Run.Conclusion, plan.Run.Title)),
			true, "settled",
		},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			report, err := surveyCheckRunPlan([]plannedCheckRun{plan}, test.published)
			if err != nil {
				t.Fatalf("survey: %v", err)
			}
			if report.Settled != test.settled {
				t.Fatalf("settled %v, want %v", report.Settled, test.settled)
			}
			if report.Tasks[0].Decision != test.decision {
				t.Fatalf("decision %q, want %q", report.Tasks[0].Decision, test.decision)
			}
		})
	}
}

// A run under a name the document does not plan is accounted for by nothing
// above, so the survey reports it apart from the tasks. This is the leftover
// a retired or renamed task leaves on every commit it was published to.
func TestTheSurveyReportsARunNoTaskPlans(t *testing.T) {
	first, second := twoCatalogTasks(t)
	plan := plannedRun(t, github.ModeAuthoritative, first, "failed")
	retired := plannedRun(t, github.ModeAuthoritative, second, "succeeded")
	ours := publishedAs(plan, 80, "completed", plan.Run.Conclusion, plan.Run.Title)
	leftover := publishedAs(retired, 81, "completed", retired.Run.Conclusion, retired.Run.Title)

	report, err := surveyCheckRunPlan([]plannedCheckRun{plan}, listing(ours, leftover))
	if err != nil {
		t.Fatalf("survey: %v", err)
	}
	if report.Unplanned != 1 || len(report.UnplannedRun) != 1 {
		t.Fatalf("report = %+v", report)
	}
	reported := report.UnplannedRun[0]
	if reported.ID != 81 || reported.Name != retired.Run.Name || reported.Mode != retired.Run.Mode.String() {
		t.Fatalf("unplanned = %+v", reported)
	}
	if reported.Status != "completed" || reported.Conclusion != retired.Run.Conclusion || reported.Title != retired.Run.Title {
		t.Fatalf("unplanned = %+v", reported)
	}
	if len(report.Tasks) != 1 || len(report.Tasks[0].Published) != 1 || report.Tasks[0].Published[0].ID != 80 {
		t.Fatalf("tasks = %+v", report.Tasks)
	}
}

// A leftover run of ours and somebody else's run under one of our names read
// alike in a listing and send an operator to different places, so the report
// says which it is without an intended run to compare against.
func TestAnUnplannedRunSaysWhetherItIsOurs(t *testing.T) {
	first, second := twoCatalogTasks(t)
	plan := plannedRun(t, github.ModeAuthoritative, first, "failed")
	retired := plannedRun(t, github.ModeAuthoritative, second, "succeeded")
	mine := publishedAs(retired, 82, "completed", retired.Run.Conclusion, retired.Run.Title)
	stranger := mine
	stranger.ID = 83
	stranger.ExternalID = "ra8ci-1-" + strings.Repeat("0", 32)
	blank := mine
	blank.ID = 84
	blank.ExternalID = ""

	report, err := surveyCheckRunPlan([]plannedCheckRun{plan}, listing(mine, stranger, blank))
	if err != nil {
		t.Fatalf("survey: %v", err)
	}
	claimed := map[int64]bool{}
	for _, run := range report.UnplannedRun {
		claimed[run.ID] = run.Ours
	}
	if len(claimed) != 3 || !claimed[82] || claimed[83] || claimed[84] {
		t.Fatalf("claimed = %+v", claimed)
	}
}

// Ours is one bit and there are four ways a run is not ours, so the survey
// reports the longer answer beside it. A stranger's run, our own work from a
// deployment that derives identifiers differently, and a run of ours derived
// for another commit all report ours false and are different work.
func TestTheSurveySaysWhichWayARunIsNotOurs(t *testing.T) {
	task := firstCatalogTask(t)
	plan := plannedRun(t, github.ModeAuthoritative, task, "failed")
	ours := publishedAs(plan, 90, "completed", plan.Run.Conclusion, plan.Run.Title)
	elsewhere, err := github.CheckRunExternalID(github.TaskCheckRun{
		Name: plan.Run.Name, HeadSHA: "77777777aaaaaaaa55555555cccccccc99999999",
	})
	if err != nil {
		t.Fatalf("identifier for another commit: %v", err)
	}
	runs := []github.PublishedCheckRun{ours}
	for id, identifier := range map[int64]string{
		91: "",
		92: "jenkins-build-4417",
		93: "ra8ci-2-" + strings.Repeat("a", 32),
		94: elsewhere,
	} {
		run := ours
		run.ID = id
		run.ExternalID = identifier
		runs = append(runs, run)
	}

	report, err := surveyCheckRunPlan([]plannedCheckRun{plan}, listing(runs...))
	if err != nil {
		t.Fatalf("survey: %v", err)
	}
	want := map[int64]string{
		90: "ours", 91: "absent", 92: "foreign", 93: "superseded", 94: "other subject",
	}
	for _, run := range report.Tasks[0].Published {
		if run.Identifier != want[run.ID] {
			t.Fatalf("run #%d identifier = %q, want %q", run.ID, run.Identifier, want[run.ID])
		}
		if run.Ours != (run.Identifier == "ours") {
			t.Fatalf("run #%d: ours = %v beside identifier %q", run.ID, run.Ours, run.Identifier)
		}
	}
	if len(report.Tasks[0].Published) != len(want) {
		t.Fatalf("published = %d runs, want %d", len(report.Tasks[0].Published), len(want))
	}
}

// The same longer answer on the unplanned list, where it matters most: a
// leftover of ours under a retired name is a name to clean up, and a run of
// ours derived for another commit was posted against the wrong commit.
func TestAnUnplannedRunSaysWhichWayItIsNotOurs(t *testing.T) {
	first, second := twoCatalogTasks(t)
	plan := plannedRun(t, github.ModeAuthoritative, first, "failed")
	retired := plannedRun(t, github.ModeAuthoritative, second, "succeeded")
	mine := publishedAs(retired, 95, "completed", retired.Run.Conclusion, retired.Run.Title)
	elsewhere, err := github.CheckRunExternalID(github.TaskCheckRun{
		Name: retired.Run.Name, HeadSHA: "77777777aaaaaaaa55555555cccccccc99999999",
	})
	if err != nil {
		t.Fatalf("identifier for another commit: %v", err)
	}
	misSubjected := mine
	misSubjected.ID = 96
	misSubjected.ExternalID = elsewhere
	stranger := mine
	stranger.ID = 97
	stranger.ExternalID = "buildkite-2231"

	report, err := surveyCheckRunPlan([]plannedCheckRun{plan},
		listing(publishedAs(plan, 98, "completed", plan.Run.Conclusion, plan.Run.Title),
			mine, misSubjected, stranger))
	if err != nil {
		t.Fatalf("survey: %v", err)
	}
	want := map[int64]string{95: "ours", 96: "other subject", 97: "foreign"}
	if len(report.UnplannedRun) != len(want) {
		t.Fatalf("unplanned = %+v", report.UnplannedRun)
	}
	for _, run := range report.UnplannedRun {
		if run.Identifier != want[run.ID] {
			t.Fatalf("run #%d identifier = %q, want %q", run.ID, run.Identifier, want[run.ID])
		}
		if run.Ours != (run.Identifier == "ours") {
			t.Fatalf("run #%d: ours = %v beside identifier %q", run.ID, run.Ours, run.Identifier)
		}
	}
}

// Every reported run carries a standing: a run with no identifier says
// absent in words, so nothing in the document reads as a field that failed
// to be filled in.
func TestEveryReportedRunCarriesAStanding(t *testing.T) {
	first, second := twoCatalogTasks(t)
	plan := plannedRun(t, github.ModeAuthoritative, first, "failed")
	retired := plannedRun(t, github.ModeAuthoritative, second, "succeeded")
	blankTask := publishedAs(plan, 99, "completed", plan.Run.Conclusion, plan.Run.Title)
	blankTask.ExternalID = ""
	blankLeftover := publishedAs(retired, 100, "completed", retired.Run.Conclusion, retired.Run.Title)
	blankLeftover.ExternalID = ""

	report, err := surveyCheckRunPlan([]plannedCheckRun{plan}, listing(blankTask, blankLeftover))
	if err != nil {
		t.Fatalf("survey: %v", err)
	}
	for _, run := range report.Tasks[0].Published {
		if run.Identifier != "absent" {
			t.Fatalf("task run #%d identifier = %q", run.ID, run.Identifier)
		}
	}
	for _, run := range report.UnplannedRun {
		if run.Identifier != "absent" {
			t.Fatalf("unplanned run #%d identifier = %q", run.ID, run.Identifier)
		}
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !strings.Contains(string(encoded), `"identifier":"absent"`) {
		t.Fatalf("report does not carry the standing on the wire: %s", encoded)
	}
}

// An unplanned run moves neither the settled answer nor the counts the exit
// status reads. The document is about this publish; a leftover run is a fact
// about the commit, and failing the command over one would stop a publish
// nothing is wrong with.
func TestAnUnplannedRunDoesNotUnsettleThePublish(t *testing.T) {
	first, second := twoCatalogTasks(t)
	plan := plannedRun(t, github.ModeAuthoritative, first, "failed")
	retired := plannedRun(t, github.ModeAuthoritative, second, "succeeded")
	ours := publishedAs(plan, 85, "completed", plan.Run.Conclusion, plan.Run.Title)
	leftover := publishedAs(retired, 86, "completed", retired.Run.Conclusion, retired.Run.Title)

	report, err := surveyCheckRunPlan([]plannedCheckRun{plan}, listing(ours, leftover))
	if err != nil {
		t.Fatalf("survey: %v", err)
	}
	if !report.Settled || report.Conflict != 0 || report.Posting != 0 || report.Waiting != 0 {
		t.Fatalf("report = %+v", report)
	}
	if report.Unplanned != 1 {
		t.Fatalf("unplanned = %d, want the leftover still reported", report.Unplanned)
	}
}

// A commit the document accounts for reports an empty list, not a null one:
// the field is read by whatever consumes the survey, and null would have to
// be handled as a third state that never means anything different.
func TestAnAccountedForCommitReportsAnEmptyUnplannedList(t *testing.T) {
	task := firstCatalogTask(t)
	plan := plannedRun(t, github.ModeAuthoritative, task, "failed")
	ours := publishedAs(plan, 87, "completed", plan.Run.Conclusion, plan.Run.Title)

	report, err := surveyCheckRunPlan([]plannedCheckRun{plan}, listing(ours))
	if err != nil {
		t.Fatalf("survey: %v", err)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !strings.Contains(string(encoded), `"unplanned_runs":[]`) {
		t.Fatalf("encoded = %s", encoded)
	}
}

// An unplanned run's summary is excerpted exactly as a task's run is: the
// report is a document a person reads, and one leftover run must not be able
// to fill it.
func TestAnUnplannedRunsSummaryIsExcerpted(t *testing.T) {
	first, second := twoCatalogTasks(t)
	plan := plannedRun(t, github.ModeAuthoritative, first, "failed")
	retired := plannedRun(t, github.ModeAuthoritative, second, "succeeded")
	ours := publishedAs(plan, 88, "completed", plan.Run.Conclusion, plan.Run.Title)
	leftover := publishedAs(retired, 89, "completed", retired.Run.Conclusion, retired.Run.Title)
	leftover.Summary = strings.Repeat("e", maxReportedCheckRunSummary+7)

	report, err := surveyCheckRunPlan([]plannedCheckRun{plan}, listing(ours, leftover))
	if err != nil {
		t.Fatalf("survey: %v", err)
	}
	if len(report.UnplannedRun) != 1 {
		t.Fatalf("report = %+v", report)
	}
	reported := report.UnplannedRun[0]
	if len([]rune(reported.Summary)) != maxReportedCheckRunSummary || !reported.SummaryTruncated {
		t.Fatalf("summary = %d runes, truncated %v", len([]rune(reported.Summary)), reported.SummaryTruncated)
	}
}

// A survey of no runs is a question with no answer, and it is what a document
// nobody filled in looks like.
func TestASurveyOfNoRunsIsRefused(t *testing.T) {
	if _, err := surveyCheckRunPlan(nil, listing()); err == nil {
		t.Fatal("an empty plan was surveyed")
	}
}

// The command reads and reports; a refused document leaves nothing behind, so
// a half-written survey can never be read as the commit's state.
func TestAReconcileOfARefusedDocumentWritesNothing(t *testing.T) {
	task := publishCheckRunEnv(t)
	refusals := map[string]string{
		"not an object":      `["` + task + `"]`,
		"unknown field":      `{"head_sha":"` + shadowCompareHead + `","commits":[]}`,
		"trailing document":  `{"head_sha":"` + shadowCompareHead + `","runs":[]} {}`,
		"unknown task":       `{"head_sha":"` + shadowCompareHead + `","runs":[{"task":"nowhere","state":"failed"}]}`,
		"a commit we cannot": `{"head_sha":"nope","runs":[{"task":"` + task + `","state":"failed"}]}`,
	}
	for name, document := range refusals {
		t.Run(name, func(t *testing.T) {
			var out strings.Builder
			if err := githubReconcileCheckRuns(context.Background(), strings.NewReader(document), &out); err == nil {
				t.Fatal("the document was accepted")
			}
			if out.Len() != 0 {
				t.Fatalf("wrote %q", out.String())
			}
		})
	}
}

// The survey needs the same configuration publishing does, and says which half
// is missing.
func TestReconcileNeedsTheCheckRunConfiguration(t *testing.T) {
	for _, name := range []string{github.EnvShadowCorrespondenceFile, github.EnvCheckRunMode, github.EnvCheckRunRepository} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	err := githubReconcileCheckRuns(context.Background(), strings.NewReader("{}"), io.Discard)
	if err == nil || !strings.Contains(err.Error(), github.EnvShadowCorrespondenceFile) {
		t.Fatalf("error %v, want one naming %s", err, github.EnvShadowCorrespondenceFile)
	}
}

// The subcommand is reachable by name, and the usage line names it.
func TestReconcileIsOneOfTheGithubSubcommands(t *testing.T) {
	err := githubCommand(context.Background(), []string{"reconcil"})
	if err == nil {
		t.Fatal("a misspelled subcommand was accepted")
	}
	if !strings.Contains(err.Error(), "reconcile") {
		t.Fatalf("usage %q does not name the subcommand", err)
	}
}

// pullRequestHeadFor builds a head the report can be assembled from without
// contacting GitHub, so the wire shape is pinned on its own.
func pullRequestHeadFor(number int, head, base, state string, merged, fork bool) github.PullRequestHead {
	return github.PullRequestHead{
		Number: number, HeadSHA: head, BaseRef: base, State: state,
		Merged: merged, FromFork: fork, HeadRepository: "bsikar/ra8-firmware",
	}
}

// The report names where the pull request is and every run on its head, each
// run marked with whether `actions-run` will grade it.
func TestThePullRequestReportNamesEveryRunOnTheHead(t *testing.T) {
	head := pullRequestHeadFor(1589, shadowCompareHead, "ra8ci/dev", "open", false, false)
	report := pullRequestRunsFrom(head, github.CommitWorkflowRuns{
		HeadSHA: shadowCompareHead,
		Runs: []github.CommitWorkflowRun{
			{ID: 43, Workflow: "nightly", Attempt: 1, Event: "schedule", Status: "in_progress"},
			{ID: 41, Workflow: "checks", Attempt: 2, Event: "pull_request", Status: "completed", Conclusion: "failure"},
		},
	})
	if report.Number != 1589 || report.HeadSHA != shadowCompareHead || report.BaseRef != "ra8ci/dev" ||
		report.State != "open" || report.Merged || report.FromFork || report.HeadRepository != "bsikar/ra8-firmware" {
		t.Fatalf("report anchor = %#v", report)
	}
	if len(report.Runs) != 2 {
		t.Fatalf("report dropped a run: %#v", report.Runs)
	}
	if report.Runs[0].RunID != 43 || report.Runs[0].Gradable || report.Runs[0].Conclusion != "" {
		t.Fatalf("unfinished run = %#v", report.Runs[0])
	}
	if report.Runs[1].RunID != 41 || !report.Runs[1].Gradable || report.Runs[1].Attempt != 2 ||
		report.Runs[1].Workflow != "checks" || report.Runs[1].Conclusion != "failure" {
		t.Fatalf("completed run = %#v", report.Runs[1])
	}
	if report.Gradable != 1 {
		t.Fatalf("gradable = %d, want 1", report.Gradable)
	}
}

// A head with no runs at all is an answer, not an absence: the report says so
// with an empty list rather than a null one, so two reports diff.
func TestAPullRequestWithNoRunsIsStillAReport(t *testing.T) {
	head := pullRequestHeadFor(1590, shadowCompareHead, "ra8ci/dev", "closed", true, true)
	report := pullRequestRunsFrom(head, github.CommitWorkflowRuns{HeadSHA: shadowCompareHead})
	if report.Runs == nil || len(report.Runs) != 0 || report.Gradable != 0 {
		t.Fatalf("report = %#v", report)
	}
	if !report.Merged || !report.FromFork {
		t.Fatalf("report lost the head's state: %#v", report)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !strings.Contains(string(encoded), `"runs":[]`) {
		t.Fatalf("empty runs encoded as %s", encoded)
	}
}
