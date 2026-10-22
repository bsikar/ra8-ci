// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/bsikar/ra8ci/internal/catalog"
	"github.com/bsikar/ra8ci/internal/github"
)

// reconcileSurvey is one task's standing on the commit, as the read-only
// survey reports it.
type reconcileSurvey struct {
	Task      string                 `json:"task"`
	Name      string                 `json:"name"`
	Decision  string                 `json:"decision"`
	Published []reconcileSurveyedRun `json:"published"`
}

// reconcileSurveyedRun is one run already on the commit under that task's
// name. Ours reports whether this plane published it, which is the whole of
// why a run that reads identically can still be a conflict.
type reconcileSurveyedRun struct {
	ID         int64  `json:"id"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	Title      string `json:"title"`
	// Summary is the run's output body, cut at maxReportedCheckRunSummary
	// runes. A publisher may write pages there and this report exists to
	// be read, so it is excerpted rather than carried whole.
	Summary string `json:"summary"`
	// SummaryTruncated says the excerpt above is not the whole summary.
	// A cut that did not announce itself would let a report be read as
	// the run's own words when it is only their beginning.
	SummaryTruncated bool   `json:"summary_truncated"`
	ExternalID       string `json:"external_id"`
	Ours             bool   `json:"ours"`
	// Identifier says which way the run's external identifier is or is
	// not this plane's: absent, foreign, superseded, other subject, or
	// ours. Ours above is one bit and collapses the four ways a run can
	// fail to be ours into one, and they send an operator to entirely
	// different places.
	Identifier string `json:"identifier"`
}

// excerptCheckRunSummary cuts a published run's summary to what a report can
// carry, and says whether it cut anything.
//
// The cut is by rune, not by byte: a summary is prose a publisher wrote, and
// halving a multi-byte character would put a replacement character in a
// document that is meant to be the run's own words as far as it goes.
func excerptCheckRunSummary(summary string) (string, bool) {
	runes := []rune(summary)
	if len(runes) <= maxReportedCheckRunSummary {
		return summary, false
	}
	return string(runes[:maxReportedCheckRunSummary]), true
}

// reconcileUnplannedRun is one run occupying a name in this plane's
// namespaces that no task in the document plans.
//
// Ours is the whole reason this is worth reporting separately from a task's
// own runs. A run of ours under a retired task name is our own leftover; a run
// that is not ours is somebody else publishing into a namespace branch
// protection may one day be pointed at. They read alike in a listing and send
// an operator to entirely different places.
type reconcileUnplannedRun struct {
	ID               int64  `json:"id"`
	Name             string `json:"name"`
	Mode             string `json:"mode"`
	Status           string `json:"status"`
	Conclusion       string `json:"conclusion"`
	Title            string `json:"title"`
	Summary          string `json:"summary"`
	SummaryTruncated bool   `json:"summary_truncated"`
	ExternalID       string `json:"external_id"`
	Ours             bool   `json:"ours"`
	// Identifier is the same longer answer Ours is the one-bit form of.
	// It matters most here: a leftover of ours under a retired name and
	// a run of ours derived for another commit both report ours false
	// under a bare bit, and one is a name to clean up while the other
	// is a run posted against the wrong commit.
	Identifier string `json:"identifier"`
}

// reconcileUnplannedStanding is one standing and the unplanned runs that
// carry it.
//
// The per-run records below already say this one run at a time, and that is
// the wrong shape for the question an operator actually arrives with: is
// anything on this commit somebody else's. A listing of forty runs answers
// that only by reading forty identifiers, and the two answers that matter
// most, a stranger's run under a name of ours and a run of ours posted for
// other work, are the two easiest to walk past.
//
// The runs are NAMED, never counted. A count sends a reader back to the list
// to find which ones, which is the walk this exists to save.
type reconcileUnplannedStanding struct {
	Identifier string  `json:"identifier"`
	Runs       []int64 `json:"runs"`
}

// reconcileContestedRun is one run sitting under a name a task plans that
// this plane did not post, and the task whose name it sits under.
//
// The name is carried beside the run because a planned name is the work. An
// unplanned leftover is a run to look at; a stranger's run under a name the
// document plans is a name branch protection may one day require, held by
// somebody else, and the first thing an operator needs is which name.
type reconcileContestedRun struct {
	ID   int64  `json:"id"`
	Task string `json:"task"`
	Name string `json:"name"`
}

// reconcileContestedStanding is one standing and the runs under planned names
// that carry it.
//
// This is the planned half of what reconcileUnplannedStanding says about the
// rest of the commit. Each task's own listing already carries the standing of
// every run under its name, one run at a time, which answers "what is under
// this name" and not the question an operator arrives with, "is anything
// under a name we plan somebody else's". On a document of forty tasks that
// question is answered today by reading forty listings.
//
// It adds no verdict and takes none away. A run under a planned name that
// this plane did not post already makes its task conflict, which is already
// counted and already carried by the exit status; this says which name and
// who, in one place.
type reconcileContestedStanding struct {
	Identifier string                  `json:"identifier"`
	Runs       []reconcileContestedRun `json:"runs"`
}

// reconcileReport is the whole survey of one commit.
type reconcileReport struct {
	Commit   string `json:"commit"`
	Mode     string `json:"mode"`
	Settled  bool   `json:"settled"`
	Posting  int    `json:"posting"`
	Waiting  int    `json:"waiting"`
	Conflict int    `json:"conflicting"`
	// Unplanned counts the runs below. It is deliberately not part of
	// Settled and never reaches the exit status: a run under a name the
	// document does not plan says nothing about whether this publish is
	// settled, and a commit whose every planned task is accounted for is
	// settled while an operator still has a leftover run to look at.
	Unplanned    int                     `json:"unplanned"`
	UnplannedRun []reconcileUnplannedRun `json:"unplanned_runs"`
	// UnplannedStanding groups the runs above by what their identifier
	// says about who posted them. It is derived from them and adds no
	// fact: it moves neither Settled nor the exit status, for the reason
	// Unplanned does not.
	UnplannedStanding []reconcileUnplannedStanding `json:"unplanned_standing"`
	// ContestedStanding groups the runs under names tasks DO plan that
	// this plane did not post, by the same standing. It is derived from
	// the task listings below and adds no fact: such a run already makes
	// its task conflict, so unlike UnplannedStanding it is not a matter
	// of what the counts leave out, only of where the answer can be read.
	ContestedStanding []reconcileContestedStanding `json:"contested_standing"`
	Tasks             []reconcileSurvey            `json:"tasks"`
}

// unplannedStandings groups the runs no task plans by their identifier's
// standing.
//
// The order is the package's own, from the least said about a run to the
// most: absent, foreign, superseded, other subject, ours. It is taken from
// the standings themselves rather than restated here, so a standing added to
// the package cannot quietly fall out of this report, and it is deliberately
// not alphabetical: "absent, foreign, other subject, ours, superseded" reads
// as a list of five unrelated words.
//
// A standing no run carries is left out. A page of empty groups on every
// clean survey teaches a reader to skip the whole field.
//
// A standing this build does not know is kept, in the order it was met,
// rather than dropped. A run this function cannot place is the one an
// operator most needs to see.
// knownStandingNames is the order both groupings in this file report
// standings in, from the least said about a run to the most: absent, foreign,
// superseded, other subject, ours.
//
// It is built from the package's own constants rather than restated as five
// string literals, so a standing added to the package cannot quietly fall out
// of either report, and both reports cannot drift into two orders.
func knownStandingNames() []string {
	known := []github.ExternalIDStanding{
		github.ExternalIDAbsent,
		github.ExternalIDForeign,
		github.ExternalIDSuperseded,
		github.ExternalIDOtherSubject,
		github.ExternalIDOurs,
	}
	names := make([]string, 0, len(known))
	for _, standing := range known {
		names = append(names, standing.String())
	}
	return names
}

func unplannedStandings(runs []reconcileUnplannedRun) []reconcileUnplannedStanding {
	order := knownStandingNames()
	placed := make(map[string]bool, len(order))
	grouped := make(map[string][]int64, len(order))
	for _, name := range order {
		placed[name] = true
	}
	for _, run := range runs {
		if !placed[run.Identifier] {
			order = append(order, run.Identifier)
			placed[run.Identifier] = true
		}
		grouped[run.Identifier] = append(grouped[run.Identifier], run.ID)
	}
	standings := []reconcileUnplannedStanding{}
	for _, identifier := range order {
		named := grouped[identifier]
		if len(named) == 0 {
			continue
		}
		standings = append(standings, reconcileUnplannedStanding{
			Identifier: identifier,
			Runs:       named,
		})
	}
	return standings
}

// contestedStandings names the runs under planned names that this plane did
// not post, grouped by what their identifier says about who did.
//
// The selection is the identifier's standing, which is the same derivation
// the unplanned grouping uses, so both halves of one report answer "not ours"
// the same way. The per-run Ours bit is left exactly as the reconciler
// decided it and is deliberately not read here: it is that function's own
// answer about a run it was asked to account for, and two answers to one
// question in one report is how they drift apart.
//
// A standing no run carries is left out, and the order is the package's own,
// for the reasons unplannedStandings gives. Ours is never a group: a run this
// plane posted under a name it plans is the ordinary case and the whole
// subject here is the runs that are not that.
//
// A standing this build does not know is kept, in the order it was met.
func contestedStandings(tasks []reconcileSurvey) []reconcileContestedStanding {
	ours := github.ExternalIDOurs.String()
	order := knownStandingNames()
	placed := make(map[string]bool, len(order))
	for _, name := range order {
		placed[name] = true
	}
	grouped := make(map[string][]reconcileContestedRun, len(order))
	for _, task := range tasks {
		for _, run := range task.Published {
			if run.Identifier == ours {
				continue
			}
			if !placed[run.Identifier] {
				order = append(order, run.Identifier)
				placed[run.Identifier] = true
			}
			grouped[run.Identifier] = append(grouped[run.Identifier], reconcileContestedRun{
				ID:   run.ID,
				Task: task.Task,
				Name: task.Name,
			})
		}
	}
	standings := []reconcileContestedStanding{}
	for _, identifier := range order {
		named := grouped[identifier]
		if len(named) == 0 {
			continue
		}
		standings = append(standings, reconcileContestedStanding{
			Identifier: identifier,
			Runs:       named,
		})
	}
	return standings
}

// surveyCheckRunPlan decides every planned run against one listing and reports
// all of them.
//
// It is deliberately NOT reconcileCheckRunPlan. That function refuses the
// whole document on a conflict, because it is about to post the rest and
// publishing over a disagreement buries it. Nothing is posted here, so
// refusing would only withhold the picture an operator came for: the
// conflicting task is reported beside the others, and the exit status carries
// the fact that one was found.
//
// It also reports what the document does NOT plan. Every decision above is
// made by walking the plan and asking the listing about one name at a time,
// so a run under a name no task plans any more, left by a task since retired
// or renamed, is accounted for by nothing and reported nowhere. It still
// occupies a name in a namespace branch protection may one day be pointed at.
// Those runs are listed beside the tasks and counted apart from them, and
// they move neither Settled nor the exit status: the document is about this
// publish, and a leftover run is a fact about the commit rather than a verdict
// on the runs in hand.
func surveyCheckRunPlan(planned []plannedCheckRun, published github.PublishedCheckRuns) (reconcileReport, error) {
	if len(planned) == 0 {
		return reconcileReport{}, errors.New("no check runs to survey")
	}
	if err := checkPlanIsOneSubject(planned); err != nil {
		return reconcileReport{}, err
	}
	if err := checkPlanNamesEachRunOnce(planned); err != nil {
		return reconcileReport{}, err
	}
	if err := checkListingNamesEachRunOnce(published); err != nil {
		return reconcileReport{}, err
	}
	if err := checkListedRunsAreStated(published); err != nil {
		return reconcileReport{}, err
	}
	report := reconcileReport{
		Commit: planned[0].Run.HeadSHA,
		Mode:   planned[0].Run.Mode.String(),
		Tasks:  make([]reconcileSurvey, 0, len(planned)),
	}
	for _, plan := range planned {
		verdict, err := github.ReconcilePublish(plan.Run, published)
		if err != nil {
			return reconcileReport{}, fmt.Errorf("reconcile %s: %w", plan.Task, err)
		}
		switch verdict.Decision {
		case github.PublishNeeded:
			report.Posting++
		case github.PublishInFlight:
			report.Waiting++
		case github.PublishConflicts:
			report.Conflict++
		}
		unclaimed := make(map[int64]bool, len(verdict.Unclaimed))
		for _, run := range verdict.Unclaimed {
			unclaimed[run.ID] = true
		}
		surveyed := make([]reconcileSurveyedRun, 0, len(verdict.Existing))
		for _, run := range verdict.Existing {
			summary, cut := excerptCheckRunSummary(run.Summary)
			standing, err := github.ExternalIDStandingOf(run, plan.Run.HeadSHA)
			if err != nil {
				return reconcileReport{}, fmt.Errorf("account for run %d under %s: %w",
					run.ID, plan.Run.Name, err)
			}
			surveyed = append(surveyed, reconcileSurveyedRun{
				ID:               run.ID,
				Status:           run.Status,
				Conclusion:       run.Conclusion,
				Title:            run.Title,
				Summary:          summary,
				SummaryTruncated: cut,
				ExternalID:       run.ExternalID,
				Ours:             !unclaimed[run.ID],
				Identifier:       standing.String(),
			})
		}
		report.Tasks = append(report.Tasks, reconcileSurvey{
			Task:      plan.Task,
			Name:      plan.Run.Name,
			Decision:  decisionToken(verdict.Decision),
			Published: surveyed,
		})
	}
	claimed := make([]string, 0, len(planned))
	for _, plan := range planned {
		claimed = append(claimed, plan.Run.Name)
	}
	unplanned, err := github.UnplannedRuns(published, claimed)
	if err != nil {
		return reconcileReport{}, fmt.Errorf("account for the commit's runs: %w", err)
	}
	report.UnplannedRun = make([]reconcileUnplannedRun, 0, len(unplanned))
	for _, run := range unplanned {
		summary, cut := excerptCheckRunSummary(run.Summary)
		standing, err := github.ExternalIDStandingOf(run, report.Commit)
		if err != nil {
			return reconcileReport{}, fmt.Errorf("account for unplanned run %d under %s: %w",
				run.ID, run.Name, err)
		}
		report.UnplannedRun = append(report.UnplannedRun, reconcileUnplannedRun{
			ID:               run.ID,
			Name:             run.Name,
			Mode:             run.Mode.String(),
			Status:           run.Status,
			Conclusion:       run.Conclusion,
			Title:            run.Title,
			Summary:          summary,
			SummaryTruncated: cut,
			ExternalID:       run.ExternalID,
			Ours:             standing.Ours(),
			Identifier:       standing.String(),
		})
	}
	report.Unplanned = len(report.UnplannedRun)
	report.UnplannedStanding = unplannedStandings(report.UnplannedRun)
	report.ContestedStanding = contestedStandings(report.Tasks)
	report.Settled = reconcileIsSettled(report)
	return report, nil
}

// reconcileIsSettled answers, in one place, whether a commit's publish is
// settled: every planned task is accounted for, so nothing is left to post,
// nothing is still in flight, and nothing conflicts.
//
// The page states this answer rather than deciding it again, the rule
// candidateSetIsReady keeps for the candidate survey. The expression is
// short enough to type twice and that is the trouble with it: a survey
// assembled here and a page checked over there agreed only by having been
// written the same way, and the reading they can drift into is a page
// opening "settled: every planned task is accounted for" over a command
// that exits non-zero.
//
// A leftover run is deliberately not in it. A run under a name the document
// does not plan says nothing about whether the tasks this publish planned
// are accounted for, and Unplanned reaches neither Settled nor the exit
// status for that reason. A run under a name a task DOES plan already makes
// that task conflict, so it arrives here counted.
func reconcileIsSettled(report reconcileReport) bool {
	return report.Posting == 0 && report.Waiting == 0 && report.Conflict == 0
}

// githubReconcileCheckRuns reports what one commit already carries for a
// document of task outcomes, and writes nothing to GitHub.
//
// publish-check-run already reads the commit before it posts, and when it
// leaves a task to a write still in flight it tells the operator to read the
// commit again. Running publish-check-run again is not that read: it would
// post every run the first pass decided was needed. This command is the read
// on its own, so the state of a publish can be looked at without a token that
// could change it, and it builds only the checks:read reconciler for exactly
// that reason.
func githubReconcileCheckRuns(ctx context.Context, in io.Reader, out io.Writer) error {
	loaded, err := catalog.Load()
	if err != nil {
		return fmt.Errorf("load task catalog: %w", err)
	}
	config, enabled, err := github.LoadCheckRunConfigFromEnv(loaded.Names())
	if err != nil {
		return err
	}
	if !enabled {
		return fmt.Errorf("GitHub check-run publishing is not configured: set %s",
			github.EnvShadowCorrespondenceFile)
	}
	publisherConfig, enabled, err := github.LoadCheckRunPublisherConfigFromEnv(config.Mode)
	if err != nil {
		return err
	}
	if !enabled {
		return fmt.Errorf("GitHub check-run publishing has no repository: set %s",
			github.EnvCheckRunRepository)
	}

	var document checkRunPublishInput
	decoder := json.NewDecoder(io.LimitReader(in, maxCheckRunPublishBytes+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return fmt.Errorf("read task outcomes: %w", err)
	}
	if decoder.More() {
		return errors.New("read task outcomes: trailing content after the document")
	}
	if decoder.InputOffset() > maxCheckRunPublishBytes {
		return fmt.Errorf("read task outcomes: larger than %d bytes", maxCheckRunPublishBytes)
	}

	planned, err := planCheckRuns(config.Mode, config.Correspondence, document)
	if err != nil {
		return fmt.Errorf("plan check runs: %w", err)
	}

	reconciler, err := github.NewCheckRunReconciler(github.CheckRunReconcilerConfig{
		APIBaseURL:     publisherConfig.APIBaseURL,
		AppClientID:    publisherConfig.AppClientID,
		InstallationID: publisherConfig.InstallationID,
		PrivateKeyFile: publisherConfig.PrivateKeyFile,
		Owner:          publisherConfig.Owner,
		Repository:     publisherConfig.Repository,
	})
	if err != nil {
		return err
	}
	commit := planned[0].Run.HeadSHA
	published, err := reconciler.PublishedRuns(ctx, commit)
	if err != nil {
		return fmt.Errorf("read the check runs already on %s: %w", commit, err)
	}
	report, err := surveyCheckRunPlan(planned, published)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		return fmt.Errorf("write the reconciliation: %w", err)
	}
	// The report is written before the verdict is returned, so a conflict
	// is never carried by an exit status alone. A conflict is the answer
	// rather than an error in the inputs, and it is the one state that
	// does not resolve itself: a needed run is posted and a run in flight
	// finishes, but a run this plane cannot account for waits for a
	// person.
	return surveyConflictVerdict(report)
}

// surveyConflictVerdict is the exit status a surveyed commit carries.
//
// It is one function rather than one per writer deliberately. The document
// and the page are two readings of the same survey, and a verdict worked out
// twice is a verdict that can come out differently on the two of them; the
// tasks it names are read off the decision the survey already wrote, the same
// way the page names them.
//
// A conflict is the answer rather than an error in the inputs, and it is the
// one state that does not resolve itself: a needed run is posted and a run in
// flight finishes, but a run this plane cannot account for waits for a person.
func surveyConflictVerdict(report reconcileReport) error {
	if report.Conflict == 0 {
		return nil
	}
	conflicting := conflictingSurveyTasks(report)
	named := make([]string, 0, len(conflicting))
	for _, task := range conflicting {
		named = append(named, task.Task)
	}
	return fmt.Errorf("%d of %d tasks have a check run on %s that this publish cannot account for: %s",
		report.Conflict, len(report.Tasks), report.Commit, strings.Join(named, ", "))
}

// maxSurveyDocumentBytes bounds any survey document a page is rendered from.
//
// One bound covers all of them because they are the same order of size: a
// reconcile survey carries an excerpt of every published run's summary across
// the whole catalog, a candidate survey carries one short record and a
// refusal in words per pull request, and both are larger than the document
// they were made from and smaller than an evidence set. This is room to spare
// and still a refusal rather than an unbounded read of whatever is piped in.
const maxSurveyDocumentBytes = 4 << 20

// readSurveyDocument reads one JSON document a page is rendered from, and is
// the whole of what the page-reading commands have in common.
//
// Each page's reader used to spell this out for itself: a LimitReader one
// byte past the bound, DisallowUnknownFields, a More check for a second
// document, an InputOffset check for the bound, then its own shape check. Two
// copies already differed in nothing but their wording, and the third page
// would have been written by copying one of them. The careful part of a read
// is not the part to retype.
//
// A field this build cannot state is refused rather than ignored, for every
// page at once. A page is read to decide something, and a document from a
// newer build carrying a finding this one does not know would otherwise be
// rendered as a page that says everything is fine.
//
// named is the document in the operator's words and opens every refusal, so
// a page's errors read as that page's own. wellFormed is the one thing that
// genuinely differs per page: what makes this document that document rather
// than some other JSON with no conflicting fields.
func readSurveyDocument[document any](in io.Reader, named string, wellFormed func(document) error) (document, error) {
	var empty, read document
	decoder := json.NewDecoder(io.LimitReader(in, maxSurveyDocumentBytes+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&read); err != nil {
		return empty, fmt.Errorf("read %s: %w", named, err)
	}
	if decoder.More() {
		return empty, fmt.Errorf("read %s: trailing content after the document", named)
	}
	if decoder.InputOffset() > maxSurveyDocumentBytes {
		return empty, fmt.Errorf("read %s: larger than %d bytes", named, maxSurveyDocumentBytes)
	}
	if err := wellFormed(read); err != nil {
		return empty, fmt.Errorf("read %s: %w", named, err)
	}
	return read, nil
}

// readReconcileSurvey reads one commit's survey document.
func readReconcileSurvey(in io.Reader) (reconcileReport, error) {
	return readSurveyDocument(in, "reconcile survey", func(report reconcileReport) error {
		// A survey is about one commit and is made from at least
		// one planned task; surveyCheckRunPlan refuses to produce
		// anything else. A document missing either is not an empty
		// survey, it is some other document, and rendering it would
		// put an authoritative-looking "settled" line over nothing
		// at all.
		if report.Commit == "" {
			return errors.New("no commit stated")
		}
		if len(report.Tasks) == 0 {
			return errors.New("no tasks surveyed")
		}
		return nil
	})
}

// githubReconcilePage writes a survey as the page it is read from.
//
// It is the reading half of github reconcile, wired the way github
// evidence-page is wired beside github shadow-evidence: the surveying command
// keeps writing the document it has always written, and this one takes that
// document back in and states it. Nothing here reads GitHub, holds a token or
// decides anything; a survey goes in and the page comes out.
//
// The page is written before the verdict is returned, the same rule the
// document writer follows and for the same reason: a conflict is the answer,
// and an answer carried only by an exit status is one nobody can read.
func githubReconcilePage(in io.Reader, out io.Writer) error {
	report, err := readReconcileSurvey(in)
	if err != nil {
		return err
	}
	if err := RenderReconcileSurvey(out, report); err != nil {
		return fmt.Errorf("render reconcile survey: %w", err)
	}
	return surveyConflictVerdict(report)
}
