// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/bsikar/ra8-ci/engine/internal/github"
)

var (
	// ErrReconcilePageTooLarge is returned rather than a cut page. A
	// survey past these bounds is a document to read with a machine, and
	// a page that quietly stops halfway is the one way this could report
	// a commit as clearer than it is.
	errReconcilePageTooLarge = errors.New("reconcile survey is too large to render")
	// ErrReconcilePageInvalid is returned for a survey that cannot be
	// stated: its own counts disagree with its tasks. The page is read to
	// decide whether a publish needs a person, so an assembled value that
	// contradicts itself is refused by name instead of printed.
	errReconcilePageInvalid = errors.New("reconcile survey does not describe itself")
)

const (
	// maxRenderedSurveyTasks bounds the per-task section.
	maxRenderedSurveyTasks = 500
	// maxRenderedSurveyStandings bounds each grouping section: one
	// standing is one line of the page.
	maxRenderedSurveyStandings = 200
	// maxRenderedSurveyRuns bounds the runs named on one standing's
	// line. The runs are named rather than counted, so a standing that
	// carries a thousand of them is a line a thousand runs wide.
	maxRenderedSurveyRuns = 200
)

// renderReconcileSurvey writes one commit's survey as the page it is read
// from.
//
// The verdict is first and states the decision rather than the counts, the
// convention the other two pages keep. The sections that follow are in
// decision order, never alphabetical: the tasks that conflict, then the runs
// under names we plan that this plane did not post, then the runs no task
// plans at all. That is the order the work is in, from the argument a person
// has to settle today to the leftover that can wait.
//
// A section with nothing in it is left out. "0 conflicting tasks" on every
// clean survey teaches a reader to skip the line that matters.
//
// Nothing is written on a refusal: a caller that hands the page straight to
// a terminal should not be left with half of one above the error.
func renderReconcileSurvey(out io.Writer, report reconcileReport) error {
	if err := checkRenderedSurveyBounds(report); err != nil {
		return err
	}
	if err := checkSurveySubject(report); err != nil {
		return err
	}
	if err := checkReconcileSurveyRuns(report); err != nil {
		return err
	}
	if err := checkSurveyedRunOwnership(report); err != nil {
		return err
	}
	if err := checkReconcileSurveyDecisions(report); err != nil {
		return err
	}
	if err := checkReconcileSurveyCounts(report); err != nil {
		return err
	}
	if err := checkReconcileSurveyStandings(report); err != nil {
		return err
	}
	conflicting := conflictingSurveyTasks(report)
	page := &bytes.Buffer{}
	if report.Settled {
		fmt.Fprintf(page, "settled: every planned task is accounted for on %s (%s)\n",
			report.Commit, report.Mode)
	} else {
		fmt.Fprintf(page, "not settled: %s publish on %s\n", report.Mode, report.Commit)
	}
	fmt.Fprintf(page, "%d %s, %d to post, %d in flight, %d conflicting\n",
		len(report.Tasks), surveyPlural(len(report.Tasks), "task", "tasks"),
		report.Posting, report.Waiting, report.Conflict)
	for _, task := range conflicting {
		fmt.Fprintf(page, "conflicting: %s (%s)\n", task.Task, task.Name)
	}
	for _, standing := range report.ContestedStanding {
		named := make([]string, 0, len(standing.Runs))
		for _, run := range standing.Runs {
			named = append(named, fmt.Sprintf("#%d under %s (%s)", run.ID, run.Name, run.Task))
		}
		fmt.Fprintf(page, "under a name we plan, %s: %s\n",
			standing.Identifier, strings.Join(named, ", "))
	}
	for _, standing := range report.UnplannedStanding {
		named := make([]string, 0, len(standing.Runs))
		for _, run := range standing.Runs {
			named = append(named, fmt.Sprintf("#%d", run))
		}
		fmt.Fprintf(page, "no task plans, %s: %s\n",
			standing.Identifier, strings.Join(named, ", "))
	}
	_, err := out.Write(page.Bytes())
	return err
}

// checkRenderedSurveyBounds refuses a survey the page cannot state in full.
//
// The bounds are on what is WRITTEN, which is the part this one got wrong.
// The page never prints report.UnplannedRun: it prints the two groupings
// derived from it, one line per standing, with every run named on the line.
// So the one bound that existed guarded a slice nobody renders, while the
// sections that do get rendered had none. A survey carrying three hundred
// unplanned runs under two identifiers is a two-line page and was refused;
// a survey carrying three hundred standings, or one standing naming three
// hundred runs, is the page this bound was meant to stop and went through.
//
// Dropping the bound on the unplanned runs loses nothing. The document is
// already bounded at four megabytes where it is read, the count is already
// on the page, and the runs themselves are read from the document with a
// machine rather than from here.
//
// The refusals name which grouping, and which standing, rather than a bare
// total: the reader's next move is to look at that identifier.
func checkRenderedSurveyBounds(report reconcileReport) error {
	if len(report.Tasks) > maxRenderedSurveyTasks {
		return fmt.Errorf("%w: %d tasks, %d at most",
			errReconcilePageTooLarge, len(report.Tasks), maxRenderedSurveyTasks)
	}
	if len(report.ContestedStanding) > maxRenderedSurveyStandings {
		return fmt.Errorf("%w: %d standings under names we plan, %d at most",
			errReconcilePageTooLarge, len(report.ContestedStanding), maxRenderedSurveyStandings)
	}
	if len(report.UnplannedStanding) > maxRenderedSurveyStandings {
		return fmt.Errorf("%w: %d standings no task plans, %d at most",
			errReconcilePageTooLarge, len(report.UnplannedStanding), maxRenderedSurveyStandings)
	}
	for _, standing := range report.ContestedStanding {
		if len(standing.Runs) > maxRenderedSurveyRuns {
			return fmt.Errorf("%w: %s carries %d runs under names we plan, %d at most",
				errReconcilePageTooLarge, standing.Identifier, len(standing.Runs), maxRenderedSurveyRuns)
		}
	}
	for _, standing := range report.UnplannedStanding {
		if len(standing.Runs) > maxRenderedSurveyRuns {
			return fmt.Errorf("%w: %s carries %d runs no task plans, %d at most",
				errReconcilePageTooLarge, standing.Identifier, len(standing.Runs), maxRenderedSurveyRuns)
		}
	}
	return nil
}

// checkSurveySubject refuses a survey that does not say what it is about.
//
// Every other check on this page reads the survey against itself: the counts
// against the tasks, the standings against the listings, the listings against
// each other. None of them reads the words the page actually prints, and four
// of those are carried straight out of the document: the commit and the mode
// on the line read first, and the task and the name on every conflicting
// line. A survey with a blank commit renders as "settled: every planned task
// is accounted for on  ()", which is a clean verdict about nothing, and a
// conflicting task with no name renders as "conflicting: build ()" over the
// one line an operator is meant to act on.
//
// Only the tasks the page NAMES are read, which is the rule the bounds
// settled: a settled task is never printed, so refusing a whole page over a
// line nobody reads takes a readable page away from an operator over a field
// they would never have seen. The same rule puts the standings here: an
// identifier is the whole of what groups a standing's runs, and a blank one
// prints "no task plans, : #7, #9".
//
// It is the same rule that reads a contested run's name and task and leaves
// an unplanned run's alone. A contested line names both, "#7 under ra8ci /
// build (build)", and the name is the point of the section: a stranger's run
// under a name we plan is a name branch protection may one day require, and
// "#7 under  (build)" is that finding with the answer missing. An unplanned
// standing prints its runs as bare numbers, so the name in that listing is
// a field nobody would have read here.
//
// Whitespace is not a statement. A commit of three spaces is a blank commit
// wearing a value, and it would print as one.
//
// Nothing here decides anything, and nothing a real survey writes is refused:
// the commit and the mode come from the arguments the command was given, and
// the task and the name come from the catalog.
func checkSurveySubject(report reconcileReport) error {
	if strings.TrimSpace(report.Commit) == "" {
		return fmt.Errorf("%w: the survey names no commit", errReconcilePageInvalid)
	}
	if strings.TrimSpace(report.Mode) == "" {
		return fmt.Errorf("%w: the survey on %s names no mode",
			errReconcilePageInvalid, report.Commit)
	}
	for _, task := range conflictingSurveyTasks(report) {
		if strings.TrimSpace(task.Task) == "" {
			return fmt.Errorf("%w: a conflicting task is not named",
				errReconcilePageInvalid)
		}
		if strings.TrimSpace(task.Name) == "" {
			return fmt.Errorf("%w: conflicting task %s names no check run",
				errReconcilePageInvalid, task.Task)
		}
	}
	for _, standing := range report.ContestedStanding {
		if strings.TrimSpace(standing.Identifier) == "" {
			return fmt.Errorf("%w: under a name we plan, a group of %d runs carries no standing",
				errReconcilePageInvalid, len(standing.Runs))
		}
		for _, run := range standing.Runs {
			// The check run is read first because it is what the
			// section is for: the task beside it says which of our
			// plans wanted that name, and a reader who has the name
			// can already go and look.
			if strings.TrimSpace(run.Name) == "" {
				return fmt.Errorf("%w: run %d grouped under %s names no check run",
					errReconcilePageInvalid, run.ID, standing.Identifier)
			}
			if strings.TrimSpace(run.Task) == "" {
				return fmt.Errorf("%w: run %d grouped under %s names no task",
					errReconcilePageInvalid, run.ID, standing.Identifier)
			}
		}
	}
	for _, standing := range report.UnplannedStanding {
		if strings.TrimSpace(standing.Identifier) == "" {
			return fmt.Errorf("%w: no task plans, a group of %d runs carries no standing",
				errReconcilePageInvalid, len(standing.Runs))
		}
	}
	return nil
}

// checkReconcileSurveyRuns refuses a survey that answers for one run more
// than once.
//
// The unplanned runs are the listing the standings are checked against, and
// nothing checked the listing itself. checkReconcileSurveyStandings reads it
// into a map keyed by run, so a run listed twice collapses into whichever
// answer came last: a group standing that run under the identifier the FIRST
// listing gave it is then refused as standing somewhere else, and the reader
// is sent after a run the page has just described wrongly. The count check
// does not catch it either, because it counts the listing's length and a
// repeat lengthens it.
//
// A run listed both as unplanned and under a task is the same finding from
// the other side. The two listings are meant to be disjoint: `UnplannedRuns`
// is given the planned names and keeps back everything under them, so a run
// in both is a document that contradicts itself about whether any task plans
// that run at all. Both of the page's grouping sections are derived from
// those listings, and the run would be read into both.
//
// Neither is a size bound. The listing is bounded where it is read and the
// page never prints it whole; a repeat is not a long page, it is a wrong one.
//
// The refusals say where the run stands, in the order the page states the
// groupings: the reader's next move is that run.
func checkReconcileSurveyRuns(report reconcileReport) error {
	listed := make(map[int64]struct{}, len(report.UnplannedRun))
	for _, run := range report.UnplannedRun {
		if _, twice := listed[run.ID]; twice {
			return fmt.Errorf("%w: run %d is listed more than once as one no task plans",
				errReconcilePageInvalid, run.ID)
		}
		listed[run.ID] = struct{}{}
	}
	for _, task := range report.Tasks {
		for _, run := range task.Published {
			if _, unplanned := listed[run.ID]; unplanned {
				return fmt.Errorf("%w: run %d is listed as one no task plans and under %s",
					errReconcilePageInvalid, run.ID, task.Name)
			}
		}
	}
	return nil
}

// checkSurveyedRunOwnership refuses a survey that claims a run as ours over
// a standing saying it is not.
//
// Every surveyed run and every unplanned run carries the question twice:
// Ours, a bit, and Identifier, the standing it is the collapsed form of.
// They are written by two different derivations in one walk. A task's runs
// take Ours from the reconcile's unclaimed set, which is keyed on this
// plane's own external identifier; an unplanned run takes it from
// ExternalIDStanding.Ours(). The two agree by both asking whether the
// identifier is the one this name on this commit computes, and nothing read
// them against each other.
//
// The disagreement is not cosmetic. The two answers are read by different
// readers of the same survey: a machine reading the document acts on the
// bit, and this page's two grouping sections are built entirely out of the
// standing, the contested one by skipping the runs standing ours. So a run
// claimed as ours under a foreign standing is named on the page as somebody
// else publishing under a name of ours and handed to whatever reads the
// document as our own run. One of those two readers is told the opposite of
// what an operator has to act on, and neither is told there is an argument.
//
// This is deliberately not the line the shadow comparison drew around a
// field the page never prints. An unprinted value the page makes no claim
// about is not a page's business; this one IS the page's claim, written in
// the other half of the document the page was rendered from.
//
// *** ONLY THE CLAIM IS READ, AND THE OTHER DIRECTION IS DELIBERATELY LEFT
// ALONE. A run standing ours whose bit is false looks identical to a run
// whose document never carried the field at all: the bit is a plain bool,
// so an absent key and a stated false decode the same way, and the page
// reads documents written by other builds. Refusing it would refuse every
// survey written before the field existed, and the page already reads
// ownership off the standing, which is the answer it would keep. ***
//
// A claim under a blank standing IS refused, and the refusal says the
// standing is unstated rather than leaving a gap where the answer goes. The
// blank on the other side needs no rule here: a run not standing ours is
// grouped as contested, and a group carrying no standing is already
// refused.
//
// The runs a task published are read before the unplanned ones, the order
// the page states the two groupings in: a reader who meets both meets the
// contested one first.
//
// Nothing a real survey writes is refused: both derivations answer the same
// question about the same name and commit, and surveyCheckRunPlan sets the
// pair in one place per listing.
func checkSurveyedRunOwnership(report reconcileReport) error {
	ours := github.ExternalIDOurs.String()
	for _, task := range report.Tasks {
		for _, run := range task.Published {
			if run.Ours && run.Identifier != ours {
				return fmt.Errorf("%w: run %d is published under a name we plan, is reported as ours, and stands %s",
					errReconcilePageInvalid, run.ID, statedSurveyStanding(run.Identifier))
			}
		}
	}
	for _, run := range report.UnplannedRun {
		if run.Ours && run.Identifier != ours {
			return fmt.Errorf("%w: run %d is listed as one no task plans, is reported as ours, and stands %s",
				errReconcilePageInvalid, run.ID, statedSurveyStanding(run.Identifier))
		}
	}
	return nil
}

// checkReconcileSurveyDecisions refuses a survey carrying a task whose
// decision this build cannot state.
//
// Every count on this page is bucketed by that one string. The counts are
// read against it, conflictingSurveyTasks selects the lines below them with
// it, and the verdict is read against the counts. Nothing read the string
// itself, and a decision outside the four the survey writes falls into none
// of the three buckets: the counts still agree with the tasks, because both
// sides of that comparison skip it, and the verdict still comes out settled,
// because the three counts are zero. The page then opens "settled: every
// planned task is accounted for" over a task it has not accounted for
// anywhere, and never prints a line about it. That is the one reading this
// page must never produce, and it is the reading a miscount would have been
// refused for.
//
// Every task is read, not only the ones the page names. This is the
// deliberate contrast with the subject check, which reads only the
// conflicting tasks because a settled task's name is never printed: a
// decision is not printed for any task at all, and it is still what the
// total on the second line and the verdict on the first are claims about.
// A task nobody can see is exactly the one that must not be silently
// dropped.
//
// A decision is matched EXACTLY, without trimming, and that is not the
// whitespace rule the subject checks keep. The counts are keyed by the raw
// string, so " conflicts" is counted under nothing whatever it looks like;
// trimming here would state a decision as well formed and leave the count it
// defeats to the check below, which cannot see it either.
//
// The blank decision is named separately because it is the one a reader can
// act on: a task that states no decision was assembled somewhere other than
// a survey of ours, and the token is worth printing for the others.
//
// Nothing a real survey writes is refused: every decision in the document is
// written by decisionToken from the reconcile the plane already ran.
func checkReconcileSurveyDecisions(report reconcileReport) error {
	stated := map[string]struct{}{
		decisionToken(github.PublishNeeded):    {},
		decisionToken(github.PublishSettled):   {},
		decisionToken(github.PublishInFlight):  {},
		decisionToken(github.PublishConflicts): {},
	}
	for _, task := range report.Tasks {
		if strings.TrimSpace(task.Decision) == "" {
			return fmt.Errorf("%w: %s states no decision",
				errReconcilePageInvalid, statedSurveyTask(task.Task))
		}
		if _, writes := stated[task.Decision]; !writes {
			return fmt.Errorf("%w: %s carries a decision this survey does not write: %s",
				errReconcilePageInvalid, statedSurveyTask(task.Task),
				strings.TrimSpace(task.Decision))
		}
	}
	return nil
}

// statedSurveyTask names a task for a refusal about a task the page would
// never have printed. A settled task's name is nowhere on the page, so an
// unnamed one is said to be unnamed rather than left as a gap in the
// sentence.
func statedSurveyTask(task string) string {
	task = strings.TrimSpace(task)
	if task == "" {
		return "an unnamed task"
	}
	return "task " + task
}

// conflictingSurveyTasks names the tasks the survey decided against, in the
// order the survey walked them. It reads the decision the survey already
// wrote rather than deciding again: two answers to one question in one
// command is how they drift apart.
func conflictingSurveyTasks(report reconcileReport) []reconcileSurvey {
	conflicting := make([]reconcileSurvey, 0, report.Conflict)
	for _, task := range report.Tasks {
		if task.Decision == decisionToken(github.PublishConflicts) {
			conflicting = append(conflicting, task)
		}
	}
	return conflicting
}

// surveyPlural picks the word for a count. A page a person reads says "1
// task", not "1 tasks": a line that reads as a template is one a reader
// stops believing was written about their commit.
func surveyPlural(count int, one, many string) string {
	if count == 1 {
		return one
	}
	return many
}
