// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"fmt"
	"strings"

	"github.com/bsikar/ra8-ci/engine/internal/github"
)

// checkReconcileSurveyCounts refuses a survey whose own counts and verdict
// disagree with its tasks.
//
// Only the conflicting count was ever checked, and it is the one count the
// reader can check for themselves: every conflicting task is named on a line
// below it. The two counts nobody can check were printed straight from the
// document, and the verdict was printed above all three. So the line read
// first could say a publish is settled while three conflicting lines follow
// it, and the line read second could say two tasks are waiting on a survey
// that decided nothing of the sort. That is the one reading this page must
// never produce: it is read to decide whether a publish needs a person.
//
// The counts are checked against the decisions the survey already wrote
// rather than decided again, the rule conflictingSurveyTasks keeps.
//
// The verdict is checked against the three counts and not against the tasks,
// because that is the survey's own rule for it: a publish is settled when
// nothing is to post, nothing is in flight and nothing conflicts.
//
// A settled survey carrying runs no task plans is NOT refused. The unplanned
// count deliberately moves neither the verdict nor the exit status, so a
// commit whose every planned task is accounted for is settled while an
// operator still has a leftover run to look at. That pair is ordinary and
// the page states both.
//
// Every refusal names what was counted and what was found, in that order:
// the reader's next move is to look at the listing, not at the total.
func checkReconcileSurveyCounts(report reconcileReport) error {
	counted := map[string]int{
		decisionToken(github.PublishNeeded):    report.Posting,
		decisionToken(github.PublishInFlight):  report.Waiting,
		decisionToken(github.PublishConflicts): report.Conflict,
	}
	named := map[string]int{}
	for _, task := range report.Tasks {
		named[task.Decision]++
	}
	// Stated in the order the page states them, so two wrong counts are
	// reported from the left rather than in map order.
	for _, decision := range []struct {
		token string
		as    string
	}{
		{decisionToken(github.PublishNeeded), "tasks to post"},
		{decisionToken(github.PublishInFlight), "tasks in flight"},
		{decisionToken(github.PublishConflicts), "conflicting tasks"},
	} {
		if counted[decision.token] != named[decision.token] {
			if decision.token == decisionToken(github.PublishConflicts) {
				return fmt.Errorf("%w: %d conflicting tasks counted, %d named",
					errReconcilePageInvalid, counted[decision.token], named[decision.token])
			}
			return fmt.Errorf("%w: %d %s counted, %d named",
				errReconcilePageInvalid, counted[decision.token], decision.as, named[decision.token])
		}
	}
	if report.Unplanned != len(report.UnplannedRun) {
		return fmt.Errorf("%w: %d runs no task plans counted, %d listed",
			errReconcilePageInvalid, report.Unplanned, len(report.UnplannedRun))
	}
	// The settled question is answered once, by reconcileIsSettled, and
	// this reads that answer. Writing the expression out again here is
	// how a page that calls a publish settled ends up over a command
	// that refuses it.
	if report.Settled != reconcileIsSettled(report) {
		return fmt.Errorf("%w: settled is %t over %d to post, %d in flight, %d conflicting",
			errReconcilePageInvalid, report.Settled, report.Posting, report.Waiting, report.Conflict)
	}
	return nil
}

// checkReconcileSurveyStandings refuses a grouping that is not about the runs
// the survey listed.
//
// The two groupings are the page's longest sections and the only lines that
// NAME runs. An operator reads "under a name we plan, foreign: #7 under ra8ci
// / build (build)" and goes and opens run 7, so a group naming a run this
// survey never accounted for, or standing it under an identifier the run does
// not carry, sends them to the wrong commit with the page's own authority
// behind it.
//
// Both groupings are derived where the survey is assembled, so nothing the
// surveying command writes is refused here. What this catches is a document
// from another build, or one assembled by hand, whose groupings and listings
// disagree.
//
// The refusals say where the run actually stands rather than that something
// is wrong: the reader's next move is the run, and the page has just told
// them where it is not.
func checkReconcileSurveyStandings(report reconcileReport) error {
	listed := make(map[int64]string, len(report.UnplannedRun))
	for _, run := range report.UnplannedRun {
		listed[run.ID] = run.Identifier
	}
	if err := checkSurveyGrouping(report.UnplannedStanding, "no task plans",
		func(standing reconcileUnplannedStanding) []int64 { return standing.Runs },
		func(standing reconcileUnplannedStanding) string { return standing.Identifier },
		func(run int64) (string, bool) {
			identifier, ok := listed[run]
			return identifier, ok
		}); err != nil {
		return err
	}
	ours := github.ExternalIDOurs.String()
	contested := make(map[int64]string, len(report.Tasks))
	publishedAs := make(map[int64]reconcileContestedRun, len(report.Tasks))
	for _, task := range report.Tasks {
		for _, run := range task.Published {
			if run.Identifier == ours {
				continue
			}
			contested[run.ID] = run.Identifier
			publishedAs[run.ID] = reconcileContestedRun{
				ID:   run.ID,
				Task: task.Task,
				Name: task.Name,
			}
		}
	}
	for _, standing := range report.ContestedStanding {
		// Ours is never a group. A run this plane posted under a name
		// it plans is the ordinary case, and the whole subject of this
		// section is the runs that are not that.
		if standing.Identifier == ours {
			return fmt.Errorf("%w: runs we posted are grouped under a name we plan",
				errReconcilePageInvalid)
		}
	}
	if err := checkSurveyGrouping(report.ContestedStanding, "under a name we plan",
		func(standing reconcileContestedStanding) []int64 {
			runs := make([]int64, 0, len(standing.Runs))
			for _, run := range standing.Runs {
				runs = append(runs, run.ID)
			}
			return runs
		},
		func(standing reconcileContestedStanding) string { return standing.Identifier },
		func(run int64) (string, bool) {
			identifier, ok := contested[run]
			return identifier, ok
		}); err != nil {
		return err
	}
	if err := checkContestedRunNames(report.ContestedStanding, publishedAs); err != nil {
		return err
	}
	return checkStandingsNameEveryRun(report)
}

// checkStandingsNameEveryRun refuses a survey that places a run in a listing
// and then groups it nowhere.
//
// Every check above reads a GROUP against the listing it is derived from:
// the group is not empty, no standing is grouped twice, every run it names
// is numbered, was surveyed, and stands where the group says. All of them
// are about a group that is there. Nothing read the other direction, and
// that is the direction this page's two grouping sections are the only
// statement of.
//
// The page never prints either listing. It prints the groupings, one line
// per standing, and a run no standing names is therefore printed nowhere at
// all: the document says run 7 is under a name no task plans, the page says
// nothing about run 7, and the operator who came here to be told what is
// standing on their commit is told there is nothing. A missing group is
// worse than a wrong one for the reason the candidate page gives for a
// missing shared head: a wrong group is a line to check, while a missing
// group is a clean page over a run that is really there.
//
// Neither count would catch it. Unplanned counts the listing rather than the
// grouping, and it is deliberately outside Settled and the exit status, so a
// run that vanishes between the two takes nothing with it. A contested run
// already makes its task conflict, so the conflicting line still appears,
// and it names the task rather than the run: the reader is told a task is
// contested and is never told which run to open.
//
// The runs are read in the order the document lists them, not out of the
// maps above, so a survey that drops several is refused naming the first one
// a reader would have looked for.
//
// Runs of ours are not read. They are skipped where the contested grouping
// is built, because a run this plane posted under a name it plans is the
// ordinary case and the whole subject of that section is the runs that are
// not that.
//
// Nothing a real survey writes is refused: unplannedStandings groups every
// run in the listing it is handed, and contestedStandings groups every
// non-ours run it finds in the task listings. This refuses a document those
// two did not build.
func checkStandingsNameEveryRun(report reconcileReport) error {
	grouped := make(map[int64]struct{}, len(report.UnplannedRun))
	for _, standing := range report.UnplannedStanding {
		for _, run := range standing.Runs {
			grouped[run] = struct{}{}
		}
	}
	for _, run := range report.UnplannedRun {
		if _, named := grouped[run.ID]; !named {
			return fmt.Errorf("%w: run %d is listed as one no task plans, stands %s, and no group names it",
				errReconcilePageInvalid, run.ID, statedSurveyStanding(run.Identifier))
		}
	}
	standing := make(map[int64]struct{}, len(report.Tasks))
	for _, group := range report.ContestedStanding {
		for _, run := range group.Runs {
			standing[run.ID] = struct{}{}
		}
	}
	ours := github.ExternalIDOurs.String()
	for _, task := range report.Tasks {
		for _, run := range task.Published {
			if run.Identifier == ours {
				continue
			}
			if _, named := standing[run.ID]; !named {
				return fmt.Errorf("%w: run %d is published under a name we plan, stands %s, and no group names it",
					errReconcilePageInvalid, run.ID, statedSurveyStanding(run.Identifier))
			}
		}
	}
	return nil
}

// statedSurveyStanding names what a run's identifier says about who posted
// it, for a refusal about a run no group speaks for. A blank one is said to
// be unstated rather than left as a gap, the statedSurveyTask precedent.
func statedSurveyStanding(identifier string) string {
	identifier = strings.TrimSpace(identifier)
	if identifier == "" {
		return "under no stated standing"
	}
	return identifier
}

// checkContestedRunNames refuses a contested group that names a run under a
// check run, or a task, the listing it was derived from does not give it.
//
// The grouping check reads WHERE a run stands. The two words beside it on
// the line are the ones the reader acts on: "under a name we plan, foreign:
// #7 under ra8ci / build (build)" sends an operator to a check run called
// "ra8ci / build" and tells them which of our plans wanted that name. Both
// are copied out of the task whose listing carried the run, and until now
// nothing read them back against it. A document whose standing says
// "ra8ci / lint" over a listing that published the run under
// "ra8ci / build" sends the reader looking for a check run no task in the
// document plans, with the page's own authority behind it, and every other
// check on this page passes: the identifier agrees, the counts are derived
// from the tasks, and the name is nowhere in them.
//
// The listing is the authority, not the standing. contestedStandings builds
// each grouped run out of the task it was published under, so the listing is
// where the word came from and the standing is the copy.
//
// The check run is read before the task, the order #1649 pinned for the two
// blank cases: the check run is what the section is for and what the reader
// opens, and the task only says which of our plans wanted the name.
//
// Both are matched exactly, with no trimming and no folding of case. A
// check run name is GitHub's own string and it is what a reader types into
// the Checks tab to find it, so "ra8ci / Build" and "ra8ci / build" are two
// different answers to the question this line exists to answer. That is the
// deliberate contrast with a commit, which the pages match without casing
// because a SHA is a number written down.
//
// Nothing the surveying command writes is refused: both words are copied
// from the task in the same walk that groups the run.
func checkContestedRunNames(
	standings []reconcileContestedStanding,
	publishedAs map[int64]reconcileContestedRun,
) error {
	for _, standing := range standings {
		for _, run := range standing.Runs {
			published, listed := publishedAs[run.ID]
			if !listed {
				// Unreachable through the page: the grouping
				// check above refuses a run the listing does
				// not carry, and it refuses it as that.
				continue
			}
			if run.Name != published.Name {
				return fmt.Errorf("%w: under a name we plan, run %d is stated under %s and the listing publishes it under %s",
					errReconcilePageInvalid, run.ID,
					statedSurveyCheckRun(run.Name), statedSurveyCheckRun(published.Name))
			}
			if run.Task != published.Task {
				return fmt.Errorf("%w: under a name we plan, run %d is stated under %s and the listing publishes it under %s",
					errReconcilePageInvalid, run.ID,
					statedSurveyTask(run.Task), statedSurveyTask(published.Task))
			}
		}
	}
	return nil
}

// statedSurveyCheckRun names a check run for a refusal, the sibling of
// statedSurveyTask. A blank one is said to be unnamed rather than left as a
// gap in a sentence whose whole subject is which name to go and look at.
func statedSurveyCheckRun(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "an unnamed check run"
	}
	return "the check run " + name
}

// checkSurveyGrouping reads one grouping against the listing it is derived
// from. The two groupings carry different run records and are checked the
// same way, so the walk is written once and handed what it needs: the runs
// on a standing, the standing's identifier, and where a run actually stands.
//
// An empty group is refused rather than skipped. Both groupings leave a
// standing out when no run carries it, so an empty one is a group about
// nothing, and it would print as an identifier with an empty list after it.
//
// A run's number is read before anything else about it, because the number
// is the whole of what the page hands the reader: both grouping sections
// print their runs as "#7", and the reader's next move is to open that run.
// A run numbered zero prints as "#0", which is a run to go and look at that
// nobody can look at, and a number is what every other answer about the run
// is keyed by. This is the rule the candidate page keeps for a candidate
// the survey numbers zero.
func checkSurveyGrouping[standing any](
	standings []standing,
	grouping string,
	runsOn func(standing) []int64,
	identifierOf func(standing) string,
	standsAs func(int64) (string, bool),
) error {
	groupedUnder := map[string]bool{}
	named := map[int64]string{}
	for _, group := range standings {
		identifier := identifierOf(group)
		runs := runsOn(group)
		if len(runs) == 0 {
			return fmt.Errorf("%w: %s %s groups no run",
				errReconcilePageInvalid, grouping, identifier)
		}
		if groupedUnder[identifier] {
			return fmt.Errorf("%w: %s %s is grouped more than once",
				errReconcilePageInvalid, grouping, identifier)
		}
		groupedUnder[identifier] = true
		for _, run := range runs {
			if run <= 0 {
				return fmt.Errorf("%w: %s a run grouped under %s is numbered %d",
					errReconcilePageInvalid, grouping, identifier, run)
			}
			if under, already := named[run]; already {
				return fmt.Errorf("%w: %s run %d is grouped under %s and %s",
					errReconcilePageInvalid, grouping, run, under, identifier)
			}
			stands, listed := standsAs(run)
			if !listed {
				return fmt.Errorf("%w: %s run %d is grouped under %s and was not surveyed",
					errReconcilePageInvalid, grouping, run, identifier)
			}
			if stands != identifier {
				return fmt.Errorf("%w: %s run %d is grouped under %s and stands %s",
					errReconcilePageInvalid, grouping, run, identifier, stands)
			}
			named[run] = identifier
		}
	}
	return nil
}
