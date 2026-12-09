// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/github"
)

// maxCheckRunPublishBytes bounds the outcome document this reads. One commit's
// outcomes across the whole catalog are a few kilobytes.
const maxCheckRunPublishBytes = 256 << 10

// checkRunPublishInput is the wire shape publish-check-run reads: one commit,
// and what the plane observed for each task it ran.
type checkRunPublishInput struct {
	HeadSHA string            `json:"head_sha"`
	Runs    []checkRunOutcome `json:"runs"`
}

type checkRunOutcome struct {
	Task    string `json:"task"`
	State   string `json:"state"`
	Summary string `json:"summary"`
}

// plannedCheckRun is one check run and the body it will carry, built and
// checked before anything is posted.
type plannedCheckRun struct {
	Task    string
	Run     github.TaskCheckRun
	Summary string
}

// planCheckRuns turns one commit's observed outcomes into the runs to post.
//
// Every run is built before any is posted. A check run cannot be taken back
// once GitHub has it, so a document with a bad task in the middle must be
// refused whole rather than half published.
func planCheckRuns(mode github.CheckRunMode, correspondence *github.ShadowCorrespondence, document checkRunPublishInput) ([]plannedCheckRun, error) {
	if len(document.Runs) == 0 {
		return nil, errors.New("no task outcomes to publish")
	}
	planned := make([]plannedCheckRun, 0, len(document.Runs))
	seen := make(map[string]bool, len(document.Runs))
	for _, outcome := range document.Runs {
		// Two runs for one task on one commit post two check runs under
		// the same name, and which one a gate reads is then a race.
		if seen[outcome.Task] {
			return nil, fmt.Errorf("task %q appears twice for this commit", outcome.Task)
		}
		seen[outcome.Task] = true
		// The correspondence is checked against the catalog when it is
		// loaded, so covering a task is also the statement that the
		// task exists. An uncovered task is refused rather than
		// dropped: its shadow run could be posted but never graded,
		// which is a run published as evidence that nothing reads.
		if _, covered := correspondence.Job(outcome.Task); !covered {
			return nil, fmt.Errorf("task %q is not covered by the declared correspondence", outcome.Task)
		}
		run, err := github.NewTaskCheckRun(mode, outcome.Task, document.HeadSHA, outcome.State)
		if err != nil {
			return nil, err
		}
		summary := strings.TrimSpace(outcome.Summary)
		if summary == "" {
			// A blank summary publishes a check run a reviewer
			// cannot act on. The composed one restates facts the
			// run already carries rather than inventing any.
			summary = fmt.Sprintf("ra8ci observed %s for task %s on %s.", run.Observed, outcome.Task, run.HeadSHA)
		}
		// The publisher holds every output body to GitHub's ceilings,
		// but it does that as it posts: a document whose third summary
		// is too long is refused with the first two already on the
		// commit, and a check run cannot be taken back. The same rule
		// read here refuses the document while nothing has been
		// posted. It is the publisher's own function rather than a
		// restatement of the ceilings, so the two cannot drift.
		if err := github.CheckPublishableOutput(run.Title, summary); err != nil {
			return nil, fmt.Errorf("task %q: %w", outcome.Task, err)
		}
		planned = append(planned, plannedCheckRun{Task: outcome.Task, Run: run, Summary: summary})
	}
	return planned, nil
}

// reconciledCheckRun is one planned run and what the commit's already
// published runs mean for it.
type reconciledCheckRun struct {
	Plan    plannedCheckRun
	Verdict github.ReconciledPublish
}

// checkPlanIsOneSubject holds every planned run to the commit and the mode the
// first one carries.
//
// Both callers below read the document's subject off planned[0] and nothing
// else: the publish command lists that commit's runs once and decides the
// whole plan against the listing, and the survey names that commit and that
// mode at the top of the report it writes. That is right where the plan is
// built, because planCheckRuns builds every run from one mode and one
// document head, and it is a contract of these two functions rather than a
// property of their argument: the plan arrives as a slice, and a caller
// assembling one from two documents would have the subject decided by
// whichever run happens to be first.
//
// The two halves fail differently, which is why both are refused here rather
// than left to what comes next. A second commit is caught downstream, because
// ReconcilePublish refuses a run whose commit is not the listing's, but only
// after the listing for the wrong commit has already been read, and the
// refusal then reads as a listing that does not match rather than a document
// about two commits. A second MODE is caught by nothing at all: the name
// carries the namespace, so the two runs are reconciled against different
// names and both decide cleanly, the report states one mode over runs of
// both, and in authoritative mode the publisher accepts a shadow run without
// complaint. Neither reader can tell afterwards that the document was mixed.
func checkPlanIsOneSubject(planned []plannedCheckRun) error {
	subject := planned[0]
	for _, plan := range planned[1:] {
		if !strings.EqualFold(plan.Run.HeadSHA, subject.Run.HeadSHA) {
			return fmt.Errorf("task %s is planned on %s and this document is about %s",
				plan.Task, plan.Run.HeadSHA, subject.Run.HeadSHA)
		}
		if plan.Run.Mode != subject.Run.Mode {
			return fmt.Errorf("task %s is planned in %s mode and this document is about %s",
				plan.Task, plan.Run.Mode, subject.Run.Mode)
		}
	}
	return nil
}

// checkPlanNamesEachRunOnce holds the plan to one run per check run name,
// before either command decides it against the listing.
//
// checkListingNamesEachRunOnce reads the other argument these two functions
// are handed; this one reads the plan itself, and for the same reason: the
// plan arrives as a slice, and what both commands do with it assumes each
// name in it is decided once. planCheckRuns refuses a task that appears twice
// in a document, and a name is derived from the mode and the task, so today
// it produces nothing this refuses. That is a property of that function, not
// of the slice, which is exactly the argument checkPlanIsOneSubject makes
// about the subject.
//
// What a repeat costs is different at each entry point, and neither of them
// notices it. The publish path reads the commit ONCE and decides the whole
// document against that one listing, so a second planned run under a name the
// first one is about to post is reconciled against a listing taken before it
// existed: both decide a run is needed, both post, and the commit ends up
// carrying two runs under one name. That is the state this whole file exists
// to keep off a commit, reached from the plan rather than from a repeated
// write, and if the two disagree, which one a gate reads is a race.
//
// The survey posts nothing, so it reports the name twice instead, and counts
// its decision twice in Posting, Waiting or Conflict. The counts are what
// Settled and the exit status are read from, so one task planned twice makes
// a commit look like it has more still to post than it has, and the
// document's own arithmetic no longer describes the commit.
func checkPlanNamesEachRunOnce(planned []plannedCheckRun) error {
	named := make(map[string]string, len(planned))
	for _, plan := range planned {
		first, taken := named[plan.Run.Name]
		if !taken {
			named[plan.Run.Name] = plan.Task
			continue
		}
		if first == plan.Task {
			return fmt.Errorf("task %s is planned twice for this commit", plan.Task)
		}
		return fmt.Errorf("tasks %s and %s are both planned as %q", first, plan.Task, plan.Run.Name)
	}
	return nil
}

// checkListingNamesEachRunOnce holds the commit's listing to one entry per
// run, before either command decides a plan against it.
//
// The listing is the other half of what these two functions are given, and it
// is the half neither of them reads. ReconcilePublish checks the intended run
// and that the listing is about the same commit; it then asks the listing for
// the runs under one name and judges those. Nothing asks whether the listing
// describes the commit sensibly, and all three of these travel straight into
// what the survey reports:
//
// A run listed with no identifier cannot be opened. Every refusal and every
// reported line points at a run by its number, and the survey does more than
// print it: it decides which existing runs are this plane's by building a set
// of the unclaimed ones keyed on the identifier, so two runs listed without
// one collapse into a single key and a run of ours is reported as somebody
// else's, or the reverse. That is the same run described twice for the same
// reason, which is why a duplicate is refused here too: it is one run on the
// commit, counted as two leftovers and opened as one.
//
// A run listed under no name is accounted for by nothing. Names are matched
// exactly, as UnplannedRuns says they must be, so a blank one claims no plan
// and is reported as a leftover run on the commit whose line names nothing to
// go and read.
//
// The order is deliberately not read. PublishedRuns sorts the listing by name
// and then by identifier so one commit read twice produces one document, but
// that is the reader's promise about how it pages GitHub, and a listing
// carrying the same runs in another order is the same commit. Refusing it
// here would refuse a document that is merely paged differently, and would
// put a second definition of that sort in the command.
func checkListingNamesEachRunOnce(published github.PublishedCheckRuns) error {
	listed := make(map[int64]bool, len(published.Runs))
	for _, run := range published.Runs {
		if run.ID < 1 {
			return fmt.Errorf("the commit's listing carries a run under %q with no identifier", run.Name)
		}
		if strings.TrimSpace(run.Name) == "" {
			return fmt.Errorf("the commit's listing carries run %d under no name", run.ID)
		}
		if listed[run.ID] {
			return fmt.Errorf("the commit's listing carries run %d twice", run.ID)
		}
		listed[run.ID] = true
	}
	return nil
}

// checkListedRunsAreStated holds every run in the commit's listing to a state,
// alongside the identifier and the name checkListingNamesEachRunOnce holds it
// to.
//
// The listing is read verbatim. readPage copies status and conclusion off
// GitHub's answer with nothing between it and the decision, and
// ReconcilePublish reads the status by asking whether it is exactly
// "completed": anything else is a write still in flight. A run listed with no
// status at all is therefore not an unknown state, it is the in-flight one,
// and that decision is the one this plane cannot take back by reading again.
// The publish path stops on it and tells the operator to come back to the
// commit later; the survey counts it in Waiting, which is what Settled and
// the exit status are read from. Nothing about the commit will ever change
// that answer, so the task waits on a run that is not going to conclude,
// which is the reading ReconcilePublish's own comment says the in-flight
// decision must never produce.
//
// The conclusion is deliberately not read here, and the reason is the mirror
// of the one above. A run that is queued or in progress has no conclusion
// yet, and that empty field is the ordinary shape of the state the caller
// came to look for: PublishedCheckRun says so where it declares it, and the
// fixtures in this tree build a completed run without one. Refusing a blank
// conclusion would refuse the commonest listing GitHub answers with, and
// deciding what a completed run with no conclusion means belongs with
// sameCheckRun, which already compares the field, and not with a check that
// only asks whether the listing describes the commit at all.
func checkListedRunsAreStated(published github.PublishedCheckRuns) error {
	for _, run := range published.Runs {
		if strings.TrimSpace(run.Status) == "" {
			return fmt.Errorf("the commit's listing carries run %d under %q in no state", run.ID, run.Name)
		}
	}
	return nil
}

// reconcileCheckRunPlan decides the whole plan against one listing of what is
// already on the commit, before anything is posted.
//
// This is the implementation contract's rule at the command: an uncertain
// Checks API write is reconciled by listing the commit's runs, never blindly
// repeated. A second post is not a correction; GitHub keeps each post as its
// own run, so repeating one leaves two runs under a name branch protection
// may one day require, and which of them a gate reads is then a race.
//
// A conflict refuses the document whole rather than skipping the one task.
// The other runs in the document are about the same commit and the same
// workflow, and a commit already carrying a run that says something else is
// evidence about this deployment, not about that one task; publishing the
// rest would bury the disagreement under fresh runs while an operator is
// still working out where it came from.
func reconcileCheckRunPlan(planned []plannedCheckRun, published github.PublishedCheckRuns) ([]reconciledCheckRun, error) {
	if len(planned) == 0 {
		return nil, errors.New("no check runs to reconcile")
	}
	if err := checkPlanIsOneSubject(planned); err != nil {
		return nil, err
	}
	if err := checkPlanNamesEachRunOnce(planned); err != nil {
		return nil, err
	}
	if err := checkListingNamesEachRunOnce(published); err != nil {
		return nil, err
	}
	if err := checkListedRunsAreStated(published); err != nil {
		return nil, err
	}
	reconciled := make([]reconciledCheckRun, 0, len(planned))
	for _, plan := range planned {
		verdict, err := github.ReconcilePublish(plan.Run, published)
		if err != nil {
			return nil, fmt.Errorf("reconcile %s: %w", plan.Task, err)
		}
		if verdict.Decision == github.PublishConflicts {
			// The two conflicts send an operator to different places.
			// A run this plane did not publish is a question about who
			// holds a checks:write token on the repository, and saying
			// only that the commit disagrees would have somebody go
			// looking through this deployment's own history for a run
			// that was never in it.
			if len(verdict.Unclaimed) > 0 {
				return nil, fmt.Errorf("task %s already has a check run on %s this plane did not publish: %s",
					plan.Task, plan.Run.HeadSHA, describePublishedRuns(verdict.Unclaimed))
			}
			return nil, fmt.Errorf("task %s already has a check run on %s saying something else: %s",
				plan.Task, plan.Run.HeadSHA, describePublishedRuns(verdict.Existing))
		}
		reconciled = append(reconciled, reconciledCheckRun{Plan: plan, Verdict: verdict})
	}
	return reconciled, nil
}

// describePublishedRuns names the runs a decision was made from, so a refusal
// points at the runs an operator has to open rather than at the name alone.
func describePublishedRuns(runs []github.PublishedCheckRun) string {
	described := make([]string, 0, len(runs))
	for _, run := range runs {
		described = append(described, fmt.Sprintf("%s #%d %s", run.Name, run.ID, publishedState(run)))
	}
	return strings.Join(described, ", ")
}

// publishedState is a run's conclusion, or its status while it has none.
func publishedState(run github.PublishedCheckRun) string {
	if run.Conclusion == "" {
		return run.Status
	}
	return run.Conclusion
}

// decisionToken renders a decision as one word for the report, taken from the
// decision's own name so the two cannot drift apart.
func decisionToken(decision github.PublishDecision) string {
	return strings.ReplaceAll(decision.String(), " ", "-")
}

// githubPublishCheckRuns posts one check run per task outcome for one commit.
//
// This is the first ra8ci command that writes to GitHub. What it may write is
// configuration, not an argument: the mode comes from the environment, so a
// shadow deployment posts runs that report neutral and cannot hold a pull
// request, and moving onto the merge gate is a deployment change.
//
// Nothing is posted before the commit's existing check runs are read. A run
// this plane already published under the same name is left alone, a write
// still in flight is waited for rather than repeated, and a run that
// disagrees stops the whole document for an operator to settle.
func githubPublishCheckRuns(ctx context.Context, in io.Reader, out io.Writer) error {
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

	input, err := readCheckRunPublishRequest(in)
	if err != nil {
		return err
	}
	document := input.checkRunPublishInput
	if input.RunID != "" {
		client, err := newRunClient()
		if err != nil {
			return err
		}
		defer client.Close()
		run, err := client.Get(ctx, input.RunID)
		if err != nil {
			return fmt.Errorf("read completed run: %w", err)
		}
		repository := publisherConfig.Owner + "/" + publisherConfig.Repository
		document, err = checkRunOutcomesFromRun(run, repository, loaded.Digest(), config.Correspondence)
		if err != nil {
			return err
		}
	}

	planned, err := planCheckRuns(config.Mode, config.Correspondence, document)
	if err != nil {
		return fmt.Errorf("plan check runs: %w", err)
	}

	publisher, err := github.NewCheckRunPublisher(publisherConfig)
	if err != nil {
		return err
	}
	// The reconciler reads with its own narrow token. It asks for
	// checks:read where the publisher holds checks:write, so the read
	// that decides whether to write cannot itself write, and an
	// installation granting write can still mint it.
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
	// One listing decides the whole document. Reading the commit once per
	// task would let the answer change underneath the plan, and every run
	// here is about the same commit.
	commit := planned[0].Run.HeadSHA
	published, err := reconciler.PublishedRuns(ctx, commit)
	if err != nil {
		return fmt.Errorf("read the check runs already on %s: %w", commit, err)
	}
	reconciled, err := reconcileCheckRunPlan(planned, published)
	if err != nil {
		return err
	}

	posted := 0
	needed := 0
	for _, decided := range reconciled {
		if decided.Verdict.Repeat() {
			needed++
		}
	}
	waiting := make([]string, 0, len(reconciled))
	for _, decided := range reconciled {
		if !decided.Verdict.Repeat() {
			// A run this plane has already published is reported
			// with the run that settles it, so an operator reading
			// the output can open it rather than take the word for
			// it.
			for _, existing := range decided.Verdict.Existing {
				if _, err := fmt.Fprintf(out, "%s %d %s %s\n", decisionToken(decided.Verdict.Decision),
					existing.ID, publishedState(existing), existing.Name); err != nil {
					return fmt.Errorf("report published check run: %w", err)
				}
			}
			if decided.Verdict.Decision == github.PublishInFlight {
				waiting = append(waiting, decided.Plan.Task)
			}
			continue
		}
		id, err := publisher.Publish(ctx, decided.Plan.Run, decided.Plan.Summary)
		if err != nil {
			// A partial publish is not a failed publish. The runs
			// already posted are on the commit whatever this
			// command returns, so the count is reported rather
			// than left for the operator to guess.
			return fmt.Errorf("publish %s after %d of %d posted: %w", decided.Plan.Task, posted, needed, err)
		}
		posted++
		if _, err := fmt.Fprintf(out, "%s %d %s %s\n", decisionToken(github.PublishNeeded),
			id, decided.Plan.Run.Conclusion, decided.Plan.Run.Name); err != nil {
			return fmt.Errorf("report published check run: %w", err)
		}
	}
	// A run left to a write already in flight is not an error in the
	// document, it is the answer: the post landed and its answer did not,
	// and the caller has to read the commit again rather than treat it as
	// published. The report is written first, so an exit status is never
	// the only thing that carries it.
	if len(waiting) > 0 {
		return fmt.Errorf("%d of %d check runs were left to a write already in flight on %s: %s",
			len(waiting), len(reconciled), commit, strings.Join(waiting, ", "))
	}
	return nil
}
