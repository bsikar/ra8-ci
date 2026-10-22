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

// maxPullRequestEvidenceBytes bounds the document `pull-request-evidence`
// reads. It carries this plane's own outcomes for several pull requests
// rather than one commit's, so it is the size of the evidence document it
// produces rather than of one comparison, and still a refusal rather than an
// unbounded read of whatever is piped in.
const maxPullRequestEvidenceBytes = 4 << 20

// pullRequestEvidenceRequest is the wire shape `pull-request-evidence` reads:
// which workflow carries the evidence, how many graded commits the readiness
// answer is being asked for, and what this plane observed on each pull
// request.
type pullRequestEvidenceRequest struct {
	Workflow     string                     `json:"workflow"`
	Threshold    int                        `json:"threshold"`
	PullRequests []pullRequestEvidenceEntry `json:"pull_requests"`
}

// pullRequestEvidenceEntry is one pull request and this plane's own outcomes
// on it. The head commit is deliberately absent: the whole point of naming a
// pull request is that the head is read rather than typed.
type pullRequestEvidenceEntry struct {
	Number int                 `json:"number"`
	Plane  []planeOutcomeInput `json:"plane"`
}

// gatheredPullRequest is one pull request's Actions half once GitHub has
// answered for it, beside the plane half the caller stated.
type gatheredPullRequest struct {
	Number   int
	Outcomes github.ActionsRunOutcomes
	Plane    []planeOutcomeInput
}

// gatheredHeads records which pull request each commit has already been
// gathered from, so two pull requests sitting on one commit are refused by
// name rather than gathered twice.
//
// checkPullRequestEvidenceAsk already refuses a pull request NAMED twice, and
// says why: the readiness threshold counts commits, so one pull request must
// not answer for two. Two DIFFERENT numbers at one commit do exactly that and
// the ask cannot see it, because a pull request's head is only known once
// GitHub has been asked. It is an ordinary shape to hit: a pull request
// reopened under a new number, a branch two pull requests both point at, a
// candidate list assembled from a search.
//
// The accumulation downstream does refuse the repeated commit
// (ErrShadowEvidenceRepeatedCommit), but only after every head and every
// workflow run has been read, and only ever by naming one SHA. This command
// is the only place that knows which pull requests that commit came from,
// which is what somebody re-assembling the candidate set needs to be told.
// Same reasoning as checkPlaneIsAboutTheHead.
type gatheredHeads map[string]int

// claim records that this pull request was gathered at this commit, refusing
// a commit an earlier pull request already answered for.
//
// A commit is matched case-insensitively, the rule the rest of the package
// keeps: GitHub's casing of a commit is not a different commit.
func (heads gatheredHeads) claim(number int, head string) error {
	key := strings.ToLower(strings.TrimSpace(head))
	if key == "" {
		return fmt.Errorf("pull request %d has no head commit", number)
	}
	if first, repeated := heads[key]; repeated {
		return fmt.Errorf("pull requests %d and %d are both at %s: one commit cannot answer for two",
			first, number, head)
	}
	heads[key] = number
	return nil
}

// githubPullRequestEvidence gathers #1481's evidence from pull request numbers
// and writes exactly the document `shadow-evidence` reads, so the whole
// readiness answer is one pipe:
//
//	ra8ci github pull-request-evidence < pulls.json | ra8ci github shadow-evidence
//
// Every piece of this already existed and none of them met. `pull-request`
// says where a pull request is, `evidence-run` picks the run, `actions-run`
// grades one run whose ID somebody already holds, and `shadow-evidence`
// accumulates comparisons somebody already assembled. Gathering evidence over
// a dozen representative pull requests meant running three commands per pull
// request and pasting run IDs and head SHAs between them by hand, which is
// exactly where a commit gets graded against the wrong run.
//
// It reads and never writes to GitHub. Three narrow tokens do the work,
// pull_requests:read for each head and actions:read for each commit's runs and
// job conclusions, the seam #1589 drew and #1590 kept.
func githubPullRequestEvidence(ctx context.Context, in io.Reader, out io.Writer) error {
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

	// The document is read and refused before a reader exists, so a bad
	// ask is reported as a bad ask rather than as a failure to reach
	// GitHub.
	var document pullRequestEvidenceRequest
	decoder := json.NewDecoder(io.LimitReader(in, maxPullRequestEvidenceBytes+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return fmt.Errorf("read the pull requests to gather: %w", err)
	}
	if decoder.More() {
		return errors.New("read the pull requests to gather: trailing content after the document")
	}
	if decoder.InputOffset() > maxPullRequestEvidenceBytes {
		return fmt.Errorf("read the pull requests to gather: larger than %d bytes", maxPullRequestEvidenceBytes)
	}
	if err := checkPullRequestEvidenceAsk(document); err != nil {
		return fmt.Errorf("read the pull requests to gather: %w", err)
	}

	heads, err := github.NewPullRequestHeadReader(github.PullRequestHeadReaderConfig{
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
	runs, err := github.NewActionsOutcomeReader(github.ActionsOutcomeReaderConfig{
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

	// Every pull request is gathered before anything is written. A
	// document holding the pull requests that answered before the read
	// failed is evidence over a smaller set than the one that was asked
	// for, and nothing downstream could tell the two apart.
	gathered := make([]gatheredPullRequest, 0, len(document.PullRequests))
	gatheredAt := make(gatheredHeads, len(document.PullRequests))
	for _, asked := range document.PullRequests {
		head, err := heads.Head(ctx, asked.Number)
		if err != nil {
			return fmt.Errorf("read pull request %d: %w", asked.Number, err)
		}
		if err := gatheredAt.claim(asked.Number, head.HeadSHA); err != nil {
			return err
		}
		if err := checkPlaneIsAboutTheHead(asked, head.HeadSHA); err != nil {
			return err
		}
		listed, err := runs.RunsOn(ctx, head.HeadSHA)
		if err != nil {
			return fmt.Errorf("read the workflow runs on %s (pull request %d): %w",
				head.HeadSHA, asked.Number, err)
		}
		selected, err := github.SelectEvidenceRun(listed, document.Workflow)
		if err != nil {
			return fmt.Errorf("select the evidence run on %s (pull request %d): %w",
				head.HeadSHA, asked.Number, err)
		}
		outcomes, err := runs.Outcomes(ctx, selected.ID)
		if err != nil {
			return fmt.Errorf("collect workflow run %d (pull request %d): %w",
				selected.ID, asked.Number, err)
		}
		gathered = append(gathered, gatheredPullRequest{
			Number: asked.Number, Outcomes: outcomes, Plane: asked.Plane,
		})
	}

	// The output is the next command's input and nothing else. It is
	// encoded as shadowEvidenceInput itself rather than a lookalike map,
	// so the two cannot drift apart.
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(pullRequestEvidenceDocument(document.Threshold, gathered))
}

// checkPullRequestEvidenceAsk refuses an ask nothing could be gathered from,
// before a token is minted.
//
// A pull request named twice is refused rather than gathered twice or
// silently collapsed: two entries for one number are two different statements
// about what this plane observed there, and the readiness threshold counts
// commits, so gathering both would let one pull request answer a threshold of
// two.
func checkPullRequestEvidenceAsk(document pullRequestEvidenceRequest) error {
	if strings.TrimSpace(document.Workflow) == "" {
		return errors.New("no workflow named")
	}
	if document.Threshold <= 0 {
		return errors.New("no readiness threshold stated")
	}
	if len(document.PullRequests) == 0 {
		return errors.New("no pull requests to gather")
	}
	seen := make(map[int]struct{}, len(document.PullRequests))
	for _, asked := range document.PullRequests {
		if asked.Number <= 0 {
			return errors.New("a pull request with no number")
		}
		if _, repeated := seen[asked.Number]; repeated {
			return fmt.Errorf("pull request %d named twice", asked.Number)
		}
		seen[asked.Number] = struct{}{}
		if len(asked.Plane) == 0 {
			return fmt.Errorf("pull request %d has no plane outcomes to compare against", asked.Number)
		}
	}
	return nil
}

// checkPlaneIsAboutTheHead refuses a plane half stated for a commit the pull
// request is not at.
//
// The Actions half is read from the head this command just looked up, so a
// plane half about some other commit would be a comparison between two
// different commits. Collect refuses that mismatch downstream, but only ever
// by naming two SHAs; this command is the only place that knows which pull
// request they came from, which is what somebody re-gathering the evidence
// needs to be told. The plane's own commit is never rewritten to the head:
// correcting it silently would turn a caller who graded the wrong commit into
// evidence.
func checkPlaneIsAboutTheHead(asked pullRequestEvidenceEntry, head string) error {
	for _, outcome := range asked.Plane {
		if !strings.EqualFold(outcome.HeadSHA, head) {
			return fmt.Errorf("pull request %d is at %s, but this plane's outcome for task %q is about %s",
				asked.Number, head, outcome.Task, outcome.HeadSHA)
		}
	}
	return nil
}

// pullRequestEvidenceDocument assembles the evidence document. It is separate
// from the command so the shape can be pinned without a GitHub of any kind.
//
// The pull request numbers do not survive into it. shadow-evidence reads
// commits, and widening the document to carry the number each comparison came
// from would change a shape shadow-evidence and evidence-gate both read, for a
// field neither of them grades; the run anchor and the head SHA are the link
// back to where a comparison was gathered.
func pullRequestEvidenceDocument(threshold int, gathered []gatheredPullRequest) shadowEvidenceInput {
	document := shadowEvidenceInput{
		Threshold: threshold,
		Commits:   make([]shadowComparisonInput, 0, len(gathered)),
	}
	for _, one := range gathered {
		actions := make([]actionsOutcomeInput, 0, len(one.Outcomes.Outcomes))
		for _, outcome := range one.Outcomes.Outcomes {
			actions = append(actions, actionsOutcomeInput{
				Job: outcome.Job, HeadSHA: outcome.HeadSHA, Conclusion: outcome.Conclusion,
			})
		}
		document.Commits = append(document.Commits, shadowComparisonInput{
			ActionsRun: &actionsRunAnchor{
				RunID: one.Outcomes.RunID, Attempt: one.Outcomes.Attempt, HeadSHA: one.Outcomes.HeadSHA,
			},
			Plane:   one.Plane,
			Actions: actions,
		})
	}
	return document
}

// maxReportedCheckRunSummary bounds the summary excerpt the reconcile report
// carries for each published run, in runes. A check run's output body may run
// to pages, and this report is a document a person reads to decide what a
// commit is carrying; the excerpt is long enough to show what a run is about
// and short enough that twenty of them still fit on a screen.
const maxReportedCheckRunSummary = 400

// maxPullRequestSurveyBytes bounds the document `pull-request-survey` reads.
// It carries a workflow name and a list of pull request numbers, so a few
// kilobytes are room to spare and still a refusal rather than an unbounded
// read of whatever is piped in.
const maxPullRequestSurveyBytes = 64 << 10

// pullRequestSurveyRequest is the wire shape `pull-request-survey` reads:
// which workflow carries the evidence, and which pull requests are being
// considered for it.
//
// It is its own shape rather than a `pull-request-evidence` document with the
// plane half left out. That command reads what this plane observed on each
// pull request, and this one is asked before any of that has been gathered:
// the whole point is to find out which pull requests are worth observing.
type pullRequestSurveyRequest struct {
	Workflow     string `json:"workflow"`
	PullRequests []int  `json:"pull_requests"`
}

// pullRequestSurveyReport is what `pull-request-survey` writes: for each pull
// request considered, where it is and whether an evidence run can be selected
// on its head.
type pullRequestSurveyReport struct {
	Workflow     string `json:"workflow"`
	Considered   int    `json:"considered"`
	Selectable   int    `json:"selectable"`
	Unselectable int    `json:"unselectable"`
	// SharedHeads names the commits more than one surveyed pull request
	// sits on, with the pull requests that share each one. Empty on an
	// ordinary survey, and never null.
	SharedHeads  []surveySharedHead    `json:"shared_heads"`
	PullRequests []surveyedPullRequest `json:"pull_requests"`
}

// surveySharedHead is one commit that more than one candidate is at.
//
// `pull-request-evidence` refuses two pull requests on one commit, because
// the readiness threshold counts commits and one commit cannot answer for
// two. This command is where the candidate set is CHOSEN, and it reported
// nothing about that clash: an operator picked a set, gathered it, and found
// out from the gather's refusal, after every head and workflow run in the set
// had been read.
//
// A survey of two pull requests at one commit is not a survey of two
// candidates, and the counts beside the report do not say so: Considered and
// Selectable count them separately, because both are true of each pull
// request on its own.
type surveySharedHead struct {
	HeadSHA      string `json:"head_sha"`
	PullRequests []int  `json:"pull_requests"`
}

// surveyedPullRequest is one pull request's answer. The head's state travels
// with it because whether a pull request is representative is the operator's
// judgement and job policy distrusts fork heads (#1589); Reason is the
// selection refusal in words, empty when a run was selected.
type surveyedPullRequest struct {
	Number         int    `json:"number"`
	HeadSHA        string `json:"head_sha"`
	BaseRef        string `json:"base_ref"`
	State          string `json:"state"`
	Merged         bool   `json:"merged"`
	FromFork       bool   `json:"from_fork"`
	HeadRepository string `json:"head_repository"`
	Selectable     bool   `json:"selectable"`
	RunID          int64  `json:"run_id"`
	Attempt        int    `json:"attempt"`
	Event          string `json:"event"`
	Conclusion     string `json:"conclusion"`
	Reason         string `json:"reason"`
}

// surveyedHead is one pull request once GitHub has answered for it: the head,
// the runs on it, and the selection that was or was not made.
type surveyedHead struct {
	Head     github.PullRequestHead
	Selected github.CommitWorkflowRun
	Refusal  error
}

// githubPullRequestSurvey answers, for a SET of pull requests at once, which
// of them can carry #1481's evidence:
//
//	ra8ci github pull-request-survey < candidates.json
//
// `pull-request` and `evidence-run` answer this one pull request at a time,
// which is the wrong shape for the question actually being asked. Choosing the
// representative pull requests the readiness threshold counts is a decision
// about a SET, and making it meant running a command per candidate and
// keeping the answers in a text file, where the pull request whose checks
// never finished is the one that quietly stays in the set.
//
// It reads and never writes to GitHub. Two narrow tokens do the work,
// pull_requests:read for each head and actions:read for each commit's runs,
// the seam #1589 drew and #1590 kept. Neither grows a permission here.
//
// It does not gather evidence and it does not grade. The run it names is the
// run `pull-request-evidence` would select for the same pull request, because
// both ask github.SelectEvidenceRun: one place decides what the evidence run
// is, so a survey cannot promise a run the gathering would not use.
func githubPullRequestSurvey(ctx context.Context, in io.Reader, out io.Writer) error {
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

	// The document is read and refused before a reader exists, so a bad
	// ask is reported as a bad ask rather than as a failure to reach
	// GitHub.
	var document pullRequestSurveyRequest
	decoder := json.NewDecoder(io.LimitReader(in, maxPullRequestSurveyBytes+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return fmt.Errorf("read the pull requests to survey: %w", err)
	}
	if decoder.More() {
		return errors.New("read the pull requests to survey: trailing content after the document")
	}
	if decoder.InputOffset() > maxPullRequestSurveyBytes {
		return fmt.Errorf("read the pull requests to survey: larger than %d bytes", maxPullRequestSurveyBytes)
	}
	if err := checkPullRequestSurveyAsk(document); err != nil {
		return fmt.Errorf("read the pull requests to survey: %w", err)
	}

	heads, err := github.NewPullRequestHeadReader(github.PullRequestHeadReaderConfig{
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
	runs, err := github.NewActionsOutcomeReader(github.ActionsOutcomeReaderConfig{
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

	// Every pull request is surveyed before anything is written, the
	// convention pull-request-evidence follows: a report holding the
	// candidates that answered before a read failed is a picture of a
	// smaller set than the one that was asked about, and nothing reading
	// it could tell the two apart.
	surveyed := make([]surveyedHead, 0, len(document.PullRequests))
	for _, number := range document.PullRequests {
		head, err := heads.Head(ctx, number)
		if err != nil {
			return fmt.Errorf("read pull request %d: %w", number, err)
		}
		listed, err := runs.RunsOn(ctx, head.HeadSHA)
		if err != nil {
			return fmt.Errorf("read the workflow runs on %s (pull request %d): %w",
				head.HeadSHA, number, err)
		}
		// A selection that cannot be made is this pull request's
		// answer, not the survey's failure. A read that did not
		// happen, above, is neither: it says nothing about the pull
		// request at all, so it refuses the whole survey rather than
		// entering it as a candidate nobody should pick.
		selected, refusal := github.SelectEvidenceRun(listed, document.Workflow)
		surveyed = append(surveyed, surveyedHead{Head: head, Selected: selected, Refusal: refusal})
	}

	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(pullRequestSurveyFrom(document.Workflow, surveyed))
}

// checkPullRequestSurveyAsk refuses an ask nothing could be surveyed from,
// before a token is minted.
//
// A pull request named twice is refused rather than surveyed twice. The
// counts beside the report are what an operator weighs against the readiness
// threshold, and a repeated number would let one pull request answer for two.
func checkPullRequestSurveyAsk(document pullRequestSurveyRequest) error {
	if strings.TrimSpace(document.Workflow) == "" {
		return errors.New("no workflow named")
	}
	if len(document.PullRequests) == 0 {
		return errors.New("no pull requests to survey")
	}
	seen := make(map[int]struct{}, len(document.PullRequests))
	for _, number := range document.PullRequests {
		if number <= 0 {
			return errors.New("a pull request with no number")
		}
		if _, repeated := seen[number]; repeated {
			return fmt.Errorf("pull request %d named twice", number)
		}
		seen[number] = struct{}{}
	}
	return nil
}

// sharedHeads names the commits more than one surveyed pull request is at,
// in the order those commits were first surveyed, each with its pull requests
// in the order they were asked about.
//
// It reports and never refuses. The survey's job is to show what is wrong
// with a candidate set, and a clash between two candidates is exactly that;
// refusing here would throw away the answers for every other pull request in
// the same ask. The gather is where the refusal belongs, because that is
// where a commit would be counted twice.
//
// A commit is matched without its casing or surrounding space, the rule the
// gather keeps, and is reported as the first pull request stated it. A pull
// request with no head commit is not grouped with another one: two blanks are
// not a shared commit, they are two unanswered heads.
func sharedHeads(surveyed []surveyedHead) []surveySharedHead {
	order := make([]string, 0, len(surveyed))
	at := make(map[string]*surveySharedHead, len(surveyed))
	for _, one := range surveyed {
		key := strings.ToLower(strings.TrimSpace(one.Head.HeadSHA))
		if key == "" {
			continue
		}
		shared := at[key]
		if shared == nil {
			shared = &surveySharedHead{HeadSHA: one.Head.HeadSHA}
			at[key] = shared
			order = append(order, key)
		}
		shared.PullRequests = append(shared.PullRequests, one.Head.Number)
	}
	answer := []surveySharedHead{}
	for _, key := range order {
		if shared := at[key]; len(shared.PullRequests) > 1 {
			answer = append(answer, *shared)
		}
	}
	return answer
}

// pullRequestSurveyFrom assembles the report. It is separate from the command
// so the shape can be pinned without a GitHub of any kind.
//
// A pull request with no selectable run is reported with the refusal in
// words and carries no run: reporting the run fields of a selection that was
// refused would hand a reader a run ID the gathering will not use.
func pullRequestSurveyFrom(workflow string, surveyed []surveyedHead) pullRequestSurveyReport {
	report := pullRequestSurveyReport{
		Workflow:     workflow,
		Considered:   len(surveyed),
		SharedHeads:  sharedHeads(surveyed),
		PullRequests: []surveyedPullRequest{},
	}
	for _, one := range surveyed {
		answer := surveyedPullRequest{
			Number: one.Head.Number, HeadSHA: one.Head.HeadSHA, BaseRef: one.Head.BaseRef,
			State: one.Head.State, Merged: one.Head.Merged, FromFork: one.Head.FromFork,
			HeadRepository: one.Head.HeadRepository,
		}
		if one.Refusal != nil {
			answer.Reason = one.Refusal.Error()
			report.Unselectable++
		} else {
			answer.Selectable = true
			answer.RunID = one.Selected.ID
			answer.Attempt = one.Selected.Attempt
			answer.Event = one.Selected.Event
			answer.Conclusion = one.Selected.Conclusion
			report.Selectable++
		}
		report.PullRequests = append(report.PullRequests, answer)
	}
	return report
}

// readPullRequestSurvey reads one candidate set's survey document.
func readPullRequestSurvey(in io.Reader) (pullRequestSurveyReport, error) {
	return readSurveyDocument(in, "pull request survey", func(report pullRequestSurveyReport) error {
		// A survey is about one workflow; githubPullRequestSurvey
		// refuses an ask without one and pullRequestSurveyFrom
		// carries it through. A document missing it is not an empty
		// survey, it is some other document, and rendering it would
		// put a "ready" line over nothing. The candidate list is NOT
		// checked the same way: a survey of no pull requests is a
		// real, empty answer, and the page states it as one.
		if report.Workflow == "" {
			return errors.New("no workflow stated")
		}
		return nil
	})
}

// githubPullRequestSurveyPage writes a candidate survey as the page it is read
// from.
//
// It is the reading half of github pull-request-survey, wired the way
// github reconcile-page is wired beside github reconcile and github
// evidence-page beside github shadow-evidence: the surveying command keeps
// writing the document it has always written, and this one takes that
// document back in and states it. Nothing here reads GitHub, holds a token or
// decides anything; a survey goes in and the page comes out.
//
// The page is written before the verdict is returned, the same rule the other
// two pages follow and for the same reason: the finding is the answer, and an
// answer carried only by an exit status is one nobody can read.
func githubPullRequestSurveyPage(in io.Reader, out io.Writer) error {
	report, err := readPullRequestSurvey(in)
	if err != nil {
		return err
	}
	if err := RenderPullRequestSurvey(out, report); err != nil {
		return fmt.Errorf("render pull request survey: %w", err)
	}
	return candidateSurveyVerdict(report)
}

// candidateSetIsReady answers whether a surveyed set can be gathered as it
// stands, and it is the only place that question is answered.
//
// It was answered twice. The verdict below claimed to be the one place the
// decision is made, and the page wrote its own copy of the same expression to
// pick between its "ready" and "not ready" lines. The two agreed by having
// been typed the same way, which is exactly the drift this tree refuses
// everywhere else it reads a decision the survey already made.
//
// A third reason a set cannot be gathered would have had to be remembered in
// two places, and the reading it produces is the worst this command has: a
// page that opens "ready: every candidate can carry Checks evidence on a
// commit of its own" over a command that exits non-zero, or the reverse. An
// operator reads one of those and runs the gather.
//
// A set is ready when every candidate can carry evidence and no two of them
// sit on one commit. The second is not implied by the first: both candidates
// on a shared commit are selectable on their own, and `pull-request-evidence`
// refuses the pair anyway because the readiness threshold counts commits.
func candidateSetIsReady(report pullRequestSurveyReport) bool {
	return report.Unselectable == 0 && len(report.SharedHeads) == 0
}

// candidateSurveyVerdict answers for a set that cannot be gathered as it
// stands. It states BOTH reasons a set is not ready: a candidate no run can
// be selected on, and a commit two candidates share, which
// `pull-request-evidence` refuses even though both candidates are selectable
// on their own.
func candidateSurveyVerdict(report pullRequestSurveyReport) error {
	if candidateSetIsReady(report) {
		return nil
	}
	said := make([]string, 0, 2)
	if report.Unselectable > 0 {
		said = append(said, fmt.Sprintf("%d of %d candidates have no %s run to gather",
			report.Unselectable, report.Considered, report.Workflow))
	}
	if shared := len(report.SharedHeads); shared > 0 {
		said = append(said, fmt.Sprintf("%d %s carries more than one candidate",
			shared, surveyPlural(shared, "commit", "commits")))
	}
	return errors.New(strings.Join(said, "; "))
}
