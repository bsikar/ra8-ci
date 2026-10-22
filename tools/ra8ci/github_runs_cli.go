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

// maxActionsRunRequestBytes bounds the document `actions-run` reads. It carries
// one run number and this plane's own outcomes for one commit, which is a few
// kilobytes across the whole catalog.
const maxActionsRunRequestBytes = 256 << 10

// actionsRunRequest is the wire shape `actions-run` reads: which workflow run
// to collect, and what this plane observed on the same commit.
type actionsRunRequest struct {
	RunID int64               `json:"run_id"`
	Plane []planeOutcomeInput `json:"plane"`
}

// githubActionsRun reads one completed workflow run's job conclusions and
// writes exactly the document `shadow-compare` reads, so the two compose:
//
//	ra8ci github actions-run < observations.json | ra8ci github shadow-compare
//
// The plane half passes through verbatim and is never fetched. What this plane
// observed for a commit is the caller's statement, the same division
// shadow-compare draws by reading both sides rather than gathering either, and
// a command that collected the plane side itself would be making that statement
// silently.
//
// The run's attempt travels with the outcomes in actions_run. A re-run answers
// the same run number with different conclusions, so evidence that does not
// name the attempt it came from cannot be checked against the run a second
// reader sees.
//
// A refused read writes nothing. A document with the Actions half missing
// would grade every covered task as indeterminate, which reads as a comparison
// nobody made rather than a read that did not happen.
func githubActionsRun(ctx context.Context, in io.Reader, out io.Writer) error {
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
	// document is reported as a bad document rather than as a failure to
	// reach GitHub.
	var document actionsRunRequest
	decoder := json.NewDecoder(io.LimitReader(in, maxActionsRunRequestBytes+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return fmt.Errorf("read the run to collect: %w", err)
	}
	if decoder.More() {
		return errors.New("read the run to collect: trailing content after the document")
	}
	if decoder.InputOffset() > maxActionsRunRequestBytes {
		return fmt.Errorf("read the run to collect: larger than %d bytes", maxActionsRunRequestBytes)
	}
	if document.RunID <= 0 {
		return errors.New("read the run to collect: no workflow run named")
	}
	if len(document.Plane) == 0 {
		return errors.New("read the run to collect: no plane outcomes to compare against")
	}

	reader, err := github.NewActionsOutcomeReader(github.ActionsOutcomeReaderConfig{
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
	run, err := reader.Outcomes(ctx, document.RunID)
	if err != nil {
		return fmt.Errorf("collect workflow run %d: %w", document.RunID, err)
	}

	// The output is the next command's input and nothing else. It is
	// encoded as shadowComparisonInput itself rather than a lookalike map,
	// so the two cannot drift apart.
	actions := make([]actionsOutcomeInput, 0, len(run.Outcomes))
	for _, outcome := range run.Outcomes {
		actions = append(actions, actionsOutcomeInput{
			Job: outcome.Job, HeadSHA: outcome.HeadSHA, Conclusion: outcome.Conclusion,
		})
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(shadowComparisonInput{
		ActionsRun: &actionsRunAnchor{RunID: run.RunID, Attempt: run.Attempt, HeadSHA: run.HeadSHA},
		Plane:      document.Plane,
		Actions:    actions,
	})
}

// maxPullRequestRequestBytes bounds the document `pull-request` reads. It
// carries one pull request number, so this is room to spare and still a
// refusal rather than an unbounded read of whatever is piped in.
const maxPullRequestRequestBytes = 4 << 10

// pullRequestRunsRequest is the wire shape `pull-request` reads: which pull
// request to look at.
type pullRequestRunsRequest struct {
	Number int `json:"number"`
}

// pullRequestRunsReport is what `pull-request` writes: where a pull request is
// and what Actions recorded there.
type pullRequestRunsReport struct {
	Number         int                     `json:"number"`
	HeadSHA        string                  `json:"head_sha"`
	BaseRef        string                  `json:"base_ref"`
	State          string                  `json:"state"`
	Merged         bool                    `json:"merged"`
	FromFork       bool                    `json:"from_fork"`
	HeadRepository string                  `json:"head_repository"`
	Gradable       int                     `json:"gradable"`
	Runs           []pullRequestRunsListed `json:"runs"`
}

// pullRequestRunsListed is one workflow run on the pull request's head.
type pullRequestRunsListed struct {
	RunID      int64  `json:"run_id"`
	Workflow   string `json:"workflow"`
	Attempt    int    `json:"attempt"`
	Event      string `json:"event"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	// Gradable says whether `actions-run` will accept this run. A run
	// still executing is listed and marked, never dropped.
	Gradable bool `json:"gradable"`
}

// githubPullRequestRuns answers where one pull request is and which workflow
// runs Actions recorded on its head, so gathering #1481's evidence over
// representative pull requests starts from a pull request number rather than
// from run IDs copied out of the web interface:
//
//	ra8ci github pull-request           # what is on PR 1589's head
//	ra8ci github actions-run < obs.json # grade one of the run IDs it named
//
// It reads two things with two narrow tokens: the pull request through
// pull_requests:read and the commit's runs through actions:read. Neither token
// grows a second permission to save a hop, which is the seam the pull-request
// reader was built with.
//
// It never grades. Which run on a pull request is the evidence, and whether
// the pull request is representative at all, are the operator's judgement:
// this command reports the state those judgements are made from, the same
// division `reconcile` draws when it surveys a commit without publishing to
// it.
//
// A pull request whose head carries no completed run is an answer, not a
// failure: it exits clean with gradable 0, because "CI has not finished here
// yet" is exactly what somebody choosing pull requests needs to be told.
func githubPullRequestRuns(ctx context.Context, in io.Reader, out io.Writer) error {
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
	// document is reported as a bad document rather than as a failure to
	// reach GitHub.
	var document pullRequestRunsRequest
	decoder := json.NewDecoder(io.LimitReader(in, maxPullRequestRequestBytes+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return fmt.Errorf("read the pull request to look at: %w", err)
	}
	if decoder.More() {
		return errors.New("read the pull request to look at: trailing content after the document")
	}
	if decoder.InputOffset() > maxPullRequestRequestBytes {
		return fmt.Errorf("read the pull request to look at: larger than %d bytes", maxPullRequestRequestBytes)
	}
	if document.Number <= 0 {
		return errors.New("read the pull request to look at: no pull request named")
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
	head, err := heads.Head(ctx, document.Number)
	if err != nil {
		return fmt.Errorf("read pull request %d: %w", document.Number, err)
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
	listed, err := runs.RunsOn(ctx, head.HeadSHA)
	if err != nil {
		return fmt.Errorf("read the workflow runs on %s: %w", head.HeadSHA, err)
	}

	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(pullRequestRunsFrom(head, listed))
}

// pullRequestRunsFrom assembles the report. It is separate from the command so
// the shape can be pinned without a GitHub of any kind.
func pullRequestRunsFrom(head github.PullRequestHead, listed github.CommitWorkflowRuns) pullRequestRunsReport {
	report := pullRequestRunsReport{
		Number: head.Number, HeadSHA: head.HeadSHA, BaseRef: head.BaseRef,
		State: head.State, Merged: head.Merged, FromFork: head.FromFork,
		HeadRepository: head.HeadRepository,
		Runs:           []pullRequestRunsListed{},
	}
	for _, run := range listed.Runs {
		report.Runs = append(report.Runs, pullRequestRunsListed{
			RunID: run.ID, Workflow: run.Workflow, Attempt: run.Attempt,
			Event: run.Event, Status: run.Status, Conclusion: run.Conclusion,
			Gradable: run.Completed(),
		})
		if run.Completed() {
			report.Gradable++
		}
	}
	return report
}

// maxEvidenceRunRequestBytes bounds the document `evidence-run` reads: a pull
// request number and the name of one workflow.
const maxEvidenceRunRequestBytes = 4 << 10

// evidenceRunRequest is the wire shape `evidence-run` reads.
//
// It is its own shape rather than a `pull-request` document grown a field.
// Both commands set DisallowUnknownFields, so widening the shared one would
// have `pull-request` quietly accept a workflow name it never reads, and an
// operator would have no way to tell a selection that was made from one that
// was silently skipped.
type evidenceRunRequest struct {
	Number   int    `json:"number"`
	Workflow string `json:"workflow"`
}

// evidenceRunReport is what `evidence-run` writes: the one run on a pull
// request's head whose job conclusions are the Actions half of the shadow
// comparison, and enough of the pull request to judge whether it is
// representative.
//
// The head's state travels with the run deliberately. Job policy distrusts
// fork pull requests, and whether a merged pull request still says anything
// about the gate is the operator's call (#1589); making them run a second
// command to find that out invites the answer nobody looked up.
type evidenceRunReport struct {
	Number         int    `json:"number"`
	HeadSHA        string `json:"head_sha"`
	BaseRef        string `json:"base_ref"`
	State          string `json:"state"`
	Merged         bool   `json:"merged"`
	FromFork       bool   `json:"from_fork"`
	HeadRepository string `json:"head_repository"`
	Workflow       string `json:"workflow"`
	RunID          int64  `json:"run_id"`
	Attempt        int    `json:"attempt"`
	Event          string `json:"event"`
	Conclusion     string `json:"conclusion"`
}

// githubEvidenceRun answers, for one pull request and one workflow, which
// workflow run is the evidence. The run ID it writes is the one `actions-run`
// grades.
//
// It reads and selects; it changes nothing. The two reads hold one narrow
// permission each, pull_requests:read to find the head and actions:read to
// list the commit's runs, the seam #1589 drew and #1590 kept.
//
// A selection that cannot be made is a refusal, not a report. `reconcile`
// reports a conflict because the picture it was asked for still exists around
// it; here the answer IS the run, so writing a document with no run in it
// would hand a pipeline something that looks like evidence. The refusal names
// the commit, so `pull-request` on the same number shows the listing the
// selection was made from.
func githubEvidenceRun(ctx context.Context, in io.Reader, out io.Writer) error {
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
	var document evidenceRunRequest
	decoder := json.NewDecoder(io.LimitReader(in, maxEvidenceRunRequestBytes+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return fmt.Errorf("read the run to select: %w", err)
	}
	if decoder.More() {
		return errors.New("read the run to select: trailing content after the document")
	}
	if decoder.InputOffset() > maxEvidenceRunRequestBytes {
		return fmt.Errorf("read the run to select: larger than %d bytes", maxEvidenceRunRequestBytes)
	}
	if document.Number <= 0 {
		return errors.New("read the run to select: no pull request named")
	}
	if strings.TrimSpace(document.Workflow) == "" {
		return errors.New("read the run to select: no workflow named")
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
	head, err := heads.Head(ctx, document.Number)
	if err != nil {
		return fmt.Errorf("read pull request %d: %w", document.Number, err)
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
	listed, err := runs.RunsOn(ctx, head.HeadSHA)
	if err != nil {
		return fmt.Errorf("read the workflow runs on %s: %w", head.HeadSHA, err)
	}

	selected, err := github.SelectEvidenceRun(listed, document.Workflow)
	if err != nil {
		return fmt.Errorf("select the evidence run on %s (pull request %d): %w",
			head.HeadSHA, document.Number, err)
	}

	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(evidenceRunFrom(head, selected))
}

// evidenceRunFrom assembles the report. It is separate from the command so the
// shape can be pinned without a GitHub of any kind.
func evidenceRunFrom(head github.PullRequestHead, selected github.CommitWorkflowRun) evidenceRunReport {
	return evidenceRunReport{
		Number: head.Number, HeadSHA: head.HeadSHA, BaseRef: head.BaseRef,
		State: head.State, Merged: head.Merged, FromFork: head.FromFork,
		HeadRepository: head.HeadRepository,
		Workflow:       selected.Workflow, RunID: selected.ID, Attempt: selected.Attempt,
		Event: selected.Event, Conclusion: selected.Conclusion,
	}
}

// emptyWhenNil renders an empty list as [] rather than null, so a reader
// diffing two plans sees an empty section instead of a missing one.
func emptyWhenNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

// shortfallDocument writes how far each insufficient task is from the
// threshold, in the order the readiness answer names them.
//
// It is one entry per insufficient task and nothing else: a ready task has no
// shortfall, and a conflicting task deliberately has none either, because a
// remaining count beside a conflict would read as a number of pull requests
// that clears it, which no number of pull requests does.
func shortfallDocument(shortfall []github.TaskShortfall) []map[string]any {
	document := make([]map[string]any, 0, len(shortfall))
	for _, task := range shortfall {
		document = append(document, map[string]any{
			"task":      task.Task,
			"graded":    task.Graded,
			"remaining": task.Remaining,
		})
	}
	return document
}
