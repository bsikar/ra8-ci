// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/bsikar/ra8ci/internal/catalog"
	"github.com/bsikar/ra8ci/internal/github"
)

// maxShadowComparisonBytes bounds the observation document this reads. One
// commit's outcomes across the whole catalog are a few kilobytes, so this is
// room to spare and still a refusal rather than an unbounded read of whatever
// is piped in.
const maxShadowComparisonBytes = 256 << 10

// maxShadowEvidenceBytes bounds the evidence document. It holds one
// comparison document per pull request rather than one commit's, so it is
// larger than maxShadowComparisonBytes, and still bounded: the readiness
// answer is read by a person, and a document nobody could review is not
// evidence anybody is weighing.
const maxShadowEvidenceBytes = 4 << 20

// shadowComparisonInput is the wire shape this command reads. The field names
// are declared here rather than as tags on PlaneOutcome and ActionsOutcome,
// because a wire contract on those types would outlive this command and they
// were written as in-process values.
type shadowComparisonInput struct {
	// ActionsRun names the workflow run the Actions half came from. It is
	// optional, because a document assembled by hand has no run to name,
	// and checked when present: evidence that does not say which attempt
	// it graded cannot be checked against the run a second reader sees.
	ActionsRun *actionsRunAnchor     `json:"actions_run,omitempty"`
	Plane      []planeOutcomeInput   `json:"plane,omitempty"`
	Actions    []actionsOutcomeInput `json:"actions,omitempty"`
}

// planeOutcomeInput is one task's terminal conclusion as this plane observed
// it.
type planeOutcomeInput struct {
	Task     string `json:"task"`
	HeadSHA  string `json:"head_sha"`
	Observed string `json:"observed"`
}

// actionsOutcomeInput is one workflow job's conclusion.
type actionsOutcomeInput struct {
	Job        string `json:"job"`
	HeadSHA    string `json:"head_sha"`
	Conclusion string `json:"conclusion"`
}

// actionsRunAnchor says which workflow run and attempt the Actions half was
// read from.
type actionsRunAnchor struct {
	RunID   int64  `json:"run_id"`
	Attempt int    `json:"attempt"`
	HeadSHA string `json:"head_sha"`
}

// shadowEvidenceInput is several pull requests' comparisons and the number of
// graded commits the reader is asking for.
type shadowEvidenceInput struct {
	Threshold int                     `json:"threshold"`
	Commits   []shadowComparisonInput `json:"commits"`
}

// githubShadowCompare grades one commit's shadow run against Actions and
// renders the page the required-check decision is read from.
//
// The two sides are read from a document rather than fetched, for the same
// reason the correspondence is the caller's statement: which job covers which
// task is a claim somebody makes, and a command that went and collected both
// sides itself would be making that claim silently.
func githubShadowCompare(in io.Reader, out io.Writer) error {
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

	var document shadowComparisonInput
	decoder := json.NewDecoder(io.LimitReader(in, maxShadowComparisonBytes+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return fmt.Errorf("read shadow observations: %w", err)
	}
	// Anything after the object is a second document, which means the
	// input is not the one commit it is read as.
	if decoder.More() {
		return errors.New("read shadow observations: trailing content after the document")
	}
	if decoder.InputOffset() > maxShadowComparisonBytes {
		return fmt.Errorf("read shadow observations: larger than %d bytes", maxShadowComparisonBytes)
	}

	plane := make([]github.PlaneOutcome, 0, len(document.Plane))
	for _, outcome := range document.Plane {
		plane = append(plane, github.PlaneOutcome{
			Task: outcome.Task, HeadSHA: outcome.HeadSHA, Observed: outcome.Observed,
		})
	}
	actions := make([]github.ActionsOutcome, 0, len(document.Actions))
	for _, outcome := range document.Actions {
		actions = append(actions, github.ActionsOutcome{
			Job: outcome.Job, HeadSHA: outcome.HeadSHA, Conclusion: outcome.Conclusion,
		})
	}

	collection, err := config.Correspondence.Collect(plane, actions)
	if err != nil {
		return fmt.Errorf("collect shadow observations: %w", err)
	}
	// An anchor naming another commit is refused rather than ignored. It is
	// how one run's outcomes end up filed under another run's attempt, and
	// an attempt that does not describe the evidence under it is worse than
	// no attempt at all.
	if document.ActionsRun != nil && !strings.EqualFold(document.ActionsRun.HeadSHA, collection.HeadSHA) {
		return fmt.Errorf("shadow observations are about %s, the run they name is about %s",
			collection.HeadSHA, document.ActionsRun.HeadSHA)
	}
	report, err := github.CompareShadowRun(collection.Observations)
	if err != nil {
		return fmt.Errorf("compare shadow run: %w", err)
	}
	if err := github.RenderShadowReport(out, report); err != nil {
		return fmt.Errorf("render shadow comparison: %w", err)
	}
	// The tasks this commit did not exercise are named after the page
	// rather than folded into it. A task selection that skipped them is a
	// normal commit, not a gap in the evidence, so they are not pairings
	// and must not read as any.
	if len(collection.NotRun) > 0 {
		if _, err := fmt.Fprintf(out, "\nnot exercised on this commit: %s\n",
			strings.Join(collection.NotRun, ", ")); err != nil {
			return fmt.Errorf("render shadow comparison: %w", err)
		}
	}
	// A task this plane did not run that Actions did conclude is named on
	// its own line, never folded into the one above. "Not exercised" reads
	// as nothing to see here, and the other side having failed the job is
	// the news; it is also the one fact on this page a reader cannot
	// recover from the rest of it. It is reported and never graded, so it
	// moves neither the report nor the exit status: grading a verdict
	// against nothing observed would manufacture agreement or conflict out
	// of an absence, which is Collect's own reason for keeping it apart.
	if len(collection.NotRunJudged) > 0 {
		if _, err := fmt.Fprintf(out, "judged by Actions without a run on this side: %s\n",
			strings.Join(judgedWithoutARun(collection.NotRunJudged), ", ")); err != nil {
			return fmt.Errorf("render shadow comparison: %w", err)
		}
	}
	// The verdict is the exit status, and the page is written first. A
	// caller that reads only the status must not be able to get a clean
	// one from a report nobody could read.
	if !report.Clean() {
		return fmt.Errorf("shadow comparison is not clean: %d conflicting, %d indeterminate",
			report.Conflicting, report.Indeterminate)
	}
	return nil
}

// judgedWithoutARun names each task Actions concluded that this plane did not
// run, as "task (job: conclusion)". The job is named because the correspondence
// is the caller's own statement and a surprise here is as often a wrong pairing
// as a real outcome. The conclusion travels verbatim because a skipped job and
// a failed one are different news, and only the reader can say which matters.
func judgedWithoutARun(judged []github.NotRunOutcome) []string {
	named := make([]string, 0, len(judged))
	for _, outcome := range judged {
		named = append(named, fmt.Sprintf("%s (%s: %s)", outcome.Task, outcome.Job, outcome.Conclusion))
	}
	return named
}

// githubRequiredChecks reports what branch protection should require, given
// what it requires today. It plans; it changes nothing, here or on GitHub.
//
// The mode comes from the environment, like every other check-run command, and
// it decides the whole answer: a shadow deployment plans no additions at all,
// because a shadow run reports neutral whatever the task did and a required
// check satisfied by a failing task is worse than no gate.
// gradeShadowCommits collects and grades one evidence document's commits
// through the one declared correspondence, and reports per commit what that
// commit did not exercise.
//
// Both commands that read several pull requests' comparisons go through this,
// so evidence read for a readiness answer and evidence read for a gate plan are
// graded the same way rather than by two loops that can drift apart.
func gradeShadowCommits(config github.CheckRunEnvConfig, commits []shadowComparisonInput) ([]github.ShadowReport, []commitCoverage, error) {
	reports := make([]github.ShadowReport, 0, len(commits))
	coverage := make([]commitCoverage, 0, len(commits))
	for i, commit := range commits {
		plane := make([]github.PlaneOutcome, 0, len(commit.Plane))
		for _, outcome := range commit.Plane {
			plane = append(plane, github.PlaneOutcome{
				Task: outcome.Task, HeadSHA: outcome.HeadSHA, Observed: outcome.Observed,
			})
		}
		actions := make([]github.ActionsOutcome, 0, len(commit.Actions))
		for _, outcome := range commit.Actions {
			actions = append(actions, github.ActionsOutcome{
				Job: outcome.Job, HeadSHA: outcome.HeadSHA, Conclusion: outcome.Conclusion,
			})
		}
		// Every commit is collected through the one declared
		// correspondence. Evidence graded under two different statements
		// of which job covers which task is not one body of evidence.
		collection, err := config.Correspondence.Collect(plane, actions)
		if err != nil {
			return nil, nil, fmt.Errorf("collect shadow observations for commit %d: %w", i+1, err)
		}
		report, err := github.CompareShadowRun(collection.Observations)
		if err != nil {
			return nil, nil, fmt.Errorf("compare shadow run for commit %d: %w", i+1, err)
		}
		reports = append(reports, report)
		// A task a commit did not exercise is not evidence for that
		// task and is not accumulated as any. It is reported per commit
		// so a task that reads as under-observed can be explained
		// without going back to the inputs.
		coverage = append(coverage, commitCoverage{
			HeadSHA:      report.HeadSHA,
			NotExercised: emptyWhenNil(collection.NotRun),
			Judged:       judgedWithoutARun(collection.NotRunJudged),
			Comparisons:  len(report.Comparisons),
			Clean:        report.Clean(),
		})
	}
	return reports, coverage, nil
}

// shadowEvidenceAnswer is one evidence document read, graded and accumulated:
// everything a caller needs before it decides how to write the answer out.
//
// It exists because there are now two ways to write the same answer. The
// machine document is what a pipe reads and the rendered page is what the
// person deciding whether a required check may move reads, and they must be
// the same answer: an operator who reads a page saying a task is ready while
// the gate reads a document saying it is not has been given two facts and no
// way to tell which one the decision was made on.
type shadowEvidenceAnswer struct {
	Config        github.CheckRunEnvConfig
	CatalogDigest string
	Evidence      github.ShadowEvidence
	Readiness     github.ShadowReadiness
	// Coverage is the per-commit record of what each commit exercised,
	// kept beside the accumulation so a task that reads as
	// under-observed can be explained without going back to the inputs.
	Coverage []commitCoverage
}

// commitCoverage is what one accumulated commit exercised.
//
// It is a type rather than the map[string]any the two writers used to share,
// because the page recovers every field it prints from it and a map hands
// that recovery to an unchecked assertion: a renamed key or a changed element
// type reads as a commit with nothing unexercised, so the whole section
// disappears from the page with no error anywhere. A page silently missing a
// section is the worst failure this command has, because the answer it is
// read for is whether the evidence is broad enough, and a missing section
// makes it look broader.
type commitCoverage struct {
	HeadSHA string
	// NotExercised are the covered tasks this commit reported no
	// outcome for. They are not evidence for those tasks and are not
	// accumulated as any.
	NotExercised []string
	// Judged are the NotExercised tasks the Actions side concluded
	// anyway, as "task (job: conclusion)". They are in NotExercised as
	// well: this commit did not exercise them, and the other side had
	// something to say about them. Neither fact is evidence, and neither
	// moves the readiness answer.
	Judged []string
	// Comparisons is how many pairings the commit produced.
	Comparisons int
	// Clean is whether the commit's own comparison came back clean, the
	// verdict shadow_compare.go gives one commit.
	Clean bool
}

// coverageDocument writes the per-commit record for the machine document.
//
// The document's shape is unchanged by the typing above: the keys, their
// order-independent names and their JSON types are what a reader already
// parses, and a field rename here would be a wire change dressed as a
// refactor.
// neverExercised names the covered tasks that no accumulated commit paired.
//
// shadow_evidence.go opens by saying that eighty clean pull requests are not
// evidence for a task none of them exercised, and the accumulation enforces
// that by simply not carrying such a task: it is in no TaskEvidence, so it is
// in none of readiness's three lists and Settled() can answer true over an
// evidence set that never touched it. Per-commit coverage does say so, once
// per commit, which is the same fact repeated as many times as there are pull
// requests and stated nowhere as the thing an operator has to act on.
//
// It is derived rather than counted: a task is never exercised when the
// correspondence covers it on some commit (so a comparison was possible) and
// the accumulation holds no evidence for it at all. Names are sorted, the
// ordering convention the rest of the answer follows, because this is a set
// and the order commits happened to skip a task in means nothing.
//
// It deliberately moves neither the readiness answer nor the exit status, the
// rule #1605 set for an unplanned run: the decision is about the tasks the
// evidence covers, and a task with no evidence is a gap in what was collected,
// which is the operator's call to make and not this command's to fail over.
func neverExercised(coverage []commitCoverage, evidence github.ShadowEvidence) []string {
	exercised := make(map[string]bool, len(evidence.Tasks))
	for _, task := range evidence.Tasks {
		exercised[task.Task] = true
	}
	seen := make(map[string]bool)
	names := []string{}
	for _, commit := range coverage {
		for _, task := range commit.NotExercised {
			if exercised[task] || seen[task] {
				continue
			}
			seen[task] = true
			names = append(names, task)
		}
	}
	sort.Strings(names)
	return names
}

func coverageDocument(coverage []commitCoverage) []map[string]any {
	document := make([]map[string]any, 0, len(coverage))
	for _, commit := range coverage {
		document = append(document, map[string]any{
			"head_sha":      commit.HeadSHA,
			"not_exercised": emptyWhenNil(commit.NotExercised),
			"judged":        emptyWhenNil(commit.Judged),
			"comparisons":   commit.Comparisons,
			"clean":         commit.Clean,
		})
	}
	return document
}

// unsettled is the verdict both writers return after they have written. It is
// a method so the two cannot drift into reporting the same evidence
// differently.
func (a shadowEvidenceAnswer) unsettled() error {
	if a.Readiness.Settled() {
		return nil
	}
	return fmt.Errorf("shadow evidence is not settled at threshold %d: %d conflicting, %d insufficient",
		a.Readiness.Threshold, len(a.Readiness.Conflicting), len(a.Readiness.Insufficient))
}

// readShadowEvidence reads an evidence document, grades every commit in it
// through the one declared correspondence, and accumulates the result.
func readShadowEvidence(in io.Reader) (shadowEvidenceAnswer, error) {
	loaded, err := catalog.Load()
	if err != nil {
		return shadowEvidenceAnswer{}, fmt.Errorf("load task catalog: %w", err)
	}
	config, enabled, err := github.LoadCheckRunConfigFromEnv(loaded.Names())
	if err != nil {
		return shadowEvidenceAnswer{}, err
	}
	if !enabled {
		return shadowEvidenceAnswer{}, fmt.Errorf("GitHub check-run publishing is not configured: set %s",
			github.EnvShadowCorrespondenceFile)
	}

	var document shadowEvidenceInput
	decoder := json.NewDecoder(io.LimitReader(in, maxShadowEvidenceBytes+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return shadowEvidenceAnswer{}, fmt.Errorf("read shadow evidence: %w", err)
	}
	if decoder.More() {
		return shadowEvidenceAnswer{}, errors.New("read shadow evidence: trailing content after the document")
	}
	if decoder.InputOffset() > maxShadowEvidenceBytes {
		return shadowEvidenceAnswer{}, fmt.Errorf("read shadow evidence: larger than %d bytes", maxShadowEvidenceBytes)
	}
	// The threshold is stated, never defaulted. How many pull requests
	// are "representative" is the operator's judgement, and a default
	// here would answer a question nobody asked while looking like an
	// answer to the one they did.
	if document.Threshold < 1 {
		return shadowEvidenceAnswer{}, errors.New("read shadow evidence: no threshold stated")
	}
	if len(document.Commits) == 0 {
		return shadowEvidenceAnswer{}, errors.New("read shadow evidence: no commits to accumulate")
	}

	reports, coverage, err := gradeShadowCommits(config, document.Commits)
	if err != nil {
		return shadowEvidenceAnswer{}, err
	}
	evidence, err := github.AccumulateShadowEvidence(reports)
	if err != nil {
		return shadowEvidenceAnswer{}, fmt.Errorf("accumulate shadow evidence: %w", err)
	}
	readiness, err := evidence.Readiness(document.Threshold)
	if err != nil {
		return shadowEvidenceAnswer{}, fmt.Errorf("read shadow evidence at threshold %d: %w",
			document.Threshold, err)
	}
	return shadowEvidenceAnswer{
		Config:        config,
		CatalogDigest: loaded.Digest(),
		Evidence:      evidence,
		Readiness:     readiness,
		Coverage:      coverage,
	}, nil
}

// githubShadowEvidence grades several pull requests through the declared
// correspondence and reports which tasks the evidence would let a required
// check move for.
//
// #1481 holds that move until conclusions have been "compared against Actions
// over representative pull requests", which `github shadow-compare` cannot
// answer because it grades one commit. This is the same grading, accumulated.
func githubShadowEvidence(in io.Reader, out io.Writer) error {
	answer, err := readShadowEvidence(in)
	if err != nil {
		return err
	}

	tasks := make([]map[string]any, 0, len(answer.Evidence.Tasks))
	for _, task := range answer.Evidence.Tasks {
		tasks = append(tasks, map[string]any{
			"task":                task.Task,
			"observed":            task.Observed,
			"graded":              task.Graded,
			"agreed":              task.Agreed,
			"divergent":           task.Divergent,
			"conflicting":         task.Conflicting,
			"indeterminate":       task.Indeterminate,
			"conflicting_commits": emptyWhenNil(task.ConflictingCommits),
			// The commits nobody judged are named beside the ones that
			// conflicted. A task reported short of the threshold is
			// chased through exactly these pull requests, and a bare
			// count of them sends an operator back through the whole
			// document to work out which they were.
			"indeterminate_commits": emptyWhenNil(task.IndeterminateCommits),
		})
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(map[string]any{
		"mode":             answer.Config.Mode.String(),
		"may_block_merges": answer.Config.Mode == github.ModeAuthoritative,
		"catalog_digest":   answer.CatalogDigest,
		"threshold":        answer.Readiness.Threshold,
		"settled":          answer.Readiness.Settled(),
		"commits":          coverageDocument(answer.Coverage),
		// A task the correspondence covers that no accumulated commit
		// paired carries no evidence at all, so it is in none of
		// ready/conflicting/insufficient and `settled` above can be
		// true without it ever having been compared. Per-commit
		// coverage says so once per commit; this says it once, as the
		// gap in the collection that it is.
		"never_exercised": emptyWhenNil(neverExercised(answer.Coverage, answer.Evidence)),
		// The commits that graded nothing are named beside the commits
		// themselves. A reader counting `commits` is reading the
		// breadth the threshold was met across, and a pull request
		// whose every pairing came back indeterminate is in that count
		// while having moved no task at all.
		"ungraded_commits": emptyWhenNil(answer.Evidence.UngradedCommits),
		"tasks":            tasks,
		"ready":            emptyWhenNil(answer.Readiness.Ready),
		"conflicting":      emptyWhenNil(answer.Readiness.Conflicting),
		"insufficient":     emptyWhenNil(answer.Readiness.Insufficient),
		"shortfall":        shortfallDocument(answer.Readiness.Shortfall),
	}); err != nil {
		return fmt.Errorf("write shadow evidence: %w", err)
	}
	// The page is written before the verdict is returned, the
	// shadow-compare convention: a caller reading only the exit status
	// must not be able to get a settled one from an answer nobody could
	// read.
	return answer.unsettled()
}

// githubEvidencePage is `shadow-evidence`'s answer written for the person who
// has to act on it rather than for a pipe.
//
// It is a separate subcommand rather than a flag on shadow-evidence, because
// the two write different things to stdout and a command whose output shape
// depends on a flag is one a pipeline can be pointed at wrongly without
// failing. The grading is the same function, so the two cannot disagree.
//
// The catalog digest and the mode are deliberately NOT on the page. They say
// which configuration produced the answer, which is a thing to check a
// document against, not a thing to read while deciding whether a task may
// gate; the document carries both for that.
func githubEvidencePage(in io.Reader, out io.Writer) error {
	answer, err := readShadowEvidence(in)
	if err != nil {
		return err
	}
	if err := github.RenderShadowEvidence(out, answer.Evidence, answer.Readiness); err != nil {
		return fmt.Errorf("render shadow evidence: %w", err)
	}
	// The tasks a commit did not exercise are named after the page rather
	// than folded into it, the githubShadowCompare convention: a task
	// selection that skipped a task is a normal commit, not a gap in the
	// evidence, and folding them in would read as pairings nobody made.
	// The tasks no commit exercised are named once, before the per-commit
	// lines. They are the same fact those lines already carry, repeated
	// once per pull request; stating it as a set is the only form an
	// operator can act on, because the question it answers is whether
	// anything was left out of the whole collection rather than out of
	// one commit. The line is omitted when there are none: a "never
	// exercised: none" on every clean run teaches a reader to skip it.
	if names := neverExercised(answer.Coverage, answer.Evidence); len(names) > 0 {
		if _, err := fmt.Fprintf(out, "\nnever exercised on any commit: %s\n",
			strings.Join(names, ", ")); err != nil {
			return fmt.Errorf("render shadow evidence: %w", err)
		}
	}
	for _, commit := range answer.Coverage {
		if len(commit.NotExercised) == 0 {
			continue
		}
		if _, err := fmt.Fprintf(out, "\nnot exercised on %s: %s\n",
			commit.HeadSHA, strings.Join(commit.NotExercised, ", ")); err != nil {
			return fmt.Errorf("render shadow evidence: %w", err)
		}
		// The judgements this plane never ran against follow their own
		// commit's line, the same shape the one-commit page uses. They
		// are not accumulated anywhere and are in no task's evidence,
		// so a reader who only has the accumulation cannot recover
		// them: a pull request whose lint job failed while this side
		// skipped lint would otherwise read here as an ordinary
		// unexercised task.
		if len(commit.Judged) == 0 {
			continue
		}
		if _, err := fmt.Fprintf(out, "judged by Actions without a run on %s: %s\n",
			commit.HeadSHA, strings.Join(commit.Judged, ", ")); err != nil {
			return fmt.Errorf("render shadow evidence: %w", err)
		}
	}
	// The page is written before the verdict is returned, the same rule
	// the document writer follows and for the same reason.
	return answer.unsettled()
}
