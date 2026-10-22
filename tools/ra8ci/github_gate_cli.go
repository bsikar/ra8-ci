// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/bsikar/ra8ci/internal/catalog"
	"github.com/bsikar/ra8ci/internal/github"
)

// maxRequiredCheckBytes bounds the gate document this reads. A repository's
// required-context list is a few dozen short strings, so this is room to spare
// and still a refusal rather than an unbounded read.
const maxRequiredCheckBytes = 64 << 10

// requiredCheckInput is the wire shape this command reads: the contexts branch
// protection requires today. It is a document rather than a fetch for the same
// reason the shadow comparison is: the plan is read before anything is changed,
// and a command that went and collected the gate itself would be one step from
// changing it.
type requiredCheckInput struct {
	Required []string `json:"required"`
}

// evidenceGateInput is several pull requests' comparisons, the threshold they
// are read at, and the gate as it stands today.
//
// It is its own shape rather than a "required" key added to shadowEvidenceInput,
// because both commands set DisallowUnknownFields and widening the evidence
// document would have `ra8ci github shadow-evidence` quietly accept a gate list
// it never reads. The evidence half is the same type, so the two documents
// cannot drift apart.
type evidenceGateInput struct {
	Threshold int                     `json:"threshold"`
	Commits   []shadowComparisonInput `json:"commits"`
	Required  []string                `json:"required"`
}

// githubEvidenceGate plans the gate from the shadow evidence rather than from
// the mode alone.
//
// `ra8ci github required-checks` plans for every task the declared
// correspondence covers, which is the mode's answer: a deployment flipped to
// authoritative on its first morning would propose requiring tasks nothing has
// ever compared. This command reads the same gate document, grades the pull
// requests behind it, and proposes only the tasks the evidence backs at the
// stated threshold. Everything it holds back is named with its reason.
//
// It plans; it changes nothing, here or on GitHub.
func githubEvidenceGate(in io.Reader, out io.Writer) error {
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

	var document evidenceGateInput
	decoder := json.NewDecoder(io.LimitReader(in, maxShadowEvidenceBytes+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return fmt.Errorf("read evidence gate document: %w", err)
	}
	if decoder.More() {
		return errors.New("read evidence gate document: trailing content after the document")
	}
	if decoder.InputOffset() > maxShadowEvidenceBytes {
		return fmt.Errorf("read evidence gate document: larger than %d bytes", maxShadowEvidenceBytes)
	}
	// Stated, never defaulted, for the reason shadow-evidence states it:
	// how many pull requests are representative is the operator's
	// judgement, and this command spends that judgement on a gate.
	if document.Threshold < 1 {
		return errors.New("read evidence gate document: no threshold stated")
	}
	if len(document.Commits) == 0 {
		return errors.New("read evidence gate document: no commits to accumulate")
	}

	reports, _, err := gradeShadowCommits(config, document.Commits)
	if err != nil {
		return err
	}
	evidence, err := github.AccumulateShadowEvidence(reports)
	if err != nil {
		return fmt.Errorf("accumulate shadow evidence: %w", err)
	}
	readiness, err := evidence.Readiness(document.Threshold)
	if err != nil {
		return fmt.Errorf("read shadow evidence at threshold %d: %w", document.Threshold, err)
	}
	plan, err := github.PlanRequiredChecksFromEvidence(config.Mode, readiness, document.Required)
	if err != nil {
		return fmt.Errorf("plan required checks from the evidence: %w", err)
	}

	withheld := make([]map[string]any, 0, len(plan.Withheld))
	for _, task := range plan.Withheld {
		withheld = append(withheld, map[string]any{
			"task":             task.Task,
			"context":          task.Context,
			"reason":           task.Reason.String(),
			"already_required": task.AlreadyRequired,
		})
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(map[string]any{
		"mode":             config.Mode.String(),
		"may_block_merges": config.Mode == github.ModeAuthoritative,
		"catalog_digest":   loaded.Digest(),
		"threshold":        plan.Threshold,
		"settled":          readiness.Settled(),
		"no_change":        plan.Plan.NoChange(),
		"add":              emptyWhenNil(plan.Plan.Add),
		"remove":           emptyWhenNil(plan.Plan.Remove),
		"keep":             emptyWhenNil(plan.Plan.Keep),
		"foreign":          emptyWhenNil(plan.Plan.Foreign),
		"withheld":         withheld,
	}); err != nil {
		return fmt.Errorf("write evidence gate plan: %w", err)
	}
	// The plan is written before the verdict is returned, the
	// shadow-compare convention: a caller reading only the exit status
	// must not be able to get a clean one from a plan nobody could read.
	// A held-back task is not an error in the inputs, it is the answer,
	// and the exit status says so because a pipeline that pipes this into
	// a gate change must not treat a partially-backed plan as a finished
	// one.
	if plan.Withholds() {
		return fmt.Errorf("the evidence does not back %d of the covered tasks at threshold %d",
			len(plan.Withheld), plan.Threshold)
	}
	return nil
}

func githubRequiredChecks(in io.Reader, out io.Writer) error {
	loaded, err := catalog.Load()
	if err != nil {
		return fmt.Errorf("load task catalog: %w", err)
	}
	names := loaded.Names()
	config, enabled, err := github.LoadCheckRunConfigFromEnv(names)
	if err != nil {
		return err
	}
	if !enabled {
		return fmt.Errorf("GitHub check-run publishing is not configured: set %s",
			github.EnvShadowCorrespondenceFile)
	}

	var document requiredCheckInput
	decoder := json.NewDecoder(io.LimitReader(in, maxRequiredCheckBytes+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return fmt.Errorf("read the required contexts: %w", err)
	}
	if decoder.More() {
		return errors.New("read the required contexts: trailing content after the document")
	}
	if decoder.InputOffset() > maxRequiredCheckBytes {
		return fmt.Errorf("read the required contexts: larger than %d bytes", maxRequiredCheckBytes)
	}

	// The gate is planned for the tasks the declared correspondence covers,
	// not for the whole catalog. A task with no Actions job to compare
	// against has no shadow evidence behind it, and #1481 holds the
	// required-check move until that evidence exists.
	covered := config.Correspondence.Tasks()
	plan, err := github.PlanRequiredChecks(config.Mode, covered, document.Required)
	if err != nil {
		return fmt.Errorf("plan the required checks: %w", err)
	}

	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(map[string]any{
		"mode":             config.Mode.String(),
		"may_block_merges": config.Mode == github.ModeAuthoritative,
		"catalog_digest":   loaded.Digest(),
		"planned_tasks":    len(covered),
		"no_change":        plan.NoChange(),
		"add":              emptyWhenNil(plan.Add),
		"remove":           emptyWhenNil(plan.Remove),
		"keep":             emptyWhenNil(plan.Keep),
		"foreign":          emptyWhenNil(plan.Foreign),
	})
}

// maxGateRequestBytes bounds the branch document `gate` reads. One branch name
// is tens of bytes, so this is room to spare and still a refusal rather than an
// unbounded read of whatever is piped in.
const maxGateRequestBytes = 4 << 10

// gateBranchInput is the wire shape `gate` reads: which protected branch's
// requirements to report.
type gateBranchInput struct {
	Branch string `json:"branch"`
}

// githubGate reports the status check contexts branch protection requires on
// one branch today, as exactly the document `required-checks` reads, so the two
// compose:
//
//	ra8ci github gate <<<'{"branch":"main"}' | ra8ci github required-checks
//
// It reads GitHub and changes nothing there. Fetching lives in its own
// subcommand so that `required-checks`, the command whose output an operator
// reads before the gate is touched, still speaks to nothing.
func githubGate(ctx context.Context, in io.Reader, out io.Writer) error {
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

	var document gateBranchInput
	decoder := json.NewDecoder(io.LimitReader(in, maxGateRequestBytes+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return fmt.Errorf("read the branch to report: %w", err)
	}
	if decoder.More() {
		return errors.New("read the branch to report: trailing content after the document")
	}
	if decoder.InputOffset() > maxGateRequestBytes {
		return fmt.Errorf("read the branch to report: larger than %d bytes", maxGateRequestBytes)
	}
	// The branch is named, never defaulted. The gate that matters is the one
	// on the branch pull requests merge into, and a default would read some
	// other branch's protection and report it as the gate.
	if document.Branch == "" {
		return errors.New("read the branch to report: no branch named")
	}

	reader, err := github.NewRequiredCheckReader(github.RequiredCheckReaderConfig{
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
	required, err := reader.RequiredContexts(ctx, document.Branch)
	if err != nil {
		return fmt.Errorf("read the gate on %s: %w", document.Branch, err)
	}

	// The output is the next command's input and nothing else.
	// required-checks refuses a field it does not know, so an echoed branch
	// name would break the pipe this command exists for. It is encoded as
	// requiredCheckInput itself, so the two cannot drift apart.
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(requiredCheckInput{Required: emptyWhenNil(required)})
}
