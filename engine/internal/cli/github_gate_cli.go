// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/github"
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
//	ra8-ci github gate <<<'{"branch":"main"}' | ra8-ci github required-checks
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
