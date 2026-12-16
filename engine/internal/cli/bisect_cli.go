// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/bisect"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/runclient"
)

const bisectUsage = "usage: ra8-ci bisect --repo OWNER/REPO --good REV --bad REV --task TASK [--target vm|hil] [--board-id ID] [--repo-dir DIR] [--max-steps N] [--poll-interval DURATION] [--verify-endpoints] [--dry-run] [--json]"

func bisectCommand(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("bisect", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	repo := flags.String("repo", "", "repository slug (owner/repo)")
	goodRev := flags.String("good", "", "known good git revision")
	badRev := flags.String("bad", "", "known bad git revision")
	taskName := flags.String("task", "", "catalog task name to execute per commit")
	targetMode := flags.String("target", string(bisect.TargetVM), "execution target: vm or hil")
	boardID := flags.String("board-id", "", "target board ID when --target=hil")
	repoDir := flags.String("repo-dir", "", "local git checkout path (defaults to current repository)")
	maxSteps := flags.Int("max-steps", 64, "maximum bisection probe steps")
	pollInterval := flags.Duration("poll-interval", 5*time.Second, "poll interval while waiting for remote run")
	verifyEndpoints := flags.Bool("verify-endpoints", false, "verify --good passes and --bad fails before bisecting")
	dryRun := flags.Bool("dry-run", false, "enumerate candidate commits without submitting remote runs")
	jsonOut := flags.Bool("json", false, "output JSON summary")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("%s: %w", bisectUsage, err)
	}
	if flags.NArg() != 0 || strings.TrimSpace(*repo) == "" || strings.TrimSpace(*goodRev) == "" ||
		strings.TrimSpace(*badRev) == "" || strings.TrimSpace(*taskName) == "" {
		return errors.New(bisectUsage)
	}

	dir := strings.TrimSpace(*repoDir)
	if dir == "" {
		found, err := findCheckoutRoot()
		if err != nil {
			return fmt.Errorf("locate git checkout (pass --repo-dir): %w", err)
		}
		dir = found
	}

	nav := bisect.ExecGitNavigator{RepoDir: dir}
	if *dryRun {
		return runBisectDryRun(ctx, nav, bisect.Config{
			Repository:      strings.TrimSpace(*repo),
			GoodRev:         strings.TrimSpace(*goodRev),
			BadRev:          strings.TrimSpace(*badRev),
			Task:            strings.TrimSpace(*taskName),
			Target:          bisect.TargetMode(strings.TrimSpace(*targetMode)),
			BoardID:         strings.TrimSpace(*boardID),
			MaxSteps:        *maxSteps,
			VerifyEndpoints: *verifyEndpoints,
		}, out, *jsonOut)
	}

	cat, err := loadLocalCatalog()
	if err != nil {
		return err
	}
	def, found := cat.Task(strings.TrimSpace(*taskName))
	if !found {
		return fmt.Errorf("unknown catalog task %q", *taskName)
	}
	client, err := newRunClient()
	if err != nil {
		return err
	}
	defer client.Close()

	sessionID := fmt.Sprintf("bisect-%d", time.Now().UTC().UnixNano())
	runner := &serverBisectProbeRunner{
		client:       client,
		catalog:      cat,
		taskDef:      def,
		pollInterval: *pollInterval,
	}
	dispatcher := &bisect.Dispatcher{Git: nav, Runner: runner}
	res, err := dispatcher.Run(ctx, bisect.Config{
		SessionID:       sessionID,
		Repository:      strings.TrimSpace(*repo),
		GoodRev:         strings.TrimSpace(*goodRev),
		BadRev:          strings.TrimSpace(*badRev),
		Task:            strings.TrimSpace(*taskName),
		Target:          bisect.TargetMode(strings.TrimSpace(*targetMode)),
		BoardID:         strings.TrimSpace(*boardID),
		MaxSteps:        *maxSteps,
		VerifyEndpoints: *verifyEndpoints,
	})
	if err != nil {
		return err
	}
	return writeBisectResult(out, res, *jsonOut)
}

func runBisectDryRun(ctx context.Context, nav bisect.GitNavigator, cfg bisect.Config, out io.Writer, jsonOut bool) error {
	if cfg.Target != bisect.TargetVM && cfg.Target != bisect.TargetHIL {
		return fmt.Errorf("unsupported bisect target %q (want vm or hil)", cfg.Target)
	}
	if cfg.Target == bisect.TargetHIL && cfg.BoardID == "" {
		return errors.New("hil bisect target requires --board-id")
	}
	goodSHA, err := nav.Resolve(ctx, cfg.GoodRev)
	if err != nil {
		return err
	}
	badSHA, err := nav.Resolve(ctx, cfg.BadRev)
	if err != nil {
		return err
	}
	if err := nav.VerifyAncestor(ctx, goodSHA, badSHA); err != nil {
		return err
	}
	commits, err := nav.ListCommits(ctx, goodSHA, badSHA)
	if err != nil {
		return err
	}
	payload := map[string]any{
		"dry_run":       true,
		"repository":    cfg.Repository,
		"task":          cfg.Task,
		"target":        cfg.Target,
		"board_id":      cfg.BoardID,
		"good_sha":      goodSHA,
		"bad_sha":       badSHA,
		"total_commits": len(commits),
		"candidates":    commits,
	}
	if jsonOut {
		return writeJSON(out, payload)
	}
	_, err = fmt.Fprintf(out, "dry-run bisect %s task=%s target=%s good=%s bad=%s commits=%d\n",
		cfg.Repository, cfg.Task, cfg.Target, goodSHA, badSHA, len(commits))
	return err
}

type serverBisectProbeRunner struct {
	client       *runclient.Client
	catalog      *catalog.Catalog
	taskDef      catalog.Task
	pollInterval time.Duration
}

func (r *serverBisectProbeRunner) Probe(ctx context.Context, req bisect.ProbeRequest) (bisect.ProbeOutcome, error) {
	started := time.Now()
	key := fmt.Sprintf("%s-%s-step-%d", req.SessionID, req.CommitSHA[:minInt(len(req.CommitSHA), 12)], req.Step)
	receipt, err := r.client.Submit(ctx, key, runclient.SubmitRequest{
		Trigger: "cli-bisect",
		Source: runclient.Source{
			Repository: req.Repository,
			CommitSHA:  req.CommitSHA,
		},
		CatalogDigest: r.catalog.Digest(),
		Tasks: []runclient.Task{{
			Key:           "task-001",
			Name:          r.taskDef.Name,
			Args:          []string{},
			Values:        map[string]string{},
			DependsOnKeys: []string{},
		}},
	})
	if err != nil {
		return bisect.ProbeOutcome{}, err
	}

	poll := r.pollInterval
	if poll <= 0 {
		poll = 5 * time.Second
	}
	for {
		run, getErr := r.client.Get(ctx, receipt.ID)
		if getErr != nil {
			return bisect.ProbeOutcome{}, getErr
		}
		if run.State == "terminal" {
			verdict := classifyRunExecutionResult(run.ExecutionResult)
			return bisect.ProbeOutcome{
				Verdict:  verdict,
				RunID:    run.ID,
				BoardID:  req.BoardID,
				Summary:  run.ExecutionResult,
				Duration: time.Since(started),
			}, nil
		}
		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return bisect.ProbeOutcome{}, ctx.Err()
		case <-timer.C:
		}
	}
}

func classifyRunExecutionResult(result string) bisect.Verdict {
	switch strings.ToLower(strings.TrimSpace(result)) {
	case "passed", "succeeded", "success":
		return bisect.VerdictGood
	case "cancelled", "canceled", "skipped":
		return bisect.VerdictSkip
	default:
		return bisect.VerdictBad
	}
}

func writeBisectResult(out io.Writer, res bisect.Result, jsonOut bool) error {
	if jsonOut {
		return writeJSON(out, res)
	}
	if res.Culprit != nil {
		_, err := fmt.Fprintf(out, "culprit=%s subject=%q steps=%d target=%s\n",
			res.Culprit.SHA, res.Culprit.Subject, len(res.Steps), res.Target)
		return err
	}
	if res.AmbiguousSkipped {
		_, err := fmt.Fprintf(out, "ambiguous_skipped=true remaining=%d steps=%d\n",
			len(res.RemainingCandidates), len(res.Steps))
		return err
	}
	_, err := fmt.Fprintf(out, "bisect finished without culprit after %d steps\n", len(res.Steps))
	return err
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
