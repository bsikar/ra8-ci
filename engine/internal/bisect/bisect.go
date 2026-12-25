// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package bisect implements deterministic git-bisect orchestration for
// dispatching per-commit task probes to ephemeral VMs or physical HIL targets.
package bisect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const defaultMaxSteps = 64

// TargetMode specifies where each bisect probe executes.
type TargetMode string

const (
	TargetVM  TargetMode = "vm"
	TargetHIL TargetMode = "hil"
)

// Verdict classifies a single commit probe.
type Verdict string

const (
	VerdictGood Verdict = "good"
	VerdictBad  Verdict = "bad"
	VerdictSkip Verdict = "skip"
)

// CommitInfo identifies one commit in the bisection range.
type CommitInfo struct {
	SHA     string `json:"sha"`
	Subject string `json:"subject,omitempty"`
}

// GitNavigator resolves revisions and enumerates candidate commits.
type GitNavigator interface {
	Resolve(ctx context.Context, rev string) (string, error)
	VerifyAncestor(ctx context.Context, ancestorSHA, descendantSHA string) error
	ListCommits(ctx context.Context, goodSHA, badSHA string) ([]CommitInfo, error)
}

// ExecGitNavigator implements GitNavigator via the system git CLI.
type ExecGitNavigator struct {
	RepoDir string
}

func validGitRevArg(rev string) bool {
	trimmed := strings.TrimSpace(rev)
	if trimmed == "" || trimmed != rev || strings.HasPrefix(trimmed, "-") {
		return false
	}
	for _, r := range trimmed {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Resolve converts rev into a full commit SHA.
func (g ExecGitNavigator) Resolve(ctx context.Context, rev string) (string, error) {
	if ctx == nil {
		return "", errors.New("context is required")
	}
	if strings.TrimSpace(g.RepoDir) == "" {
		return "", errors.New("git repo directory is required")
	}
	if !validGitRevArg(rev) {
		return "", fmt.Errorf("invalid git revision %q", rev)
	}
	out, err := g.runGit(ctx, "rev-parse", "--verify", "--end-of-options", rev+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("resolve git rev %q: %w", rev, err)
	}
	return strings.TrimSpace(out), nil
}

// VerifyAncestor ensures ancestorSHA is reachable from descendantSHA.
func (g ExecGitNavigator) VerifyAncestor(ctx context.Context, ancestorSHA, descendantSHA string) error {
	if ctx == nil {
		return errors.New("context is required")
	}
	if strings.TrimSpace(g.RepoDir) == "" {
		return errors.New("git repo directory is required")
	}
	if !validGitRevArg(ancestorSHA) || !validGitRevArg(descendantSHA) {
		return errors.New("invalid git commit SHA for ancestry check")
	}
	cmd := exec.CommandContext(ctx, "git", "-C", g.RepoDir, "merge-base", "--is-ancestor", "--", ancestorSHA, descendantSHA)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return fmt.Errorf("%s is not an ancestor of %s: %s", ancestorSHA, descendantSHA, detail)
		}
		return fmt.Errorf("%s is not an ancestor of %s: %w", ancestorSHA, descendantSHA, err)
	}
	return nil
}

// ListCommits returns commits in (goodSHA..badSHA] ordered oldest to newest.
func (g ExecGitNavigator) ListCommits(ctx context.Context, goodSHA, badSHA string) ([]CommitInfo, error) {
	if ctx == nil {
		return nil, errors.New("context is required")
	}
	if strings.TrimSpace(g.RepoDir) == "" {
		return nil, errors.New("git repo directory is required")
	}
	if !validGitRevArg(goodSHA) || !validGitRevArg(badSHA) {
		return nil, errors.New("invalid git commit SHA range")
	}
	out, err := g.runGit(ctx, "rev-list", "--reverse", "--ancestry-path", "--format=%H%x09%s", "--end-of-options", goodSHA+".."+badSHA)
	if err != nil {
		return nil, fmt.Errorf("list commits %s..%s: %w", goodSHA, badSHA, err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var commits []CommitInfo
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "commit ") {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
			continue
		}
		c := CommitInfo{SHA: strings.TrimSpace(parts[0])}
		if len(parts) == 2 {
			c.Subject = strings.TrimSpace(parts[1])
		}
		commits = append(commits, c)
	}
	if len(commits) == 0 {
		return nil, fmt.Errorf("no commits found in %s..%s", goodSHA, badSHA)
	}
	return commits, nil
}

func (g ExecGitNavigator) runGit(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", g.RepoDir}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// ProbeRequest describes one commit evaluation dispatched by the bisect engine.
type ProbeRequest struct {
	SessionID  string     `json:"session_id"`
	Step       int        `json:"step"`
	Repository string     `json:"repository"`
	CommitSHA  string     `json:"commit_sha"`
	Task       string     `json:"task"`
	Target     TargetMode `json:"target"`
	BoardID    string     `json:"board_id,omitempty"`
	Args       []string   `json:"args,omitempty"`
}

// ProbeOutcome captures the result of running a task against a candidate commit.
type ProbeOutcome struct {
	Verdict  Verdict       `json:"verdict"`
	ExitCode int           `json:"exit_code"`
	RunID    string        `json:"run_id,omitempty"`
	Provider string        `json:"provider,omitempty"`
	BoardID  string        `json:"board_id,omitempty"`
	Summary  string        `json:"summary,omitempty"`
	Duration time.Duration `json:"duration"`
}

// ProbeRunner executes a task probe for a given commit.
type ProbeRunner interface {
	Probe(ctx context.Context, req ProbeRequest) (ProbeOutcome, error)
}

// StepRecord records one bisection probe step.
type StepRecord struct {
	Step      int          `json:"step"`
	Commit    CommitInfo   `json:"commit"`
	Outcome   ProbeOutcome `json:"outcome"`
	Remaining int          `json:"remaining"`
}

// Config configures an automated git-bisect run.
type Config struct {
	SessionID       string
	Repository      string
	GoodRev         string
	BadRev          string
	Task            string
	Target          TargetMode
	BoardID         string
	Args            []string
	MaxSteps        int
	VerifyEndpoints bool
}

// Result summarizes the completed bisection and identified culprit commit.
type Result struct {
	SessionID           string        `json:"session_id,omitempty"`
	Repository          string        `json:"repository"`
	Task                string        `json:"task"`
	Target              TargetMode    `json:"target"`
	GoodSHA             string        `json:"good_sha"`
	BadSHA              string        `json:"bad_sha"`
	TotalCommits        int           `json:"total_commits"`
	Culprit             *CommitInfo   `json:"culprit,omitempty"`
	AmbiguousSkipped    bool          `json:"ambiguous_skipped,omitempty"`
	RemainingCandidates []CommitInfo  `json:"remaining_candidates,omitempty"`
	Steps               []StepRecord  `json:"steps"`
	Duration            time.Duration `json:"duration"`
}

// Dispatcher coordinates git history resolution and binary-search task probing.
type Dispatcher struct {
	Git    GitNavigator
	Runner ProbeRunner
}

// Run executes the automated binary search between cfg.GoodRev and cfg.BadRev.
func (d *Dispatcher) Run(ctx context.Context, cfg Config) (Result, error) {
	if d == nil || d.Git == nil || d.Runner == nil {
		return Result{}, errors.New("bisect dispatcher requires Git and Runner")
	}
	if strings.TrimSpace(cfg.Repository) == "" {
		return Result{}, errors.New("bisect --repo is required")
	}
	if strings.TrimSpace(cfg.GoodRev) == "" || strings.TrimSpace(cfg.BadRev) == "" {
		return Result{}, errors.New("bisect --good and --bad are required")
	}
	if strings.TrimSpace(cfg.Task) == "" {
		return Result{}, errors.New("bisect --task is required")
	}
	target := cfg.Target
	if target == "" {
		target = TargetVM
	}
	if target != TargetVM && target != TargetHIL {
		return Result{}, fmt.Errorf("unsupported bisect target %q (want vm or hil)", target)
	}
	if target == TargetHIL && strings.TrimSpace(cfg.BoardID) == "" {
		return Result{}, errors.New("hil bisect target requires --board-id")
	}
	maxSteps := cfg.MaxSteps
	if maxSteps <= 0 {
		maxSteps = defaultMaxSteps
	}

	started := time.Now()
	goodSHA, err := d.Git.Resolve(ctx, cfg.GoodRev)
	if err != nil {
		return Result{}, err
	}
	badSHA, err := d.Git.Resolve(ctx, cfg.BadRev)
	if err != nil {
		return Result{}, err
	}
	if goodSHA == badSHA {
		return Result{}, errors.New("good and bad revisions resolve to the same commit")
	}
	if err := d.Git.VerifyAncestor(ctx, goodSHA, badSHA); err != nil {
		return Result{}, err
	}
	commits, err := d.Git.ListCommits(ctx, goodSHA, badSHA)
	if err != nil {
		return Result{}, err
	}
	if len(commits) == 0 {
		return Result{}, fmt.Errorf("no commits found in %s..%s", goodSHA, badSHA)
	}

	res := Result{
		SessionID:    cfg.SessionID,
		Repository:   cfg.Repository,
		Task:         cfg.Task,
		Target:       target,
		GoodSHA:      goodSHA,
		BadSHA:       badSHA,
		TotalCommits: len(commits),
	}

	stepNum := 0
	if cfg.VerifyEndpoints {
		stepNum++
		gOut, err := d.Runner.Probe(ctx, ProbeRequest{
			SessionID: cfg.SessionID, Step: stepNum, Repository: cfg.Repository,
			CommitSHA: goodSHA, Task: cfg.Task, Target: target, BoardID: cfg.BoardID, Args: cfg.Args,
		})
		if err != nil {
			return res, fmt.Errorf("verify good baseline %s: %w", goodSHA, err)
		}
		res.Steps = append(res.Steps, StepRecord{Step: stepNum, Commit: CommitInfo{SHA: goodSHA}, Outcome: gOut, Remaining: len(commits)})
		if gOut.Verdict != VerdictGood {
			return res, fmt.Errorf("good baseline %s did not pass (verdict=%s)", goodSHA, gOut.Verdict)
		}

		stepNum++
		bOut, err := d.Runner.Probe(ctx, ProbeRequest{
			SessionID: cfg.SessionID, Step: stepNum, Repository: cfg.Repository,
			CommitSHA: badSHA, Task: cfg.Task, Target: target, BoardID: cfg.BoardID, Args: cfg.Args,
		})
		if err != nil {
			return res, fmt.Errorf("verify bad revision %s: %w", badSHA, err)
		}
		res.Steps = append(res.Steps, StepRecord{Step: stepNum, Commit: CommitInfo{SHA: badSHA}, Outcome: bOut, Remaining: len(commits)})
		if bOut.Verdict != VerdictBad {
			return res, fmt.Errorf("bad revision %s did not fail (verdict=%s)", badSHA, bOut.Verdict)
		}
	}

	lo := 0
	hi := len(commits) - 1
	skipped := make(map[int]bool)

	for lo < hi {
		if ctx != nil && ctx.Err() != nil {
			res.Duration = time.Since(started)
			return res, ctx.Err()
		}
		if stepNum >= maxSteps {
			res.Duration = time.Since(started)
			return res, fmt.Errorf("bisect exceeded max steps (%d)", maxSteps)
		}
		idx, ok := pickUnskippedMidpoint(lo, hi, skipped)
		if !ok {
			res.AmbiguousSkipped = true
			for k := lo; k <= hi; k++ {
				res.RemainingCandidates = append(res.RemainingCandidates, commits[k])
			}
			res.Duration = time.Since(started)
			return res, nil
		}

		stepNum++
		candidate := commits[idx]
		out, err := d.Runner.Probe(ctx, ProbeRequest{
			SessionID: cfg.SessionID, Step: stepNum, Repository: cfg.Repository,
			CommitSHA: candidate.SHA, Task: cfg.Task, Target: target, BoardID: cfg.BoardID, Args: cfg.Args,
		})
		if err != nil {
			res.Duration = time.Since(started)
			return res, fmt.Errorf("probe %s at step %d: %w", candidate.SHA, stepNum, err)
		}
		switch out.Verdict {
		case VerdictGood:
			lo = idx + 1
		case VerdictBad:
			hi = idx
		case VerdictSkip:
			skipped[idx] = true
		default:
			res.Duration = time.Since(started)
			return res, fmt.Errorf("unknown probe verdict %q at %s", out.Verdict, candidate.SHA)
		}
		res.Steps = append(res.Steps, StepRecord{
			Step:      stepNum,
			Commit:    candidate,
			Outcome:   out,
			Remaining: hi - lo + 1,
		})
	}

	culprit := commits[lo]
	res.Culprit = &culprit
	res.Duration = time.Since(started)
	return res, nil
}

func pickUnskippedMidpoint(lo, hi int, skipped map[int]bool) (int, bool) {
	mid := lo + (hi-lo)/2
	if !skipped[mid] {
		return mid, true
	}
	for offset := 1; mid-offset >= lo || mid+offset < hi; offset++ {
		if mid-offset >= lo && !skipped[mid-offset] {
			return mid - offset, true
		}
		if mid+offset < hi && !skipped[mid+offset] {
			return mid + offset, true
		}
	}
	return 0, false
}
