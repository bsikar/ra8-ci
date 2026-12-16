// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package fuzz

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// TargetSpec describes a single nightly fuzzing target.
type TargetSpec struct {
	Name       string        `json:"name"`
	Kind       TargetKind    `json:"kind"`
	Repo       string        `json:"repo"`
	WorkDir    string        `json:"work_dir"`
	BinaryPath string        `json:"binary_path,omitempty"`
	Step       string        `json:"step,omitempty"`
	CorpusKey  string        `json:"corpus_key,omitempty"`
	Duration   time.Duration `json:"duration,omitempty"`
	ExtraArgs  []string      `json:"extra_args,omitempty"`
}

// RunConfig configures a nightly fuzzing sweep across one or more targets.
type RunConfig struct {
	Targets        []TargetSpec `json:"targets"`
	WorkScratchDir string       `json:"work_scratch_dir"`
	CommitSHA      string       `json:"commit_sha"`
	RunID          string       `json:"run_id"`
}

// CmdResult holds the output and exit metadata from running one fuzz invocation.
type CmdResult struct {
	ExitCode int           `json:"exit_code"`
	Stdout   string        `json:"stdout"`
	Stderr   string        `json:"stderr"`
	TimedOut bool          `json:"timed_out"`
	Duration time.Duration `json:"duration"`
}

// CmdExecutor invokes a fuzzing command for a target.
type CmdExecutor interface {
	Run(ctx context.Context, dir, program string, args []string) (CmdResult, error)
}

// Minimizer optionally minimizes a raw reproducer and produces an .ra8trace.
type Minimizer interface {
	Minimize(ctx context.Context, target TargetSpec, reproducerPath, artifactDir string) (minimizedPath string, tracePath string, err error)
}

// ExecCmdExecutor runs fuzz targets using os/exec.
type ExecCmdExecutor struct{}

// Run executes program with args inside dir under ctx.
func (ExecCmdExecutor) Run(ctx context.Context, dir, program string, args []string) (CmdResult, error) {
	started := time.Now()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	elapsed := time.Since(started)
	res := CmdResult{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		Duration: elapsed,
	}
	if err == nil {
		return res, nil
	}
	if ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		res.TimedOut = true
		res.ExitCode = 124
		return res, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitCode()
		return res, nil
	}
	return res, fmt.Errorf("execute %s: %w", program, err)
}

// TargetReport summarizes one target's nightly fuzz run and any triaged crash.
type TargetReport struct {
	TargetName string         `json:"target_name"`
	TargetKind TargetKind     `json:"target_kind"`
	CorpusKey  string         `json:"corpus_key"`
	Program    string         `json:"program"`
	Args       []string       `json:"args"`
	PullStats  SyncStats      `json:"pull_stats"`
	PushStats  SyncStats      `json:"push_stats"`
	Cmd        CmdResult      `json:"cmd"`
	Crash      *CrashArtifact `json:"crash,omitempty"`
}

// Runner orchestrates corpus sync, fuzz execution, and crash artifact parsing.
type Runner struct {
	Corpus    CorpusStore
	Executor  CmdExecutor
	Minimizer Minimizer
}

// BuildCommand resolves the program and argv for a TargetSpec using local
// corpus and artifact directories.
func BuildCommand(spec TargetSpec, localCorpusDir, artifactDir string) (string, []string, error) {
	if strings.TrimSpace(spec.Name) == "" {
		return "", nil, errors.New("fuzz target name is required")
	}
	switch spec.Kind {
	case TargetFirmwareZig:
		step := strings.TrimSpace(spec.Step)
		if step == "" {
			step = "test"
		}
		args := []string{"build", step, "--fuzz"}
		if spec.Duration > 0 {
			args = append(args, fmt.Sprintf("-Dfuzz-duration=%s", spec.Duration))
		}
		if localCorpusDir != "" {
			args = append(args, "--cache-dir", filepath.Join(localCorpusDir, ".zig-cache"))
		}
		args = append(args, spec.ExtraArgs...)
		return "zig", args, nil
	case TargetEmulator:
		bin := strings.TrimSpace(spec.BinaryPath)
		if bin == "" {
			bin = "ra8_emulator"
		}
		args := []string{"fuzz", "--corpus", localCorpusDir, "--artifact-dir", artifactDir}
		if spec.Duration > 0 {
			args = append(args, "--duration", spec.Duration.String())
		}
		args = append(args, spec.ExtraArgs...)
		return bin, args, nil
	default:
		return "", nil, fmt.Errorf("unsupported fuzz target kind %q", spec.Kind)
	}
}

// Run executes every target in cfg, syncing corpus seeds before and after each
// run and capturing any crash artifact.
func (r *Runner) Run(ctx context.Context, cfg RunConfig) ([]TargetReport, error) {
	if r == nil || r.Corpus == nil {
		return nil, errors.New("fuzz runner requires a CorpusStore")
	}
	if len(cfg.Targets) == 0 {
		return nil, errors.New("at least one fuzz target is required")
	}
	exec := r.Executor
	if exec == nil {
		exec = ExecCmdExecutor{}
	}
	scratchRoot := strings.TrimSpace(cfg.WorkScratchDir)
	if scratchRoot == "" {
		var err error
		scratchRoot, err = os.MkdirTemp("", "ra8-nightly-fuzz-*")
		if err != nil {
			return nil, fmt.Errorf("create fuzz scratch dir: %w", err)
		}
	}

	reports := make([]TargetReport, 0, len(cfg.Targets))
	for _, spec := range cfg.Targets {
		rep, err := r.runTarget(ctx, exec, scratchRoot, cfg.CommitSHA, cfg.RunID, spec)
		if err != nil {
			return reports, err
		}
		reports = append(reports, rep)
	}
	return reports, nil
}

func (r *Runner) runTarget(
	ctx context.Context,
	exec CmdExecutor,
	scratchRoot string,
	commitSHA string,
	runID string,
	spec TargetSpec,
) (TargetReport, error) {
	corpusKey := strings.TrimSpace(spec.CorpusKey)
	if corpusKey == "" {
		corpusKey = strings.TrimSpace(spec.Repo) + "/" + strings.TrimSpace(spec.Name)
	}
	sanitizedName, err := sanitizeCorpusKey(spec.Name)
	if err != nil {
		return TargetReport{}, err
	}
	localCorpusDir := filepath.Join(scratchRoot, sanitizedName, "corpus")
	artifactDir := filepath.Join(scratchRoot, sanitizedName, "artifacts")
	if err := os.MkdirAll(localCorpusDir, 0o755); err != nil {
		return TargetReport{}, fmt.Errorf("create local corpus dir: %w", err)
	}
	if err := os.MkdirAll(artifactDir, 0o755); err != nil {
		return TargetReport{}, fmt.Errorf("create artifact dir: %w", err)
	}

	pullStats, err := r.Corpus.Pull(ctx, corpusKey, localCorpusDir)
	if err != nil {
		return TargetReport{}, fmt.Errorf("pull corpus for %s: %w", spec.Name, err)
	}

	program, args, err := BuildCommand(spec, localCorpusDir, artifactDir)
	if err != nil {
		return TargetReport{}, err
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if spec.Duration > 0 {
		// Allow a 60s grace window beyond the target's requested fuzz duration
		// so the harness can flush corpus seeds and crash artifacts cleanly.
		runCtx, cancel = context.WithTimeout(ctx, spec.Duration+60*time.Second)
	}
	cmdRes, runErr := exec.Run(runCtx, spec.WorkDir, program, args)
	if cancel != nil {
		cancel()
	}

	// Always push newly discovered seeds back to persistent storage even when
	// the run crashed or returned non-zero so coverage progress is retained.
	pushStats, pushErr := r.Corpus.Push(ctx, corpusKey, localCorpusDir)
	if runErr != nil {
		return TargetReport{}, fmt.Errorf("run fuzz target %s: %w", spec.Name, runErr)
	}
	if pushErr != nil {
		return TargetReport{}, fmt.Errorf("push corpus for %s: %w", spec.Name, pushErr)
	}

	rep := TargetReport{
		TargetName: spec.Name,
		TargetKind: spec.Kind,
		CorpusKey:  corpusKey,
		Program:    program,
		Args:       args,
		PullStats:  pullStats,
		PushStats:  pushStats,
		Cmd:        cmdRes,
	}

	combinedLog := strings.TrimSpace(cmdRes.Stdout + "\n" + cmdRes.Stderr)
	reproPath, tracePath, discErr := DiscoverCrashFiles(artifactDir)
	if discErr != nil {
		return rep, discErr
	}
	if r.Minimizer != nil && reproPath != "" {
		minPath, minTrace, minErr := r.Minimizer.Minimize(ctx, spec, reproPath, artifactDir)
		if minErr == nil {
			if minPath != "" {
				reproPath = minPath
			}
			if minTrace != "" {
				tracePath = minTrace
			}
		}
	}

	crash, hasCrash, parseErr := ParseCrash(
		spec.Name,
		spec.Kind,
		spec.Repo,
		commitSHA,
		runID,
		cmdRes.ExitCode,
		combinedLog,
		reproPath,
		tracePath,
	)
	if parseErr != nil {
		return rep, parseErr
	}
	if hasCrash {
		rep.Crash = &crash
	}
	return rep, nil
}
