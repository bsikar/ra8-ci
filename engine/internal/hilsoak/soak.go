// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package hilsoak orchestrates nightly multi-hour HIL endurance soak tests
// across EK-RA8D2, FPB-RA8E1, and FPB-RA4T1 via leased star board agents.
package hilsoak

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/boardclient"
)

const (
	defaultLeaseWindow   = 2 * time.Hour
	defaultRenewLeadTime = 15 * time.Minute
	defaultBoardSoakTime = 2 * time.Hour
)

// BoardSpec describes one physical HIL board included in the nightly soak.
type BoardSpec struct {
	BoardID      string        `json:"board_id"`
	BoardModel   string        `json:"board_model"`
	TaskName     string        `json:"task_name"`
	ManifestPath string        `json:"manifest_path"`
	SoakDuration time.Duration `json:"soak_duration"`
}

// DefaultNightlyBoards returns the canonical nightly endurance roster hosted
// on the star HIL bench.
func DefaultNightlyBoards() []BoardSpec {
	return []BoardSpec{
		{
			BoardID:      "ek-ra8d2",
			BoardModel:   "EK-RA8D2",
			TaskName:     "hil-ek-ra8d2",
			ManifestPath: "examples/ek_ra8d2/hw_validated/hil/blink/hil.conf",
			SoakDuration: defaultBoardSoakTime,
		},
		{
			BoardID:      "fpb-ra8e1",
			BoardModel:   "FPB-RA8E1",
			TaskName:     "hil-fpb-ra8e1",
			ManifestPath: "examples/fpb_ra8e1/blink_fpb_ra8e1/hil.conf",
			SoakDuration: defaultBoardSoakTime,
		},
		{
			BoardID:      "fpb-ra4t1",
			BoardModel:   "FPB-RA4T1",
			TaskName:     "hil-fpb-ra4t1",
			ManifestPath: "examples/fpb_ra4t1/blink_fpb_ra4t1/hil.conf",
			SoakDuration: defaultBoardSoakTime,
		},
	}
}

// BoardLeaser abstracts the boardclient lease lifecycle against the star agent.
type BoardLeaser interface {
	Take(ctx context.Context, boardID, why string, duration time.Duration) (boardclient.LeaseToken, error)
	Heartbeat(ctx context.Context, token boardclient.LeaseToken) (board.Snapshot, error)
	Extend(ctx context.Context, token boardclient.LeaseToken, expiry time.Time, why string) (board.Snapshot, error)
	Checkpoint(ctx context.Context, token boardclient.LeaseToken) (board.Snapshot, error)
	Free(ctx context.Context, token boardclient.LeaseToken) (board.Snapshot, error)
}

// ClientBoardLeaser adapts a real *boardclient.Client and NeutralReceiptProducer
// to BoardLeaser.
type ClientBoardLeaser struct {
	Client   *boardclient.Client
	Producer boardclient.NeutralReceiptProducer
}

// Take requests a ClassCI lease on boardID and waits for the grant.
func (l *ClientBoardLeaser) Take(ctx context.Context, boardID, why string, duration time.Duration) (boardclient.LeaseToken, error) {
	if l == nil || l.Client == nil {
		return boardclient.LeaseToken{}, errors.New("board client is nil")
	}
	ticket, err := l.Client.RequestTake(ctx, boardID, board.ClassCI, why, duration)
	if err != nil {
		return boardclient.LeaseToken{}, err
	}
	token, err := l.Client.WaitForGrant(ctx, ticket)
	if err != nil {
		cancelCtx, cancelFn := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancelFn()
		_ = l.Client.Cancel(cancelCtx, ticket)
		return boardclient.LeaseToken{}, err
	}
	return token, nil
}

// Heartbeat sends a lease heartbeat to the board server.
func (l *ClientBoardLeaser) Heartbeat(ctx context.Context, token boardclient.LeaseToken) (board.Snapshot, error) {
	if l == nil || l.Client == nil {
		return board.Snapshot{}, errors.New("board client is nil")
	}
	snap, _, err := l.Client.Heartbeat(ctx, token)
	return snap, err
}

// Extend requests a lease expiration extension.
func (l *ClientBoardLeaser) Extend(ctx context.Context, token boardclient.LeaseToken, expiry time.Time, why string) (board.Snapshot, error) {
	if l == nil || l.Client == nil {
		return board.Snapshot{}, errors.New("board client is nil")
	}
	return l.Client.Extend(ctx, token, expiry, why)
}

// Checkpoint records progress against an active lease.
func (l *ClientBoardLeaser) Checkpoint(ctx context.Context, token boardclient.LeaseToken) (board.Snapshot, error) {
	if l == nil || l.Client == nil {
		return board.Snapshot{}, errors.New("board client is nil")
	}
	return l.Client.Checkpoint(ctx, token)
}

// Free neutralizes and releases the leased board.
func (l *ClientBoardLeaser) Free(ctx context.Context, token boardclient.LeaseToken) (board.Snapshot, error) {
	if l == nil || l.Client == nil {
		return board.Snapshot{}, errors.New("board client is nil")
	}
	return l.Client.Free(ctx, token, l.Producer)
}

// IterationResult captures the outcome of one HIL soak cycle on a board.
type IterationResult struct {
	Iteration int           `json:"iteration"`
	Passed    bool          `json:"passed"`
	Duration  time.Duration `json:"duration"`
	Log       string        `json:"log,omitempty"`
	TracePath string        `json:"trace_path,omitempty"`
	Error     string        `json:"error,omitempty"`
}

// IterationRunner executes one endurance cycle on a leased board.
type IterationRunner interface {
	RunIteration(ctx context.Context, spec BoardSpec, iteration int) (IterationResult, error)
}

// BoardSoakReport summarizes endurance results for a single board.
type BoardSoakReport struct {
	BoardID      string            `json:"board_id"`
	BoardModel   string            `json:"board_model"`
	TaskName     string            `json:"task_name"`
	Iterations   int               `json:"iterations"`
	Passed       int               `json:"passed"`
	Failed       int               `json:"failed"`
	Renewals     int               `json:"renewals"`
	YieldedEarly bool              `json:"yielded_early"`
	TotalElapsed time.Duration     `json:"total_elapsed"`
	Failures     []IterationResult `json:"failures,omitempty"`
}

// SoakSummary aggregates reports across all scheduled HIL boards.
type SoakSummary struct {
	StartedAt time.Time         `json:"started_at"`
	EndedAt   time.Time         `json:"ended_at"`
	Boards    []BoardSoakReport `json:"boards"`
	AllPassed bool              `json:"all_passed"`
}

// Config configures the nightly multi-hour HIL soak orchestrator.
type Config struct {
	Boards        []BoardSpec
	LeaseWindow   time.Duration
	RenewLeadTime time.Duration
	StopOnFailure bool
	WhyPrefix     string
	Now           func() time.Time
}

// Orchestrator runs nightly multi-hour endurance soaks across leased boards.
type Orchestrator struct {
	Leaser BoardLeaser
	Runner IterationRunner
}

// Run executes the endurance soak for every board in cfg.
func (o *Orchestrator) Run(ctx context.Context, cfg Config) (SoakSummary, error) {
	if o == nil || o.Leaser == nil || o.Runner == nil {
		return SoakSummary{}, errors.New("hilsoak orchestrator requires Leaser and Runner")
	}
	if ctx == nil {
		return SoakSummary{}, errors.New("hilsoak context is required")
	}
	boards := cfg.Boards
	if len(boards) == 0 {
		boards = DefaultNightlyBoards()
	}
	leaseWindow := cfg.LeaseWindow
	if leaseWindow <= 0 {
		leaseWindow = defaultLeaseWindow
	}
	renewLead := cfg.RenewLeadTime
	if renewLead <= 0 || renewLead >= leaseWindow {
		renewLead = defaultRenewLeadTime
		if renewLead >= leaseWindow {
			renewLead = leaseWindow / 4
		}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	whyPrefix := strings.TrimSpace(cfg.WhyPrefix)
	if whyPrefix == "" {
		whyPrefix = "nightly-hil-soak"
	}

	summary := SoakSummary{
		StartedAt: nowFn(),
		Boards:    make([]BoardSoakReport, 0, len(boards)),
		AllPassed: true,
	}

	for _, spec := range boards {
		if ctx != nil && ctx.Err() != nil {
			return summary, ctx.Err()
		}
		rep, err := o.soakBoard(ctx, spec, leaseWindow, renewLead, cfg.StopOnFailure, whyPrefix, nowFn)
		summary.Boards = append(summary.Boards, rep)
		if rep.Failed > 0 || err != nil {
			summary.AllPassed = false
		}
		if err != nil {
			summary.EndedAt = nowFn()
			return summary, err
		}
	}
	summary.EndedAt = nowFn()
	return summary, nil
}

func (o *Orchestrator) soakBoard(
	ctx context.Context,
	spec BoardSpec,
	leaseWindow time.Duration,
	renewLead time.Duration,
	stopOnFailure bool,
	whyPrefix string,
	nowFn func() time.Time,
) (report BoardSoakReport, retErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(spec.BoardID) == "" {
		return BoardSoakReport{}, errors.New("board_id is required")
	}
	soakDuration := spec.SoakDuration
	if soakDuration <= 0 {
		soakDuration = defaultBoardSoakTime
	}

	why := fmt.Sprintf("%s:%s", whyPrefix, spec.BoardID)
	token, err := o.Leaser.Take(ctx, spec.BoardID, why, leaseWindow)
	if err != nil {
		return BoardSoakReport{BoardID: spec.BoardID, BoardModel: spec.BoardModel, TaskName: spec.TaskName},
			fmt.Errorf("take lease for %s: %w", spec.BoardID, err)
	}

	defer func() {
		relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if _, fErr := o.Leaser.Free(relCtx, token); fErr != nil && retErr == nil {
			retErr = fmt.Errorf("free lease for %s: %w", spec.BoardID, fErr)
		}
	}()

	startedAt := nowFn()
	deadline := startedAt.Add(soakDuration)
	leaseExpiry := startedAt.Add(leaseWindow)

	report = BoardSoakReport{
		BoardID:    spec.BoardID,
		BoardModel: spec.BoardModel,
		TaskName:   spec.TaskName,
	}

	for iter := 1; ; iter++ {
		if ctx != nil && ctx.Err() != nil {
			report.TotalElapsed = nowFn().Sub(startedAt)
			return report, ctx.Err()
		}
		now := nowFn()
		if !now.Before(deadline) {
			break
		}

		snap, hbErr := o.Leaser.Heartbeat(ctx, token)
		if hbErr != nil {
			report.TotalElapsed = nowFn().Sub(startedAt)
			return report, fmt.Errorf("heartbeat %s: %w", spec.BoardID, hbErr)
		}
		if snap.Phase == board.YieldRequested {
			report.YieldedEarly = true
			break
		}
		if leaseExpiry.Sub(now) <= renewLead {
			nextExpiry := now.Add(leaseWindow)
			if nextExpiry.After(deadline.Add(5 * time.Minute)) {
				nextExpiry = deadline.Add(5 * time.Minute)
			}
			if _, extErr := o.Leaser.Extend(ctx, token, nextExpiry, why+"-extend"); extErr != nil {
				report.TotalElapsed = nowFn().Sub(startedAt)
				return report, fmt.Errorf("extend lease %s: %w", spec.BoardID, extErr)
			}
			leaseExpiry = nextExpiry
			report.Renewals++
		}

		iterRes, runErr := o.Runner.RunIteration(ctx, spec, iter)
		iterRes.Iteration = iter
		report.Iterations++
		if runErr != nil {
			iterRes.Passed = false
			iterRes.Error = runErr.Error()
		}
		if iterRes.Passed {
			report.Passed++
		} else {
			report.Failed++
			report.Failures = append(report.Failures, iterRes)
			if stopOnFailure {
				break
			}
		}

		cpSnap, cpErr := o.Leaser.Checkpoint(ctx, token)
		if cpErr != nil {
			if errors.Is(cpErr, boardclient.ErrYieldRequested) {
				report.YieldedEarly = true
				break
			}
			report.TotalElapsed = nowFn().Sub(startedAt)
			return report, fmt.Errorf("checkpoint %s: %w", spec.BoardID, cpErr)
		}
		if cpSnap.Phase == board.YieldRequested {
			report.YieldedEarly = true
			break
		}
	}

	report.TotalElapsed = nowFn().Sub(startedAt)
	return report, nil
}
