// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/bsikar/ra8-ci/engine/internal/executor"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
)

// errNoReservationAssignment reports that the control plane had no claimable
// assignment bound to the guest reservation this one-shot agent requested.
var errNoReservationAssignment = errors.New("no assignment bound to guest reservation")

// ReservationOutcome summarizes a completed one-shot reservation execution.
type ReservationOutcome struct {
	ReservationID    string
	AssignmentID     string
	AttemptID        string
	TaskName         string
	Outcome          string
	ExitCode         int
	TimedOut         bool
	Cancelled        bool
	ReceiptAccepted  bool
	EvidenceComplete bool
}

// RunReservation claims only the assignment bound to reservationID, executes
// it once, files the terminal receipt, and returns without polling again.
func (agent *Agent) RunReservation(ctx context.Context, reservationID string) (ReservationOutcome, error) {
	if agent == nil || ctx == nil {
		return ReservationOutcome{}, fmt.Errorf("%w: nil agent or context", errServerProtocol)
	}
	if !protocol.ValidID(reservationID) {
		return ReservationOutcome{}, fmt.Errorf("%w: invalid reservation ID", protocol.ErrInvalid)
	}
	assignment, err := agent.claimReservation(ctx, reservationID)
	if err != nil {
		return ReservationOutcome{ReservationID: reservationID}, err
	}
	receipt, accepted, execErr := agent.executeAttempt(ctx, assignment)
	if !accepted {
		return ReservationOutcome{
			ReservationID: reservationID,
			AssignmentID:  assignment.AssignmentID,
			AttemptID:     assignment.AttemptID,
			TaskName:      assignment.Task.Name,
		}, execErr
	}
	if receipt.Cancelled && endedTheAttempt(executor.Result{Cancelled: true}, execErr) {
		execErr = nil
	}
	exitCode := 0
	if receipt.ChildExitCode != nil {
		exitCode = *receipt.ChildExitCode
	}
	return ReservationOutcome{
		ReservationID:    reservationID,
		AssignmentID:     assignment.AssignmentID,
		AttemptID:        assignment.AttemptID,
		TaskName:         assignment.Task.Name,
		Outcome:          receipt.Outcome,
		ExitCode:         exitCode,
		TimedOut:         receipt.TimedOut,
		Cancelled:        receipt.Cancelled,
		ReceiptAccepted:  true,
		EvidenceComplete: receipt.EvidenceComplete,
	}, execErr
}

func (agent *Agent) claimReservation(ctx context.Context, reservationID string) (protocol.Assignment, error) {
	if agent.authorities != nil {
		if err := agent.authorities(); err != nil {
			return protocol.Assignment{}, fmt.Errorf("%w: %v", errServerProtocol, err)
		}
	}
	facts, err := hostFacts()
	if err != nil {
		return protocol.Assignment{}, err
	}
	claim := protocol.ClaimRequest{
		SchemaVersion:    protocol.Version,
		HostFacts:        facts,
		PollWaitMS:       0,
		ReservationID:    reservationID,
		IsolatedWorktree: agent.isolateReservation,
	}
	if err := claim.Validate(); err != nil {
		return protocol.Assignment{}, err
	}
	claimCtx, stop := context.WithTimeout(ctx, requestLimit)
	defer stop()
	var assignment protocol.Assignment
	status, err := agent.post(claimCtx, "/v1/agents/me/claim", claim, &assignment, true)
	if err != nil {
		return protocol.Assignment{}, err
	}
	if status == http.StatusNoContent {
		return protocol.Assignment{}, errNoReservationAssignment
	}
	if err := assignment.Validate(); err != nil {
		return protocol.Assignment{}, fmt.Errorf("%w: invalid grant: %v", errUnsafeAssignment, err)
	}
	if assignment.ReservationID != reservationID {
		return protocol.Assignment{}, fmt.Errorf("%w: grant reservation %q does not match requested %q",
			errUnsafeAssignment, assignment.ReservationID, reservationID)
	}
	return assignment, nil
}
