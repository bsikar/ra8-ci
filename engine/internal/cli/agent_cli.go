// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/agent"
	"github.com/bsikar/ra8-ci/engine/internal/envnames"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
)

// Exit statuses returned by `ra8-ci agent --reservation <id>`:
//   - 0: bound assignment ran, terminal receipt accepted, task succeeded
//   - 1: bound assignment ran, terminal receipt accepted, task failed
//   - 2: invalid CLI arguments or malformed reservation ID (usageError)
//   - 3: claim/protocol/configuration refusal, no bound assignment, or receipt rejected
//   - 124: bound assignment ran, terminal receipt accepted, task timed out
//   - 130: bound assignment ran, terminal receipt accepted, task cancelled
const (
	exitAgentSucceeded    = 0
	exitAgentTaskFailed   = 1
	exitAgentClaimRefused = 3
	exitAgentTimedOut     = 124
	exitAgentCancelled    = 130
)

func agentCommand(ctx context.Context, args []string) int {
	reservationID, err := parseAgentArgs(args)
	if err != nil {
		return usageError(err.Error())
	}
	if reservationID == "" {
		return reportError(runAgent(ctx))
	}
	return runReservationAgent(ctx, reservationID)
}

func parseAgentArgs(args []string) (string, error) {
	if len(args) == 0 {
		return "", nil
	}
	flags := flag.NewFlagSet("agent", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	reservation := flags.String("reservation", "", "guest reservation UUIDv7")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *reservation == "" {
		return "", errors.New("usage: ra8-ci agent [--reservation <id>]")
	}
	if !protocol.ValidID(*reservation) {
		return "", errors.New("agent --reservation must be a canonical lowercase UUIDv7")
	}
	return *reservation, nil
}

func newConfiguredAgent(lookup func(string) string, isolateReservation bool) (*agent.Agent, error) {
	endpoint, err := resolveClientEndpoint("ra8-ci agent", roleRunnerAgent, lookup, envAgentRoot)
	if err != nil {
		return nil, err
	}
	config := agent.Config{
		ServerURL:          endpoint.ServerURL,
		CAFile:             endpoint.CAFile,
		CertFile:           endpoint.CertFile,
		KeyFile:            endpoint.KeyFile,
		Root:               environmentValue(lookup, envAgentRoot),
		IsolateReservation: isolateReservation,
	}
	if isolateReservation {
		config.ToolchainDirectory = environmentValue(lookup, "RA8_CI_AGENT_TOOLCHAIN_DIR")
	}
	if text := environmentValue(lookup, "RA8_CI_AGENT_POLL_WAIT"); text != "" {
		wait, err := time.ParseDuration(text)
		if err != nil || wait < 0 || wait > 25*time.Second {
			return nil, errors.New("RA8_CI_AGENT_POLL_WAIT must be a duration between zero and 25 seconds")
		}
		config.PollWait = wait
	}
	return agent.New(config)
}

func runAgent(ctx context.Context) error {
	client, err := newConfiguredAgent(envnames.GetVariable, false)
	if err != nil {
		return err
	}
	err = client.Run(ctx)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func runReservationAgent(ctx context.Context, reservationID string) int {
	isolate := envnames.GetVariable("RA8_CI_AGENT_ISOLATE_RESERVATION")
	if isolate != "" && isolate != "1" {
		fmt.Fprintln(os.Stderr, "ra8-ci: RA8_CI_AGENT_ISOLATE_RESERVATION must be unset or 1")
		return exitAgentClaimRefused
	}
	client, err := newConfiguredAgent(envnames.GetVariable, isolate == "1")
	if err != nil {
		fmt.Fprintln(os.Stderr, "ra8-ci:", err)
		return exitAgentClaimRefused
	}
	outcome, err := client.RunReservation(ctx, reservationID)
	return reservationExitStatus(outcome, err, os.Stderr)
}

func reservationExitStatus(outcome agent.ReservationOutcome, err error, stderr io.Writer) int {
	if !outcome.ReceiptAccepted || err != nil {
		if err != nil {
			fmt.Fprintln(stderr, "ra8-ci:", err)
		} else {
			fmt.Fprintln(stderr, "ra8-ci: terminal receipt was not accepted")
		}
		return exitAgentClaimRefused
	}
	switch outcome.Outcome {
	case "succeeded":
		return exitAgentSucceeded
	case "timed_out":
		fmt.Fprintln(stderr, "ra8-ci: task deadline exceeded")
		return exitAgentTimedOut
	case "cancelled":
		fmt.Fprintln(stderr, "ra8-ci: task cancelled")
		return exitAgentCancelled
	default:
		if !outcome.EvidenceComplete {
			fmt.Fprintf(stderr, "ra8-ci: task %s ended with incomplete evidence\n", outcome.TaskName)
			return exitAgentClaimRefused
		}
		fmt.Fprintf(stderr, "ra8-ci: task %s failed (exit %d)\n", outcome.TaskName, outcome.ExitCode)
		return exitAgentTaskFailed
	}
}
