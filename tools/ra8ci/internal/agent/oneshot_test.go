// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/bsikar/ra8ci/internal/catalog"
	"github.com/bsikar/ra8ci/internal/protocol"
	"github.com/bsikar/ra8ci/internal/source"
)

const (
	testReservationID      = "01994d50-1234-7abc-8abc-0123456789ad"
	otherTestReservationID = "01994d50-1234-7abc-8abc-0123456789ae"
)

func reservationCheckout(t *testing.T, fixtureBody string) (string, source.Result) {
	t.Helper()
	gitBinary, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Dir(gitBinary))
	root := t.TempDir()
	path := filepath.Join(root, "tests", "agent_fixture.c")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(fixtureBody), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init", "-q"},
		{"add", "."},
		{"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, output)
		}
	}
	snapshot, err := source.Snapshot(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	return root, snapshot
}

func reservationAssignment(t *testing.T, snapshot source.Result, reservationID string) protocol.Assignment {
	t.Helper()
	definitions, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	grant := testAssignment()
	grant.ReservationID = reservationID
	grant.Task = protocol.TaskRef{Name: "assert-casts", Version: 1}
	grant.CatalogSHA256 = definitions.Digest()
	grant.Source.Commit = snapshot.RootCommit
	grant.Source.SnapshotSHA256 = snapshot.Digest
	return grant
}

func TestRunReservationClaimsBoundAssignmentFilesReceiptAndExitsOnce(t *testing.T) {
	root, snapshot := reservationCheckout(t, "TEST_ASSERT_EQ(actual, expected);\n")
	grant := reservationAssignment(t, snapshot, testReservationID)
	plane := newFakePlane(grant)
	agent, server := testAgent(t, plane.handler())
	defer server.Close()
	agent.root = root

	outcome, err := agent.RunReservation(context.Background(), testReservationID)
	if err != nil {
		t.Fatalf("RunReservation failed: %v", err)
	}
	_, _, receipt, violations := plane.state()
	if len(violations) != 0 {
		t.Fatalf("plane violations = %v", violations)
	}
	if len(plane.claims) != 1 || plane.claims[0].ReservationID != testReservationID || plane.claims[0].PollWaitMS != 0 {
		t.Fatalf("claims = %+v; want one immediate reservation claim", plane.claims)
	}
	if !outcome.ReceiptAccepted || outcome.Outcome != "succeeded" || outcome.ExitCode != 0 || !outcome.EvidenceComplete {
		t.Fatalf("outcome = %+v; want clean pass with accepted receipt", outcome)
	}
	if receipt == nil || receipt.Outcome != "succeeded" {
		t.Fatalf("plane receipt = %+v; want succeeded receipt", receipt)
	}
}

func TestRunReservationReportsTaskFailureDistinctFromProtocolFailure(t *testing.T) {
	root, snapshot := reservationCheckout(t, "TEST_ASSERT_EQ((uint32_t)actual, (uint32_t)expected);\n")
	grant := reservationAssignment(t, snapshot, testReservationID)
	plane := newFakePlane(grant)
	agent, server := testAgent(t, plane.handler())
	defer server.Close()
	agent.root = root

	outcome, err := agent.RunReservation(context.Background(), testReservationID)
	if err != nil {
		t.Fatalf("failing task returned protocol/executor error: %v", err)
	}
	_, _, receipt, violations := plane.state()
	if len(violations) != 0 {
		t.Fatalf("plane violations = %v", violations)
	}
	if len(plane.claims) != 1 {
		t.Fatalf("claims = %d; want 1", len(plane.claims))
	}
	if !outcome.ReceiptAccepted || outcome.Outcome != "failed" || outcome.ExitCode == 0 || !outcome.EvidenceComplete {
		t.Fatalf("outcome = %+v; want failed task with accepted receipt", outcome)
	}
	if receipt == nil || receipt.Outcome != "failed" {
		t.Fatalf("plane receipt = %+v; want failed receipt", receipt)
	}
}

func TestRunReservationRefusesMismatchedOrUnboundAssignments(t *testing.T) {
	root, snapshot := reservationCheckout(t, "TEST_ASSERT_EQ(actual, expected);\n")
	for name, offeredReservation := range map[string]string{
		"unbound assignment":    "",
		"different reservation": otherTestReservationID,
	} {
		t.Run(name+" filtered by plane", func(t *testing.T) {
			plane := newFakePlane(reservationAssignment(t, snapshot, offeredReservation))
			agent, server := testAgent(t, plane.handler())
			defer server.Close()
			agent.root = root

			outcome, err := agent.RunReservation(context.Background(), testReservationID)
			if !errors.Is(err, ErrNoReservationAssignment) || outcome.ReceiptAccepted {
				t.Fatalf("outcome=%+v err=%v; want ErrNoReservationAssignment", outcome, err)
			}
			if len(plane.claims) != 1 || plane.acked || plane.receipt != nil {
				t.Fatalf("claims=%d acked=%v receipt=%v", len(plane.claims), plane.acked, plane.receipt)
			}
		})
		t.Run(name+" refused by agent before ack", func(t *testing.T) {
			plane := newFakePlane(reservationAssignment(t, snapshot, offeredReservation))
			plane.ignoreReservation = true
			agent, server := testAgent(t, plane.handler())
			defer server.Close()
			agent.root = root

			outcome, err := agent.RunReservation(context.Background(), testReservationID)
			if !errors.Is(err, ErrUnsafeAssignment) || outcome.ReceiptAccepted {
				t.Fatalf("outcome=%+v err=%v; want ErrUnsafeAssignment", outcome, err)
			}
			if len(plane.claims) != 1 || plane.acked || plane.receipt != nil {
				t.Fatalf("claims=%d acked=%v receipt=%v", len(plane.claims), plane.acked, plane.receipt)
			}
		})
	}
}

func TestRunOnceRefusesReservationBoundGrantBeforeAck(t *testing.T) {
	root, snapshot := reservationCheckout(t, "TEST_ASSERT_EQ(actual, expected);\n")
	plane := newFakePlane(reservationAssignment(t, snapshot, testReservationID))
	plane.ignoreReservation = true
	agent, server := testAgent(t, plane.handler())
	defer server.Close()
	agent.root = root

	assigned, err := agent.RunOnce(context.Background())
	if !assigned || !errors.Is(err, ErrUnsafeAssignment) {
		t.Fatalf("assigned=%v err=%v; want ErrUnsafeAssignment", assigned, err)
	}
	if len(plane.claims) != 1 || plane.acked || plane.receipt != nil {
		t.Fatalf("claims=%d acked=%v receipt=%v", len(plane.claims), plane.acked, plane.receipt)
	}
}

func TestRunReservationRejectsMalformedReservationBeforeConnecting(t *testing.T) {
	plane := newFakePlane(testAssignment())
	agent, server := testAgent(t, plane.handler())
	defer server.Close()

	outcome, err := agent.RunReservation(context.Background(), "not-a-uuidv7")
	if !errors.Is(err, protocol.ErrInvalid) || outcome.ReceiptAccepted {
		t.Fatalf("outcome=%+v err=%v; want protocol.ErrInvalid", outcome, err)
	}
	if len(plane.claims) != 0 {
		t.Fatalf("claims = %d; want 0 network requests", len(plane.claims))
	}
}
