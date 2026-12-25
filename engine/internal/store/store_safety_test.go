// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/demand"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestClassifyMutationError(t *testing.T) {
	for _, code := range []string{"23505", "23514", "23503"} {
		err := classifyMutationError(&pgconn.PgError{Code: code, Message: "constraint"}, "test-stage")
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("SQLSTATE %s classified as %v, want ErrConflict", code, err)
		}
	}
	for _, cause := range []error{
		context.Canceled,
		context.DeadlineExceeded,
		&pgconn.PgError{Code: "40P01", Message: "deadlock detected"},
		&pgconn.PgError{Code: "57P01", Message: "admin shutdown"},
		errors.New("connection reset by peer"),
	} {
		err := classifyMutationError(cause, "test-stage")
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("cause %v classified as %v, want ErrUnavailable", cause, err)
		}
		if errors.Is(err, ErrConflict) {
			t.Fatalf("cause %v must not be classified as ErrConflict", cause)
		}
	}
}

func TestNilStoreMethodsFailWithoutPanic(t *testing.T) {
	ctx := context.Background()
	validUUID := "11111111-1111-4111-8111-111111111111"
	for _, st := range []*Store{nil, {}} {
		if _, err := st.AuthorizeCertificate(ctx, []byte("cert"), "bsikar/ra8-ci", PermissionRead); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("AuthorizeCertificate err = %v, want ErrUnavailable", err)
		}
		if _, err := st.LookupRunRepository(ctx, validUUID); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("LookupRunRepository err = %v, want ErrUnavailable", err)
		}
		if err := st.AuditDenied(ctx, "actor", "action", "target"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("AuditDenied err = %v, want ErrUnavailable", err)
		}
		if _, err := st.RequestRunCancellation(ctx, validUUID, "actor"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("RequestRunCancellation err = %v, want ErrUnavailable", err)
		}
		if _, err := st.CreateRun(ctx, CreateRunInput{}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("CreateRun err = %v, want ErrUnavailable", err)
		}
		if _, err := st.GetRun(ctx, validUUID); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("GetRun err = %v, want ErrUnavailable", err)
		}
		if _, err := st.GetRunEvents(ctx, validUUID, 0, 10); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("GetRunEvents err = %v, want ErrUnavailable", err)
		}
		if _, err := st.StartAttempt(ctx, StartAttemptInput{}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("StartAttempt err = %v, want ErrUnavailable", err)
		}
		if err := st.RecordStep(ctx, StepInput{}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("RecordStep err = %v, want ErrUnavailable", err)
		}
		if err := st.FinishAttempt(ctx, FinishAttemptInput{}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("FinishAttempt err = %v, want ErrUnavailable", err)
		}
		if _, err := st.GetBoard(ctx, "ek-ra8d2"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("GetBoard err = %v, want ErrUnavailable", err)
		}
		if _, err := st.YieldHistory(ctx, board.YieldCohort{}, time.Now()); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("YieldHistory err = %v, want ErrUnavailable", err)
		}
		if _, err := st.RecordDemandEvent(ctx, demand.Event{}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("RecordDemandEvent err = %v, want ErrUnavailable", err)
		}
		if _, err := st.GetDemandEvent(ctx, "k"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("GetDemandEvent err = %v, want ErrUnavailable", err)
		}
		if _, err := st.ListOpenDemand(ctx, 10); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("ListOpenDemand err = %v, want ErrUnavailable", err)
		}
		if _, err := st.ClaimAgentTask(ctx, []byte("c"), protocol.HostFacts{}, nil, WorkerSourcePolicy{}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("ClaimAgentTask err = %v, want ErrUnavailable", err)
		}
		if err := st.AcknowledgeAgentAssignment(ctx, []byte("c"), protocol.Ack{}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("AcknowledgeAgentAssignment err = %v, want ErrUnavailable", err)
		}
		if err := st.SaveAgentLog(ctx, []byte("c"), protocol.LogChunk{}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("SaveAgentLog err = %v, want ErrUnavailable", err)
		}
		if _, err := st.HeartbeatAgentAttempt(ctx, []byte("c"), protocol.Heartbeat{}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("HeartbeatAgentAttempt err = %v, want ErrUnavailable", err)
		}
		if err := st.CompleteAgentAttempt(ctx, []byte("c"), protocol.TerminalReceipt{}, nil); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("CompleteAgentAttempt err = %v, want ErrUnavailable", err)
		}
		if _, err := st.ClaimAgentReservationTask(ctx, []byte("c"), validUUID, protocol.HostFacts{}, nil, WorkerSourcePolicy{}, false); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("ClaimAgentReservationTask err = %v, want ErrUnavailable", err)
		}
	}
	// WaitForReady rejects nil context.
	if err := (&Store{}).WaitForReady(nil, time.Millisecond); !errors.Is(err, ErrInvalid) {
		t.Fatalf("WaitForReady(nil) err = %v, want ErrInvalid", err)
	}
}
