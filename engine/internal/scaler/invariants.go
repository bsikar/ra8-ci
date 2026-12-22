// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"fmt"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

// preparationClockSkew is the allowance between the stamp a bootstrap receipt
// carries and the stamps this host takes around the call that produced it. It
// is the one second bootstrapRunning already allows when it holds PreparedAt
// against now, and the same second the ledger allows when it holds the same
// field against the database clock (store/runner_vms.go), so the rule states
// the allowance those two doors already state rather than inventing a third.
const preparationClockSkew = time.Second

// checkPreparationHappenedInThisCall holds a bootstrap receipt's preparation
// stamp to the call that returned it. The handler brackets Prepare with two
// readings of its own clock and files all three numbers together, as
// bootstrap_started_at, bootstrap_completed_at and prepared_at on one audit
// row (store/runner_vms.go, RecordRunnerVMBootstrapEvidence). The bracket is
// there to say when this guest was made ready.
//
// Nothing tied the stamp to the bracket. bootstrapRunning judges PreparedAt
// against now: not more than a second ahead, not more than five minutes
// behind. The ledger repeats exactly that judgement, and separately holds
// StartedAt at or before CompletedAt and the whole window under five minutes.
// So the two halves of the row were each judged on their own and never
// against each other, and a receipt could state a preparation that finished
// before the handler asked for one.
//
// A stamp before the call is a receipt from an earlier call. Everything else
// on it survives that: Prepare is required to reconcile idempotently by
// reservation ID after an ambiguous response (the Bootstrapper contract), so
// a second attempt on the same reservation carries the same ReservationID,
// the same VMID and the same CommitSHA, and those are the fields the identity
// check compares. A five-minute window is many bootstrap attempts wide, and
// the retry path is exactly where a stale receipt comes from, so the one
// field that could tell a fresh preparation from a replayed one was the one
// field nothing read.
//
// What the row is for decides how much that costs. An operator reading it
// asks whether THIS guest was made ready with THIS readiness digest, THIS
// runner binary and THIS JIT configuration before the forge was allowed to
// put a job on it, and the answer is the row's four digests read beside its
// stamps. A prepared_at outside the bracket means the digests describe a
// preparation that happened before the call being recorded, and the row still
// reads as though the guest was made ready during it. That is the one reading
// the evidence exists to support.
//
// The rule refuses only a stamp outside the bracket, with the clock allowance
// on both sides. It says nothing about how long the bootstrap took or how far
// into the window the preparation landed: a preparation finishing at either
// edge of its own call is ordinary, and the ledger already bounds the window
// itself.
func checkPreparationHappenedInThisCall(reservationID string, startedAt, completedAt, preparedAt time.Time) error {
	if startedAt.IsZero() || completedAt.IsZero() {
		return fmt.Errorf("bootstrap of reservation %s was not bracketed by this host's clock", reservationID)
	}
	if completedAt.Before(startedAt) {
		return fmt.Errorf("bootstrap of reservation %s reports returning before it was asked for", reservationID)
	}
	if preparedAt.Before(startedAt.Add(-preparationClockSkew)) {
		return fmt.Errorf("bootstrap receipt for reservation %s was prepared %s before the bootstrap was asked for",
			reservationID, startedAt.Sub(preparedAt))
	}
	if preparedAt.After(completedAt.Add(preparationClockSkew)) {
		return fmt.Errorf("bootstrap receipt for reservation %s claims a preparation %s after the bootstrap returned",
			reservationID, preparedAt.Sub(completedAt))
	}
	return nil
}

// A reaper pass is bound to one scale set. The handler builds it from its own
// configuration so the pass, the credentials it reaps and the actor it reaps
// them as cannot come from different deployments, and the queue read carries
// that scale set into the ledger: ListExpiredUnclaimedRunnerVMs selects on
// scale_set_id=$1 before anything else.
//
// The pass then asks the ledger a second question, and that one does not
// carry it. GetRunnerVM reads by id alone, `WHERE id=$1`, with no scale set
// in the predicate, and the re-read row is what every following step acts on:
// the registration revoked at the forge is the row's ExternalRunnerID, the
// guest destroyed on the hypervisor is the row's VMID on the row's node, and
// the reservation closed at the end is the row itself. Nothing downstream
// holds a scale set of its own that a foreign row would fail against. The
// revoker is wired with one forge client, one hypervisor and one actor and
// applies them to whatever row it is handed.
//
// So this is the door for the other half of the question the queue asked.
// The identity half is already stated twice, in the re-read that refuses a
// row naming another reservation and in the commit step that refuses a
// released row naming somebody else; both say the same thing, that a row is
// an answer about the thing it was asked about. A row from another scale set
// is the same contradiction one level up, and it is the more expensive one to
// walk past: an id mismatch is caught before any system is touched, while a
// row that is plausibly this reservation and belongs to another deployment
// gets its registration revoked and its guest destroyed under this pass's
// actor, and the destroy is the step in the sequence nobody can undo.
//
// Both ledger reads are held, not just the re-read. The queue is the read
// whose whole job is to apply the scale set, so a row in its answer carrying
// a different one means the predicate did not do what the pass believes it
// does, and every other row in that batch was selected by the same predicate.
// The pass stops there rather than reaping the rest of an answer it has
// stopped being able to read.

// checkReservationScaleSet holds a ledger answer to the scale set this pass is
// reaping. source names which of the two reads produced the row, because the
// two failures mean different things: a queue row from elsewhere says the
// candidate set cannot be trusted, and a re-read row from elsewhere says the
// row moved between the two reads or the id names something this pass was
// never asked about.
func checkReservationScaleSet(asked int64, source string, vm store.RunnerVM) error {
	if asked <= 0 {
		return fmt.Errorf("%w: pass was asked about no scale set", store.ErrInvalid)
	}
	if source == "" {
		return fmt.Errorf("%w: reservation %s came from no named read", store.ErrInvalid, vm.ID)
	}
	if vm.ScaleSetID != asked {
		return fmt.Errorf("%w: %s returned reservation %s in scale set %d, reaping scale set %d",
			store.ErrConflict, source, vm.ID, vm.ScaleSetID, asked)
	}
	return nil
}

// The two reads, named where the refusal is written rather than spelled at
// each call site.
const (
	unclaimedQueueRead  = "expired queue"
	unclaimedRereadRead = "re-read"
)
