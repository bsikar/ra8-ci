// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package demand

import (
	"errors"
	"fmt"
	"time"
)

// conclusionStamp is when a stale conclusion can honestly say the job ended.
//
// The pass concludes demand the forge no longer knows about by writing a
// completed event stamped with its own clock: the plane never saw the job
// end, so the only moment it can name is the one it looked. That stamp has
// to sit after everything already on file about the same job, because
// Validate holds every event to the order a job can have happened in, and
// concluded() states the whole conclusion in one Event that has to pass it.
//
// One half of that was already here: a conclusion earlier than the queue time
// is carried forward to it. The other half, the start, was not, and the start
// is the stamp that can be ahead of this plane's clock. Every stamp on held
// demand comes from the forge's clock, through a delivery body; the pass's
// own `at` comes from the host running it. The two are not the same clock,
// and this is the package whose whole subject is hosts that miss deliveries.
// A host whose clock lags the forge by more than the job's run so far holds a
// StartedAt in its own future, and the conclusion it writes is stamped before
// the start it is concluding.
//
// What that costs is the unit of demand, permanently. Validate refuses the
// event as "completed before started", concluded() returns the error, decide
// counts a failure, and nothing is recorded, so the demand stays open. The
// next pass reads the same row, asks the forge the same question, gets the
// same missing answer and fails the same way, and every pass after it does
// too: the row can never leave `phase <> 'completed'`, it holds its place at
// the head of the oldest-first batch the pass reads, and with a full batch it
// crowds out demand behind it that checkOpenDemandFitsTheBatch can then only
// report as truncated. The operator reads one line naming a job and an
// invalid event, about a poll they cannot make succeed. That is the exact
// failure the reconciler exists to prevent, arriving through the reconciler.
//
// So the stamp is the latest of what the plane knows: its own observation,
// the queue time, and the start. Moving it later is the only direction that
// is honest here. The job did not end before it started, and the plane cannot
// say when it did end, so the earliest moment it can defend is the last one
// it has evidence for. ObservedAt is left alone: it is when the plane looked,
// which is true whatever the forge's clock says.
func conclusionStamp(held Event, at time.Time) time.Time {
	stamp := at.UTC()
	if stamp.Before(held.QueuedAt) {
		stamp = held.QueuedAt.UTC()
	}
	if !held.StartedAt.IsZero() && stamp.Before(held.StartedAt) {
		stamp = held.StartedAt.UTC()
	}
	return stamp
}

// errOpenDemandOverflows names the one thing this rule refuses: a store that
// answered ListOpen with more demand than the pass asked for.
var errOpenDemandOverflows = errors.New("open demand list is longer than the batch the pass asked for")

// checkOpenDemandFitsTheBatch reads what one pass was actually shown.
//
// Pass reads open demand once, with a limit, and then reports what it did:
// Scanned, Waiting, Advanced, Unchanged, Concluded, Failed. Every counter
// names a decision, and the set of them reads as an account of the open
// demand. It is an account of at most BatchSize of it. The store's own query
// is ORDER BY queued_at, demand_key LIMIT $1, so a pass whose limit is full
// saw the oldest window of the queue and nothing behind it, and said nothing
// about that.
//
// The window does not necessarily move. Demand inside the grace period is
// left alone, and demand the forge agrees is unchanged is counted and not
// written, so neither moves a row out of `phase <> 'completed'` and neither
// changes its position in that ordering. With more open demand than one batch
// holds, the same oldest rows come back every pass and the demand behind them
// is never asked about at all. That is exactly the demand this package exists
// for: a completion delivery that never arrived leaves a unit open forever
// unless something asks, and the reconciler is the thing that asks.
//
// Reporting the cap is the honest half of that and the half a pass can do on
// its own. ListOpen takes a limit and no cursor, so this rule does not invent
// paging the contract has no room for; it states that the pass read a capped
// view, which is what an operator needs to raise the batch or the cadence.
//
// A list LONGER than the limit is a different thing and is refused. The pass
// bounds its own work by that number, and every unit in the list costs a
// request to the forge, so a store answering with more than it was asked for
// spends API budget the pass never agreed to spend. It is also a store this
// pass can believe nothing else from: ListOpen's limit is the only thing
// holding the pass to a bounded amount of work.
func checkOpenDemandFitsTheBatch(open []Event, batchSize int) (truncated bool, err error) {
	if len(open) > batchSize {
		return false, fmt.Errorf("%w: %d units for a batch of %d",
			errOpenDemandOverflows, len(open), batchSize)
	}
	return len(open) == batchSize, nil
}

// startTheJobAlreadyHad answers what a reconciled event's start should be
// when the poll's snapshot does not carry one.
//
// observed() takes the snapshot's StartedAt verbatim, so a snapshot with no
// start erases a start the plane already has evidence for. The line directly
// below it does not work that way: RunnerName is only overwritten when the
// snapshot names one, because a poll that did not read a field has not
// learned the field is empty. The start was the same kind of claim and was
// being treated as a reading.
//
// What it costs is the unit of demand, permanently, and by the same route
// conclusionStamp exists to close. Validate refuses a non-queued event with
// no start, so a job held in_progress with a forge-clock start on file, whose
// snapshot comes back completed with started_at absent, fails in observed();
// decide returns the error, Pass counts a failure and records nothing, and
// the demand stays open. The next pass reads the same row, asks the same
// question, gets the same answer and fails the same way. The row keeps its
// place at the head of the oldest-first batch ListOpen serves, so with a full
// batch it also crowds out demand behind it that
// checkOpenDemandFitsTheBatch can then only report as truncated. A dropped
// completion is exactly what this pass exists to turn into a late run, and
// this is the shape of dropped completion it could never settle.
//
// A snapshot is not obliged to carry a start for the plane to be wrong about
// this: JobSource is an interface, the jobs API answers a cancelled job with
// no started_at at all, and the package's own stance is that an adapter
// growing or dropping a field must not quietly emit demand the rest of the
// plane cannot place.
//
// The rule is one-sided and phase-aware. A snapshot that DOES carry a start
// wins outright, even an earlier one: the forge owns its own stamps and a
// later reading of them is a correction, not a loss. And a snapshot that has
// regressed to queued gets no start carried into it, because a queued event
// holding a start is what checkStampsMatchThePhase refuses; today such a
// snapshot is judged not to supersede what is held and the pass leaves the
// row alone, which is the right answer and stays the answer.
func startTheJobAlreadyHad(held Event, snapshot jobSnapshot) time.Time {
	if !snapshot.StartedAt.IsZero() {
		return snapshot.StartedAt
	}
	if snapshot.Phase == PhaseQueued {
		return time.Time{}
	}
	return held.StartedAt
}
