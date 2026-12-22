// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package board

import (
	"fmt"
	"time"
)

// checkAReadyBoardKeepsNoWaiters holds a ready board to the one queue it can
// have, which is none.
//
// Ready means the board is free and nobody holds it. The reducer reaches that
// phase in exactly two places, release and completeRecovery, and both hand the
// snapshot straight to grantNext before returning; New starts a board ready
// with no queue at all. grantNext takes the first waiter it finds whenever the
// phase is Ready and no lease is retained, so the only way out of it with a
// waiter still queued is an error, and Apply throws the whole attempt away on
// an error and commits the state it held before. enqueue appends and then
// calls grantNext too, so a waiter arriving at a free board is granted inside
// the same command. A ready board carrying a queue is therefore a state this
// reducer cannot produce.
//
// It is worth refusing rather than ignoring because nothing about it looks
// wrong and nothing fails. Every waiter on it is individually valid, the phase
// is the healthy one, and the board reports itself free. What it means is that
// the named waiters are waiting for a board that is already theirs: no clock is
// running against them, no yield is owed by anybody, and no one is late. The
// wait only ends when some unrelated command happens to arrive and drives
// grantNext, so the queue's first waiter is served at a time decided by other
// people's traffic. A snapshot in that shape came from outside the reducer, a
// hand-edited row or a restore that kept the queue and dropped the lease, and
// the evidence for that is strongest at the moment it is loaded.
//
// Judged after the per-waiter scan and after the arrival-order door, so a queue
// that is also invalid or shuffled keeps the refusal naming the row at fault.
// Only Ready is held to it: the recovery phases and Quarantined retain a queue
// on purpose, since grantNext refuses to grant in them and the waiters are
// meant to still be there when the board comes back.
func checkAReadyBoardKeepsNoWaiters(phase Phase, queue []Waiter) error {
	if phase != Ready || len(queue) == 0 {
		return nil
	}
	return &Error{conflict, fmt.Sprintf(
		"ready board retains %d queued waiter(s), first %q at sequence %d, which a free board would already have granted",
		len(queue), queue[0].ID, queue[0].Sequence)}
}

// checkContendedBudgetIsAccountedFor holds a retained lease's spent contended
// budget to the extensions that paid for it.
//
// ContendedExtensionUsed is the one lease field that refuses a holder
// something. extend charges it only when a higher-priority waiter or a
// same-class human is already queued, and the next contended extension is
// denied the moment the additional time would carry the total past ten
// minutes. Validate bounds the field at that ceiling and at zero, and nothing
// asked where the charge came from.
//
// It can only have come from one place. extend charges exactly the time it
// adds, moves ExpiresAt by that same span, and increments DeadlineVersion in
// the same step, so every second on this counter is a second the deadline
// visibly moved and a LeaseExtended event an operator can read. Two retained
// shapes therefore cannot have been written here.
//
// A charge with DeadlineVersion still 1 is budget spent by a lease that never
// extended at all: no deadline moved, no event was emitted, and there is
// nothing in the audit trail to explain the number. checkDeadlineMatchesItsExtensions
// refuses the mirror image of this, a deadline that moved with no extension on
// record; this is the same accident seen from the counter.
//
// A charge larger than the whole distance from the granted expiry is budget
// spent beyond every second the deadline ever moved, at any version. The
// contended charges are a subset of the total time added, since an uncontended
// extension moves the deadline and charges nothing, so the distance from the
// grant is the ceiling the counter can never pass.
//
// Both run one way, and it is the expensive way: an overstated charge denies
// the holder a safe-wrap-up extension it never spent. That refusal lands
// exactly when the board is contended, which is when a holder most needs the
// few minutes to park hardware cleanly, and the holder is instead cut off at an
// expiry it could have moved. The understated direction is not visible from a
// snapshot and is not guessed at here.
//
// A lease at version 2 or beyond whose charge fits inside the extended
// distance is accepted without further argument: the individual extensions are
// separately bounded and audited, and this door only asks whether the charge
// is accounted for at all.
func checkContendedBudgetIsAccountedFor(lease *Lease) error {
	if lease == nil || lease.ContendedExtensionUsed <= 0 {
		return nil
	}
	if lease.DeadlineVersion == 1 {
		return &Error{conflict, "retained lease spent contended budget with no extension on record"}
	}
	if lease.ContendedExtensionUsed > extendedDistance(*lease) {
		return &Error{conflict, "retained lease spent more contended budget than its deadline ever moved"}
	}
	return nil
}

// extendedDistance is how far the deadline has moved past the grant, which is
// the sum of every extension this lease was given. Stated once so the rule and
// its tests cannot drift apart.
func extendedDistance(lease Lease) time.Duration {
	return lease.ExpiresAt.Sub(grantedExpiry(lease))
}

// checkDeadlineMatchesItsExtensions holds a retained lease's expiry to the
// grant and the extensions that are actually on record.
//
// The reducer writes ExpiresAt in exactly two places. grantNext sets it to
// GrantedAt plus the duration the waiter asked for and stamps DeadlineVersion
// 1 in the same literal. extend is the only other writer: it demands a
// strictly later expiry, refuses one past the class lifetime ceiling, and
// increments DeadlineVersion in the same step as it moves the deadline, so
// every move of ExpiresAt costs exactly one version and leaves a LeaseExtended
// event behind it. Nothing anywhere shortens a deadline.
//
// Two retained shapes therefore cannot have come from here, and each is
// damaging in its own direction.
//
// An expiry EARLIER than the grant plus the requested duration is a deadline
// that moved backwards. Every deadline reader treats ExpiresAt as authority
// the holder already has: expire() sends the board into recovery the moment
// now reaches it, current() refuses the holder's own Release and BeginDrain
// past it, and both CanStartSegment checks measure the remaining segment
// budget from it. A shortened expiry cuts a holder off mid-run against a
// deadline nobody issued, and the board goes to recovery carrying a lease that
// looks like an ordinary timeout.
//
// An expiry LATER than the grant plus the requested duration while
// DeadlineVersion is still 1 is the opposite: time the holder was never
// granted and no extension paid for. The existing ceiling check bounds it only
// at the class lifetime, so an AI lease asked for ten minutes can sit at
// fifty-five without tripping anything, and DeadlineVersion 1 says no
// LeaseExtended event was ever emitted, which is precisely the audit record an
// operator would read to find out who lengthened it. The contended-extension
// accounting is blind to it too: ContendedExtensionUsed is only charged inside
// extend, so a deadline that never went through extend also never spent the
// ten-minute contended budget it should have.
//
// The rule is deliberately silent about HOW MUCH later a lease at version 2 or
// beyond sits: the extensions are individually bounded and separately
// audited, and this door only asks whether the distance from the grant is
// accounted for at all.
func checkDeadlineMatchesItsExtensions(lease *Lease) error {
	if lease == nil {
		return nil
	}
	granted := grantedExpiry(*lease)
	if lease.ExpiresAt.Before(granted) {
		return &Error{conflict, "retained lease expires before the duration its grant issued"}
	}
	if lease.ExpiresAt.After(granted) && lease.DeadlineVersion == 1 {
		return &Error{conflict, "retained lease outlives its grant with no extension on record"}
	}
	return nil
}

// grantedExpiry is where grantNext put this lease's deadline: the moment the
// grant was made plus the duration the waiter asked for. Stated once so the
// rule and its tests cannot drift apart.
func grantedExpiry(lease Lease) time.Time {
	return lease.GrantedAt.Add(lease.RequestedDuration)
}

// The plan's cohort must be the cohort the promise was made under.
//
// A yield plan is two answers in one value: the number the requester is held
// to, and the account of where that number came from. For an outstanding
// request those two come from different places. promised() pins the target to
// the one recorded on the lease, because a waiter was already given it, while
// the estimate around it (cohort, sample counts, ages, provenance line) is
// computed over the cohort the CALLER derived from held work at poll time.
// Nothing asked whether the two cohorts were the same one.
//
// checkCohortNamesBoard is not that rule and cannot stand in for it: it holds
// the cohort to the board, so two cohorts for the same board differing in
// fixture revision, task name, catalog digest or image digest both pass it.
// Those are exactly the fields YieldCohort's own doc comment says start a
// fresh history, "a fixture revision or image change starts a fresh history
// instead of averaging across the change".
//
// The cost is a plan that reads as one answer and is two. Explain() quotes the
// caller's cohort and its sample count beside a target estimated over the
// lease's, so the requester is told a promise rests on history that never
// produced it; Overdue() then judges the handoff against a bound from one
// cohort while the numbers offered as its justification come from another.
// The recorded cohort is the one the shown target was estimated over, which is
// why the lease retains it at all.
//
// The refusal is loud and in YieldSampleFor's words, because that is the same
// disagreement caught at the other end of the same handoff: one of the two
// cohorts is wrong, and a plan that silently adopted either would decide which
// history this handoff belongs to without telling anyone it had a choice. A
// plan is refused rather than corrected; a caller whose derivation disagrees
// with the lease has a bug the quiet path would hide.
func checkPlanCohortIsThePromisedOne(cohort YieldCohort, lease *Lease) error {
	if lease == nil || lease.HandoffCohort == (YieldCohort{}) {
		return nil
	}
	if cohort == lease.HandoffCohort {
		return nil
	}
	return &Error{InvalidArgument, "yield cohort contradicts the cohort recorded on the lease"}
}

// The ETA a requester was shown for a handoff that was already in flight.
//
// requestYield records the shown target and its cohort in one place: the arm
// that moves an Active board to YieldRequested. That arm is deliberately the
// only writer, because a repeat request against a board already asked must not
// overwrite the number the first requester was given; that is how a deadline
// slides without anyone deciding to move it.
//
// What the arm also covers, without meaning to, is the case where there is no
// number to protect. A yield this state machine raised itself records none:
// enqueue stamps YieldRequestedAt when a higher-priority waiter arrives and
// leaves HandoffTarget and HandoffCohort zero, which HandoffTarget's own doc
// comment calls the honest answer for a yield nobody was shown an ETA for. A
// requester arriving after that is admitted by admitYield, is quoted an ETA by
// PlanYield against the stamp already on the lease, issues RequestYield
// carrying that target and cohort, and is told the command succeeded. The
// phase is YieldRequested, so the whole recording arm is skipped and both
// values are dropped on the floor.
//
// The loss is the exact harm the fields exist to prevent. PlanYield anchors
// RequestedAt to the existing stamp, so the anchor holds, but promised() only
// pins the target when the lease carries one; with nothing recorded, every
// poll re-estimates over whatever history has arrived since, and the requester
// refreshing the page watches the deadline move. The cohort goes the same way:
// YieldSampleFor files the completed measurement against whatever cohort the
// caller derives at completion time, which is the bucket the board is in by
// then rather than the one the quoted ETA came from.
//
// So the rule is adoption, not overwrite, and the two are distinguished by
// what is already on record rather than by the phase. A lease carrying neither
// a target nor a cohort has no promise to protect, and the first ETA a
// requester is actually shown becomes the promise. A lease carrying either one
// keeps it, and a later caller's number is dropped exactly as it is today.
//
// No second YieldAsked is emitted. The audit trail's question is when this
// board was asked to yield, that moment is already on record with the stamp
// the handoff clock runs from, and a second request event would put two
// answers in the trail for one handoff. Nothing was asked here; a promise the
// lease was already able to hold was written down.
func adoptShownPromise(lease *Lease, target time.Duration, cohort YieldCohort) bool {
	if lease == nil || lease.YieldRequestedAt.IsZero() {
		return false
	}
	if lease.HandoffTarget != 0 || lease.HandoffCohort != (YieldCohort{}) {
		return false
	}
	if target == 0 && cohort == (YieldCohort{}) {
		return false
	}
	lease.HandoffTarget = target
	lease.HandoffCohort = cohort
	return true
}

// checkQueueIsInArrivalOrder holds a retained wait queue's slice order to the
// sequences carried on its own waiters.
//
// The queue is written in one direction only. enqueue takes the next sequence
// (NextSequence increments, never repeats, never rolls back) and appends the
// waiter at the tail; the only other writers remove an element, cancel taking
// the one it cancels and grantNext taking the one it grants. Nothing in the
// reducer sorts, swaps, or reinserts. So a queue this reducer produced is
// strictly ascending by Sequence in slice order, always, with gaps wherever a
// waiter left.
//
// Who gets the board does not depend on it: grantNext scans the whole queue and
// picks by class, then by the lowest sequence inside that class, so a shuffled
// slice still grants the right waiter. What the slice order decides is what a
// reader is told. The server's yield path and the client's view of who is
// waiting both walk the queue in slice order, so a reordered queue shows a
// waiting list whose head is not the waiter the board will actually grant next,
// and for two waiters of the same class the slice order is the only record of
// arrival a person can see; the sequences themselves are opaque numbers nobody
// reads off a row by eye. The heartbeat write is stricter still: it proves a
// beat changed nothing else by comparing the queues element by element, so a
// queue that came back in another order reads to it as a different queue and a
// legitimate beat is refused for a reason that is nowhere in the beat.
//
// Ordering is judged after Validate's duplicate scan, so a repeated sequence
// keeps its own refusal and cannot reach here; by this point equal sequences
// are already gone. Sequence is judged, not QueuedAt: the reducer stamps both
// from the same Apply clock, but only the sequence is the queue's own counter,
// and a clock that stepped is not the accident this door is about.
func checkQueueIsInArrivalOrder(queue []Waiter) error {
	for i := 1; i < len(queue); i++ {
		if queue[i].Sequence < queue[i-1].Sequence {
			return &Error{conflict, fmt.Sprintf(
				"retained wait queue is out of arrival order: waiter %q at sequence %d follows %q at sequence %d",
				queue[i].ID, queue[i].Sequence, queue[i-1].ID, queue[i-1].Sequence)}
		}
	}
	return nil
}

// A yield request stamp belongs only to a phase that asked for one.
//
// Validate already holds one direction of this: a board in YieldRequested or
// Draining without a YieldRequestedAt is refused, because the phase claims a
// handoff is running and nothing says when it started. The other direction was
// never asked, and it is the one a stale row actually takes: a lease sitting in
// GrantPending or Active while still carrying the stamp of a request that is no
// longer outstanding.
//
// The reducer cannot produce it. All three writers set the stamp and the phase
// together while the lease is live (enqueue when a higher-priority waiter
// arrives, acknowledge when one is already queued at install, requestYield),
// and the one clearer clears them together too: cancel drops the stamp, the
// target and the cohort in the same step it returns the board to Active. So a
// live non-yield phase holding a stamp did not come from here, which is exactly
// why it goes unread rather than being caught downstream.
//
// It is not caught downstream because neither reader looks at the phase.
// YieldSampleFor keys the whole measurement off the stamp being nonzero, so the
// next terminal event files a completed sample whose latency is the distance
// from a request nobody made; that latency is not a stray row but an input to
// the nearest-rank quantile ObserveYieldBudget computes over a deliberately
// small sample floor, so one phantom handoff moves the ETA every later
// requester on this cohort is shown. PlanYield reads it the same way and
// answers sooner: it reports the handoff Outstanding, anchors RequestedAt to
// the stale stamp instead of now, pins the target through promised(), and can
// return a plan already Overdue for a board that was never asked to yield.
//
// The recovery phases are deliberately outside the rule. RecoveryRequired,
// Recovering and Quarantined retain the lease as evidence, and a yield that was
// outstanding when the board went that way is part of the evidence: it is what
// lets YieldSampleFor record the censored sample naming recovery or quarantine
// as the reason the handoff never completed. Ready retains no lease at all.
//
// Refused rather than cleared, in the same words as the window rules next to
// it: the stamp is the start of a measurement, and a snapshot whose phase and
// stamp disagree has one of the two wrong. Clearing the stamp would pick the
// phase as the truth without saying so, and the sample that went missing would
// be the only trace left.
func checkYieldStampNeedsAYieldPhase(phase Phase, lease *Lease) error {
	if lease == nil || lease.YieldRequestedAt.IsZero() {
		return nil
	}
	if phase != GrantPending && phase != Active {
		return nil
	}
	return &Error{conflict, "retained lease carries a yield request in phase " + string(phase) + ", which asked for none"}
}
