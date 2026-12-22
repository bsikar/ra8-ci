// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardclient

import (
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

// beatAnswersThisLease reports whether what came back from a heartbeat is an
// answer about the lease the beat was made under.
//
// A beat is the one command in this client that returns two descriptions of
// the same board: the snapshot the reducer produced and the liveness report
// derived from it. Half of that pair was already held to the token. The
// liveness half is refused when it names another lease, on the stated grounds
// that a report about some other lease is not an answer about this one,
// however healthy it looks. The snapshot half was held only to board.Validate
// and the board identifier, which is the weaker check of the two: a snapshot
// that passes both can still record a different lease entirely, and it is the
// snapshot, not the report, that the caller carries away.
//
// What the answer must say is fixed by what the server did. The reducer runs
// current() over the lease and generation named in the request before it will
// record anything, and refuses the beat outright when the board is not in a
// live holder phase, so a 200 is the server stating that this exact lease,
// on this exact generation, still holds this board. ObserveHolderLiveness
// then reads that same committed snapshot, which is why the report must be
// Held, must name the same lease, and must state the lease's own expiry. A
// beat records a heartbeat stamp and nothing else: it cannot move the lease's
// identity, its generation, or its deadline, which is what Heartbeat's own
// documentation promises a caller in both directions.
//
// So an answer that fails this is not the board disagreeing with the holder.
// It is a document that did not come from this ask: another board's response
// matched to this request by a proxy, a reply paired with the wrong caller,
// or a far end that is not the board service at all. The client cannot tell
// which and does not need to, the same judgement segmentAnswersTheAsk makes
// about a begun segment.
//
// It matters because of which numbers a holder acts on. The deadline is the
// one figure a holder's safety argument rests on, and extensionIsLater exists
// because a holder that extends against a stale one is asking for a deadline
// it does not have. A holder beating on its interval, which is the loop that
// runs for the whole life of a lease, would take a foreign expiry straight
// from this call and never read its own again.
func beatAnswersThisLease(snapshot board.Snapshot, reported HolderLiveness, token LeaseToken) bool {
	// sameLease judges the grant alone, deliberately: it is asked about a
	// snapshot a caller just read for a named board. Here the board is
	// part of what is in doubt, so it is named too.
	if snapshot.BoardID != token.BoardID || !sameLease(snapshot, token) {
		return false
	}
	if !reported.Held || reported.LeaseID != token.LeaseID {
		return false
	}
	// Both halves are the server's reading of one committed snapshot, so
	// the deadline it reports is the deadline it recorded.
	return reported.ExpiresAt.Equal(snapshot.Lease.ExpiresAt)
}

// extensionIsLater reports whether asking for expiry actually extends the
// lease this snapshot records.
//
// An extension is a request for MORE deadline. The reducer says so outright:
// board.extend refuses anything that is not strictly after the lease's current
// expiry, because a lease's deadline is the one number a holder's safety
// argument rests on and nothing in the plane may quietly move it earlier. This
// client asked only that the time was non-zero, so a request the server must
// refuse was sent anyway.
//
// The comparison is against the SNAPSHOT's expiry, not the token's. A token
// carries the expiry that was in force when the grant was read, and Extend
// itself moves that number without handing the caller a new token, so a holder
// that extends twice is holding a stale figure by its second call. The
// snapshot in the Extend loop was read one step earlier from the server that
// owns the deadline, and it is what the reducer will compare against.
//
// A request the client knows the server must refuse is refused here rather
// than sent, the same rule WithCorrelationID states for an identifier the
// server would not echo. It matters most where the two ends disagree about
// what happened: a holder whose lease is ALREADY later than the time it asked
// for is not failing, it is asking for a deadline it has, and a transport-shaped
// refusal arriving mid-run reads to a caller as having lost its extension.
func extensionIsLater(snapshot board.Snapshot, expiry time.Time) bool {
	if snapshot.Lease == nil || expiry.IsZero() {
		return false
	}
	return expiry.After(snapshot.Lease.ExpiresAt)
}

// maxSegmentKeyBytes restates the bound the store applies to a segment key
// before it writes one, so a key this client is willing to carry back is a key
// the server was willing to record.
const maxSegmentKeyBytes = 128

// segmentAnswersTheAsk reports whether the segment the server returned is the
// bounded operation this caller actually began.
//
// Every other read door in this client holds what comes back to a rule: Status
// and command run board.Validate over the snapshot, WaitForGrant compares the
// lease against the ticket it is waiting on, and ClaimNextHILAttempt refuses an
// assignment that is not catalog-bound. BeginSegment was the one door that
// handed a server document straight to its caller, decoded and otherwise
// untouched.
//
// The document matters because ONE field of it is load-bearing beyond this
// call. internal/boardagent takes segment.ID out of the result and closes over
// it, and that closure is the unwind path: the deferred finish runs on a fresh
// five-second context after the fixture has been touched, often while the
// caller is already handling a deadline or a stale generation. FinishSegment
// then names that identifier in the request path and states this lease and
// generation beside it. So an identifier that did not come from this ask is
// carried, unexamined, into the one write the agent makes with no read in
// front of it, and FinishSegment's own door cannot catch it: that door judges
// the TOKEN, which is this caller's and correct, and asks only that the
// segment identifier is non-empty.
//
// What the fields have to say is fixed entirely by what was asked, and the
// store decides all of them inside the same transaction that takes the
// per-board lock: the segment belongs to this board, this lease and this
// generation, it records the attempt and key that were sent, and its deadline
// sits after its start. A server answering anything else is not describing the
// operation that was begun, whether because a proxy served another board's
// document, because a response was matched to the wrong request, or because
// the far end is not the board service at all. The client cannot tell which,
// and does not need to: it knows what it asked for.
//
// A request the client knows the server must refuse is refused here rather
// than sent, the same rule WithCorrelationID states for an identifier the
// server would not echo. This is the reading half of that: an answer the
// client can see is not about its own ask is refused here rather than acted
// on, because the action it would otherwise authorize is a write against
// hardware someone else may hold.
//
// How much of the bound is left by the time the answer is read is NOT judged
// here. That is the agent's question, settled against its own monotonic clock
// around the request, and a wall-clock stamp from another host cannot answer
// it. Only the pair's ORDER is judged: a deadline at or before the start is a
// bound of zero or less, which is the one shape BeginSegment already refused
// on the way out.
func segmentAnswersTheAsk(segment store.BoardSegment, token LeaseToken, attemptID, key string) bool {
	if !store.ValidID(segment.ID) || segment.BoardID != token.BoardID ||
		segment.LeaseID != token.LeaseID || segment.Generation != token.Generation {
		return false
	}
	if segment.AttemptID != attemptID || segment.Key != key || !usableSegmentKey(segment.Key) {
		return false
	}
	if segment.StartedAt.IsZero() || segment.DeadlineAt.IsZero() {
		return false
	}
	return segment.DeadlineAt.After(segment.StartedAt)
}

// usableSegmentKey restates the store's own key rule. A key the store would
// not have written is a key this answer did not come from.
func usableSegmentKey(key string) bool {
	if key == "" || len(key) > maxSegmentKeyBytes {
		return false
	}
	for _, r := range key {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
