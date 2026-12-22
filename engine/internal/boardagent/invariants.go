// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardagent

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bsikar/ra8-ci/engine/internal/boardclient"
)

// A beat comes back carrying the stamp the holder is supposed to act on.
// boardclient.HolderLiveness documents NextBeatBy as "the only number a
// holder can act on: report before it or start reading as overdue to anyone
// watching", and KeepAlive owns the only wait that decides whether it is met.
// Nothing read it. The loop slept liveness.Interval and nothing else, so the
// stamp arrived, was stored in a struct field, and was never consulted again.
//
// Interval alone is not the same answer, for two reasons that compound.
//
// The server measures silence from the beat it recorded, not from the reply
// the holder received, so NextBeatBy is already partly spent by the time it
// lands here. Sleeping a full interval from the reply therefore posts every
// beat one round trip late, every cycle. On its own that is survivable:
// board.HolderLiveness is only Overdue past HeartbeatGraceBeats, three whole
// intervals of silence.
//
// The blip is what spends the grace. When ReportAlive fails with anything
// that is not settled, the loop keeps the interval it last knew and waits
// that long again, which is right, because being unseen is not being
// finished. But it waits blind: the previous NextBeatBy is now nearer or
// already behind, and the loop cannot tell a stamp two seconds out from one
// two minutes out. Two consecutive blips at the server's own cadence is
// three intervals of silence, exactly the grace, and the loop has not tried
// any harder for it. The first beat of a loop is the worst shape of this,
// because the interval it starts from is defaultHeartbeatInterval, one whole
// minute, a number the server never said: a holder on a two-second cadence
// whose first beat blips sits out thirty beats before its second attempt.
//
// What it costs is what beatHalvesAgree was written for. Overdue is a report
// and never ends a lease, so nothing here loses a board. It loses the truth
// about one: an operator reading a quiet board decides whether a holder has
// crashed, and a holder that is working normally and simply reporting late
// reads exactly like one that is gone. That is the reading the whole beat
// exists to provide, and a wait that ignores the due stamp is the one thing
// that can make it wrong while the holder is perfectly healthy.

// nextBeatWait is how long to wait before reporting again: the server's
// cadence, shortened so the next beat lands before the report the server
// said it was expecting.
//
// A zero stamp is a server that named no due time, and the cadence stands
// alone. A stamp already passed does not mean beat now and keep beating: the
// floor is minHeartbeatInterval, the same one beatInterval applies, because
// a holder may not report at itself faster than it may observe the board.
func nextBeatWait(interval time.Duration, nextBeatBy, now time.Time) time.Duration {
	if nextBeatBy.IsZero() {
		return interval
	}
	remaining := nextBeatBy.Sub(now)
	if remaining >= interval {
		return interval
	}
	if remaining < minHeartbeatInterval {
		return minHeartbeatInterval
	}
	return remaining
}

// dueStamp carries the due time forward across a refused beat. A beat that
// answered replaces the stamp, including replacing a stamp with none when the
// server stops naming one. A beat that did not answer changes nothing, which
// is what keeps a blip waiting against the last due time this holder was
// actually given rather than against a bare interval.
func dueStamp(previous time.Time, reported boardclient.HolderLiveness, answered bool) time.Time {
	if !answered {
		return previous
	}
	return reported.NextBeatBy
}

// The terminal reason is the only free text a HIL attempt sends back, and it
// is written with the completion, in the same transaction that takes the
// attempt out of "running". The store bounds it at 1024 (validAttemptResult
// in internal/store/attempts.go reads len(in.Reason), which is bytes), and
// the column it lands in is ordinary text in a UTF-8 database, so the bytes
// have to decode.
//
// RunHILAttempt cut an over-long reason with completion.Reason[:1024], which
// is a byte slice. A reason is an error string, and error strings carry
// whatever the failure carried: a manifest path, a board model, a message
// from a step's own output. The moment one of those holds a multi-byte rune
// straddling byte 1024, the cut lands inside the rune and the reason stops
// being text: the write is refused for the encoding, CompleteHILAttempt
// returns that error, and RunHILAttempt hands its caller a completion that
// was never persisted. The attempt stays "running" with the board still
// recorded as held, and nothing frees it before the lease expires and the
// reviewed recovery sequence runs.
//
// So the failure mode selects for exactly the wrong case. A short, ordinary
// reason is written. A long one, which is what a deeply nested or badly
// behaved failure produces, is the one at risk of being dropped, and it is
// dropped in the way that costs a board rather than a line of text.
//
// Two conditions, because neither implies the other: the result is at most
// maxCompletionReason bytes, and the result decodes. A reason that was
// already not text before the cut is held to the same condition here rather
// than left for the database to find, because there is no honest reading
// under which invalid bytes in an error string are worth a lost attempt.
// That replacement is lossy and says so: the bytes it drops were never
// readable.

// maxCompletionReason is the longest terminal reason a completion can carry,
// in bytes, matching the bound the store applies.
const maxCompletionReason = 1024

// boundedReason returns reason as text a completion record can hold: valid
// UTF-8, at most maxCompletionReason bytes, and never cut inside a rune. It
// keeps as much of the reason as fits, so the cut costs at most the three
// bytes of a straddling rune.
func boundedReason(reason string) string {
	if utf8.ValidString(reason) && len(reason) <= maxCompletionReason {
		return reason
	}
	if !utf8.ValidString(reason) {
		reason = strings.ToValidUTF8(reason, "")
	}
	if len(reason) <= maxCompletionReason {
		return reason
	}
	cut := maxCompletionReason
	for cut > 0 && !utf8.RuneStart(reason[cut]) {
		cut--
	}
	return reason[:cut]
}

// Every step of a HIL attempt is run as a board segment, and RunSegment
// refuses a bound above maxBoardOperation as an invalid agent configuration.
// Nothing asked that question before the loop. The two bounds an attempt can
// ask for are both set elsewhere and neither is held to this ceiling where it
// is set: an ordinary step is bounded by the task's own deadline, which
// catalog.ValidateTask admits all the way to 86400 seconds, and the
// observation step is bounded by the server-pinned decision's validity
// window, which this agent compares against the manifest and the local safety
// maximum but never against the ceiling its own segments run under.
//
// The loop clamps each bound to the time left before the attempt deadline, so
// whether an over-wide bound is actually refused depends on when the attempt
// starts: the same task runs fine claimed twenty minutes before its deadline
// and is refused claimed two hours before it. That is the worst shape to find
// out about late, because the refusal is not reproducible from the task alone.
//
// What it costs to find out late is the same thing checkReservedRecoveryIsOperable
// was written for: a board left mid-attempt. The observation step is the one
// that runs after the board has been programmed, so a validity window above
// the ceiling is refused with the fixture already holding a program, and the
// attempt records that against work which did reach the hardware.

// checkStepBoundsAreOperable reports whether the segment bounds this attempt
// will ask for are ones RunSegment will accept. It judges only what the loop
// will actually request: a bound wider than the attempt's own span is clamped
// to that span before it reaches a segment, so a long task deadline under a
// short attempt is ordinary and passes here.
func checkStepBoundsAreOperable(taskDeadline, validityWindow, attemptSpan time.Duration) error {
	if attemptSpan <= 0 {
		return fmt.Errorf("%w: attempt deadline does not follow its start", errInvalidAgent)
	}
	if taskDeadline <= 0 {
		return fmt.Errorf("%w: task states no positive deadline to bound a segment with", errInvalidAgent)
	}
	if requestedBound(taskDeadline, attemptSpan) > maxBoardOperation {
		return fmt.Errorf("%w: task deadline bounds a segment above the maximum board operation", errInvalidAgent)
	}
	if requestedBound(validityWindow, attemptSpan) > maxBoardOperation {
		return fmt.Errorf("%w: pinned HIL validity window bounds a segment above the maximum board operation", errInvalidAgent)
	}
	return nil
}

// requestedBound is the bound a step declaring this duration reaches a segment
// with, mirroring the clamp RunHILAttempt applies before every RunSegment call.
func requestedBound(declared, attemptSpan time.Duration) time.Duration {
	if declared > attemptSpan {
		return attemptSpan
	}
	return declared
}
