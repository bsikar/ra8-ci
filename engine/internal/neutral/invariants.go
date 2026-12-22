// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package neutral

import (
	"fmt"
	"strings"
	"time"
)

// commLimit is how much of a process name /proc/<pid>/comm can carry. The
// kernel stores it in a TASK_COMM_LEN buffer of 16 bytes including the
// terminator, so a name longer than 15 bytes is written back short and there
// is no flag anywhere saying it was cut.
const commLimit = 15

// truncatedProtectedNames returns the comm-length prefix of every protected
// name the kernel cannot spell in full, lowercased for the same case-folded
// comparison the rest of the pass uses.
//
// Prefixes are taken from the raw bytes before lowercasing because the kernel
// cuts bytes, not characters. Every name that reaches here is ASCII: the
// built-in list is, and a profile-supplied name is held to profileNameRE
// ([a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}), so cutting bytes and folding case cannot
// disagree about where the prefix ends.
func truncatedProtectedNames(names []string) map[string]bool {
	prefixes := make(map[string]bool)
	for _, name := range names {
		if len(name) > commLimit {
			prefixes[strings.ToLower(name[:commLimit])] = true
		}
	}
	return prefixes
}

// commNamesAProtectedProcess reports whether a process's comm names a
// protected tool, including one whose name is too long for comm to hold.
//
// CheckIdle compared comm to the protected set whole, and comm cannot hold a
// name longer than commLimit. Two entries of this package's own built-in list
// are longer: ra8-hil-privileged and ra8-hil-privileged.py both appear in comm
// as "ra8-hil-privile", which is in no protected set, so the comm arm read the
// privileged HIL helper as an ordinary process. A profile may add longer names
// still, and they are the names most likely to be long, since an operator
// writing a protected name writes the full script name.
//
// The cmdline arm is not a second chance for these. It reads
// /proc/<pid>/cmdline, which is empty for a zombie and for any process that
// rewrote its own argv, and an empty cmdline splits to one empty argument that
// matches nothing. So a long-named tool in either of those states cleared the
// pass on both arms, and a neutral receipt was signed over a board with the
// privileged helper still attached to it. That is the outcome this inspector
// exists to prevent, and it is not a failure to inspect, which CheckIdle
// already refuses: it is an inspection that read a truncated name as somebody
// else's.
//
// The prefix is only consulted for a comm of exactly commLimit bytes, which is
// the only length the kernel truncates to, so a shorter name is never
// prefix-matched against a longer protected one. A process genuinely named
// "ra8-hil-privile" is refused by this rule, and that is the deliberate
// direction: a name colliding with a protected tool's first 15 bytes is
// indistinguishable from the tool itself through comm, and this pass fails
// closed on what it cannot tell apart.
func commNamesAProtectedProcess(comm string, protected, truncated map[string]bool) bool {
	name := strings.ToLower(strings.TrimSpace(comm))
	if name == "" {
		return false
	}
	if protected[name] {
		return true
	}
	return len(name) == commLimit && truncated[name]
}

// observationUnderOneStamp holds a whole physical read to the freshness its
// single ObservedAt stamp claims for it, and returns the stamp that read can
// honestly carry.
//
// A receipt states one moment of observation, and both sides hold that one
// moment to maxObservationAge: the producer refuses an observation older than
// the budget (validObservation: now.Sub(o.ObservedAt) <= maxObservationAge,
// where that now is the stamp it writes as SignedAt) and the verifier refuses
// a signature further than the budget from it (checkObservationIsFresh).
// Nothing held the READ that produced the stamp to any span at all.
// ObserveNeutral read the clock once, after the last reading, so the stamp
// described the end of the read and said nothing about its beginning.
//
// The read is neither quick nor bounded. CheckIdle walks every entry under
// /proc, reading comm, cmdline and the whole fd directory of each live
// process, and fails closed on one it cannot inspect. Then every identity and
// state signal is read through its own adapter, and one of those adapters is
// the authenticated Tapo reader answering over the network; every sensor is
// read the same way. No reader here carries a deadline of its own: SignalReader
// takes a context and the only bound on any of them is whatever deadline the
// caller's ctx happens to hold, which ObserveNeutral neither sets nor requires.
//
// So board power could be read at T, a slow Tapo answer or a large procfs
// sweep could spend ninety seconds, the evidence could be marshalled at T+90s,
// and the stamp would say T+90s. The verifier then holds T+90s to a signature
// five seconds later, is satisfied, and releases the board on the strength of
// a power reading a minute and a half old. That is the whole of what the
// freshness rules exist to prevent, defeated by which end of the read got
// stamped, because the reading that decays is the EARLIEST one.
//
// THE RULE: bracket the read. A span longer than maxObservationAge cannot be
// sworn to under one instant whichever instant is chosen, so it is refused
// outright rather than stamped; inside the budget the stamp is the START of
// the window, the earliest moment any of its readings could be true, so the
// receipt understates its own freshness. Understating costs at most a refused
// release on a slow board agent, and the next challenge is seconds away.
// Overstating hands a board to another holder on a reading of a fixture that
// has since been touched.
//
// An inverted pair is refused rather than papered over: both stamps come from
// the same injected clock, so a finish before its own start is a clock nobody
// can defend, and a zero stamp on either side is no reading of a clock at all.
func observationUnderOneStamp(startedAt, finishedAt time.Time) (time.Time, error) {
	if startedAt.IsZero() || finishedAt.IsZero() {
		return time.Time{}, fmt.Errorf("%w: the physical read is not bracketed by two clock readings", errObservationAbsent)
	}
	if finishedAt.Before(startedAt) {
		return time.Time{}, fmt.Errorf("%w: the physical read finished before it began", errObservationAbsent)
	}
	if finishedAt.Sub(startedAt) > maxObservationAge {
		return time.Time{}, fmt.Errorf("%w: the physical read spanned %s, longer than the %s one stamp can carry",
			errObservationAbsent, finishedAt.Sub(startedAt), maxObservationAge)
	}
	return startedAt.UTC(), nil
}
