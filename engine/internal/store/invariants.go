// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
)

// checkCaptureStampSitsInTheAttempt holds an artifact's capture time to the
// attempt the manifest is closing.
//
// ArtifactManifest.Validate refuses a zero CapturedAt and says nothing else
// about it, because the wire contract has no attempt window to compare it
// against. The store does. By the time a close reaches this point the attempt
// row is locked and carries both ends of the window the grant allowed:
// issued_at, when the plane handed the work out, and deadline_at, the last
// moment the work was allowed to be running. Nothing compared the guest's
// stamp with either of them, so a manifest could close an artifact captured
// last year or a decade from now and the plane would file it.
//
// The stamp is read, not decoration. It is the only time in agent_artifacts
// that comes from the guest rather than from clock_timestamp() on the plane,
// and it is what an operator reads to place an artifact against the run that
// produced it: which attempt of a flaky task produced this core dump, whether
// a map file predates the build beside it. A stamp outside the attempt
// answers those questions with a capture the attempt cannot have made, and
// answering them wrongly is worse than refusing.
//
// The allowance is agentEvidenceGrace on both sides, the same sixty seconds
// agentEvidenceWindow already gives a late upload. The two clocks here are
// the plane's, which stamped issued_at and deadline_at, and the guest's,
// which read CapturedAt, so the window has to be widened by what those two
// can disagree about; this package already fixes that quantity, and stating a
// second allowance beside it would be two answers to one question.
//
// Both bounds are the attempt's own, not the plane's clock. A capture may
// legitimately sit well in the past relative to now, since an agent uploads
// evidence after the work finished, and agentEvidenceWindow already refuses
// an upload arriving after the attempt's grace has run out. What this rule
// adds is the other end: a stamp from before the attempt existed, or from
// after the last moment it could still have been running.
func checkCaptureStampSitsInTheAttempt(manifest protocol.ArtifactManifest, attempt agentAttempt) error {
	captured := manifest.CapturedAt.UTC()
	if captured.Before(attempt.IssuedAt.Add(-agentEvidenceGrace)) {
		return fmt.Errorf("%w: artifact was captured before the attempt was issued", ErrConflict)
	}
	if captured.After(attempt.DeadlineAt.Add(agentEvidenceGrace)) {
		return fmt.Errorf("%w: artifact was captured after the attempt's deadline", ErrConflict)
	}
	return nil
}

// captureStampResolution is what the column holding a capture stamp can keep.
// agent_artifacts.captured_at is timestamptz, which Postgres stores to the
// microsecond, so a stamp read back is the one that was written rounded to
// this. An honest agent reads its clock in nanoseconds (time.Now in the
// collector), so comparing the two at full precision would refuse the very
// replay this rule exists to admit.
const captureStampResolution = time.Microsecond

// sameCaptureStamp reports whether a manifest repeats the capture stamp
// already on file, at the resolution the column keeps.
//
// A stored stamp of zero means the plane is not holding one to compare
// against. The migration's CHECK ties captured_at to closed_at, so a closed
// artifact always has one, but a predicate that refuses on evidence it does
// not have would turn a read that returned nothing into a conflict the agent
// cannot resolve by retrying. Absent, it says nothing.
func sameCaptureStamp(manifest protocol.ArtifactManifest, stored time.Time) bool {
	if stored.IsZero() {
		return true
	}
	return manifest.CapturedAt.UTC().Truncate(captureStampResolution).
		Equal(stored.UTC().Truncate(captureStampResolution))
}

// checkReplayRepeatsTheCaptureStamp holds a replayed manifest to the capture
// time the close already filed.
//
// captured_at is written once, by the close that accepted the artifact, and
// never again: the UPDATE runs only on the accepted path, so a second manifest
// carrying a different stamp leaves the first one on file and is still
// answered ArtifactDuplicate. That word means the far end re-presented
// evidence already on file, unchanged, and here it would be saying so about
// the one field the two manifests disagree on.
//
// The stamp is not decoration. It is when the guest captured the bytes, which
// is what an operator reads to place an artifact against the run that produced
// it, and it is the only time in the row that comes from the guest rather than
// from clock_timestamp() on the plane. Two manifests that disagree about it
// describe two captures, and only one of them is stored.
func checkReplayRepeatsTheCaptureStamp(manifest protocol.ArtifactManifest, artifact heldArtifact) error {
	if !sameCaptureStamp(manifest, artifact.CapturedAt) {
		return fmt.Errorf("%w: artifact was closed on another capture time", ErrConflict)
	}
	return nil
}

// principalNamesOneReadableActor reports whether the principal a local run is
// filed under is an identity this store can write and an operator can read
// back.
//
// validateLocalRun bounded it by LENGTH alone, 1..256 bytes, which is what
// local_runs.principal_id states too (0005_offline_sync.sql). Every other
// identity on this input now answers namesATextColumnCanHold: the task name
// and the step keys since #1930, the repository and branch since #1932. The
// principal was the one left, and it is the identity the other two are looked
// up BY: local_runs_principal_time_idx is (principal_id, received_at DESC),
// the uniqueness that makes a retry idempotent is (principal_id, local_id),
// and LookupLocalRunReceipt matches on it byte for byte.
//
// The claim here is narrower than the one the task name answers, and worth
// stating plainly. On the live path the principal is not attacker-supplied:
// offlineSubmit takes it from AuthorizeCertificate, which reads
// api_principals.principal_id out of Postgres, so it is already valid UTF-8
// with no NUL by the time this door sees it. What that column does NOT state
// is any character rule at all (0001_initial.sql: text NOT NULL UNIQUE), so a
// principal seeded with a newline, an escape sequence, or a C1 control is
// stored, authorized, and propagated into every local run it submits, into
// the index above and into the audit rows beside it. A principal carrying a
// newline reads as two actors in anything line-oriented, and one carrying an
// escape sequence rewrites the terminal that prints the history.
//
// So this states the store's own contract at the store's own door rather than
// inheriting it from whoever built the input, the same reason
// ValidateArtifactSet stopped trusting its caller to hand it one attempt.
// LocalRunInput is exported and validateLocalRun is what stands behind it.
func principalNamesOneReadableActor(principal string) bool {
	return namesATextColumnCanHold(principal)
}

// closedArtifactMatchesTheManifest judges a manifest that arrives after the
// artifact it closes is already closed.
//
// An agent retries, so the same manifest arrives more than once and the second
// arrival has to be answered without changing what the plane holds. That answer
// is ArtifactDuplicate, and the word means one thing in this package: the far
// end re-presented evidence already on file, unchanged. Saying it about a
// manifest that states something else tells an agent its statement was filed
// when a different one is on file, and the agent stops retrying on the strength
// of it.
//
// The closed path compared the digest, the byte total and the truncation flag,
// and said nothing about the chunk count. The open path refuses a manifest
// whose FinalSequence is not the number of chunks uploaded (artifactClose,
// beside the total and the digest), so the same disagreement was refused or
// blessed depending only on whether the close had already happened. Arrival
// order is not evidence, and a rule that changes verdict with it is not a rule.
//
// The count is held against chunk_count on file rather than against the
// manifest's own arithmetic, because that column is what the plane stored and
// what a reassembly reads. A digest match does not cover it: the digest is over
// the bytes, and the same bytes can be claimed as a different number of chunks.
func closedArtifactMatchesTheManifest(manifest protocol.ArtifactManifest, artifact heldArtifact) error {
	if artifact.SHA256 != manifest.SHA256 || artifact.TotalBytes != manifest.TotalBytes ||
		artifact.Truncated != manifest.Truncated {
		return fmt.Errorf("%w: artifact was closed on other evidence", ErrConflict)
	}
	if artifact.Chunks != manifest.FinalSequence {
		return fmt.Errorf("%w: artifact was closed on another chunk count", ErrConflict)
	}
	return nil
}

// executorErrorATextColumnCanHold reports whether the executor error of a
// local run is text this store can write unchanged.
//
// validateLocalRun bounded it by LENGTH alone: at most 1024 bytes, and every
// byte in between accepted. It is not free text on the way out.
// IngestLocalRun writes the string straight into local_runs.executor_error,
// text NOT NULL DEFAULT ” (0005_offline_sync.sql), and a Postgres text
// column holds no NUL byte and no invalid UTF-8 whatever its length. So the
// two spellings that column cannot take reached the INSERT inside the ingest
// transaction and failed there, which turns a malformed message into a lost
// upload of a run that otherwise happened, reported as an unavailable store
// rather than as the invalid record it is. That is the failure the task name
// and the step keys were carrying before namesATextColumnCanHold, and the
// arguments before argumentsAJSONBColumnCanHold, on the last field of this
// input that is neither an identity nor a number.
//
// This field is the likeliest of the three to carry either spelling, which
// is why it is worth stating rather than leaving to the column. It is the
// only string in a local run that is not chosen from a reviewed definition:
// spool.Finish writes runErr.Error() into it (spool.go:178), so whatever a
// failing executor wrapped into an error travels here, and a child's own
// output is a common thing to wrap. Bytes read off a pipe are not UTF-8
// because a Go string holds them.
//
// The rule is deliberately narrower than the one the task name and step keys
// answer to, and matches the arguments instead. Control characters are left
// alone: this is a message a person reads, a wrapped executor failure runs to
// several lines, and a newline inside one is ordinary rather than a sign of a
// malformed record. The 1024-byte bound already answers how much can arrive,
// so no length rule is restated here.
func executorErrorATextColumnCanHold(message string) bool {
	if !utf8.ValidString(message) {
		return false
	}
	for _, char := range message {
		if char == 0 {
			return false
		}
	}
	return true
}

// noLocalChildExit is the exit code the executor carries for work no child
// decided: it is what Result and StepResult are built with before any child
// has run (executor.go), and what both runners open with (process_linux.go,
// process_windows.go). Nothing exited, so there is no code to report, and -1
// is how the executor says that.
const noLocalChildExit = -1

// widestLocallyReportedExit is the largest number a supported runner can hand
// back. Not 255: Linux reports the byte the kernel puts in the wait status, so
// a child there exits between 0 and 255, but Windows reads the process exit
// with GetExitCodeProcess and states the whole DWORD, which is where
// 0xC0000005 and 0xC000013A come from. A local run is read without knowing
// which runner produced it, so the bound is the wider of the two.
//
// Typed int64 rather than an untyped constant: an untyped 1<<32-1 does not fit
// an int on a 32-bit build, and the CLI that produces these records is built
// for the machines developers run it on, not only for amd64.
const widestLocallyReportedExit = int64(1)<<32 - 1

// exitCodesNameAChildThatRan holds every exit code a local run states to a
// number a child could have reported.
//
// Every other door onto these two columns already states this rule. The agent
// path holds a terminal receipt's attempt-level and per-step codes to the same
// two bounds (protocol.checkExitCodesNameAChildThatRan); the board path
// refuses a terminal child exit outside the range a child can report
// (board_hil_completion.go, 0..255 against a *int); and the offline HTTP door
// checks a spooled record before it builds this input
// (server.checkLocalExitCodesNameAChildThatRan). validateLocalRun, which is
// the store's own gate on the same two columns, bounds a step's ordinal, key,
// stamps, duration, digests and byte counts and says nothing about its exit
// code, nor about the run's.
//
// That the HTTP door checks it is not a reason to leave this one silent.
// IngestLocalRun is exported and takes a LocalRunInput, not a spool entry: any
// caller that builds the struct itself reaches these columns without passing
// the offline door at all, and validateLocalRun is what stands between such a
// caller and durable history. The same argument landed namesATextColumnCanHold
// here after the server-side rule, and it holds for a number as much as for a
// name: a door that admits what its own far end cannot interpret is not a
// door.
//
// The column itself will not catch it. local_runs.child_exit_code is a plain
// integer and local_run_steps.child_exit_code is integer NOT NULL, neither
// with a CHECK (0005_offline_sync.sql), so anything an int holds commits. A
// row stating 70000 looks like evidence and answers nothing, and it is read
// later to compare a local run against the agent-path attempt of the same
// task, a comparison between a bounded number and an unbounded one for as
// long as only one side states the rule.
//
// The sentinel itself stays acceptable, unlike on the agent path where an
// attempt no child decided states no code at all. ChildExitCode here is a
// plain int with no way to say nothing, and the executor writes -1 into it for
// a task that ended between steps. A run reporting the sentinel is already
// held elsewhere: validateLocalRun refuses a succeeded run whose code is not
// zero, and the migration states the same CHECK, so the sentinel can only
// arrive beside a non-success result, which is the honest report it is.
func exitCodesNameAChildThatRan(in LocalRunInput) bool {
	if !exitCodeNamesAChild(in.ChildExitCode) {
		return false
	}
	for _, step := range in.Steps {
		if !exitCodeNamesAChild(step.ExitCode) {
			return false
		}
	}
	return true
}

func exitCodeNamesAChild(code int) bool {
	return code >= noLocalChildExit && int64(code) <= widestLocallyReportedExit
}

// argumentsAJSONBColumnCanHold reports whether every argument of a local run
// is text the plane can file unchanged.
//
// validateLocalRun bounded the arguments by COUNT alone: at most 64 of them,
// and nothing about any one. They are not free text on the way out either.
// IngestLocalRun json.Marshals the slice and writes it into
// local_runs.arguments, which is jsonb NOT NULL CHECK jsonb_typeof =
// 'array' (0005_offline_sync.sql), and the two spellings that column cannot
// take were never asked about.
//
// A NUL is the one that fails loudly. json.Marshal encodes it as the escape
// \u0000, which is well-formed JSON and which Postgres jsonb refuses
// outright, so the argument reached the INSERT inside the ingest transaction
// and failed there. That turns a malformed argument into a lost upload of a
// run that otherwise happened, reported as an unavailable store rather than
// as the invalid record it is, which is the same failure the task name and
// the step keys were carrying before namesATextColumnCanHold.
//
// Invalid UTF-8 is the one that fails quietly, and is the worse of the two.
// json.Marshal does not refuse it: it substitutes U+FFFD for each bad byte
// and writes the result. The row commits, the receipt comes back, and the
// arguments on file are not the arguments the task was run with. This is a
// record of a run that already happened, read later to say what was
// executed, so a silently rewritten argument is evidence that has been
// altered by the act of storing it.
//
// Nothing else is refused here. Control characters are left alone
// deliberately, though the task name and step keys refuse them: those are
// identities an operator matches a run by, while an argument is a value that
// was handed to a child process, and a tab or a newline inside one is
// ordinary rather than a sign of a malformed record. Length is left alone
// too, since the count bound and the request's own byte limit already answer
// how much can arrive, and jsonb holds anything that fits those.
func argumentsAJSONBColumnCanHold(arguments []string) bool {
	for _, argument := range arguments {
		if !utf8.ValidString(argument) {
			return false
		}
		for _, char := range argument {
			if char == 0 {
				return false
			}
		}
	}
	return true
}

// Holding a recorded yield sample's request stamp to the transition that ends
// the handoff.
//
// The read already refuses a row this plane's clocks cannot account for
// (invariants.go): both stamps are held to now widened by
// board.MaxClockOffset, because requested_at is the ORDER BY key of that read
// and a row stamped ahead of the reading host sits at the head of every page
// of its cohort. The cutoff bounds only the old side, and a future stamp is
// always inside a window measured backwards from now, so such a row does not
// age out; it holds the head until the clock catches up to it, and because the
// read refuses the page rather than skipping the row, the whole cohort's
// history stays unreadable for as long as that takes. For a host set months
// ahead, that is months of ETAs falling back to declared bounds.
//
// Nothing stopped that row being written. The writer's own checks are about
// the row's shape (measured or censored, never both; identity present), and
// the only clock judgement on the way in is board.validateYieldSample, which
// returns as soon as a sample carries an exclusion reason. So:
//
//   - A MEASURED row is already covered, by arithmetic rather than by a rule
//     about the request stamp. The neutral time must be after the request and
//     no further ahead of the terminal event than MaxClockOffset, so a request
//     stamp beyond that horizon leaves no neutral time that can satisfy both.
//   - A CENSORED row is not covered at all. Its request stamp is copied from
//     the lease and written untouched, and a lease carries the stamp of
//     whichever plane host recorded the yield REQUEST, which is not the host
//     committing the end of the handoff. Two hosts, two clocks, and the plane
//     already names what it tolerates between them.
//
// So the rule is applied on the way in, to the stamp that survives every
// exclusion, against the transition's own time. It is the same horizon the
// read and the estimator use, deliberately: a row the read would refuse must
// not reach durable history in the first place, because at the read it is
// already too late to do anything but refuse the cohort.
//
// Refusing here fails the transition, which is the stance this recorder
// already takes for a sample it cannot file (a row neither measured nor
// censored, a row missing its identity) and the stance board.validateYieldSample
// takes for a neutral time in the future. A handoff whose own request stamp
// this host cannot account for is that same finding arriving one stamp earlier.

// endOfHandoff returns the time of the first event that ends this lease's
// handoff one way or the other.
//
// It re-derives what board.YieldSampleFor derived to build the sample, which
// is the derive-twice shape this seam uses elsewhere: the store cannot see
// board's own choice, and a stamp taken from anywhere else in the transition
// would judge the request against an event that did not end the handoff. Only
// the first counts, for the reason board gives: a transition that releases one
// lease and grants the next must not let the new grant describe the old
// lease's handoff.
func endOfHandoff(leaseID string, events []board.Event) (time.Time, bool) {
	for _, candidate := range events {
		if candidate.LeaseID != leaseID {
			continue
		}
		switch candidate.Kind {
		case board.LeaseReleased, board.LeaseExpired, board.RecoveryNeeded,
			board.BoardQuarantined, board.YieldCleared:
			return candidate.At, true
		}
	}
	return time.Time{}, false
}

// yieldRequestStampFitsTheTransition refuses a sample whose request stamp runs
// further ahead of the transition ending the handoff than the plane's own
// clock tolerance allows.
func yieldRequestStampFitsTheTransition(row yieldSampleRow, events []board.Event) error {
	ended, found := endOfHandoff(row.LeaseID, events)
	if !found {
		// Unreachable through the recorder, which files nothing without a
		// terminal event. Named rather than assumed, because the alternative
		// is judging a request stamp against the zero time and refusing every
		// row ever written.
		return fmt.Errorf("%w: yield sample %s has no transition to be judged against", ErrConflict, row.LeaseID)
	}
	if ended.IsZero() {
		return fmt.Errorf("%w: yield sample %s ends on an unstamped event", ErrConflict, row.LeaseID)
	}
	// The same horizon the read and the estimator use, so the three cannot
	// disagree about which stamps are believable.
	if row.RequestedAt.After(ended.Add(board.MaxClockOffset)) {
		return fmt.Errorf("%w: yield sample %s is requested after the transition that ends it", ErrConflict, row.LeaseID)
	}
	return nil
}

// Holding a stored yield sample to the clock the history was read against.
//
// The read bounds its scan on one side only: yieldHistoryCutoff drops rows
// requested too long ago, and nothing bounds a row stamped ahead of the host
// doing the reading. Both stamps on a sample come from whichever plane host
// handled that handoff, through the board transaction that committed it, so
// the reader and the writer are not the same clock and the plane already says
// so: board.MaxClockOffset is the offset the fence tolerates between two hosts
// of this control plane, and the estimator reuses it when it refuses a
// measured handoff that reaches neutral in the future.
//
// That refusal leaves two doors open, and requested_at is the ORDER BY key of
// this read, so a row stamped ahead of the plane sits at the head of every
// page of its cohort and stays inside the cutoff window until the clock
// catches up to it, which for a badly-set host is months.
//
//   - A CENSORED row is exempt from the estimator's check entirely
//     (validateYieldSample returns early on a nonempty exclusion reason,
//     deliberately, because a request that never reached neutral has no
//     neutral time to judge). Nothing else looks at its request stamp. It is
//     counted into the Censored total that Provenance prints beside the ETA,
//     where a person reads it as evidence that this board keeps failing to
//     hand off.
//   - A MEASURED row's request stamp is never compared to now at all. The
//     pair check catches the ordinary case, because a neutral time after a
//     future request is itself in the future, but it catches it one layer
//     later and reports it as a broken estimate for the whole cohort rather
//     than as the one unusable row it is.
//
// So the rule is applied here, at the read, to every row and to both stamps,
// and it is loud for the reason yieldSampleFrom is loud: a row this plane's
// own clocks cannot account for means the history and the host disagree, and
// quietly dropping it hides that from the line the requester is shown.

// yieldSampleFitsTheClock refuses a stored row stamped further ahead of the
// reading host than the plane's own clock tolerance allows.
func yieldSampleFitsTheClock(row yieldSampleRow, now time.Time) error {
	if now.IsZero() {
		return fmt.Errorf("%w: yield sample needs the current time to be judged against", ErrInvalid)
	}
	// The same horizon the estimator uses, so the read and the estimate
	// cannot disagree about which stamps are believable.
	horizon := now.Add(board.MaxClockOffset)
	if row.RequestedAt.After(horizon) {
		return fmt.Errorf("%w: stored yield sample %s is requested in the future", ErrConflict, row.LeaseID)
	}
	// A censored row carries no neutral time and is judged on its request
	// stamp alone; a zero stamp here is the absence of a measurement, not a
	// stamp from 1970.
	if !row.NeutralAt.IsZero() && row.NeutralAt.After(horizon) {
		return fmt.Errorf("%w: stored yield sample %s reaches neutral in the future", ErrConflict, row.LeaseID)
	}
	return nil
}

// namesATextColumnCanHold reports whether an identity string a local run is
// filed under is text this store can actually write and a reader can read
// back. validateLocalRun bounded both of them by LENGTH alone: a task name is
// asked to be 1..128 bytes with no surrounding whitespace, a step key to be
// 1..128 bytes and unique within the run, and every byte in between was
// accepted. A name carrying a NUL, a newline, an escape sequence, or bytes
// that are not valid UTF-8 at all passed the gate.
//
// The migrations bound the same two columns the same way and no further:
// local_runs.task_name and local_run_steps.step_key are text CHECK (length
// BETWEEN 1 AND 128) (0005_offline_sync.sql), and a Postgres text column holds
// no NUL byte and no invalid UTF-8 whatever its length. So those two spellings
// were not refused at the gate that exists to refuse them; they reached the
// INSERT inside the ingest transaction and failed there, which turns a
// malformed name into a lost upload of a run that otherwise happened, reported
// as an unavailable store rather than as the invalid record it is.
//
// The rest of the control range is the reading half. These are the strings an
// operator matches a local run by, in history output and on the command line,
// and a key carrying a newline reads as two steps in anything line-oriented
// while one carrying an escape sequence rewrites the terminal that prints it.
// C1 is refused with C0 for the same reason the agent boundary refuses it
// (protocol, stepNameCanBeFiled): a name that renders as nothing is a name no
// one can match by reading it, and these keys are compared byte for byte
// against the rows already stored.
//
// The rule states what the store requires rather than borrowing the catalog's
// far narrower alphabet. Every honest record's task name and step keys come
// from a reviewed definition (server/offlineInput matches both against the
// catalog before building the input), but LocalRunInput is an exported struct
// and validateLocalRun is the store's own door: it should enforce its own
// contract rather than inherit it from whoever built the input, which is the
// same reason ValidateArtifactSet stopped trusting its caller to hand it one
// attempt.
func namesATextColumnCanHold(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}
	for _, char := range value {
		if char < 0x20 || char == 0x7f || (char >= 0x80 && char <= 0x9f) {
			return false
		}
	}
	return true
}
