// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package syncclient

import (
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/bsikar/ra8-ci/engine/internal/executor"
	"github.com/bsikar/ra8-ci/engine/internal/spool"
)

// errUnfilableAttemptWindow is the refusal of a local record whose execution
// stamps fall outside the record that carries them.
var errUnfilableAttemptWindow = errors.New("local record states an execution window outside its own envelope")

// checkUploadedAttemptWindowFitsTheRecord holds the executor's own two stamps
// to the record's envelope.
//
// A terminal record states its span twice. The envelope, StartedAt and
// FinishedAt, is the spool's: written around the attempt by the same process
// that froze the record. The execution window, Result.StartedAt and
// Result.EndedAt, is the executor's own account of when the work ran. Nothing
// in this client compared them: the envelope door (#1953's neighbour,
// invariants_envelope.go) judges the spool's pair alone, and the step
// window door judges the steps against that same pair, never the attempt.
//
// spool.checkStampsAreInOrder states this rule at the freeze. That is not this
// door: Pending reads the record back off disk through json.Unmarshal, which
// fills whatever the file holds, so a record written by an older client,
// restored from a backup or edited by hand arrives at the sweep having passed
// nothing. Every door in this file exists for that reason.
//
// THE RULE is the server's own clause, offline.go:138-139: when the execution
// states a start at all, that start may not precede the record's start and the
// execution's end may not follow the record's finish. The comparison matters
// because the two pairs are written by different code from the same clock, and
// a record whose executor claims to have run outside the window the spool
// observed describes no attempt this host could have made.
//
// DELIBERATELY NOT the zero-stamp case. An execution stating no start is not
// refused by the far end, it is CLASSIFIED: offlineInput files a record whose
// Result.StartedAt or Result.EndedAt is zero, or whose Error is set, as
// incomplete_evidence (offline.go:127), which is the plane's way of keeping an
// attempt that came apart before the executor could measure it. Refusing it
// here would throw away the one account durable history has of that failure.
//
// *** HONESTY: the server refuses the out-of-window case, so nothing
// ill-formed was reaching the database. What the refusal buys is where the
// sweep stops and what it says when it does. Refused there, the client reads
// back "upload local <id> returned HTTP 400", which is also what a merely
// unwell server says, and that error ends the whole sweep; Pending re-offers
// the record until a synced marker sits beside it, so every record behind it in
// the outbox waits forever. Refused here, the operator is told which stamp,
// before the bytes leave the host that wrote them.
func checkUploadedAttemptWindowFitsTheRecord(entry spool.Entry) error {
	if entry.Result == nil || entry.FinishedAt == nil || entry.Result.StartedAt.IsZero() {
		return nil
	}
	if entry.Result.StartedAt.Before(entry.StartedAt) {
		return fmt.Errorf("%w: execution began %s, before the record's start stamp %s",
			errUnfilableAttemptWindow, entry.Result.StartedAt.UTC(), entry.StartedAt.UTC())
	}
	if entry.Result.EndedAt.After(*entry.FinishedAt) {
		return fmt.Errorf("%w: execution ended %s, after the record's finish stamp %s",
			errUnfilableAttemptWindow, entry.Result.EndedAt.UTC(), entry.FinishedAt.UTC())
	}
	return nil
}

// errContradictoryEnding is the refusal of a record stating a step that both
// ran out of time and was called off.
var errContradictoryEnding = errors.New("local record states a step that ended two ways at once")

// checkUploadedStepEndingsAreOnesThePlaneFiles holds every step to one ending.
//
// A step says how it stopped with two independent booleans, TimedOut and
// Cancelled, and the sweep has never read either: its exit door judges the
// numbers (#1953), its evidence door judges the digests and counts (#1955),
// and its step door judges the names and the count (#1963). The pair was the
// last thing a step states that nothing on this host looks at.
//
// The two cannot both be true of one step. The executor sets them apart:
// TimedOut is the step's own deadline expiring, Cancelled is the run's
// context going away, and the child is reaped once by whichever happened.
// They also mean different things downstream, which is why the far end cares:
// store.validateLocalRun refuses `step.TimedOut && step.Cancelled` outright
// (local_sync.go:231), and both flags are written into local_steps and read
// back as the reason the step stopped.
//
// A record stating both describes no run: the step ran out of time AND was
// called off before it did. It reaches the plane as one more opaque 400, with
// the familiar cost: SyncPending returns on the first response that is not
// 200, so an unfilable record at the front of the outbox holds every record
// behind it on this pass and on every pass after, and the operator reads back
// "upload local <id> returned HTTP 400" with no step and no field named.
//
// DELIBERATELY NOT the attempt-level pair. offlineInput does not refuse a
// result that is both, it CHOOSES: its switch reads TimedOut first, so such a
// record is filed as timed_out rather than rejected (offline.go:129-131).
// Refusing it here would throw away evidence the plane accepts, which is the
// same cut every other door in this package makes. Pinned by
// TestTheAttemptLevelPairIsLeftToTheDoorThatChooses.
func checkUploadedStepEndingsAreOnesThePlaneFiles(entry spool.Entry) error {
	if entry.Result == nil {
		return nil
	}
	for i, step := range entry.Result.Steps {
		if step.TimedOut && step.Cancelled {
			return fmt.Errorf("%w: step %d states it both ran out of time and was called off",
				errContradictoryEnding, i)
		}
	}
	return nil
}

// maxFilableExecutorErrorBytes is local_runs.executor_error's bound,
// restated rather than imported: internal/store does not depend on this
// package and this package does not depend on it for the rule, only for the
// receipt type.
const maxFilableExecutorErrorBytes = 1024

// errUnfilableExecutorError is the refusal of a record carrying a failure
// message the plane has no column wide enough to file it with.
var errUnfilableExecutorError = errors.New("local record carries an executor error the plane will not file")

// entry.Error is the only account durable history keeps of WHY a local
// attempt came apart, and the sweep never looked at it. Finish writes
// runErr.Error() into it and server.offlineInput copies it verbatim into
// store.LocalRunInput.ExecutorError (offline.go:115), which lands in
// local_runs.executor_error, text NOT NULL DEFAULT ” (0005_offline_sync.sql).
// Every other string on a record is chosen from a reviewed definition or
// read off the checkout; this one is whatever a failing executor wrapped
// into an error, and a child's own output is an ordinary thing to wrap.
//
// THE RULE is the store's, restated: at most 1024 bytes, valid UTF-8, no
// NUL (validateLocalRun local_sync.go:208-209, by way of
// executorErrorATextColumnCanHold). A Postgres text column holds no NUL and
// no invalid UTF-8 whatever its length, and this one is bounded on top of
// that.
//
// WHAT THIS DOOR ACTUALLY CATCHES, stated plainly rather than implied. The
// freeze door (spool.checkTheErrorIsOneThePlaneWillFile) already refuses the
// NUL and the invalid byte on this host, and it DELIBERATELY DOES NOT BOUND
// THE LENGTH, on the reasoning that a long but readable message is still
// evidence a person can act on. That leaves the length live here and
// nowhere else on the client: an error of 1025 bytes is frozen willingly,
// passes the record-size door (maxUploadedRecordBytes is 256 KiB, four
// hundred times wider), and is refused by the store, which is the one
// outcome the sweep doors exist to prevent. Note too that json.Unmarshal
// coerces invalid UTF-8 to U+FFFD when Pending reads the record back, so
// the invalid-byte branch below is a cheap restatement for a record this
// process built rather than read; the NUL, which is valid UTF-8 and
// survives \u0000 in JSON, and the length are what genuinely arrive here.
//
// Asked after the record-size door, not beside the record-only doors: a
// message is the one field wide enough to carry a record over the offline
// door by itself, and a record oversized on the whole is reported as that.
//
// The cost of leaving it to the far end is the usual one: the store refuses
// the record inside the ingest transaction, the client reads an opaque
// failure with no field named, and SyncPending returns on it, so every
// unsynced record behind this one in the outbox waits on this pass and on
// every pass after it. Refused here, the operator is told which record and
// which field, and the rest of the outbox goes.
//
// DELIBERATELY NOT a claim about WHEN a message may be present. The store
// refuses an error beside a success (local_sync.go:218), but the server
// never files that pair: offlineInput's switch reads entry.Error != "" first
// (offline.go:127) and classifies the attempt incomplete_evidence, which is
// how a run that came apart before the executor could measure it reaches
// history at all. Refusing it here would throw away that evidence.
func checkUploadedExecutorErrorIsOneThePlaneWillFile(entry spool.Entry) error {
	message := entry.Error
	switch {
	case len(message) > maxFilableExecutorErrorBytes:
		return fmt.Errorf("%w: the message is %d bytes, the plane files %d",
			errUnfilableExecutorError, len(message), maxFilableExecutorErrorBytes)
	case !utf8.ValidString(message):
		return fmt.Errorf("%w: the message is not valid UTF-8", errUnfilableExecutorError)
	}
	for _, char := range message {
		if char == 0 {
			return fmt.Errorf("%w: the message holds a NUL", errUnfilableExecutorError)
		}
	}
	return nil
}

// noReportedChildExit is the exit code the executor carries for work no child
// decided: the value a Result and a StepResult are built with before any child
// has run, and what a step the context outlived keeps (executor.go). It stays
// acceptable here for the same reason the server accepts it, since a spooled
// record has no optional field to leave a code out of.
const noReportedChildExit = -1

// widestReportableExit is the largest number a supported runner can hand back.
// Not 255: Linux reports the byte the kernel puts in the wait status, but
// Windows reads the whole DWORD out of GetExitCodeProcess, which is where
// 0xC0000005 comes from, and a record is uploaded without knowing which runner
// wrote it. Typed int64 because an untyped 1<<32-1 does not fit an int on a
// 32-bit build, and this CLI is built for the machines developers run it on.
const widestReportableExit = int64(1)<<32 - 1

// errUnreportableExit is the refusal of a local record stating an exit code no
// runner could have read out of a child.
var errUnreportableExit = errors.New("local record states an exit no runner could report")

// The record states exit codes twice over: once for the attempt and once per
// step, and this client posted both unexamined. Everything it does ask about a
// record is about identity, stamps, names and size, so a record carrying
// math.MinInt64 or 70000 passed every door here and left the host.
//
// The far end refuses it. server.checkLocalExitCodesNameAChildThatRan holds
// the attempt's code and every step's to these same two bounds before
// offlineInput copies them into LocalRunInput.ChildExitCode and each
// LocalStepInput.ExitCode, and the store restates the rule again at
// validateLocalRun (exitCodesNameAChildThatRan) before the insert. So nothing
// uninterpretable was reaching local_runs.child_exit_code.
//
// *** HONESTY: this refusal changes nothing about what the database holds. It
// buys what the three record-only doors above it buy, and for the same reason:
// where the sweep stops and what it says when it does. Refused there, the
// client reads back "upload local <id> returned HTTP 400", which is also what
// a server that is merely unwell says, and SyncPending turns any non-200 into
// a returned error that ends the whole sweep. Pending hands a record back
// until a synced marker sits beside it, so the same record is read again,
// posted again and refused again on every pass, and every unsynced record
// behind it in the outbox waits behind it on every pass too. Refused here, the
// operator is told which record and which step and which code, before the
// bytes leave the host that wrote them.
//
// Judged on the record alone, needing neither the catalog nor the bytes, which
// is what lets it sit with the other three rather than after the marshal.
func checkUploadedExitsAreOnesARunnerCouldReport(entry spool.Entry) error {
	if entry.Result == nil {
		return nil
	}
	if err := reportableExit(entry.Result.ExitCode, "the record"); err != nil {
		return err
	}
	for _, step := range entry.Result.Steps {
		if err := reportableExit(step.ExitCode, fmt.Sprintf("step %q", step.Name)); err != nil {
			return err
		}
	}
	return nil
}

func reportableExit(code int, subject string) error {
	if code < noReportedChildExit {
		return fmt.Errorf("%w: %s states exit %d, below the code for a child that never exited",
			errUnreportableExit, subject, code)
	}
	if int64(code) > widestReportableExit {
		return fmt.Errorf("%w: %s states exit %d, wider than a runner can read from a child",
			errUnreportableExit, subject, code)
	}
	return nil
}

// errUnmeasuredLogEvidence is the refusal of a local record whose per-step log
// evidence no run on this host could have measured.
var errUnmeasuredLogEvidence = errors.New("local record states log evidence no run could have measured")

// A spooled step carries no logs, by design: it states two digests and two
// byte counts, and those four fields are the whole local evidence that the
// step printed what it printed. This client uploaded all four unexamined.
//
// They come from one place. executor.runStep takes them from digestWriter's
// digest(), which returns a lowercase hex SHA-256 over everything written
// beside the count of those bytes, so a digest of another shape, or a negative
// count, was not produced by any run this plane would recognise. A record can
// still carry one: the fields come back off disk through json.Unmarshal, which
// fills whatever the file holds, and spool.Pending judges the terminal record
// against the start record rather than the shape of what it says.
//
// The far end refuses both shapes (server.checkLocalStepEvidenceIsMeasured,
// and store.validateLocalRun again before the insert), so nothing unmeasured
// was reaching local_run_steps.
//
// *** HONESTY: this refusal changes nothing about what the database holds. It
// buys where the sweep stops and what it says, the same thing the record-only
// doors above it buy. SyncPending turns any non-200 into a returned error that
// ends the whole sweep; Pending hands a record back until a synced marker sits
// beside it, so the same record is read, posted and refused again on every
// pass, and every unsynced record behind it in the outbox waits behind it on
// every pass too. The sentence the operator reads is "upload local <id>
// returned HTTP 400", which is also what a server that is merely unwell says.
// Refused here, they are told which record, which step and which field, before
// the bytes leave the host that wrote them.
//
// The empty output is NOT an exception: the digest of nothing is still a
// digest (e3b0c442...), and that is what a silent step records. Nothing here
// compares a count with a digest; that pair is the server's own rule and needs
// the empty digest spelled out, which this door deliberately does not restate.
func checkUploadedLogEvidenceWasMeasured(entry spool.Entry) error {
	if entry.Result == nil {
		return nil
	}
	for _, step := range entry.Result.Steps {
		if err := logEvidenceWasMeasured(step); err != nil {
			return err
		}
	}
	return nil
}

func logEvidenceWasMeasured(step executor.StepResult) error {
	if !hexOfLength(step.StdoutSHA256, 64) {
		return fmt.Errorf("%w: step %q states stdout digest %q, not a 64-hex SHA",
			errUnmeasuredLogEvidence, step.Name, step.StdoutSHA256)
	}
	if !hexOfLength(step.StderrSHA256, 64) {
		return fmt.Errorf("%w: step %q states stderr digest %q, not a 64-hex SHA",
			errUnmeasuredLogEvidence, step.Name, step.StderrSHA256)
	}
	if step.StdoutBytes < 0 || step.StderrBytes < 0 {
		return fmt.Errorf("%w: step %q states %d stdout and %d stderr bytes",
			errUnmeasuredLogEvidence, step.Name, step.StdoutBytes, step.StderrBytes)
	}
	return nil
}

// uploadedClockDisagreement is how far a step's reported duration may exceed
// the span of the stamps it arrives with before the two are a contradiction
// rather than two clocks disagreeing. The executor measures a step's duration
// from a pair of monotonic readings and stamps the same work with their wall
// clock values, so the two differ by a small amount on every real run. This is
// the store's own allowance, localClockDisagreement in store/local_duration.go,
// restated rather than imported: this package does not depend on the store, and
// the number is the one the whole tree already fixes for this comparison.
const uploadedClockDisagreement = 5 * time.Second

// errUnmeasuredStepWindow is the refusal of a local record whose steps state a
// window no run could have measured.
var errUnmeasuredStepWindow = errors.New("local record states a step window no run could have measured")

// checkUploadedStepWindowsWereMeasured holds every step's two stamps and its
// duration to the record that carries them.
//
// The sweep already asks what each step measured (its exit code, its log
// digests and byte counts) and who each step is (its key, its uniqueness, its
// ending). What it never asked is WHEN, though the step stamps are the fields
// durable history answers "how long did this take" from: server.offlineInput
// copies StartedAt, EndedAt and Duration into LocalStepInput verbatim
// (offline.go:161-162) and re-derives none of them.
//
// spool.checkStepWindowsFitTheRecord states the same rule at the freeze, and
// that is not the same door as this one. Pending reads the record back off disk
// through json.Unmarshal, which fills whatever the file holds, so a record
// written by an older client, restored from a backup, or edited by hand arrives
// at the sweep having passed nothing. Every other door in this file exists for
// that same reason.
//
// THE RULE, the store's own (validateLocalRun local_sync.go:229-231, and
// checkLocalRunDurations): both stamps present, the end at or after the start,
// the step inside the record's own envelope on both sides, the duration not
// negative, and the duration no more than five seconds longer than the span it
// was measured in.
//
// DELIBERATELY NOT the attempt's own duration. The store holds that to the
// record's stamps too, but nothing uploads it: offlineInput computes
// DurationNS from entry.StartedAt and entry.FinishedAt itself (offline.go:114),
// so a Result.Duration disagreeing with the envelope is a number the plane
// never files and refusing it here would throw away a completed run over a
// field durable history does not read.
//
// *** HONESTY: the server refuses all of these, so nothing ill-formed was
// reaching the database. What the refusal buys is where the sweep stops and
// what it says when it does. Refused there, the client reads back "upload local
// <id> returned HTTP 400", which is also what a merely unwell server says, and
// that error ends the whole sweep; Pending re-offers the record until a synced
// marker sits beside it, so the same record is posted and refused on every
// pass and every record behind it in the outbox waits forever. Refused here,
// the operator is told which step and which stamp, before the bytes leave the
// host that wrote them.
//
// The window is judged against the record alone, never against the clock now:
// this host's clock is the one under suspicion, and a rule reading time.Now
// could refuse a record the server would have taken, which is the one direction
// a client-side door must not fail in.
func checkUploadedStepWindowsWereMeasured(entry spool.Entry) error {
	if entry.Result == nil || entry.FinishedAt == nil {
		return nil
	}
	for i, step := range entry.Result.Steps {
		named := uploadedStep(entry, i)
		switch {
		case step.StartedAt.IsZero() || step.EndedAt.IsZero():
			return fmt.Errorf("%w: %s states no start or no end", errUnmeasuredStepWindow, named)
		case step.EndedAt.Before(step.StartedAt):
			return fmt.Errorf("%w: %s ended %s, before it started %s",
				errUnmeasuredStepWindow, named, step.EndedAt.UTC(), step.StartedAt.UTC())
		case step.StartedAt.Before(entry.StartedAt):
			return fmt.Errorf("%w: %s began %s, before the record's start stamp %s",
				errUnmeasuredStepWindow, named, step.StartedAt.UTC(), entry.StartedAt.UTC())
		case step.EndedAt.After(*entry.FinishedAt):
			return fmt.Errorf("%w: %s ended %s, after the record's finish stamp %s",
				errUnmeasuredStepWindow, named, step.EndedAt.UTC(), entry.FinishedAt.UTC())
		case step.Duration < 0:
			return fmt.Errorf("%w: %s states a duration of %s", errUnmeasuredStepWindow, named, step.Duration)
		}
		if span := step.EndedAt.Sub(step.StartedAt); step.Duration-span > uploadedClockDisagreement {
			return fmt.Errorf("%w: %s reports %s between stamps %s apart",
				errUnmeasuredStepWindow, named, step.Duration, span)
		}
	}
	return nil
}

// uploadedStep says which step is being refused. The ordinal is what the upload
// and durable history key a step by, and it is stated whatever the name is,
// because a record edited into this state is exactly the one whose step names
// may be missing.
func uploadedStep(entry spool.Entry, i int) string {
	name := ""
	if entry.Result != nil && i < len(entry.Result.Steps) {
		name = entry.Result.Steps[i].Name
	}
	if name == "" {
		return fmt.Sprintf("step %d", i)
	}
	return fmt.Sprintf("step %d (%q)", i, name)
}

// maxFilableSteps is local_runs' step bound, and maxFilableStepKeyBytes is
// local_steps.key's, both restated rather than imported for the reason every
// other bound in this package is restated: internal/store does not depend on
// this package, and a door that can only refuse what a live plane would
// refuse has to know the numbers the plane holds. store.validateLocalRun
// refuses more than 128 steps and a key outside 1..128 bytes.
const (
	maxFilableSteps        = 128
	maxFilableStepKeyBytes = 128
)

// errUnfilableSteps is the refusal of a record whose steps the plane has no
// rows to file.
var errUnfilableSteps = errors.New("local record carries steps the plane will not file")

// checkUploadedStepsAreOnesThePlaneWillFile holds a record's steps to the
// rows the plane can actually write for them.
//
// The sweep already asks two questions of each step, both about what the step
// measured: the exit code it reports (#1953) and the log evidence it states
// (#1955). It has never asked about the step's own IDENTITY, the one field
// that becomes the row's primary text: executor.StepResult.Name, which
// server.offlineInput copies into store.LocalStepInput.Key verbatim, and it
// has never bounded how MANY steps a record may carry.
//
// Nothing else on this host asks either. spool.checkStepWindowsFitTheRecord
// holds every step's stamps to the record's envelope and stops there, by its
// own account; spool.Pending reads the file back through json.Unmarshal,
// which fills whatever the file holds, so a record written by an older
// client, or a file edited between the freeze and the sweep, is uploaded with
// whatever names and however many steps it states.
//
// THE RULE, the store's own (validateLocalRun): at most 128 steps, each key
// 1..128 bytes, no two keys the same, and each key text a text column can
// hold (valid UTF-8, no C0 control, no DEL, no C1). The names come from the
// reviewed definition on an honest run, so a record this build writes cannot
// be refused here; what this door catches is a record that no longer says
// what a definition said.
//
// DELIBERATELY NOT the comparison server.offlineInput makes, step.Name
// against definition.Steps[i].Name with len(Steps) <= len(definition.Steps).
// That needs the reviewed catalog, which a spooled record carries only the
// DIGEST of, the same cut the catalog-digest door (#1956), the classification
// door (#1957) and the argument door (#1961) each make: a client guessing at
// a catalog it does not hold would refuse evidence the plane would have
// taken. The ordinal is not restated either, for a different reason: nothing
// uploads one. offlineInput assigns it from its own loop index, so it is
// correct by construction and there is no field here to be wrong.
//
// Refused here, the operator reads the step and what is wrong with its name.
// Left to the far end it is the shape this package has now chosen ten times:
// SyncPending returns on the first response that is not 200, so one
// unfilable record at the front of the outbox holds every record behind it
// on this pass and on every pass after, and the operator reads back "upload
// local <id> returned HTTP 400" with no field named.
func checkUploadedStepsAreOnesThePlaneWillFile(entry spool.Entry) error {
	if entry.Result == nil {
		return nil
	}
	if len(entry.Result.Steps) > maxFilableSteps {
		return fmt.Errorf("%w: %d steps, more than the %d the plane files",
			errUnfilableSteps, len(entry.Result.Steps), maxFilableSteps)
	}
	seen := make(map[string]bool, len(entry.Result.Steps))
	for i, step := range entry.Result.Steps {
		switch {
		case step.Name == "":
			return fmt.Errorf("%w: step %d states no name", errUnfilableSteps, i)
		case len(step.Name) > maxFilableStepKeyBytes:
			return fmt.Errorf("%w: step %d names %d bytes, more than the %d the plane files",
				errUnfilableSteps, i, len(step.Name), maxFilableStepKeyBytes)
		case !stepKeyThePlaneCanFile(step.Name):
			return fmt.Errorf("%w: step %d states a name no text column can hold", errUnfilableSteps, i)
		case seen[step.Name]:
			return fmt.Errorf("%w: step %d repeats the name %q", errUnfilableSteps, i, step.Name)
		}
		seen[step.Name] = true
	}
	return nil
}

// stepKeyThePlaneCanFile restates store.namesATextColumnCanHold: valid UTF-8
// with no C0 control, no DEL and no C1 control. A tab or a newline inside a
// column key is refused by the plane, so it is refused here.
func stepKeyThePlaneCanFile(key string) bool {
	if !utf8.ValidString(key) {
		return false
	}
	for _, char := range key {
		if char < 0x20 || char == 0x7f || (char >= 0x80 && char <= 0x9f) {
			return false
		}
	}
	return true
}
