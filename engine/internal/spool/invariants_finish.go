// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package spool

import (
	"errors"
	"fmt"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/bsikar/ra8-ci/engine/internal/executor"
)

// measuredClockDisagreement is how far a reported duration may exceed the span
// of the stamps it arrives with before the two are a contradiction rather than
// two clocks disagreeing. The executor measures a duration from monotonic
// readings and stamps the same work with wall clock values, so the two differ
// by a small amount on every real run. Five seconds is the allowance this tree
// already fixes for exactly this comparison, in store.localClockDisagreement
// and in syncclient.uploadedClockDisagreement, so the freeze states the number
// those state rather than inventing a third one.
const measuredClockDisagreement = 5 * time.Second

// errUnmeasuredDuration names the one thing this rule refuses: a result handed
// to Finish stating that the attempt took longer than the window it ran in.
var errUnmeasuredDuration = errors.New("execution result states a duration no run measured")

// checkTheDurationWasMeasured holds the attempt's own duration to the window
// the attempt ran in, at the freeze.
//
// The freeze reads a great deal about each STEP: checkStepWindowsFitTheRecord
// holds every step's duration to the record's envelope, and the sweep holds
// each step's duration to its own stamps. Nothing on this host has ever read
// the one number the attempt states about itself. Result.Duration is what lands
// in local_runs.duration_ns and in every later account of how long the work
// took, and server.offlineInput takes an upload's own number as given rather
// than re-deriving it from the stamps.
//
// THE RULE is the store's, restated rather than imported
// (store.checkLocalRunDurations by way of checkLocalDurationFitsStamps): a
// duration may not be negative, and may not exceed the span of the stamps it
// arrives with by more than the clock allowance.
//
// The rule is one-sided on purpose, and that is the part worth keeping. A
// duration SHORTER than its span is ordinary: the stamps bracket the whole
// attempt while the duration may measure the child alone, and an attempt that
// came apart before the executor could measure anything carries no duration at
// all. Only a duration LONGER than the window that bounds it is a
// contradiction, because no clock reports more elapsed time than passed between
// the two readings it was measured from.
//
// This is the FREEZE, not the sweep, and the cut between them is the same one
// every door in this file's neighbourhood states: the sweep judges a record
// read back OFF DISK, where an older build's file or an edited one can say
// anything; this one judges what the executor in this process just handed over,
// before the bytes are written, so the outbox never holds the number in the
// first place. Refused at the sweep instead, the record is read, posted,
// refused with an opaque 400 and left in the outbox, and every unsynced record
// behind it waits on every pass.
//
// DELIBERATELY NOT judged against time.Now: the bound is read off the record
// alone, because this host's clock is the thing under suspicion and a freeze
// that compared against it would refuse honest records on a box whose clock had
// stepped. invariants_envelope.go and invariants_execution.go
// state the same principle.
//
// DELIBERATELY NOT the per-step durations: checkStepWindowsFitTheRecord already
// holds each of those to the record, and stating the rule twice would report
// one record under two errors.
func checkTheDurationWasMeasured(result executor.Result) error {
	if result.Duration < 0 {
		return fmt.Errorf("%w: the attempt states a duration of %s",
			errUnmeasuredDuration, result.Duration)
	}
	if result.StartedAt.IsZero() || result.EndedAt.IsZero() {
		return nil
	}
	span := result.EndedAt.Sub(result.StartedAt)
	if result.Duration-span > measuredClockDisagreement {
		return fmt.Errorf("%w: the attempt states %s between stamps %s apart",
			errUnmeasuredDuration, result.Duration, span)
	}
	return nil
}

// errResultNamesAnotherTask names the one thing this rule refuses: a result
// handed to Finish that says it ran a task other than the one the record was
// frozen for.
var errResultNamesAnotherTask = errors.New("execution result names another task")

// checkTheResultNamesTheFrozenTask holds the executor's own word against the
// record's, at the freeze.
//
// A terminal record states its task twice. Entry.Task is frozen before the
// first command runs and held there by every door this package has: Begin
// writes it, checkFinishMatchesStart refuses a terminal record stating a
// different one, and Pending re-applies that rule against the start record on
// disk. Result.TaskName is the executor's own account of what it ran, filled at
// the far end of the attempt by runReviewed from the task it was handed, and
// until now nothing on this host read it back. checkFinishMatchesStart cannot
// catch this: it compares the finishing ENTRY to the started one, and the
// result is a separate argument that never takes part in that comparison.
//
// So the two can disagree and the record is written anyway. The ordinary way it
// happens is not an attack: Result is a value the caller hands to Finish, so a
// caller looping over reviewed tasks and reusing one result variable, or
// finishing the previous attempt's result against a retried record, produces an
// honest-looking terminal record naming two different tasks. The run row is
// keyed on Entry.Task while the result carrying the other name is the evidence
// filed under it, and a reader later asking what the attempt actually executed
// has two answers and no way to choose.
//
// This is the FREEZE, not the sweep, and the two doors are not the same door.
// checkUploadedResultNamesItsTask judges a record read back OFF DISK, where an
// older build's file or an edited one can say anything at all; this one judges
// what the executor in this process just handed over, before the bytes are
// written, so the outbox never holds the pair in the first place. Refused at
// the sweep instead, the record is read, posted, refused with an opaque 400 and
// left in the outbox, and every unsynced record behind it waits on every pass.
//
// An EMPTY TaskName is deliberately acceptable, matching the server
// (offlineInput refuses the pair only when the result names something) rather
// than being stricter than it. A result carrying no name claims nothing about
// what ran, and the one place that shape is written on purpose is an attempt
// that came apart before the executor filled it in; refusing it here would
// throw away the only account history gets of that failure. This door judges a
// disagreement, not an omission.
func checkTheResultNamesTheFrozenTask(entry Entry, result executor.Result) error {
	if result.TaskName == "" || result.TaskName == entry.Task {
		return nil
	}
	return fmt.Errorf("%w: the record was frozen for %q, the result states %q",
		errResultNamesAnotherTask, entry.Task, result.TaskName)
}

const (
	// maxMeasurableSteps is the store's own ceiling on how many steps one
	// local run may file (store.validateLocalRun, len(in.Steps) > 128).
	maxMeasurableSteps = 128
	// maxMeasuredStepNameBytes is the store's own ceiling on a step key, in
	// BYTES rather than runes, because the column is sized in bytes.
	maxMeasuredStepNameBytes = 128
)

// errUnnameableStep names the one thing this rule refuses: a result handed to
// Finish whose steps cannot be told apart in the row the plane files them in.
var errUnnameableStep = errors.New("execution result states a step the plane cannot name")

// checkEachStepCanBeNamed holds a result's steps to names the plane can file,
// at the freeze.
//
// The freeze already asks what each step MEASURED (checkTheEvidenceWasMeasured,
// checkTheExitsWereReported) and how it STOPPED (checkEachStepEndedOneWay), and
// has never asked who the step IS. server.offlineInput copies StepResult.Name
// into store.LocalStepInput.Key verbatim (offline.go:161) and that key is the
// row's whole identity: it is what an operator reads back, what a later run is
// compared against, and the only thing distinguishing one row of local_steps
// from the next.
//
// THE RULE, and it is the store's rather than a new one
// (store.validateLocalRun, local_sync.go:227-228): at most 128 steps, each key
// 1 to 128 bytes, no two keys the same, and each key text a text column can
// hold, which is valid UTF-8 with no C0 control, no DEL and no C1. The bound is
// bytes, so 128 two-byte runes is over it.
//
// This is the FREEZE, not the sweep, and the two doors are not the same door.
// checkUploadedStepsAreOnesThePlaneWillFile judges a record read back OFF DISK,
// where an older build's file or an edited one can say anything at all; this one
// judges what the executor in this process just handed over, before the bytes
// are written, so the outbox never holds the claim in the first place. Refused
// at the sweep instead, the record is read, posted, refused with an opaque 400
// and left in the outbox, and every unsynced record behind it waits on every
// pass.
//
// DELIBERATELY NOT the comparison against the reviewed definition that
// server.offlineInput makes (step.Name != definition.Steps[i].Name, more steps
// than the definition has). That needs the catalog, which a spooled record
// carries only the digest of, so a freeze guessing at it would refuse evidence
// the plane would have taken. DELIBERATELY NOT the ordinal either: offlineInput
// assigns it from its own loop index, so nothing here states one to be wrong
// about.
func checkEachStepCanBeNamed(result executor.Result) error {
	if len(result.Steps) > maxMeasurableSteps {
		return fmt.Errorf("%w: the result states %d steps, more than the %d the plane files",
			errUnnameableStep, len(result.Steps), maxMeasurableSteps)
	}
	seen := make(map[string]int, len(result.Steps))
	for i, step := range result.Steps {
		if len(step.Name) == 0 {
			return fmt.Errorf("%w: %s states no name at all", errUnnameableStep, namedStepOf(result, i))
		}
		if len(step.Name) > maxMeasuredStepNameBytes {
			return fmt.Errorf("%w: %s states a name of %d bytes, over the %d the plane files",
				errUnnameableStep, namedStepOf(result, i), len(step.Name), maxMeasuredStepNameBytes)
		}
		if !stepNameThePlaneCanFile(step.Name) {
			return fmt.Errorf("%w: %s states a name no text column can hold",
				errUnnameableStep, namedStepOf(result, i))
		}
		if first, ok := seen[step.Name]; ok {
			return fmt.Errorf("%w: %s states the name step %d already stated",
				errUnnameableStep, namedStepOf(result, i), first)
		}
		seen[step.Name] = i
	}
	return nil
}

// stepNameThePlaneCanFile restates store.namesATextColumnCanHold: valid UTF-8,
// no C0 control, no DEL, no C1. It is restated rather than imported so this
// package does not depend on the store to freeze a local record.
func stepNameThePlaneCanFile(name string) bool {
	if !utf8.ValidString(name) {
		return false
	}
	for _, char := range name {
		if char < 0x20 || char == 0x7f || (char >= 0x80 && char <= 0x9f) {
			return false
		}
	}
	return true
}

// errContradictoryEnding names the one thing this rule refuses: a result
// handed to Finish stating a step that both ran out of time and was called
// off.
var errContradictoryEnding = errors.New("execution result states a step that ended two ways at once")

// checkEachStepEndedOneWay holds every step to one ending at the freeze.
//
// A step says how it stopped with two independent booleans, TimedOut and
// Cancelled, and Finish wrote both into the outbox having read neither. The
// executor sets them apart: TimedOut is the step's own deadline expiring,
// Cancelled is the run's context going away, and the child is reaped once by
// whichever happened first. A step claiming both describes no run this build
// could have performed.
//
// THE RULE, and it is the store's rather than a new one
// (store.validateLocalRun, local_sync.go:231): not both of a step's two
// endings at once. Both flags are written into local_steps and read back as
// the reason the step stopped, so a row stating both answers the question it
// exists to answer with a contradiction.
//
// This is the FREEZE, not the sweep, and the two doors are not the same door.
// checkUploadedStepEndingsAreOnesThePlaneFiles judges a record read back OFF
// DISK, where an older build's file or an edited one can say anything at all;
// this one judges what the executor in this process just handed over, before
// the bytes are written, so the outbox never holds the claim in the first
// place. Refused at the sweep instead, the record is read, posted, refused
// with an opaque 400 and left in the outbox, and every unsynced record behind
// it waits on every pass.
//
// DELIBERATELY NOT the attempt-level pair, the same cut the sweep's door
// makes. server.offlineInput does not refuse a result that is both, it
// CHOOSES: its switch reads TimedOut first and files the attempt as timed_out
// (offline.go:129-131). Refusing it here would throw away a completed run's
// only account of itself over a pair the plane knows how to read.
func checkEachStepEndedOneWay(result executor.Result) error {
	for i, step := range result.Steps {
		if step.TimedOut && step.Cancelled {
			return fmt.Errorf("%w: %s states it both ran out of time and was called off",
				errContradictoryEnding, namedStepOf(result, i))
		}
	}
	return nil
}

// errUnfilableError names the one thing this rule refuses: an executor error
// frozen into a terminal record that no plane can file the run with.
var errUnfilableError = errors.New("local run error the plane will not file")

// checkTheErrorIsOneThePlaneWillFile holds the message a failing run is filed
// with to the two spellings a text column cannot hold at any length.
//
// This is the third string at this pair of doors to be left to the column
// that holds it, after the arguments and the three identities, and it is the
// one with the strongest claim to being stated on the host. Finish writes
// runErr.Error() into entry.Error and looks at nothing about it. Every other
// string in a local record is chosen from a reviewed definition or read off
// the checkout; this one is whatever a failing executor wrapped into an
// error, and a child's own output is an ordinary thing to wrap. Bytes read
// off a pipe are not UTF-8 because a Go string holds them.
//
// IngestLocalRun writes the string straight into local_runs.executor_error,
// text NOT NULL DEFAULT ” (0005_offline_sync.sql), and a Postgres text
// column holds no NUL and no invalid UTF-8 whatever its length.
// store.executorErrorATextColumnCanHold says so at the far end and states
// what it costs: refused there, the two spellings reach the INSERT inside the
// ingest transaction and fail there, so the operator reads an unavailable
// store rather than the invalid record it is.
//
// Refusing at Finish is what the timing is worth. The record is already
// written by the time this message exists, so nothing here saves the work;
// what it saves is the outbox. syncclient.SyncPending returns on the first
// upload that is not 200, and Pending re-offers a record until a synced
// marker sits beside it, so one unfilable record at the front holds every
// record behind it on that pass and on every pass after. Refused here, the
// failure is named on the host, in the moment, against the run that produced
// it, instead of surfacing weeks later as an unavailable store on the first
// pass that finally reaches one.
//
// DELIBERATELY NOT A LENGTH RULE, though the far end has one:
// validateLocalRun bounds the field at 1024 bytes. Length is different in
// kind from the two spellings above. A message too long is refused cleanly by
// that door as the invalid record it is, with the field named, and it is
// caught earlier still by syncclient's own record-size door, which stops an
// oversized record before the request and leaves it in the outbox to be read.
// A record carrying a long but readable message is therefore evidence someone
// can still act on, and refusing it here would throw away a completed run's
// only account of itself over text a person could have read. The NUL and the
// invalid byte have no such reading anywhere.
//
// DELIBERATELY NOT a claim about WHEN a message may be present. A non-empty
// error makes offlineInput classify the run "incomplete_evidence", and the
// column's CHECK refuses an error beside a success, but that verdict is the
// server's to reach from the record as a whole; this door judges the text and
// nothing else.
func checkTheErrorIsOneThePlaneWillFile(message string) error {
	if !utf8.ValidString(message) {
		return fmt.Errorf("%w: the message is not valid UTF-8", errUnfilableError)
	}
	for _, char := range message {
		if char == 0 {
			return fmt.Errorf("%w: the message holds a NUL", errUnfilableError)
		}
	}
	return nil
}

// errUnmeasuredEvidence names the one thing this rule refuses: a result
// handed to Finish whose per-step log evidence no run of this build could
// have measured.
var errUnmeasuredEvidence = errors.New("execution result states log evidence no run measured")

// checkTheEvidenceWasMeasured holds each step's log evidence at the freeze.
//
// A step carries no logs, only two digests and two byte counts, and they are
// the whole of what durable history can say about what a step printed:
// server.offlineInput copies StdoutSHA256, StderrSHA256, StdoutBytes and
// StderrBytes into store.LocalStepInput verbatim and re-derives none of them.
// Finish took the executor's result by value, stored its address and wrote it
// out without looking at any of the four.
//
// They come from one place, executor.runStep's digestWriter: a lowercase hex
// SHA-256 beside the count of the bytes it covered, both written for every
// step including a silent one (the digest of nothing is still a digest). So a
// digest of another shape, or a negative count, was produced by no run this
// build performed, and writing it into the outbox freezes a claim about a
// step's output that nothing downstream can repair.
//
// THE RULE, and it is the store's rather than a new one
// (store.validateLocalRun, local_sync.go:232-233): 64 lowercase hex per
// stream, both counts at or above zero.
//
// This is the FREEZE, not the sweep, and the two doors are not the same door.
// checkUploadedLogEvidenceWasMeasured judges a record read back OFF DISK,
// where an older build's file or an edited one can say anything at all; this
// one judges what the executor in this process just handed over, before the
// bytes are written, so the outbox never holds the claim in the first place.
// A record this build wrote cannot be refused by either: an honest step
// carries a digest and a count by construction.
//
// DELIBERATELY NOT the count-against-digest comparison: a count of zero
// beside the digest of nothing is the only pair this package could check
// without the bytes, and the server states that rule in full
// (checkLocalStepCountsAgreeWithTheDigest) where the whole record is in hand.
// Restating half of it here would refuse nothing the shape rule does not
// already catch.
func checkTheEvidenceWasMeasured(result executor.Result) error {
	for i, step := range result.Steps {
		named := namedStepOf(result, i)
		for _, stream := range []struct {
			name   string
			digest string
			count  int64
		}{
			{"stdout", step.StdoutSHA256, step.StdoutBytes},
			{"stderr", step.StderrSHA256, step.StderrBytes},
		} {
			if !hexDigest(stream.digest, 64) {
				return fmt.Errorf("%w: %s states a %s digest %q that is not a 64-hex SHA-256",
					errUnmeasuredEvidence, named, stream.name, stream.digest)
			}
			if stream.count < 0 {
				return fmt.Errorf("%w: %s states %d bytes of %s",
					errUnmeasuredEvidence, named, stream.count, stream.name)
			}
		}
	}
	return nil
}

// namedStepOf names a step of a result that is not yet part of a record, so
// the refusal above can point at the same step the operator sees in the log.
func namedStepOf(result executor.Result, i int) string {
	if i < len(result.Steps) && result.Steps[i].Name != "" {
		return fmt.Sprintf("step %d %q", i, result.Steps[i].Name)
	}
	return fmt.Sprintf("step %d", i)
}

// noReportedChildExit is the exit code the executor carries for work no child
// decided: what a Result and a StepResult are built with before anything has
// run, and what a step the context outlived keeps (executor.go). It stays
// acceptable here, because a record has no optional field to leave a code out
// of and the executor writes the sentinel to say a child never exited.
const noReportedChildExit = -1

// widestReportableExit is the largest number a supported runner can hand back.
// Not 255: Linux reports the byte the kernel puts in the wait status, but
// Windows reads the whole DWORD out of GetExitCodeProcess, which is where
// 0xC0000005 comes from, and a record is frozen without knowing which runner
// wrote it. Typed int64 because an untyped 1<<32-1 does not fit an int on a
// 32-bit build, and this CLI is built for the machines developers run it on.
const widestReportableExit = int64(1)<<32 - 1

// errUnreportableExit names the one thing this rule refuses: a result handed
// to Finish stating an exit code no runner could have read out of a child.
var errUnreportableExit = errors.New("execution result states an exit no runner could report")

// checkTheExitsWereReported holds the attempt's exit code and every step's at
// the freeze.
//
// A result states exit codes twice over, once for the attempt and once per
// step, and Finish took the executor's result by value, stored its address and
// wrote it out having looked at neither. They are the numbers durable history
// answers "did this pass" from: server.offlineInput copies the attempt's into
// store.LocalRunInput.ChildExitCode and each step's into
// store.LocalStepInput.ExitCode, and neither column carries a CHECK
// (0005_offline_sync.sql), so the bound is the only thing between a record and
// a row stating 70000.
//
// THE RULE, and it is the store's rather than a new one
// (store.exitCodesNameAChildThatRan): at or above the sentinel for a child
// that never exited, at or below the widest code a supported runner can read.
//
// This is the FREEZE, not the sweep, and the two doors are not the same door.
// checkUploadedExitsAreOnesARunnerCouldReport judges a record read back OFF
// DISK, where an older build's file or an edited one can say anything at all;
// this one judges what the executor in this process just handed over, before
// the bytes are written, so the outbox never holds the claim in the first
// place. Refused here the operator is told which step and which code while the
// run is still in hand; refused at the sweep the record sits in the outbox and
// every unsynced record behind it waits on every pass. A result this build
// produced cannot be refused by either: both runners open at the sentinel and
// write what they read from the child.
//
// DELIBERATELY NOT the agreement between a code and the rest of the record: a
// zero exit beside a cancelled step, or the sentinel beside a succeeded run,
// is a question about what the attempt MEANS, and the plane answers it where
// the whole record is in hand (store.validateLocalRun refuses a succeeded run
// whose code is not zero, and the migration states the same CHECK). This door
// asks only whether a child could have reported the number.
func checkTheExitsWereReported(result executor.Result) error {
	if err := reportableExit(result.ExitCode, "the result"); err != nil {
		return err
	}
	for i, step := range result.Steps {
		if err := reportableExit(step.ExitCode, namedStepOf(result, i)); err != nil {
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

// errFinishDisagrees names the one thing this rule refuses: a terminal record
// that states something other than what was frozen before the task ran.
var errFinishDisagrees = errors.New("terminal record disagrees with the record frozen before execution")

// checkFinishMatchesStart holds a terminal record to the start record on disk.
//
// Begin and BeginWithMetadata exist to freeze, before the first command runs,
// what the local checkout could actually prove: the reviewed task, the catalog
// digest it was read from, the tier, scope, deadline and arguments that were
// declared for it, and the source identity, whose verification is documented
// as never being upgraded to trusted CI evidence during upload. Finish then
// wrote whatever the caller handed back, and the only thing it asked of the
// frozen record was that its file still existed (an Lstat whose result was
// discarded). Every frozen field therefore travelled through the caller across
// the whole execution, and the terminal record is the one that is uploaded:
// syncclient.SyncPending marshals it as it stands, and the server's
// ingestOffline reads source verification and the snapshot digest straight out
// of it, holding only the task metadata against its own catalog.
//
// So a record that began as an unverified working tree could finish as
// "verified" with a snapshot digest attached, and nothing between the spool
// directory and durable history would disagree: the start record sitting
// beside it on disk said otherwise the whole time and nobody read it. The
// ordinary version is not an attack at all, it is a caller that reuses its
// entry variable and a run whose metadata silently changes shape between the
// two writes.
//
// The comparison is field by field rather than a whole-struct equality so the
// refusal can name what moved, which is the difference between an operator
// reading "terminal record disagrees" and one reading "source verification".
func checkFinishMatchesStart(started, finishing Entry) error {
	for _, field := range []struct{ name, frozen, given string }{
		{"id", started.ID, finishing.ID},
		{"task", started.Task, finishing.Task},
		{"catalog digest", started.CatalogDigest, finishing.CatalogDigest},
		{"tier", started.Tier, finishing.Tier},
		{"scope", started.Scope, finishing.Scope},
		{"source repository", started.Source.Repository, finishing.Source.Repository},
		{"source branch", started.Source.Branch, finishing.Source.Branch},
		{"source commit", started.Source.CommitSHA, finishing.Source.CommitSHA},
		{"source verification", started.Source.Verification, finishing.Source.Verification},
		{"source snapshot digest", started.Source.SnapshotSHA256, finishing.Source.SnapshotSHA256},
	} {
		if field.frozen != field.given {
			return fmt.Errorf("%w: %s", errFinishDisagrees, field.name)
		}
	}
	if started.SchemaVersion != finishing.SchemaVersion {
		return fmt.Errorf("%w: schema version", errFinishDisagrees)
	}
	if started.DeadlineSeconds != finishing.DeadlineSeconds {
		return fmt.Errorf("%w: deadline", errFinishDisagrees)
	}
	if !started.StartedAt.Equal(finishing.StartedAt) {
		return fmt.Errorf("%w: start stamp", errFinishDisagrees)
	}
	if !slices.Equal(started.Args, finishing.Args) {
		return fmt.Errorf("%w: arguments", errFinishDisagrees)
	}
	return nil
}

// errStepOutsideTheRecord names the one thing this rule refuses: a terminal
// record carrying a step whose own window the record's envelope cannot hold.
var errStepOutsideTheRecord = errors.New("terminal record states a step outside the run it reports")

// checkStepWindowsFitTheRecord holds every step inside a terminal record to
// the envelope the record itself states.
//
// checkTerminalRecordCarriesItsRun judges the record: a result is present and
// the record's own stamps, and the executor window inside them, are in order.
// It stops there. The steps the result carries were never looked at by
// anything in this package, and they are uploaded verbatim: SyncPending
// marshals the record as it stands, and offlineInput copies each step's
// StartedAt, EndedAt and Duration straight into store.LocalStepInput.
//
// The ingest end does look, in checkLocalStepIsStated, and refuses a step that
// states no start or no end, one that ended before it started, one stamped
// outside the record's envelope, and a duration that is negative or longer
// than that envelope. Those four refusals depend on nothing but the record, so
// a record carrying such a step is refused on every upload, from every host,
// forever. That is the shape this door already exists for: SyncPending returns
// on the first response that is not 200, so one unusable file at the front of
// the outbox stops a disconnected host from delivering any of the evidence it
// kept, and the operator reads back "upload local <id> returned HTTP 400" with
// no step named.
//
// Refused here it costs the sweep the same pass, but the pass names the file,
// the step and what is wrong with it, which is the whole difference this
// package has already chosen twice. A record this build wrote cannot be
// refused by it: the executor stamps each step while the run is between
// Begin's reading and Finish's, so an honest step sits inside the envelope by
// construction.
//
// The record's envelope is the bound rather than the executor result's, for
// the reason the ingest end gives: the record's two stamps are the only ones
// guaranteed to be stated, while a zero executor window is tolerated all the
// way through. The duration is bounded by the envelope rather than held equal
// to the step's own stamps for the reason given there too, that the executor
// measures it on the monotonic clock while the stamps are wall-clock readings
// of the same instants, so a clock adjustment mid-step makes them disagree
// honestly.
func checkStepWindowsFitTheRecord(entry Entry) error {
	if entry.Result == nil {
		return nil
	}
	if entry.FinishedAt == nil || entry.FinishedAt.IsZero() || entry.StartedAt.IsZero() {
		if len(entry.Result.Steps) == 0 {
			return nil
		}
		return fmt.Errorf("%w: %s cannot be judged against a record stating no envelope",
			errStepOutsideTheRecord, namedStep(entry, 0))
	}
	envelope := entry.FinishedAt.Sub(entry.StartedAt)
	for i, step := range entry.Result.Steps {
		named := namedStep(entry, i)
		switch {
		case step.StartedAt.IsZero() || step.EndedAt.IsZero():
			return fmt.Errorf("%w: %s states no start or no end", errStepOutsideTheRecord, named)
		case step.EndedAt.Before(step.StartedAt):
			return fmt.Errorf("%w: %s ended %s, before it started %s", errStepOutsideTheRecord,
				named, step.EndedAt.UTC(), step.StartedAt.UTC())
		case step.StartedAt.Before(entry.StartedAt):
			return fmt.Errorf("%w: %s began %s, before the record's start stamp %s",
				errStepOutsideTheRecord, named, step.StartedAt.UTC(), entry.StartedAt.UTC())
		case step.EndedAt.After(*entry.FinishedAt):
			return fmt.Errorf("%w: %s ended %s, after the record's finish stamp %s",
				errStepOutsideTheRecord, named, step.EndedAt.UTC(), entry.FinishedAt.UTC())
		case step.Duration < 0 || step.Duration > envelope:
			return fmt.Errorf("%w: %s states a duration of %s, outside the record's %s envelope",
				errStepOutsideTheRecord, named, step.Duration, envelope)
		}
	}
	return nil
}

// namedStep says which step is being refused. The ordinal is what the upload
// and durable history key a step by, and it is stated whatever the name is,
// because a record edited into this state is exactly the one whose step names
// may be missing or repeated.
func namedStep(entry Entry, i int) string {
	name := ""
	if entry.Result != nil && i < len(entry.Result.Steps) {
		name = entry.Result.Steps[i].Name
	}
	if name == "" {
		return fmt.Sprintf("step %d", i)
	}
	return fmt.Sprintf("step %d %q", i, name)
}
