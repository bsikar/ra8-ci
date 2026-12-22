// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package syncclient

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bsikar/ra8-ci/engine/internal/spool"
)

// errUnstatedCatalogDigest is the refusal of a local record that does not name
// the reviewed catalog it was frozen against.
var errUnstatedCatalogDigest = errors.New("local record states no usable catalog digest")

// A record's catalog digest is the only thing on it that says which reviewed
// task list the attempt was begun under. spool.begin freezes it before the
// first command runs and refuses to begin at all without a 64-hex digest
// (`!hexDigest(digest, 64)`), and checkFinishMatchesStart holds the terminal
// record to the start record's copy of it. What neither of those covers is the
// record this sweep actually reads: Pending unmarshals the file on disk, which
// fills whatever the file holds, and every door this package already keeps
// judges some other field.
//
// The far end asks two different questions of it. server.offlineInput compares
// it to the catalog that server is running (`entry.CatalogDigest !=
// cat.Digest()`), which needs that catalog and cannot be asked here. Then
// store.validateLocalRun asks the shape, `hexSHA.MatchString(in.CatalogSHA256)`
// against `^[0-9a-f]{64}$`, before the row is written. Only the second is a
// rule about the record alone, so only the second is restated here.
//
// *** HONESTY: both refusals already happen, so nothing shapeless was reaching
// local_runs.catalog_sha256. What this door buys is where the sweep stops and
// what it says, the same thing every record-only door beside it buys.
// SyncPending turns any non-200 into a returned error that ends the sweep, and
// Pending re-offers a record until a synced marker sits beside it, so one
// record the server will always refuse is read, posted and refused on every
// pass while every record behind it in the outbox waits. The sentence the
// operator reads is "upload local <id> returned HTTP 400", which is also what
// a server that is merely unwell says. Refused here, they are told which
// record and what is wrong with its digest, before the bytes leave the host.
//
// DELIBERATELY NOT a claim about WHICH catalog. A record frozen against a
// catalog this server no longer runs is a real disagreement between two hosts,
// the server is the only party holding both sides of it, and a client that
// guessed at it would refuse evidence the plane would have taken. This door
// asks only whether the record names a digest at all.
func checkUploadedCatalogDigestIsStated(entry spool.Entry) error {
	if !hexOfLength(entry.CatalogDigest, 64) {
		return fmt.Errorf("%w: catalog digest %q is not a 64-hex SHA-256",
			errUnstatedCatalogDigest, entry.CatalogDigest)
	}
	return nil
}

// The three classifications durable history files a local run under. They are
// column constraints, not this build's opinion: migrations/0005_offline_sync.sql
// declares local_runs.tier CHECK (tier IN ('required', 'optional', 'nightly')),
// local_runs.scope CHECK (scope IN ('safe-local-read-only',
// 'safe-local-write-working-tree')) and local_runs.deadline_seconds CHECK
// (deadline_seconds BETWEEN 1 AND 86400), and store.validateLocalRun restates
// all three before the insert.
const (
	minFilableDeadlineSeconds = 1
	maxFilableDeadlineSeconds = 86400
)

var (
	filableTiers  = []string{"required", "optional", "nightly"}
	filableScopes = []string{"safe-local-read-only", "safe-local-write-working-tree"}
)

// errUnfilableClassification is the refusal of a local record classified in a
// way durable history has no column value for.
var errUnfilableClassification = errors.New("local record states a classification the plane cannot file")

// A record states its tier, its scope and its deadline, and this sweep posted
// all three unexamined. spool.BeginWithMetadata freezes them before the first
// command runs, but it asks only that the tier and the scope be non-empty
// (metadata.Tier == "" || metadata.Scope == ""), and the record this sweep
// reads comes back off disk through json.Unmarshal, which fills whatever the
// file holds.
//
// The far end asks twice. server.offlineInput compares all three to the
// reviewed definition (definition.Tier != entry.Tier, definition.Scope !=
// entry.Scope, definition.DeadlineSeconds != entry.DeadlineSeconds), which
// needs that catalog and cannot be asked here. store.validateLocalRun then
// asks the enumerations and the range, which need nothing but the record, and
// those are the two CHECK constraints the columns themselves carry. Only the
// second is restated here, the same cut this package already made for the
// catalog digest: the shape a column can hold is the client's to state, while
// which reviewed task the record matches is the server's.
//
// *** HONESTY: the server and the store both refuse these shapes already, so
// nothing unfilable was reaching local_runs. What the refusal buys is where
// the sweep stops and what it says. SyncPending returns on the first non-200,
// which ends the sweep, and Pending hands a record back until a synced marker
// sits beside it, so one record the plane will always refuse is read, posted
// and refused on every pass while every unsynced record behind it waits. The
// operator reads "upload local <id> returned HTTP 400", which is also what a
// server that is merely unwell says. Refused here they are told which record
// and which classification, before the bytes leave the host that wrote them.
//
// The deadline is judged as a RANGE and never against the record's own
// envelope. A run that overran its deadline is ordinary evidence, and the
// column holds the deadline the task was begun under, not a measurement of
// what happened.
func checkUploadedClassificationIsOneThePlaneFiles(entry spool.Entry) error {
	if !oneOf(entry.Tier, filableTiers) {
		return fmt.Errorf("%w: tier %q is none of %v", errUnfilableClassification, entry.Tier, filableTiers)
	}
	if !oneOf(entry.Scope, filableScopes) {
		return fmt.Errorf("%w: scope %q is none of %v", errUnfilableClassification, entry.Scope, filableScopes)
	}
	if entry.DeadlineSeconds < minFilableDeadlineSeconds || entry.DeadlineSeconds > maxFilableDeadlineSeconds {
		return fmt.Errorf("%w: deadline of %ds is outside the %d to %d the column holds",
			errUnfilableClassification, entry.DeadlineSeconds,
			minFilableDeadlineSeconds, maxFilableDeadlineSeconds)
	}
	return nil
}

func oneOf(value string, allowed []string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

// errResultNamesAnotherTask is the refusal of a local record whose execution
// result names a task other than the one the record was frozen for.
var errResultNamesAnotherTask = errors.New("local record carries a result naming another task")

// A record states its task twice. Entry.Task is frozen before the first
// command runs and held there by every door this outbox has: Begin writes it,
// checkFinishMatchesStart refuses a terminal record that states a different
// one, and Pending re-applies that rule against the start record on disk.
// Result.TaskName is the executor's own word for what it ran, written once at
// the far end of the attempt (executor.runReviewed fills it from the task it
// was handed), and nothing on this host ever reads it back.
//
// So the two can disagree, and only the server notices. offlineInput refuses
// the pair outright (entry.Result.TaskName != "" && != entry.Task, alongside
// its catalog lookup) because the record is the only thing durable history
// gets: the run row is keyed on Entry.Task, while the result carrying another
// name is the evidence filed under it, and a reader later asking what the
// attempt actually executed has two answers and no way to choose.
//
// The ordinary way it happens is not an attack. Result is a value the caller
// hands to Finish, so a caller looping over reviewed tasks and reusing one
// result variable, or retrying a task and finishing the previous attempt's
// result against the new record, produces exactly this: an honest, terminal,
// schema-v2 record with a complete source identity, stamps in order and steps
// inside the envelope, naming two different tasks.
//
// *** HONESTY: the server refuses it either way, so nothing contradictory was
// reaching the database. What the refusal buys is the same thing the
// unstated-identity, envelope and record-size doors buy around it: where the
// sweep stops and what it says. Refused there, the client reads back "upload
// local <id> returned HTTP 400", which is also what a server that is merely
// unwell says, and that error ends the whole sweep. Pending hands a record
// back until a synced marker sits beside it, so the same record is read,
// posted and refused on every pass after it, and every unsynced record behind
// it in the outbox waits behind it forever. Refused here, the operator is told
// which record and which two names, before the bytes leave the host.
//
// An EMPTY TaskName is deliberately acceptable, matching the server rather
// than being stricter than it. A result carrying no name claims nothing about
// what ran, and the one place that shape is written on purpose is a record
// whose attempt came apart before the executor filled it in; refusing it here
// would strand evidence the server would have taken. This door judges a
// disagreement, not an omission.
func checkUploadedResultNamesItsTask(entry spool.Entry) error {
	if entry.Result == nil || entry.Result.TaskName == "" {
		return nil
	}
	if entry.Result.TaskName != entry.Task {
		return fmt.Errorf("%w: record states task %q, result states %q",
			errResultNamesAnotherTask, entry.Task, entry.Result.TaskName)
	}
	return nil
}

// maxFilableSourceBytes is the bound local_runs.repository and
// local_runs.branch carry, restated rather than imported: internal/store
// does not depend on this package and this package depends on it only for
// the receipt type.
const maxFilableSourceBytes = 512

// errUnfilableSource is the refusal of a record naming a source the plane
// has no column to file it under.
var errUnfilableSource = errors.New("local record names a source the plane will not file")

// The identity door beside this one (checkUploadedSourceIdentityIsStated)
// asks whether a record CLAIMS a source at all: a repository that is not
// empty, a 40-hex commit, a verification word, and a snapshot digest
// present or absent to match it. It never asks whether the two free-text
// halves of that claim, the repository and the branch, are text the plane
// can file. Nothing else client-side does either: spool.BeginWithMetadata
// bounds them at the freeze (invariants_begin.go), and that
// is the freeze, not this door, because Pending reads the record back off
// disk through json.Unmarshal, which fills whatever the file holds.
//
// THE RULE, and it is the store's, not a new one
// (store.validateLocalRun, local_sync.go:194-195): the repository is
// 1..512 bytes, the branch is at most 512 bytes and may be empty, and both
// are text a text column can hold (valid UTF-8, no C0 control, no DEL, no
// C1). The empty branch is deliberate on the store's side and kept here: a
// detached checkout names a commit and no branch, and that is an honest
// account of where a run happened rather than a half-formed one.
//
// These two strings are the provenance an operator reads when they ask
// where a run came from, printed beside the commit in durable history. An
// escape sequence in either rewrites the terminal that prints it, and a
// repository longer than the column simply does not arrive.
//
// DELIBERATELY NOT a claim about the SHAPE of either one: no host, no
// owner/name split, no ref-name grammar. The plane files whatever names
// the checkout it read (catalog.VerifyCheckout reports the remote and the
// branch as git states them), so a client inventing a grammar here would
// refuse evidence the plane would have taken. Same cut as the catalog
// digest door (#1956), the classification door (#1957) and the task name
// door (#1960): shape the column can hold here, meaning there.
//
// *** HONESTY: the store refuses every shape below, so nothing ill-formed
// was reaching the column. What the refusal buys is where and how the
// sweep stops. Refused there, the client reads back "upload local <id>
// returned HTTP 400" with no field named, which is also what a server that
// is merely unwell says, and that error ends the whole sweep; Pending
// re-offers the record until a synced marker sits beside it, so the same
// record is posted and refused on every pass and every unsynced record
// behind it waits forever. Refused here, the operator is told which record
// and which field, before the bytes leave the host that wrote them.
func checkUploadedSourceNamesOneThePlaneFiles(entry spool.Entry) error {
	source := entry.Source
	if len(source.Repository) > maxFilableSourceBytes {
		return fmt.Errorf("%w: repository is %d bytes, the plane files %d",
			errUnfilableSource, len(source.Repository), maxFilableSourceBytes)
	}
	if len(source.Branch) > maxFilableSourceBytes {
		return fmt.Errorf("%w: branch is %d bytes, the plane files %d",
			errUnfilableSource, len(source.Branch), maxFilableSourceBytes)
	}
	for _, named := range []struct {
		field string
		value string
	}{{"repository", source.Repository}, {"branch", source.Branch}} {
		if !taskNameThePlaneCanFile(named.value) {
			return fmt.Errorf("%w: %s carries text the plane cannot file", errUnfilableSource, named.field)
		}
	}
	return nil
}

// maxFilableTaskNameBytes is local_runs.task_name's bound, restated rather
// than imported: internal/store does not depend on this package and this
// package does not depend on it for the rule, only for the receipt type.
const maxFilableTaskNameBytes = 128

// errUnfilableTaskName is the refusal of a record naming a task the plane
// has no column to file it under.
var errUnfilableTaskName = errors.New("local record names a task the plane will not file")

// entry.Task is the one identity on a spooled record that names WHAT was
// run, and it is the identity every other door leans on: the result's own
// word for the task is held against it (checkUploadedResultNamesItsTask),
// the terminal record is held against the start record by it
// (spool.checkFinishMatchesStart), and the server looks the reviewed
// definition up BY it (server.offlineInput). The sweep never looked at it.
//
// It is frozen before the first command runs, so nothing after the freeze
// can improve it, and it comes back off disk through json.Unmarshal, which
// fills whatever the file holds. spool.BeginWithMetadata now bounds its
// length and encoding at the freeze (#1952), but a record written by an
// older client, or a file edited between the freeze and the sweep, is read
// by Pending exactly as written.
//
// THE RULE, and it is the store's, not a new one: 1..128 bytes,
// TrimSpace(name) == name, and text a text column can hold
// (store.validateLocalRun, local_sync.go:201-202; namesATextColumnCanHold
// refuses invalid UTF-8, C0 controls, DEL and C1). A name is not free text.
// It is printed beside every local run in history, matched byte for byte
// against the catalog's reviewed definitions, and read back by an operator
// deciding what a run was. A leading space makes two entries out of one
// task in anything that groups by name, and an escape sequence rewrites the
// terminal that prints the history.
//
// DELIBERATELY NOT the comparison the server makes: offlineInput resolves
// the name in that server's catalog and refuses one it does not hold. That
// needs the catalog, so a client guessing at it would refuse evidence the
// plane would have taken. Same cut as the catalog digest door (#1956) and
// the classification door (#1957): shape here, membership there.
//
// *** HONESTY: the store refuses every shape below, so nothing ill-formed
// was reaching the column. What the refusal buys is where and how the sweep
// stops. Refused there, the client reads "upload local <id> returned HTTP
// 400" with no field named, indistinguishable from a server that is merely
// unwell, and that error ends the sweep, so every unsynced record behind it
// in the outbox waits on this pass and on every pass after it. Refused
// here, the operator is told which record and which field.
func checkUploadedTaskNameIsOneThePlaneFiles(entry spool.Entry) error {
	name := entry.Task
	switch {
	case name == "":
		return fmt.Errorf("%w: no task name", errUnfilableTaskName)
	case len(name) > maxFilableTaskNameBytes:
		return fmt.Errorf("%w: task name is %d bytes, the plane files %d",
			errUnfilableTaskName, len(name), maxFilableTaskNameBytes)
	case strings.TrimSpace(name) != name:
		return fmt.Errorf("%w: task name %q is padded with space", errUnfilableTaskName, name)
	case !taskNameThePlaneCanFile(name):
		return fmt.Errorf("%w: task name carries text the plane cannot file", errUnfilableTaskName)
	}
	return nil
}

// taskNameThePlaneCanFile mirrors store.namesATextColumnCanHold: valid
// UTF-8 with no C0 control, no DEL and no C1 control. Text outside ASCII is
// not the thing being refused.
func taskNameThePlaneCanFile(value string) bool {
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

// maxUploadableArguments is local_runs.arguments' count bound, restated
// rather than imported for the same reason every other bound in this
// package is: internal/store does not depend on this package, and a door
// that can only refuse what a live plane would refuse has to know the
// number the plane holds. store.validateLocalRun refuses more than 64.
const maxUploadableArguments = 64

// errUnfilableArguments is the refusal of a record whose arguments the
// plane has no column to file.
var errUnfilableArguments = errors.New("local record carries arguments the plane will not file")

// entry.Args is the last unexamined field the sweep posts that the far end
// judges without a catalog. It is frozen before the first command runs and
// pinned by spool.checkFinishMatchesStart, and spool.BeginWithMetadata now
// holds it at the freeze (#1950). That is the freeze, not the file:
// spool.Pending reads the record back off disk through json.Unmarshal,
// which fills whatever the file holds, so a record written by an older
// client, or a file edited between the freeze and the sweep, is uploaded
// exactly as written. Same argument as the task-name door beside it.
//
// THE RULE, the store's own: at most 64 elements
// (store.validateLocalRun), each valid UTF-8 with no NUL
// (argumentsAJSONBColumnCanHold). IngestLocalRun json.Marshals the slice
// into local_runs.arguments, jsonb NOT NULL CHECK jsonb_typeof = 'array'
// (0005_offline_sync.sql). The two spellings fail differently and the
// quiet one is worse. A NUL marshals to the escape \u0000, well-formed
// JSON that Postgres jsonb refuses outright, so the record dies inside the
// ingest transaction and is reported as an unavailable store rather than
// the invalid record it is. Invalid UTF-8 json.Marshal does not refuse at
// all: it substitutes U+FFFD per bad byte and the row commits, so the
// arguments on file are not the arguments the task was run with, and this
// is a record read later to say what was executed.
//
// DELIBERATELY NARROWER than the server's rule, the same cut the spool
// makes: server.offlineInput calls definition.ValidateArguments, which
// holds the list to the task's own schema and to catalog.ValidArgumentValue
// (printable ASCII, no shell metacharacters). None of that can be said
// here, because a spooled record carries the catalog DIGEST and not the
// catalog, and a client guessing at it would refuse evidence the plane
// would have taken. Tabs, newlines, empty elements and text outside ASCII
// are ordinary inside a value handed to a child process and are accepted,
// each pinned by test.
//
// *** HONESTY: the store refuses both spellings, so nothing unfilable was
// reaching the column. What the refusal buys is where the sweep stops.
// Refused there, the client reads "upload local <id> returned HTTP 400"
// with no field named, indistinguishable from a server that is merely
// unwell, and that error ends the sweep, so every unsynced record behind it
// in the outbox waits on this pass and on every pass after it. Refused
// here, the operator is told which record and which argument.
func checkUploadedArgumentsAreOnesThePlaneWillFile(entry spool.Entry) error {
	if len(entry.Args) > maxUploadableArguments {
		return fmt.Errorf("%w: %d arguments, the plane files %d",
			errUnfilableArguments, len(entry.Args), maxUploadableArguments)
	}
	for i, argument := range entry.Args {
		if !utf8.ValidString(argument) {
			return fmt.Errorf("%w: argument %d is not valid UTF-8", errUnfilableArguments, i)
		}
		if strings.ContainsRune(argument, 0) {
			return fmt.Errorf("%w: argument %d carries a NUL", errUnfilableArguments, i)
		}
	}
	return nil
}

// maxUploadedEnvelope is the longest wall-clock span the control plane's
// offline door will read a record for. It is the server's own bound, not a
// second opinion: server.checkLocalEnvelopeIsStated refuses a record whose
// FinishedAt.Sub(StartedAt) is longer than 25 hours, which is the ceiling
// catalog.ValidateTask holds every reviewed deadline to plus an hour of slack
// for the spool write and for clock skew between the two stamps. The two
// numbers are measurements of the same pair of stamps.
const maxUploadedEnvelope = 25 * time.Hour

// errUnreadableEnvelope is the refusal of a local record whose own stamps the
// offline door will not read.
var errUnreadableEnvelope = errors.New("local record states an envelope the offline door does not read")

// A terminal record's two stamps are the only thing durable history has to say
// how long the attempt took, and the spool writes both from the local host's
// clock without reading them back. spool.Pending already refuses the shape a
// stepped clock produces most often, a finish before the start, and it holds
// the finish stamp of the terminal record equal to the start record's. What it
// does not ask is whether the stamps describe a span at all.
//
// Three shapes survive every door this client already holds a record to. A
// zero StartedAt passes the order rule trivially, because any real finish is
// after the zero time. A zero FinishedAt passes it beside a zero start, and
// Pending only asks that the finish be present, not that it be a time. And a
// span of days or years passes it outright: a start record written before a
// host went offline, or a clock that steps FORWARD between Begin and Finish,
// puts the two stamps as far apart as the correction, and the record is in
// order the whole way.
//
// What the zero costs is stated on the server's own rule: time.Time.Sub
// saturates, so FinishedAt.Sub(zero) is exactly math.MaxInt64 nanoseconds, and
// that is the duration a run would carry in durable history for an attempt the
// record never claimed to have started.
//
// *** HONESTY: the server refuses all three below, so nothing ill-formed was
// reaching the database. What the refusal buys is the same thing the
// unstated-identity and record-size doors buy either side of it: where the
// sweep stops and what it says when it does. Refused there, the client reads
// back "upload local <id> returned HTTP 400", which is also what a server that
// is merely unwell says, and that error ends the whole sweep. Pending hands a
// record back until a synced marker sits beside it, so the same record is read
// again, posted again and refused again on every pass, and every unsynced
// record behind it in the outbox waits behind it forever. Refused here, the
// operator is told which record and which stamp, before the bytes leave the
// host that wrote them.
//
// The bound is judged on the record alone and never against the clock now.
// This host's clock is the one under suspicion, and a rule that read time.Now
// could refuse a record the server would accept, which is the one direction a
// client-side door must not fail in.
func checkUploadedEnvelopeIsReadable(entry spool.Entry) error {
	if entry.FinishedAt == nil || entry.FinishedAt.IsZero() {
		return fmt.Errorf("%w: no finish stamp", errUnreadableEnvelope)
	}
	if entry.StartedAt.IsZero() {
		return fmt.Errorf("%w: no start stamp, so the run's duration is unbounded", errUnreadableEnvelope)
	}
	if span := entry.FinishedAt.Sub(entry.StartedAt); span > maxUploadedEnvelope {
		return fmt.Errorf("%w: the envelope spans %s, over the %s the server reads",
			errUnreadableEnvelope, span, maxUploadedEnvelope)
	}
	return nil
}

// maxUploadedRecordBytes is the largest request body the control plane's
// offline door will read. It is the server's own bound, not a second opinion:
// server.ingestOffline wraps the request body in an http.MaxBytesReader of
// 256<<10 before it reads a byte, and this client posts exactly the marshalled
// record the server counts, so the two numbers are counts of the same bytes.
const maxUploadedRecordBytes = 256 << 10

// errRecordExceedsOfflineDoor is the refusal of a local record larger than the
// server's offline door can read.
var errRecordExceedsOfflineDoor = errors.New("local record is larger than the offline door reads")

// Nothing bounds how big a spooled record gets. Its size is decided by fields
// the local host writes without a ceiling: the reviewed arguments, one step row
// per step carrying two digests and two byte counts, and Error, which is
// whatever text the executor handed back when the attempt came apart. A record
// can therefore be honest, terminal, schema-v2 and carry a complete source
// identity, pass every door this package already holds it to, and still be
// larger than the server will read.
//
// What that costs is not one record. MaxBytesReader makes the server's ReadAll
// fail, so ingestOffline answers HTTP 400 "offline record exceeds limit or is
// unreadable", and SyncPending turns any non-200 into a returned error, which
// ends the sweep where it stands. Pending() hands a record back until a synced
// marker sits beside it, so the oversized record is read again on the next
// pass, marshalled again, posted again, refused again, and every unsynced
// record behind it in the outbox waits behind it again. The outbox stops
// draining at the first record too big to send, permanently, and the sentence
// the operator reads is "upload local <id> returned HTTP 400", which is also
// what a server that is merely unwell says.
//
// *** HONESTY: the record does not become syncable by being refused here. It
// is unsendable either way, and this rule does not shrink, split or drop it.
// What the refusal buys is the same thing the unstated-identity door buys one
// check above: the sweep stops BEFORE the bytes leave the host, and it stops
// naming the record, its size and the bound it missed, so the operator is
// reading a fact about their own outbox rather than a status code from a door
// they cannot see. Stopping rather than skipping is deliberate and matches the
// rest of this package: a record this client cannot honestly upload is refused
// loudly, never sent and never counted quietly into a pile nobody reads.
func checkUploadedRecordFitsTheOfflineDoor(body []byte) error {
	if len(body) > maxUploadedRecordBytes {
		return fmt.Errorf("%w: %d bytes, over the %d the server reads",
			errRecordExceedsOfflineDoor, len(body), maxUploadedRecordBytes)
	}
	return nil
}

const (
	// legacySchemaVersion is the one shape this sweep deliberately leaves on
	// disk: a record begun before source identity was frozen.
	legacySchemaVersion = 1
	// uploadableSchemaVersion is the shape the spool writes today and the only
	// one the server's offline door accepts.
	uploadableSchemaVersion = 2
)

// errUnknownSchemaVersion is the refusal of a local record written in a shape
// this build cannot read.
var errUnknownSchemaVersion = errors.New("local record states a schema version this build does not know")

// The sweep sorted every pending record into two piles by asking one question:
// is the schema version 2? Everything else was counted as Quarantined, a field
// whose own comment says what the pile is ("schema-v1 records remain unsynced,
// never reclassified"), and then skipped.
//
// Only version 1 is that pile. The spool writes exactly two versions, 1 when
// no repository was named and 2 otherwise (spool.begin), so a record carrying
// anything else was not written by this build. The two ways that happens point
// in opposite directions and neither is legacy. A record written by a NEWER
// ra8-ci is a shape whose fields this build cannot be sure it reads correctly;
// the whole point of the version is to say so. A record carrying 0 is a file
// whose schema_version did not survive whatever produced it, so what the rest
// of its fields mean is equally unknown. Both are reported to the operator as
// old records that will never sync, which is a sentence about a decision
// somebody already made, and the outbox is the only place either one exists.
//
// A silent skip is also permanent. Pending() returns a record until a synced
// marker sits beside it, so a version this sweep does not recognise is read,
// counted under the wrong name and left for the next pass to read, count and
// leave again, forever, at a number the operator has no reason to look at.
//
// So the sweep refuses it, names the record and the version, and stops. That
// is the same answer this package already gives a half-formed source identity:
// something it cannot honestly upload is refused HERE, loudly, rather than
// sent or quietly dropped. Stopping the sweep is the fail-closed direction.
// The unknown record is the one thing on this host that nothing else can
// judge, and the records behind it are unharmed by waiting, while every pass
// that continues past it buries it one line deeper in a count that says
// "legacy".
func checkSchemaVersionIsKnown(entry spool.Entry) error {
	switch entry.SchemaVersion {
	case legacySchemaVersion, uploadableSchemaVersion:
		return nil
	default:
		return fmt.Errorf("%w: schema version %d is neither %d nor %d",
			errUnknownSchemaVersion, entry.SchemaVersion, legacySchemaVersion, uploadableSchemaVersion)
	}
}
