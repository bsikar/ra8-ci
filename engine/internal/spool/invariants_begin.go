// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package spool

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/bsikar/ra8-ci/engine/privatefile"
)

// The classifications durable history files a local run under. They are
// column constraints, not this build's opinion: migrations/0005_offline_sync.sql
// declares local_runs.tier CHECK (tier IN ('required', 'optional', 'nightly'))
// and local_runs.scope CHECK (scope IN ('safe-local-read-only',
// 'safe-local-write-working-tree')), and store.validateLocalRun restates both
// before the insert. Restated here rather than imported: internal/store does
// not depend on this package and this package does not depend on it.
var (
	filableTiers  = []string{"required", "optional", "nightly"}
	filableScopes = []string{"safe-local-read-only", "safe-local-write-working-tree"}
)

// errUnfilableClassification names the one thing this rule refuses: a run
// begun under a tier or a scope the plane has no column value for.
var errUnfilableClassification = errors.New("local run classified in a way the plane will not file")

// checkTheClassificationIsOneThePlaneFiles holds the tier and the scope a run
// is begun under to the values the columns that file them accept.
//
// BeginWithMetadata asks whether a classification was STATED (tier != "",
// scope != "") and bounds the deadline to 1..86400, and it has never asked
// whether the two words it was handed are words the plane files. Everything
// else frozen at Begin is now held to the far end's rule: the arguments
// (invariants_begin.go) and the three identities
// (invariants_begin.go). The classification was the last field
// on the start record taken on trust.
//
// THIS IS THE FREEZE, and the timing is the whole value. tier and scope are
// written into the start record BEFORE the first command runs, and
// checkFinishMatchesStart holds the terminal record to the start record on
// both fields, so a tier the plane will not file cannot be corrected after
// the fact: the run executes, the record is frozen, and the evidence is
// unuploadable forever. Refused here, the caller is told before the work is
// spent, which is the same argument invariants_begin.go makes
// and the reason that door sits at Begin rather than at Finish.
//
// syncclient.checkUploadedClassificationIsOneThePlaneFiles states the same
// rule on the read-back path, and that is a different door: Pending reads a
// record off disk through json.Unmarshal, so a file written by an older
// build or edited by hand arrives at the sweep having passed nothing here.
// Freeze versus read-back is the cut; neither shadows the other.
//
// DELIBERATELY NOT THE DEADLINE. begin already bounds DeadlineSeconds to
// 1..86400, which is the column's whole CHECK, so restating it here would
// report one record under two errors and leave two places to change if the
// bound ever moves.
//
// DELIBERATELY NOT a claim about whether this tier suits this task. The
// reviewed definition decides that, the catalog holds it, and a spooled
// record carries only the digest of the catalog it came from. Membership in
// the column's value set is the whole question here.
func checkTheClassificationIsOneThePlaneFiles(tier, scope string) error {
	if !aValueTheColumnHolds(tier, filableTiers) {
		return fmt.Errorf("%w: tier %q is none of %v", errUnfilableClassification, tier, filableTiers)
	}
	if !aValueTheColumnHolds(scope, filableScopes) {
		return fmt.Errorf("%w: scope %q is none of %v", errUnfilableClassification, scope, filableScopes)
	}
	return nil
}

func aValueTheColumnHolds(value string, allowed []string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

// errRetiredRecordIsNotAFile names the one thing this rule refuses: a receipt
// written against a name that is not the terminal record it retires.
var errRetiredRecordIsNotAFile = errors.New("sync receipt would retire a name that is not a terminal record")

// checkTheRetiredRecordIsAFileThisSpoolWrote holds MarkSynced to the file kind
// every other door in this package already asks about.
//
// A receipt is the only thing that retires evidence, and MarkSynced is the
// only thing that writes one. The condition it asked before writing was that
// the terminal record it names could be stat'ed, and os.Stat answers about
// what a name leads to rather than about the name: it follows a symlink to
// any file anywhere on the host, and it succeeds outright on a directory. So
// the one door in this package that can drop a record for good asked a weaker
// question than the doors that merely read one. readStarted refuses a start
// record that is not a regular file rather than following it, readRegularFile
// does the same for the terminal record and syncReceiptPresent for the
// receipt, all three by Lstat, and invariants_begin.go states why: write
// is the only thing that creates a name under this directory, it writes a
// private temporary file and hard-links it into place, so a name here that is
// not a regular file was not written by this spool.
//
// What the weaker question costs is the loss this outbox exists to prevent,
// one step earlier than receiptRetiresRecord catches it. A directory or a
// symlink standing where <id>.finished.json belongs means the record is not
// there to upload, and a receipt written beside it says the server has it.
// Pending skips a record whose receipt sits beside it before reading anything
// else, so the missing evidence is never named by any later pass: the sweep
// reads clean and a run that happened on a disconnected host is gone. The
// ordinary cause is not an attack. A spool directory restored by a tool that
// rewrites regular files as links to a content store, or a half-finished
// manual recovery that left a directory behind under a name this package
// owns, both reach this door looking exactly like a record to os.Stat.
//
// Refused, it costs the one receipt: MarkSynced says which name is wrong,
// SyncPending reports the upload as unpersisted rather than synced, and the
// record stays pending behind a door that will open once the name under it is
// the file this spool wrote. A missing record is still reported as missing,
// by the Lstat error itself, because that is the same answer os.Stat gave and
// nothing about it was too weak.
func checkTheRetiredRecordIsAFileThisSpoolWrote(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %q is not a regular file", errRetiredRecordIsNotAFile, path)
	}
	return nil
}

// maxLocalRunArguments is the number of arguments the plane files for a local
// run. It is restated here rather than imported: internal/store does not
// depend on this package and this package does not depend on it, and a door
// that can only refuse what a live plane would refuse has to know the number
// the plane holds. store.validateLocalRun refuses len(in.Arguments) > 64
// (local_sync.go), and the catalog cannot produce more in any case: a schema
// binds at most MaxPositionalArguments + MaxFlagArguments = 24 elements.
const maxLocalRunArguments = 64

// errUnfilableArguments names the one thing this rule refuses: an argument
// list frozen into a record that the plane will not file.
var errUnfilableArguments = errors.New("local run arguments the plane will not file")

// checkArgumentsAreOnesThePlaneWillFile holds the arguments frozen before a
// local run to what the far end will accept from the record afterwards.
//
// BeginWithMetadata is the door that freezes reviewed metadata before the
// first command runs, and it reads every other field it is handed: the
// repository, the commit and snapshot digests, the verification word, the
// tier, the scope and the deadline. It said nothing at all about Args, which
// it copies straight into the start record, where checkFinishMatchesStart
// then pins them: the terminal record must carry the same list the start
// record froze, so whatever arrives here is what is eventually uploaded.
//
// Two spellings cannot be filed. store.validateLocalRun bounds the list at 64
// elements, and argumentsAJSONBColumnCanHold refuses a NUL or invalid UTF-8
// in any one of them, because IngestLocalRun json.Marshals the slice into
// local_runs.arguments, jsonb NOT NULL CHECK jsonb_typeof = 'array'
// (0005_offline_sync.sql). A NUL marshals to \u0000, which Postgres jsonb
// refuses outright; invalid UTF-8 is not refused by json.Marshal at all, it
// is silently rewritten to U+FFFD per bad byte, so the arguments on file stop
// being the arguments the task ran with.
//
// The cost of learning that late is the whole point of refusing here. The
// spool exists so a disconnected host keeps its evidence: the attempt is
// frozen, the task runs to completion, the terminal record is written, and
// only when a server is finally reachable does the upload come back 400. At
// that point the work is already spent and unrecoverable, and it is worse
// than one lost record: syncclient.SyncPending returns on the first upload
// that is not 200, so an unfilable record at the front of the outbox ends the
// sweep and holds every record behind it on that pass and on every pass
// after. Refusing at Begin costs a run that could never have been filed and
// reports it on the host, in the moment, naming the argument.
//
// DELIBERATELY NARROWER than the server's rule. offlineInput calls
// definition.ValidateArguments, which holds the list to the task's own schema
// and to catalog.ValidArgumentValue (printable ASCII, no shell
// metacharacters, nothing that looks like a flag). None of that can be said
// here: a spool record carries the catalog DIGEST, not the catalog, so this
// package cannot know which task binds which arguments. What it states is
// only what is true of every task's arguments at every far end, which is the
// two rules the columns themselves impose. A record this door accepts can
// still be refused by the catalog; a record it refuses could never have been
// filed by anything.
func checkArgumentsAreOnesThePlaneWillFile(arguments []string) error {
	if len(arguments) > maxLocalRunArguments {
		return fmt.Errorf("%w: %d arguments, and the plane files at most %d",
			errUnfilableArguments, len(arguments), maxLocalRunArguments)
	}
	for index, argument := range arguments {
		if !utf8.ValidString(argument) {
			return fmt.Errorf("%w: argument %d is not valid UTF-8", errUnfilableArguments, index)
		}
		for _, char := range argument {
			if char == 0 {
				return fmt.Errorf("%w: argument %d holds a NUL", errUnfilableArguments, index)
			}
		}
	}
	return nil
}

const (
	// maxFilableSourceBytes and maxFilableTaskBytes are the lengths the plane
	// files a local run's identities at: local_runs.repository and .branch are
	// text CHECK (length <= 512) and .task_name is text CHECK (length BETWEEN
	// 1 AND 128) (0005_offline_sync.sql), and store.validateLocalRun refuses
	// anything longer before the insert. Restated rather than imported:
	// neither package depends on the other, and a door that can only refuse
	// what a live plane would refuse has to know the numbers the plane holds.
	maxFilableSourceBytes = 512
	maxFilableTaskBytes   = 128
)

// errUnfilableIdentity names the one thing this rule refuses: an identity
// frozen into a start record that the plane will not file the run under.
var errUnfilableIdentity = errors.New("local run identity the plane will not file")

// checkIdentitiesAreOnesThePlaneWillFile holds the three strings a local run
// is filed under to what the far end will accept from the record afterwards.
//
// This is the argument that landed checkArgumentsAreOnesThePlaneWillFile, one
// field over. BeginWithMetadata reads the repository only for being non-empty
// and the branch and the task name not at all, though all three are frozen
// into the start record, pinned there by checkFinishMatchesStart, and carried
// into store.LocalRunInput by offlineInput exactly as written. The plane
// refuses four spellings of them that this door was not asking about: a
// repository or branch over 512 bytes, a task name over 128 or with
// surrounding whitespace, and in any of the three a NUL, a control character
// or bytes that are not valid UTF-8 (namesATextColumnCanHold).
//
// A Postgres text column holds no NUL and no invalid UTF-8 whatever its
// length, so those two reached the INSERT inside the ingest transaction and
// failed there, and the operator read an unavailable store rather than the
// invalid record it was. The rest of the control range is the reading half,
// the same one the store's own rule states: these are the strings an operator
// matches a run by in history output, and a branch carrying a newline reads as
// two rows in anything line-oriented.
//
// Refusing at Begin is what the timing is worth. The spool freezes this
// metadata before the first command and never revises it, so an identity the
// plane will not file makes the run unuploadable from the moment it starts:
// the task runs to completion, the terminal record is written, and the upload
// comes back 400 when a server is finally reachable. syncclient.SyncPending
// returns on the first upload that is not 200, so that record holds every
// record behind it in the outbox on that pass and every pass after. The branch
// is the likeliest of the three to carry something unexpected, since it is
// read from whatever the local checkout says rather than chosen from a
// reviewed definition.
//
// Stated at BeginWithMetadata only, not in begin. A record written by Begin
// carries schema version 1 and no source at all, and offlineInput refuses
// entry.SchemaVersion != 2 outright, so its identities are never filed by
// anything and there is nothing for this rule to protect there.
func checkIdentitiesAreOnesThePlaneWillFile(task string, source SourceIdentity) error {
	if len(task) < 1 || len(task) > maxFilableTaskBytes {
		return fmt.Errorf("%w: task name is %d bytes, and the plane files 1 to %d",
			errUnfilableIdentity, len(task), maxFilableTaskBytes)
	}
	if strings.TrimSpace(task) != task {
		return fmt.Errorf("%w: task name %q is not the name the plane files it under",
			errUnfilableIdentity, task)
	}
	if len(source.Repository) > maxFilableSourceBytes {
		return fmt.Errorf("%w: repository is %d bytes, and the plane files at most %d",
			errUnfilableIdentity, len(source.Repository), maxFilableSourceBytes)
	}
	if len(source.Branch) > maxFilableSourceBytes {
		return fmt.Errorf("%w: branch is %d bytes, and the plane files at most %d",
			errUnfilableIdentity, len(source.Branch), maxFilableSourceBytes)
	}
	for _, named := range []struct {
		field string
		value string
	}{{"task name", task}, {"repository", source.Repository}, {"branch", source.Branch}} {
		if !textThePlaneCanFile(named.value) {
			return fmt.Errorf("%w: %s holds text a text column cannot carry unchanged",
				errUnfilableIdentity, named.field)
		}
	}
	return nil
}

// textThePlaneCanFile mirrors store.namesATextColumnCanHold: valid UTF-8, and
// no C0, DEL or C1 control character. The store states this about a name it is
// about to write; this package states it about the same name before the run
// that produces it begins.
func textThePlaneCanFile(value string) bool {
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

// errReceiptDisagrees names the one thing this rule refuses: a receipt that
// retires a record without acknowledging it.
var errReceiptDisagrees = errors.New("sync receipt does not acknowledge the record it retires")

// syncReceipt is what MarkSynced writes, and the only shape this package has
// ever put under a .synced.json name: the local run that was uploaded and the
// server run the server durably created for it.
type syncReceipt struct {
	LocalID     string `json:"local_id"`
	ServerRunID string `json:"server_run_id"`
}

// receiptRetiresRecord reports whether the receipt at path acknowledges the
// local run named by id.
//
// A receipt is the only thing that retires evidence. Pending skips a terminal
// record when one sits beside it, before the start record is read and before
// any of this package's other rules are applied to it, and nothing ever looks
// at that record again: the spool is append-only, so the pass simply stops
// offering it and the outbox has delivered what it kept. Until this rule, the
// whole of that decision was that a name existed and was a regular file. The
// two fields inside it, the ones MarkSynced writes precisely so a receipt says
// what it acknowledges, were never read by anything.
//
// So any regular file at <id>.synced.json retired the run, whatever it said.
// The shapes that actually occur are not attacks. A spool directory copied or
// restored onto another host carries receipts whose local_id belongs to the
// host it came from, and the copy's own records are retired by them. A
// half-written receipt, or one whose server_run_id is empty because the
// upload's answer was read before it carried an id, states no server run at
// all and still retires the record. A tool writing into the directory under a
// name this package owns is the case pending_matches_start and
// record_is_a_real_file already exist to catch one name over.
//
// What that costs is the one loss this outbox exists to prevent. The record
// the server never received is dropped silently: no pass names it, the
// operator reads a clean sweep, and the evidence of a run that happened on a
// disconnected host is gone from everywhere except a local file nobody reads.
// That is the direction the package has already chosen against twice, in
// syncReceiptPresent ("read as present it drops one the server does not") and
// in checkTerminalRecordCarriesItsRun ("skipping it silently would retire
// evidence the server never received").
//
// Refused, it costs the sweep: the pass stops and names the receipt and what
// is wrong with it, the record stays pending, and an operator who genuinely
// did upload it can restate the receipt. A receipt the server's own
// acknowledgement produced satisfies this rule by construction, because
// MarkSynced writes both fields from the id it was handed and the server run
// it was given, and refuses an empty server run id at that door.
func receiptRetiresRecord(path, id string) (bool, error) {
	present, err := syncReceiptPresent(path)
	if err != nil || !present {
		return false, err
	}
	raw, err := readRegularFile(path)
	if err != nil {
		return false, err
	}
	var receipt syncReceipt
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return false, fmt.Errorf("%w: %q is not a readable receipt: %w", errReceiptDisagrees, path, err)
	}
	if receipt.LocalID != id {
		return false, fmt.Errorf("%w: %q acknowledges %s", errReceiptDisagrees, path, acknowledgedRun(receipt.LocalID))
	}
	if receipt.ServerRunID == "" {
		return false, fmt.Errorf("%w: %q names no server run", errReceiptDisagrees, path)
	}
	return true, nil
}

// acknowledgedRun says what a receipt claims to acknowledge without putting
// whatever bytes it holds into the pass's output. A local run id this spool
// could have written is worth naming, because the ordinary cause of a
// mismatch is a directory carried over from another host and the id is how an
// operator recognises that. Anything else is reported by its shape only.
func acknowledgedRun(id string) string {
	switch {
	case validID(id):
		return "local run " + id
	case id == "":
		return "no local run"
	default:
		return "a local run id this spool could not have written"
	}
}

// The spool is a private outbox and says so at every door it has opened so
// far: Open refuses a path that is not a real directory or that other users
// can reach, and readStarted refuses a start record that is not a regular
// file rather than following it. Pending reads the two remaining names under
// that same directory, the terminal record it hands to the upload and the
// receipt it trusts to skip one, and followed both.
//
// A record this package wrote is always a regular file, because write() is
// the only thing that creates one: it writes a private temporary file and
// hard-links it into place. Nothing here produces a symlink, so a name under
// the spool that is not a regular file was not written by this spool, and
// reading through it puts a file from outside the private directory into
// durable server history under a local run's identity.
//
// Neither check can close the window between looking and reading, exactly as
// readStarted's cannot. It refuses the name that is a link when it is looked
// at, which is what the package's own privacy rule is worth.

// readRegularFile returns the contents of path, refusing anything that is not
// a regular file without following it.
func readRegularFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("spool record %q is not a regular file", path)
	}
	if info.Size() > maxRecordBytes {
		return nil, fmt.Errorf("spool record %q exceeds %d byte limit", path, maxRecordBytes)
	}
	if err := privatefile.Check(path); err != nil {
		return nil, fmt.Errorf("spool record %q is not private: %w", path, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	openedInfo, err := f.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		return nil, fmt.Errorf("spool record %q changed or is not a regular file", path)
	}
	if err := privatefile.CheckFile(f); err != nil {
		return nil, fmt.Errorf("spool record %q is not private: %w", path, err)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxRecordBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxRecordBytes {
		return nil, fmt.Errorf("spool record %q exceeds %d byte limit", path, maxRecordBytes)
	}
	return raw, nil
}

// syncReceiptPresent reports whether the acknowledgement at path is on disk.
//
// Absent means the record still has to be uploaded, present means it has been
// acknowledged and can be retired. A name that exists without being a regular
// file is neither, and guessing either way is wrong in a different direction:
// read as absent it uploads a record the server may already hold, read as
// present it drops one the server does not. So it is refused and the pass
// says which name it was.
func syncReceiptPresent(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("sync receipt %q is not a regular file", path)
	}
	if err := privatefile.Check(path); err != nil {
		return false, fmt.Errorf("sync receipt %q is not private: %w", path, err)
	}
	return true, nil
}

// errRecordCannotBeUploaded names the one thing this rule refuses: a terminal
// record sitting in the outbox that no ingest end can ever accept.
var errRecordCannotBeUploaded = errors.New("terminal record cannot describe the run it reports")

// checkTerminalRecordCarriesItsRun holds a record on disk to the evidence the
// upload sends on its behalf.
//
// Pending already re-applies checkFinishMatchesStart at this door, for the
// reason stated there: Finish can only hold what the caller hands it, and this
// holds what is on disk, which is what SyncPending marshals. The record's own
// two other conditions were left at the Finish door alone. Finish writes a
// result for every terminal record (it takes one by value and stores its
// address) and refuses stamps that are out of order, so a record on disk
// missing either was not written by this build's Finish: an older build wrote
// it before those rules existed, a different tool wrote into the directory, or
// the file was edited afterwards, which is exactly the case
// pending_matches_start already exists to catch for the frozen fields.
//
// What such a record costs is not itself. offlineInput refuses a nil result
// outright and refuses stamps out of order twice over, so the upload answers
// 400, and SyncPending returns on the first response that is not 200. Every
// unsynced record behind it therefore waits on this pass and on every pass
// after it, and Pending hands the same record up again each time, because a
// record is only retired once a synced marker sits beside it. One unusable
// file at the front of the outbox stops a disconnected host from ever
// delivering the evidence it kept, and the operator reads back
// "upload local <id> returned HTTP 400" with no field named.
//
// Refused here, the record costs only itself, the pass names the file and what
// is wrong with it, and the rest of the outbox is still behind a door that
// will open. It is refused rather than skipped for the same reason the
// receipt rule gives: skipping it silently would retire evidence the server
// never received, and this package's answer to a record it cannot judge is to
// stop and say so.
func checkTerminalRecordCarriesItsRun(entry Entry) error {
	if entry.Result == nil {
		return fmt.Errorf("%w: no execution result", errRecordCannotBeUploaded)
	}
	if err := checkStampsAreInOrder(entry); err != nil {
		return fmt.Errorf("%w: %w", errRecordCannotBeUploaded, err)
	}
	// The steps the result carries are uploaded with it and judged by the
	// same ingest end, so they are held to the record here for the reason
	// stated above: refused there, the whole outbox waits behind this file.
	if err := checkStepWindowsFitTheRecord(entry); err != nil {
		return fmt.Errorf("%w: %w", errRecordCannotBeUploaded, err)
	}
	return nil
}

// maxUnsyncedRuns is how many local runs the spool holds while it cannot
// reach the plane. A run counts from its start record until its sync receipt,
// so a crashed run that never finished still takes a place: it is evidence
// that has not been filed.
const maxUnsyncedRuns = 256

// maxRecordBytes bounds one encoded record. Arguments and step results are
// already bounded by the catalog; this is the floor under all of them, so a
// record that somehow grew past it is refused before anything is written.
const maxRecordBytes = 1 << 20

// errSpoolFull is the refusal Begin gives when the spool already holds
// MaxUnsyncedRuns runs that have not been filed with the plane.
var errSpoolFull = errors.New("offline spool is full")

// unsyncedRuns counts runs with a start record and no sync receipt. It reads
// directory names only, so a full spool is judged without opening a record.
func (s *Spool) unsyncedRuns() (int, error) {
	files, err := os.ReadDir(s.directory)
	if err != nil {
		return 0, err
	}
	started := map[string]bool{}
	synced := map[string]bool{}
	for _, file := range files {
		name := file.Name()
		switch {
		case strings.HasSuffix(name, ".started.json"):
			started[strings.TrimSuffix(name, ".started.json")] = true
		case strings.HasSuffix(name, ".synced.json"):
			synced[strings.TrimSuffix(name, ".synced.json")] = true
		}
	}
	count := 0
	for id := range started {
		if !synced[id] {
			count++
		}
	}
	return count, nil
}

// checkRoomForARun refuses a new run when the spool is already full.
func (s *Spool) checkRoomForARun() error {
	count, err := s.unsyncedRuns()
	if err != nil {
		return err
	}
	if count >= maxUnsyncedRuns {
		return fmt.Errorf("%w: %d runs are waiting to sync, the most it keeps; run ra8-ci sync first", errSpoolFull, count)
	}
	return nil
}
