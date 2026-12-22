// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package protocol

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// checkChunkLeavesRoomForTheChunksThatFollow holds one chunk against the
// close it is being read under: not only that it ends inside the artifact,
// but that what is left over is exactly what the chunks after it can carry.
//
// ArtifactChunk.Validate already bounds an offset against its own sequence
// from the front (at least one byte per earlier chunk, at most a full chunk
// each). That argument says nothing about the end, because a chunk alone does
// not know how long its artifact is. A manifest does, and reading the same
// argument backwards is what Covers was missing: after this chunk's payload,
// TotalBytes-Offset-len bytes remain, and FinalSequence-Sequence chunks remain
// to carry them, so those bytes must fit between one apiece and a full chunk
// apiece.
//
// The case that matters most falls out of it: for the final chunk no chunks
// remain, so no bytes may remain either, and a manifest closing 4 MiB over a
// single chunk that carried 18 bytes is refused here rather than accepted as
// coverage of an upload that never finished.
func checkChunkLeavesRoomForTheChunksThatFollow(manifest ArtifactManifest, chunk ArtifactChunk, payload int64) error {
	remaining := manifest.TotalBytes - chunk.Offset - payload
	following := manifest.FinalSequence - chunk.Sequence
	if remaining < following || remaining > following*MaxArtifactChunkBytes {
		return ErrInvalid
	}
	return nil
}

// stepNameCanBeFiled reports whether a step name is text the plane can store
// under and a reader can read back. It is the half of the step-name rule that
// nothing stated: validStepName asked only that a name be non-empty, within 128
// bytes, and free of surrounding whitespace, so every byte in between was
// accepted as long as it was not a leading or trailing space. A name carrying a
// newline, a tab, an escape sequence, or a NUL passed, and so did a name that
// was not valid UTF-8 at all.
//
// That name is not a label. It is the key the attempt's evidence is filed
// under, and it reaches a text column on the way: the store writes it as the
// step key of every log chunk (store/dispatch.go) and of every uploaded
// artifact (store/agent_artifacts.go, the agent_artifacts insert), and the
// migrations bound only its LENGTH (0001_initial.sql, 0016_agent_log_step_keys
// and 0022_agent_artifacts all CHECK length BETWEEN 1 AND 128). A text column
// holds no NUL byte and no invalid UTF-8 whatever its length, so those two
// spellings do not get refused at the protocol boundary where a bad message
// belongs; they get as far as the write and fail there, which turns a
// malformed name into a lost upload on a run that otherwise worked.
//
// The rest of the control range is the reading half. An operator identifies a
// step by that name in a log view and on the command line, and a name carrying
// a newline reads as two steps in anything line-oriented, while a name carrying
// an escape sequence rewrites the terminal that prints it. The catalog already
// holds the far end to a far narrower alphabet where steps are declared
// (catalog.go, validName: lowercase letters, digits and hyphens), so no
// first-party task can name a step this way. These names arrive from a guest
// instead, which is exactly why the boundary has to say it.
//
// C1 is refused with C0: a receipt's name is compared byte for byte against the
// key already stored (store/agent_artifacts.go, refusing a chunk whose step key
// differs), and a name that renders as nothing is a name no one can match by
// reading it.
func stepNameCanBeFiled(name string) bool {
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

// taskNameNamesAReviewedTask reports whether a grant's task name is a name a
// reviewed task could actually carry. It is the last free-text field left in an
// assignment. Every other identity in the grant states its own shape:
// ValidID holds both UUIDs to canonical lowercase UUIDv7, ValidSHA256 holds the
// catalog digest and the snapshot digest to a lowercase full-length hex digest,
// ValidCommit holds the commit to a Git object ID, the versions and the fencing
// token must be positive, the deadline non-zero and the remaining time inside
// MaxDeadlineMS. The task name was asked only to be non-empty.
//
// The far end declares the alphabet. A task and every step it owns are admitted
// into the catalog only through validName (catalog.go, called from
// ValidateTask), which accepts lowercase letters, digits and hyphens and
// nothing else, so no reviewed task in existence can be named any other way.
// The names in the tree today are far inside it: the longest is twelve bytes.
//
// What the gap costs is the refusal, not the execution. A grant naming a task
// that cannot exist still fails, but it fails late and says the wrong thing:
// the agent carries the name to its catalog lookup and reports that the task is
// not an embedded read-only non-board definition (agent.go, execute), which is
// a statement about a real task's scope, tier and OS support. For a name
// carrying a newline, an escape sequence or a megabyte of text, that diagnosis
// is simply false, and it is the one an operator reads while the actual problem
// is that the message was malformed. A grant is the one message here the runner
// takes instruction from, so a malformed one belongs refused at the boundary
// with the other malformed messages.
//
// The bound is stated here rather than borrowed from the catalog: this package
// is the protocol boundary and must judge a message without the catalog loaded,
// and the length ceiling is the half validName does not state at all.
func taskNameNamesAReviewedTask(name string) bool {
	if name == "" || len(name) > maxTaskNameBytes {
		return false
	}
	for _, char := range name {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
			return false
		}
	}
	return true
}

// maxTaskNameBytes is well above every task the catalog declares today, the
// longest of which is twelve bytes, so a new reviewed task is not refused for
// its length alone.
const maxTaskNameBytes = 64

// archIsReportable reports whether a host's stated architecture is text the
// plane can file and a reader can read back. It is the one host fact nothing
// bounded. HostFacts.Validate holds every other field of a guest-origin
// measurement to something: cores and memory to a range, free memory to the
// total beside it, load to a real non-negative number, the capture stamp to
// non-zero and, on a receipt, to the side of the attempt it was taken on
// (receipt_host_facts_window.go), the OS to two names and the load kind to
// whichever of them was stated. Arch was asked only to be non-empty, so every
// byte after the first was accepted: a control character, an escape sequence, a
// newline, a NUL, bytes that are not valid UTF-8 at all, or a megabyte of text
// up to the decoder's own MaxJSONBytes ceiling.
//
// These facts are guest-origin by design, which is the reason the rest of them
// are bounded here rather than trusted: the type says so, and the server never
// authenticates them, it only checks that the OS matches the agent record it
// already holds (store/dispatch.go, AcknowledgeAgentAssignment refusing an ack
// whose OS differs). Nothing anywhere makes that check for the architecture.
// The store marshals the whole struct to JSON and files it as the attempt's
// resource sample, and the migrations bound no field inside it, so an operator
// reading what the runner looked like is reading whatever the guest wrote.
//
// The agent's own readers can only ever state Go's name for the machine they
// are running on (agent/host_linux.go and agent/host_windows.go, both
// runtime.GOARCH), and every name Go reports is lowercase ASCII letters and
// digits: the longest is eleven bytes, and one of them, 386, is digits alone,
// so the rule cannot ask for a leading letter. That is the whole alphabet an
// honest reading uses, and holding the field to it refuses the shapes that
// break the reading of it: a name carrying a newline reads as two facts in
// anything line-oriented, a name carrying an escape sequence rewrites the
// terminal that prints it, and a name that is not valid UTF-8 is refused by the
// text column it reaches rather than at the boundary where a malformed message
// belongs.
//
// The bound is deliberately wider than any name in use rather than a list of
// the names Go has today: a new port is a new string, and refusing it here
// would make this rule the reason a runner cannot report itself. What it
// refuses is text that is not an architecture name at all.
func archIsReportable(arch string) bool {
	if arch == "" || len(arch) > maxArchBytes {
		return false
	}
	for _, char := range arch {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') {
			return false
		}
	}
	return true
}

// maxArchBytes is well above every name Go reports (mips64p32le, eleven bytes)
// so that a future port is not refused for its length alone.
const maxArchBytes = 32

// maxAttemptSpan is the longest any attempt can honestly have run. It is this
// package's own deadline ceiling read as a duration rather than a second
// number: a grant states RemainingMS and Assignment.Validate refuses anything
// above MaxDeadlineMS, and the agent refuses a catalog deadline above the same
// ceiling before it ever asks for work (agent.go, catalogDeadlineSeconds). So
// no attempt the plane issued was allowed to run longer than this, and a
// receipt claiming it did is describing an attempt no grant could have made.
const maxAttemptSpan = time.Duration(MaxDeadlineMS) * time.Millisecond

// checkAttemptFitsADeadlineAGrantCouldIssue holds a terminal receipt's own
// window and duration to the ceiling every grant is issued under.
//
// Nothing before this bounded either number from above. Validate holds EndedAt
// at or after StartedAt and DurationNS at or above zero; checkReportedDurations
// holds the duration to the span of its own stamps, which is a comparison of
// the receipt against itself and says nothing about how long the attempt was
// allowed to take; and the only span it refuses outright is a saturated one,
// about 292 years, which is where time.Time.Sub stops being able to measure at
// all. Between a second and three centuries, every span was admitted.
//
// A receipt is client JSON from a guest, and these two numbers are what the
// plane keeps. The duration lands in durable history as how long the work took
// and is what every later report of the attempt reads, and the window is what
// the host-facts bracket, the step timeline and the step-inside-the-attempt
// rule are all measured against. A receipt stating a fortnight passes every one
// of those rules by widening the frame they share: its steps sit inside the
// fortnight, its host facts bracket the fortnight, and the whole thing is
// internally consistent and cannot have happened.
//
// Only the attempt is judged here. A step is already held inside the attempt's
// window (receipt_step_order.go, checkStepIsWithinAttempt) and a step's
// duration to its own stamps (receipt_duration.go), so bounding the attempt
// bounds every step it reports, and a second rule per step would refuse the
// same receipt twice with a less useful message.
//
// The allowance is the package's clock disagreement, for the same reason the
// duration rule spends it: the stamps come from a wall clock read at two
// moments and the deadline is enforced against a different one, so an attempt
// that ran right up to its deadline may report a span a few nanoseconds past
// it. The rule is one-sided; an attempt shorter than the ceiling is the
// ordinary case and says nothing.
func checkAttemptFitsADeadlineAGrantCouldIssue(receipt TerminalReceipt) error {
	allowed := maxAttemptSpan + clockDisagreement
	if span := receipt.EndedAt.Sub(receipt.StartedAt); span > allowed {
		return fmt.Errorf("%w: receipt spans %s, longer than the %s any grant can allow",
			ErrInvalid, span, maxAttemptSpan)
	}
	if receipt.DurationNS > allowed.Nanoseconds() {
		return fmt.Errorf("%w: receipt reports %dns, longer than the %s any grant can allow",
			ErrInvalid, receipt.DurationNS, maxAttemptSpan)
	}
	return nil
}

// maxArtifactChunks is the most chunks one artifact may be uploaded in.
//
// The size rules alone do not bound the count: a chunk may carry a single
// byte, so TotalBytes is also the largest FinalSequence the length rules
// admit, and a 4 MiB artifact could be closed as four million chunks. That is
// a count no honest upload produces and no receiver will store: the plane
// refuses a sequence past this number outright (internal/store, the artifact
// chunk write), so a manifest stating more describes an upload that was
// refused, and a chunk numbered past it is a row that will never be written.
//
// The number is restated here rather than imported because internal/store
// depends on this package and not the reverse, and a wire contract that
// admits what the far end refuses is not a contract. It leaves room for the
// largest artifact by a wide margin: 64 MiB needs 256 full chunks, and the
// slack above that covers a collector flushing short at the end of a file.
const maxArtifactChunks = 1024

// chunkCountThePlaneWillStore reports whether a sequence or a final sequence
// names a chunk the receiving end would keep.
func chunkCountThePlaneWillStore(sequence int64) bool {
	return sequence >= 1 && sequence <= maxArtifactChunks
}

// The plane's per-attempt log budget, stated here so the message boundary can
// judge a receipt with no database behind it. The store enforces the same two
// numbers on the way in: it refuses a chunk whose sequence is past
// maxAgentLogChunks, and one whose bytes would push the attempt's stored total
// past maxAgentLogBytes (store/dispatch.go, AcceptAgentLogChunk). Restated
// rather than imported because internal/store depends on this package, and
// because a boundary that can only refuse what a live pool would refuse is not
// a boundary.
const (
	maxAttemptLogBytes  = 64 << 20
	maxAttemptLogChunks = 4096
)

// checkCompleteEvidenceFitsTheAttemptsLogBudget holds a receipt claiming
// complete evidence to an upload the plane could actually have accepted.
//
// checkLogSequenceCoversSteps bounds the same two numbers from BELOW: a receipt
// may not state fewer chunks than its own bytes need. Nothing bounded either
// from above. FinalLogSequence was judged only against zero, and a step's byte
// counts only against zero and their own digests, so a receipt could claim
// complete evidence for a gigabyte of output across a hundred thousand chunks
// and pass every rule in the chain.
//
// Such a receipt is not merely large, it is impossible. Every byte it reports
// went through the uploader and was offered to the plane one chunk at a time
// (agent.go, logUploader.write), and the plane turns away the chunk that would
// carry the attempt past either bound. An agent that hit the ceiling gets an
// error back and reports it: the receipt it sends has EvidenceComplete false
// and log_upload_error, which is the honest shape and the one this rule leaves
// alone. A receipt claiming the bytes AND that all of them landed is claiming
// an upload that was refused.
//
// It matters because the flag is what a later reader trusts. Complete evidence
// means the logs the plane holds are the logs the steps produced, and a reader
// who fetches them finds whatever fraction was actually stored with nothing
// saying the rest was never offered.
//
// The byte bound is the binding one in the ordinary case: a full chunk is
// MaxLogBytes, so 64 MiB fills 2048 of the 4096 chunks. The chunk bound is not
// redundant, because the uploader cuts a chunk per write rather than per full
// buffer, so a step printing a line at a time spends chunks far faster than
// bytes.
func checkCompleteEvidenceFitsTheAttemptsLogBudget(receipt TerminalReceipt) error {
	if !receipt.EvidenceComplete {
		return nil
	}
	if receipt.FinalLogSequence > maxAttemptLogChunks {
		return fmt.Errorf("%w: receipt states complete evidence in %d log chunks, more than the %d an attempt may upload",
			ErrInvalid, receipt.FinalLogSequence, maxAttemptLogChunks)
	}
	// Each step's counts are already non-negative by the time this runs, and
	// the total never passes the budget, so the remaining headroom is what
	// the next count is measured against: the comparison cannot overflow the
	// way a running sum would.
	var total int64
	for _, step := range receipt.Steps {
		for _, bytes := range [2]int64{step.StdoutBytes, step.StderrBytes} {
			if bytes > maxAttemptLogBytes-total {
				return fmt.Errorf("%w: receipt states complete evidence for more log bytes than the %d an attempt may upload",
					ErrInvalid, int64(maxAttemptLogBytes))
			}
			total += bytes
		}
	}
	return nil
}

// noChildExitReported is the exit code the executor carries for work no child
// decided. It is the value a StepResult is built with and the value runCommand
// returns when the context was already spent before the child started, on every
// supported runner (executor.go, the StepResult and Result initializers;
// process_linux.go and process_windows.go both opening with ExitCode -1;
// between_steps.go, noChildExit). Nothing exited, so there is no code to
// report, and -1 is how the executor says that.
const noChildExitReported = -1

// widestReportedExit is the largest number a supported runner can hand back.
// It is deliberately not 255. Linux reports the byte the kernel puts in the
// wait status, so a child there exits between 0 and 255, but Windows reads the
// process exit with GetExitCodeProcess and states the whole DWORD
// (process_windows.go, result.ExitCode = int(exitCode) from a uint32), which is
// where the familiar 0xC0000005 access-violation and 0xC000013A Ctrl-C codes
// come from. A receipt is judged here without knowing which runner produced it,
// so the bound is the wider of the two: anything above it is a number no
// supported runner could have read out of a child at all.
//
// Typed int64 rather than an untyped constant on purpose: an untyped 1<<32-1
// does not fit an int on a 32-bit build, and the agent is built for the arches
// its runners have, not only for amd64.
const widestReportedExit = int64(1)<<32 - 1

// checkExitCodesNameAChildThatRan holds every exit code a terminal receipt
// states to a number a child could have reported. The receipt carries the codes
// in two places, and nothing judged either of them for range. Validate's
// per-step loop bounds a step's name, its stamps, its duration and its byte
// counts and says nothing about ExitCode, and the outcome switch judges
// ChildExitCode only under "succeeded", where it must be 0, so every other
// outcome carried whatever number the JSON held.
//
// Both fields have a narrow set of values the tree can produce. The agent
// states the attempt-level code from result.ExitCode and only when it is not
// negative (agent.go, terminalReceipt), precisely because a negative code is
// the executor's way of saying no child decided this attempt: a task that ended
// between two steps drops back to noChildExit rather than keeping the previous
// step's clean 0 (executor/between_steps.go), and the agent then states no code
// at all. So a receipt carrying a negative ChildExitCode says both things at
// once, that a child decided the attempt and that none did, and an absent field
// is the shape that says the second one honestly. A step's code is either that
// same sentinel or a code a child really returned, so below the sentinel is not
// a value any executor path writes.
//
// The numbers are read, not filed and forgotten. The plane writes the
// attempt-level code into task_attempts.child_exit_code and each step's into
// task_steps.child_exit_code (store/dispatch.go), the offline path writes the
// same numbers into local_runs and local_run_steps (store/local_sync.go), and
// those columns are what a later reader quotes for "what did it exit with" and
// what a retry policy reads to decide whether to run the work again. The board
// path already refuses a terminal child exit outside the range a child can
// report (store/board_hil_completion.go), so the agent path states the rule
// the board path already states rather than leaving one door narrower than the
// other.
//
// It runs before every rule that COMPARES exit codes, so that
// checkStepOutcomesAgreeWithTheAttempt and checkChildExitIsTheLastStepsExit are
// comparing two numbers that are each an exit code to begin with. A receipt
// whose last step reports the sentinel beside an attempt-level code is refused
// here, on the attempt's own field, rather than downstream as a mismatch
// between the two: the mismatch is true but it is not what is wrong.
func checkExitCodesNameAChildThatRan(receipt TerminalReceipt) error {
	if receipt.ChildExitCode != nil {
		code := *receipt.ChildExitCode
		if code < 0 {
			return fmt.Errorf("%w: attempt states child exit %d, the code for an attempt no child decided", ErrInvalid, code)
		}
		if int64(code) > widestReportedExit {
			return fmt.Errorf("%w: attempt states child exit %d, wider than a runner can read from a child", ErrInvalid, code)
		}
	}
	for _, step := range receipt.Steps {
		if step.ExitCode < noChildExitReported {
			return fmt.Errorf("%w: step %s states exit %d, below the code for a child that never exited", ErrInvalid, step.Name, step.ExitCode)
		}
		if int64(step.ExitCode) > widestReportedExit {
			return fmt.Errorf("%w: step %s states exit %d, wider than a runner can read from a child", ErrInvalid, step.Name, step.ExitCode)
		}
	}
	return nil
}

// artifactPathSet accumulates the paths one attempt's manifests name and
// refuses the entry that cannot exist beside an entry already in the set.
//
// ValidateArtifactSet held the set to one entry per path, comparing the
// strings exactly. That is the store's identity for an artifact, which is
// (attempt_id, path), and it is the right rule for a row. It is not the whole
// rule for a COLLECTION: these paths are laid out under one directory when
// the evidence is written back out, and two paths that differ as strings can
// still be one name on the host doing the writing. The set passed, the rows
// were filed, and the collision surfaced later at extraction, where the
// artifact that lost is simply missing and nothing says which one it was.
//
// Two ways a pair collides, both of them refused here.
//
// A file where another entry needs a directory. build/ra8.elf.map and build
// are different strings and different rows, but one of them asks for build to
// be a directory and the other asks for it to be a plain file. Whichever is
// written second fails or replaces the first, depending on the host. This is
// the collision a collector can produce honestly: a task declares an output
// directory's contents and the directory itself in one step's outputs.
//
// A name that differs only in case. logs/Run.txt and logs/run.txt are two
// files on the Linux box that produced them and one file on a Windows or
// macOS host that writes them out, where the second write lands on top of the
// first. The folding is the same argument reservedDeviceNames already makes a
// few lines above in this package: an artifact is produced in a guest and
// written back out on a host that may run either OS, so the stricter rule is
// the shared one. Refusing the set at the door says which two entries
// disagree, while allowing it loses one of them silently much later.
//
// The folding is ASCII-only, which is all it needs to be: ValidArtifactPath
// already refuses every byte outside 0x21..0x7e, so a path in a valid set has
// no case beyond A-Z and strings.ToLower cannot fold two of them together by
// some locale rule.
type artifactPathSet struct {
	files map[string]string
	dirs  map[string]string
}

func newArtifactPathSet(size int) *artifactPathSet {
	return &artifactPathSet{
		files: make(map[string]string, size),
		dirs:  make(map[string]string, size),
	}
}

// add files one more path, or reports the entry already in the set that the
// host could not write beside it.
func (set *artifactPathSet) add(path string) error {
	folded := strings.ToLower(path)
	if earlier, taken := set.files[folded]; taken {
		if earlier == path {
			return fmt.Errorf("%w: artifact set names %q twice", ErrInvalid, path)
		}
		return fmt.Errorf("%w: artifact set names %q and %q, one file on a host that folds case", ErrInvalid, earlier, path)
	}
	if needed, taken := set.dirs[folded]; taken {
		return fmt.Errorf("%w: artifact set needs %q as both a file and a directory, for %q", ErrInvalid, path, needed)
	}
	for _, parent := range foldedParents(folded) {
		if earlier, taken := set.files[parent]; taken {
			return fmt.Errorf("%w: artifact set needs %q as both a file and a directory, for %q", ErrInvalid, earlier, path)
		}
		set.dirs[parent] = path
	}
	set.files[folded] = path
	return nil
}

// foldedParents lists the directories a path needs, outermost first. The path
// itself is not one of them.
func foldedParents(folded string) []string {
	var parents []string
	for index := strings.Index(folded, "/"); index >= 0; {
		parents = append(parents, folded[:index])
		next := strings.Index(folded[index+1:], "/")
		if next < 0 {
			break
		}
		index += 1 + next
	}
	return parents
}

// checkSuccessNamesTheStepsItRan holds a terminal receipt's two best claims,
// that the attempt succeeded and that its evidence is complete, to the steps it
// actually reports. Neither claim is free-standing. The agent derives the
// outcome from the executor's result and then downgrades a success carrying no
// steps to a failure outright (agent.go, terminalReceipt setting outcome
// "failed" when result.Steps is empty), and it sets EvidenceComplete only when
// the three error paths are clear AND at least one step ran (agent.go, the
// EvidenceComplete expression ending in len(result.Steps) > 0). So no agent in
// this tree authors either shape with an empty step list.
//
// Validate never said so. The outcome switch judges "succeeded" against
// ChildExitCode, EvidenceComplete, TimedOut and Cancelled, all attempt-level
// fields an empty receipt can satisfy, and every step rule in the tree is a
// loop over Steps, which does nothing at all when there are none:
// checkChildExitIsTheLastStepsExit returns early on an empty list by design,
// checkLogSequenceCoversSteps needs zero chunks for zero bytes, and
// checkErrorCodeMatchesTheReport only judges a step count beside an error code
// the receipt need not state. A receipt reporting a succeeded attempt with
// complete evidence, a child exit of 0 and no steps whatsoever therefore passed
// the whole tree while describing an attempt that ran nothing.
//
// That is the most consequential shape a receipt can carry wrongly. The plane
// writes the outcome into the attempt and reads EvidenceComplete to decide
// whether a green result can be trusted at all (store/dispatch.go,
// taskResultFor downgrading an unverifiable green on that flag), so a receipt
// with neither a failure nor a step is a task marked done, verified, with no
// record of anything having been run. Every other refusal in this file family
// catches a receipt whose halves disagree; this one catches a receipt with
// nothing in the half that carries the work.
//
// The rule refuses those two shapes and nothing else. A failed, timed-out or
// cancelled attempt with no steps is ordinary and honest, because an attempt
// can end before its first step ever starts, and no_step_executed is the code
// the agent states for exactly that; checkErrorCodeMatchesTheReport already
// holds that code to an empty step list from the other direction.
func checkSuccessNamesTheStepsItRan(receipt TerminalReceipt) error {
	if len(receipt.Steps) > 0 {
		return nil
	}
	if receipt.Outcome == "succeeded" {
		return fmt.Errorf("%w: receipt reports a succeeded attempt with no step that ran", ErrInvalid)
	}
	if receipt.EvidenceComplete {
		return fmt.Errorf("%w: receipt states complete evidence with no step that ran", ErrInvalid)
	}
	return nil
}

// checkHostFactsNameOneHost holds a receipt's two host snapshots to the one
// machine they are both readings of.
//
// The pair exists to be compared. The agent reads the runner once before the
// task and once after it, and an operator reads the two side by side to say
// what the machine looked like while the work ran: free memory before and
// after, load before and after. Every one of those comparisons assumes the two
// readings came off the same host, and nothing checked it. HostFacts.Validate
// judges a snapshot on its own terms, and checkHostFactsBracketTheAttempt
// compares only the two capture stamps, so a receipt could state a linux amd64
// runner at the start and a windows arm64 one at the end and be admitted.
//
// Both readings are taken in one agent process from runtime.GOOS and
// runtime.GOARCH (agent/host_linux.go and agent/host_windows.go), which are
// fixed for the life of that binary, so an honest pair cannot disagree about
// either. A pair that does is not a machine that changed; it is two machines,
// or one field a guest filled in freely, and every later comparison of the
// resource numbers beside them is then a comparison between hosts.
//
// The plane cannot catch it afterwards either. It checks the OS an agent
// states against the agent record at acknowledgment and nowhere else
// (store/dispatch.go, AcknowledgeAgentAssignment), so the receipt's own pair is
// never held to that record or to itself, and the end snapshot is what lands as
// the attempt's durable resource sample.
//
// Only the two fields that cannot change are judged. Cores and memory are
// measured rather than compiled in, and a runner can legitimately be resized
// between readings, so holding those equal would refuse an honest receipt. Load
// and free memory are expected to differ; that difference is the whole point of
// taking two readings.
func checkHostFactsNameOneHost(receipt TerminalReceipt) error {
	start, end := receipt.HostFactsAtStart, receipt.HostFactsAtEnd
	if start.OS != end.OS {
		return fmt.Errorf("%w: the host snapshots name %s at the start and %s at the end",
			ErrInvalid, start.OS, end.OS)
	}
	if start.Arch != end.Arch {
		return fmt.Errorf("%w: the host snapshots name %s at the start and %s at the end",
			ErrInvalid, start.Arch, end.Arch)
	}
	return nil
}
