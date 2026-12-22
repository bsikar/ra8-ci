// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"fmt"
	"math"

	"github.com/bsikar/ra8-ci/engine/internal/executor"
	"github.com/bsikar/ra8-ci/engine/internal/spool"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

// An agent's generation observation must actually state a high-water.
//
// POST /v1/boards/{id}/agent/observe is the one board door that passed its
// body straight to the state machine. Every other agent-facing door on this
// surface refuses a zero first: the ack door will not take generation 0 or
// installed_generation 0, the checkpoint and segment doors will not take a
// zero generation, and the reason doors will not take an empty why. The
// observe door took whatever decoded.
//
// That matters here more than anywhere else on the surface, because of what
// the state machine does with the number. observeGeneration quarantines the
// board when the reported high-water is below the one already recorded
// (board.go: "agent high-water contradicts database"), and a quarantine is
// the most expensive verdict the board has: the lease is gone, the queue
// stops, and the board only comes back through an operator-run recovery that
// ends on a neutral receipt. A board that has ever granted a lease has a
// non-zero AgentHighWater, so zero is below it, so zero quarantines it.
//
// And zero is exactly the value this wire cannot distinguish from silence.
// The body is decoded with unknown fields disallowed, which catches a
// misspelled field but not a missing one: a request that omits high_water
// entirely, or sends it as null, decodes to the same 0 as one that means it.
// A client with a half-built request, or a field lost to a refactor, could
// take a working board out of service without ever stating a number. No
// other door on this surface lets an unwritten field decide anything, and
// this is the door where an unwritten field decides the most.
//
// Refusing zero costs the plane nothing it can otherwise say. Against a board
// whose recorded high-water is already 0 an observation of 0 is a no-op: not
// above the generation, not below the recorded mark, no event, no change. So
// the only request this turns away is one whose sole possible effect was to
// quarantine a board on a number nobody wrote. A genuine divergence still has
// its voice: an agent that installed a generation the database does not have
// reports it as the number it is, above the mark rather than below it, and is
// quarantined exactly as before. This holds the report to being a report.
func observedHighWaterIsStated(highWater uint64) bool {
	return highWater != 0
}

// noLocalChildExit is the exit code the executor carries for work no child
// decided. It is the value a Result and a StepResult are built with, before
// any child has run and for a step the context outlived (executor.go, the
// `Result{TaskName: task.Name, ExitCode: -1}` and
// `StepResult{Name: step.Name, ..., ExitCode: -1}` initializers), and it is
// what both runners open with (process_linux.go and process_windows.go).
// Nothing exited, so there is no code to report, and -1 is how the executor
// says that.
const noLocalChildExit = -1

// widestLocallyReportedExit is the largest number a supported runner can hand
// back. Not 255: Linux reports the byte the kernel puts in the wait status, so
// a child there exits between 0 and 255, but Windows reads the process exit
// with GetExitCodeProcess and states the whole DWORD, which is where
// 0xC0000005 and 0xC000013A come from. A spooled record is read without
// knowing which runner produced it, so the bound is the wider of the two.
//
// Typed int64 rather than an untyped constant: an untyped 1<<32-1 does not fit
// an int on a 32-bit build, and the CLI that spools these records is built for
// the machines developers run it on, not only for amd64.
const widestLocallyReportedExit = int64(1)<<32 - 1

// checkLocalExitCodesNameAChildThatRan holds every exit code a spooled record
// states to a number a child could have reported.
//
// The agent path already states this rule: a terminal receipt's attempt-level
// and per-step codes are held to the same two bounds before the plane will
// look at them (protocol.checkExitCodesNameAChildThatRan), and the board path
// refuses a terminal child exit outside the range a child can report
// (store/board_hil_completion.go). The offline path, which writes into the
// same two columns for the same reason, judged neither number at all.
// offlineInput reads entry.Result.ExitCode only to ask whether it is zero and
// copies it into LocalRunInput.ChildExitCode; it copies each step's code into
// LocalStepInput.ExitCode untouched; and validateLocalRun, the store's own
// gate, bounds the stamps, the digests and the byte counts of a step and says
// nothing about its exit code (store/local_sync.go). So a record stating
// math.MinInt64, or 70000, or any other number no process ever returned,
// landed in local_runs.child_exit_code and local_run_steps.child_exit_code as
// durable history.
//
// Those columns are read, not filed and forgotten. They are what a later
// reader quotes for "what did it exit with" and what compares a local run
// against the agent-path attempt of the same task, and that comparison is
// between a bounded number and an unbounded one as long as only one door
// states the rule. An uninterpretable code is worse than a missing one: a row
// holding 70000 looks like evidence and answers nothing.
//
// Both ends of the range matter and they say different things. Below the
// sentinel is a number no executor path writes, since -1 is already how the
// executor says no child decided this work. Above the widest DWORD is a number
// no runner could have read out of a child. The sentinel ITSELF stays
// acceptable here, unlike on the agent path where an attempt no child decided
// states no code at all: a spooled record has no optional field to leave out,
// entry.Result.ExitCode is a plain int, and the executor writes -1 into it for
// a task that ended between steps. offlineInput already maps that record to a
// non-success result, so the sentinel arrives as the honest report it is.
func checkLocalExitCodesNameAChildThatRan(entry spool.Entry) error {
	if entry.Result == nil {
		return fmt.Errorf("%w: the spooled record states no result", store.ErrInvalid)
	}
	if err := exitCodeNamesAChild(entry.Result.ExitCode, "the record"); err != nil {
		return err
	}
	for _, step := range entry.Result.Steps {
		if err := exitCodeNamesAChild(step.ExitCode, fmt.Sprintf("step %q", step.Name)); err != nil {
			return err
		}
	}
	return nil
}

func exitCodeNamesAChild(code int, subject string) error {
	if code < noLocalChildExit {
		return fmt.Errorf("%w: %s states exit %d, below the code for a child that never exited",
			store.ErrInvalid, subject, code)
	}
	if int64(code) > widestLocallyReportedExit {
		return fmt.Errorf("%w: %s states exit %d, wider than a runner can read from a child",
			store.ErrInvalid, subject, code)
	}
	return nil
}

// digestOfNoBytes is SHA-256 over nothing at all. It is what the executor
// records for a stream a step never wrote to, and the one digest a record can
// state without any output having passed through the writer that measured it.
const digestOfNoBytes = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// checkLocalStepCountsAgreeWithTheDigest holds a spooled step's two byte
// counts to the two digests beside them.
//
// checkLocalStepEvidenceIsMeasured judges each of the four numbers on its own:
// the digests for hex shape, the counts for not being negative. Nothing asked
// whether a pair agrees, and the pair is the whole of a step's log evidence,
// so a record could state 4096 stdout bytes beside the digest of nothing, or
// the digest of a megabyte beside zero bytes, and the plane filed both into
// local_run_steps as history.
//
// A run cannot produce that disagreement. Both numbers come out of one
// digestWriter and are written in the same branch of one Write:
// `writer.hash.Write(data[:n])` and `writer.bytes += int64(n)` sit under the
// same `if n > 0`, and digest() returns the sum and the count together
// (executor.go). Zero bytes through that writer therefore always hashes to
// the empty digest, and any byte through it always moves the hash off it. So
// a pair that disagrees was not measured by a run this plane would recognise,
// whatever shape each half has on its own.
//
// What that costs is the same thing the digest rule exists to protect. The
// digest is compared against a later run's; the count is what a reader quotes
// for how much the step printed. When they contradict each other, one of them
// is wrong and the row does not say which, so a comparison that matches is
// reported beside a size that cannot be true of the bytes it matched. A row
// that says nothing is better than a row that says two incompatible things
// while looking like evidence.
//
// This rule does NOT touch the silent step, which is the case the digest rule
// was careful about: nothing printed means zero bytes and the empty digest,
// the two agreeing, and it stays acceptable. Only the mismatch is refused.
// Nor is it a rule about truncation: an agent's upload may legitimately carry
// fewer bytes than a step produced, but a spooled step reports what the local
// writer saw and hashed, with no upload between the measurement and the
// record.
func checkLocalStepCountsAgreeWithTheDigest(step executor.StepResult) error {
	if err := countAgreesWithDigest(step.StdoutBytes, step.StdoutSHA256, step.Name, "stdout"); err != nil {
		return err
	}
	return countAgreesWithDigest(step.StderrBytes, step.StderrSHA256, step.Name, "stderr")
}

func countAgreesWithDigest(bytes int64, digest, name, stream string) error {
	switch {
	case bytes == 0 && digest != digestOfNoBytes:
		return fmt.Errorf("%w: step %q states no %s bytes beside a digest over some",
			store.ErrInvalid, name, stream)
	case bytes > 0 && digest == digestOfNoBytes:
		return fmt.Errorf("%w: step %q states %d %s bytes beside the digest of none",
			store.ErrInvalid, name, bytes, stream)
	}
	return nil
}

// Holding a slow report's rows to a summary a reader can act on.
//
// The two paging doors in this package already judge what the store hands
// back before it goes out: a log page has to fall inside the window the
// reader asked for (logPageFitsItsWindow) and an event page has to do the
// same in order (runEventPageIsAscendingInsideTheWindow). The slow report is
// the third read door and it judged its request carefully and its answer not
// at all. Whatever rows came back were written to the response as they were.
//
// Two things can come out of that aggregation that no reader can use.
//
// The first is a number that is not a number. Every duration and load on a
// row is a double the database computed: percentile_cont over a set, an AVG
// over means, a ratio of two AVGs. A division by an amount that turned out to
// be zero, or a stored non-finite sample, lands here as NaN or an infinity,
// and encoding/json refuses to encode either. writeJSON has already written
// 200 and the header by then and the encoder's error is discarded, so one bad
// row does not fail the request: it truncates the body mid-object, and the
// reader gets a success it cannot parse, with nothing in the response saying
// why. That is the worst shape this door has, because the caller's own retry
// returns exactly the same thing.
//
// The second is a row that parses and still cannot be read. The three
// durations on a row are a median, a 95th percentile and a maximum over ONE
// set of attempts, so they are ordered by construction: median <= p95 <= max,
// and none of them negative. MeanHostLoad is an average of per-attempt mean
// loads and PeakHostLoad is the maximum of the per-attempt peaks over the
// same attempts, so the mean cannot sit above the peak. A row that breaks any
// of those is not a slow task described imprecisely, it is arithmetic that
// did not come from the set it claims to summarize, and an operator reads
// these numbers to size hosts and set task deadlines.
//
// So this is a stored-state guard, like its two siblings, not request
// validation: SlowTasks builds every one of these fields from the same
// GROUP BY over the same attempts, and a row arriving here out of order means
// the read path disagrees with itself. The caller answers 503 for that rather
// than 400, and the rule refuses rather than repairing a row: a summary whose
// own arithmetic does not add up is not a summary to hand on with a number
// corrected.
func slowReportRowsAddUp(rows []store.SlowTask) bool {
	for _, row := range rows {
		if !slowReportRowAddsUp(row) {
			return false
		}
	}
	return true
}

func slowReportRowAddsUp(row store.SlowTask) bool {
	// A row exists because COUNT(DISTINCT a.id) found attempts to
	// summarize, so a row claiming none of them is summarizing nothing.
	if row.Samples < 1 || row.ResourceSamples < 0 {
		return false
	}
	for _, value := range []float64{
		row.MedianSeconds, row.P95Seconds, row.MaximumSeconds, row.MeanStartLoad,
		row.MeanHostLoad, row.PeakHostLoad, row.MeanRAMFreeBytes, row.MeanHostCores,
	} {
		if !measured(value) {
			return false
		}
	}
	if row.MedianSeconds > row.P95Seconds || row.P95Seconds > row.MaximumSeconds {
		return false
	}
	if row.MeanHostLoad > row.PeakHostLoad {
		return false
	}
	for _, optional := range []*float64{row.MeanCPUBusyPct, row.MeanLoadPerCore} {
		if optional != nil && !measured(*optional) {
			return false
		}
	}
	// A share of the host's RAM is a share: the query derives it as
	// 100*(1-free/total) over the same attempts, so a value outside the
	// scale means free memory was reported above the total.
	if row.MeanRAMUsedPct != nil && (!measured(*row.MeanRAMUsedPct) || *row.MeanRAMUsedPct > 100) {
		return false
	}
	return true
}

// measured reports whether a double on a report row is a quantity a reader
// can act on: a real number, and not a negative amount of time, load, memory
// or cores.
func measured(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0
}
