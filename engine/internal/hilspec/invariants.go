// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hilspec

import (
	"fmt"
	"regexp"
	"regexp/syntax"
)

// minimumExpectationBytes is the floor a positive expectation has to clear
// before HIL_EXPECT_SHORT_OK is needed. VerifyTextCapture reads the same
// constant, so the parse door and the verdict door cannot drift apart about
// what counts as too short to be evidence.
const minimumExpectationBytes = 12

// checkPositiveExpectationIsUsable refuses a text-capture manifest whose
// HIL_EXPECT cannot produce a verdict, before a board is reserved for it.
//
// This is checkNegativeExpectationCompiles applied to the other half of the
// assertion. VerifyTextCapture holds the positive expectation to two things:
// it has to exist (ErrMissingExpectation) and it has to be long enough to be
// evidence rather than a coincidence, unless the manifest says the short form
// is deliberate (ErrWeakExpectation, HIL_EXPECT_SHORT_OK). Both are
// properties of the manifest alone. Neither needs a capture, a board, or a
// run to decide. Both were nonetheless discovered at the verdict.
//
// By then the run has cost what a HIL run costs: the board leased, the
// fixture neutralized, the image flashed, the observation window spent whole,
// the capture taken. And the attempt ends carrying a complaint about its
// manifest where its verdict should be, charged to firmware that may have
// been perfect. A missing expectation is the worse of the two: under
// uart_scrape and rtt_scrape the expectation IS the verdict, so the manifest
// asks for a board in order to decide nothing.
//
// Unlike the negative expectation, which is a malformed value and refused
// under every mode, this one is scoped to the two modes that read it. An
// absent HIL_EXPECT means nothing under jlink_memprobe or hil_eth_tcp:
// VerifyTextCapture turns those away at the door with
// ErrUnsupportedCaptureMode, they reach their verdict by other means, and
// examples/ra8p1_foundation/blink_ra8p1 is a jlink_memprobe manifest with no
// expectation today. Absence is only a defect where something reads it,
// which is the same line invariants.go draws.
//
// VerifyTextCapture keeps both of its own checks. It takes a Spec, not a
// path, and a Spec can be built by a caller that never went through Parse, so
// the verdict door stays closed on its own terms.
func checkPositiveExpectationIsUsable(spec Spec) error {
	if spec.Mode != ModeUARTScrape && spec.Mode != ModeRTTScrape {
		return nil
	}
	if spec.Expect == "" {
		return fmt.Errorf("%w: %s declares %s, whose verdict is HIL_EXPECT, and declares no HIL_EXPECT",
			ErrInvalidManifest, spec.Path, spec.Mode)
	}
	if len(spec.Expect) < minimumExpectationBytes && !spec.Values["HIL_EXPECT_SHORT_OK"].Flag {
		return fmt.Errorf("%w: %s declares a %d-byte HIL_EXPECT under the %d-byte floor without HIL_EXPECT_SHORT_OK",
			ErrInvalidManifest, spec.Path, len(spec.Expect), minimumExpectationBytes)
	}
	return nil
}

// checkExpectationIsNotAlsoForbidden refuses a text-capture manifest that
// forbids text its own positive expectation carries.
//
// The two expectations are read one after the other and they are read against
// the same bytes. VerifyTextCapture first requires HIL_EXPECT to appear in the
// capture as a literal byte substring, then requires HIL_EXPECT_NEGATIVE not
// to match anywhere in that same capture. So when the forbidden pattern is
// text the required expectation itself contains, the two cannot both hold:
// finding the expectation puts the forbidden text in the capture by the same
// act, and the attempt ends ErrNegativeExpectation no matter what the board
// did. The manifest asks for a board in order to fail.
//
// That is decidable from the manifest alone, and it is decided here for the
// same reason its two neighbours are: by the verdict the run has cost what a
// HIL run costs, the board leased, the fixture neutralized, the image flashed,
// the observation window spent whole, and firmware that may have been perfect
// is charged with a failure its manifest guaranteed.
//
// Only the alternatives that forbid a plain text on their own are judged. A
// pattern is a claim about the capture, not about the expectation, and most of
// them are conditional on text no expectation need carry: "lpm.*failed" spans
// bytes the expectation would have to supply, and "^HardFault" asks for a line
// start the expectation cannot promise, since the expectation may appear
// anywhere on a line. A plain literal asks for neither. It matches on the
// strength of its own bytes wherever they appear, so if the expectation
// carries them, every capture that satisfies the expectation carries them too.
// Anything less certain than that is left to the run, which is why an
// alternation is taken apart rather than matched whole: "FAIL|ok=N" forbids
// "FAIL" unconditionally even though the pattern as a whole is not a literal.
//
// Scoped to the two modes whose verdict is the text capture, the line
// invariants.go draws: under jlink_memprobe or hil_eth_tcp
// VerifyTextCapture never runs, neither expectation is read, and a
// contradiction between them costs nothing. Matching goes through the same
// helper and the same mode flags as the verdict, so the two doors cannot
// disagree about what the pattern forbids: under uart_scrape, which greps
// with -i, an expectation of "verdict=PASS" does carry a forbidden "FAIL"
// spelled "fail".
func checkExpectationIsNotAlsoForbidden(spec Spec) error {
	if spec.Mode != ModeUARTScrape && spec.Mode != ModeRTTScrape {
		return nil
	}
	if spec.Expect == "" || spec.ExpectNegative == "" {
		return nil
	}
	parsed, err := syntax.Parse(spec.ExpectNegative, syntax.Perl)
	if err != nil {
		// A pattern this build cannot apply is a different defect, and
		// checkNegativeExpectationCompiles has already refused it.
		return nil
	}
	for _, forbidden := range unconditionalLiterals(parsed) {
		matcher, err := compileNegativeExpectation(spec.Mode, forbidden.pattern)
		if err != nil || !matcher.MatchString(spec.Expect) {
			continue
		}
		return fmt.Errorf("%w: %s requires HIL_EXPECT %q and forbids %q, which that expectation carries",
			ErrInvalidManifest, spec.Path, spec.Expect, forbidden.text)
	}
	return nil
}

// forbiddenLiteral is one plain text a negative expectation forbids on its
// own, carried beside the pattern that matches exactly that text so the
// verdict's own compiler decides the containment.
type forbiddenLiteral struct {
	text    string
	pattern string
}

// unconditionalLiterals lists the texts this pattern forbids on the strength
// of their own bytes alone.
//
// A literal qualifies, an alternation contributes whichever of its branches
// qualify, and a capturing group is its contents. Everything else is
// conditional on the surrounding capture, so it is not judged here: a branch
// carrying a quantifier, a character class, or an anchor may or may not fire
// over a given capture, and only the run can say which.
//
// An empty branch is included deliberately. "FAIL|" forbids the empty string,
// which matches every capture ever taken, so such a manifest fails whatever
// the expectation is.
func unconditionalLiterals(parsed *syntax.Regexp) []forbiddenLiteral {
	switch parsed.Op {
	case syntax.OpLiteral:
		text := string(parsed.Rune)
		pattern := regexp.QuoteMeta(text)
		if parsed.Flags&syntax.FoldCase != 0 {
			pattern = "(?i)" + pattern
		}
		return []forbiddenLiteral{{text: text, pattern: pattern}}
	case syntax.OpEmptyMatch:
		return []forbiddenLiteral{{text: "", pattern: ""}}
	case syntax.OpCapture:
		return unconditionalLiterals(parsed.Sub[0])
	case syntax.OpAlternate:
		literals := make([]forbiddenLiteral, 0, len(parsed.Sub))
		for _, branch := range parsed.Sub {
			literals = append(literals, unconditionalLiterals(branch)...)
		}
		return literals
	default:
		return nil
	}
}

// checkPhasesFitTheSafetyCap refuses a manifest whose own declared phases
// cannot finish inside the cap it declares for itself.
//
// HIL_MAX_TIMEOUT_S bounds the observation window and nothing else: Decide
// narrows its cap with it, the estimator's answer is clamped to that cap, and
// flash/restore time is reserved separately through Options.FlashRestoreBound.
// So whatever a mode does between flashing and the verdict happens inside that
// cap.
//
// The phase knobs say how long those steps take, and the modes that declare
// them run them one after another inside a single observation: hil_eth_tcp
// waits HIL_BOOT_TIMEOUT_S for the ready banner and then gives the wire-side
// probe HIL_PROBE_TIMEOUT_S (scripts/hil/all.sh --boot-timeout/--probe-timeout);
// jlink_memprobe dwells HIL_PROBE_BOOT_S and then samples for
// HIL_PROBE_SECONDS (scripts/hil/run_local.sh); alive dwells HIL_BOOT_S before
// it snapshots. Their sum is therefore a floor on the observation, not an
// estimate of it, and a floor above the cap describes a run that cannot pass:
// the window expires mid-phase every time, on real hardware, after the board
// was leased and flashed. Parse already refuses the same contradiction stated
// at the top level (a safety maximum below the declared fallback); this is
// that rule applied to the phases the manifest declares underneath it.
func checkPhasesFitTheSafetyCap(spec Spec) error {
	if spec.SafetyMaximumSeconds <= 0 {
		return nil
	}
	total := 0
	for _, phase := range declaredPhases(spec) {
		total += phase.seconds
	}
	if total <= spec.SafetyMaximumSeconds {
		return nil
	}
	return fmt.Errorf("%w: %s declares %s totalling %ds inside a %ds safety maximum",
		ErrInvalidManifest, spec.Path, phaseNames(spec), total, spec.SafetyMaximumSeconds)
}

type declaredPhase struct {
	key     string
	seconds int
}

// declaredPhases lists the phases THIS mode runs inside the observation, in
// the order it runs them.
//
// A knob the mode ignores is not held against the cap. The schema keeps every
// HIL_* knob in Values whatever the mode is, deliberately, and a manifest
// carrying HIL_BOOT_TIMEOUT_S under an alive mode is stating something no step
// reads rather than reserving time. Refusing that is a different rule about
// unused knobs, and it is not this one.
func declaredPhases(spec Spec) []declaredPhase {
	switch spec.Mode {
	case ModeEthernetTCP:
		return nonZeroPhases(
			declaredPhase{"HIL_BOOT_TIMEOUT_S", spec.BootTimeoutSeconds},
			declaredPhase{"HIL_PROBE_TIMEOUT_S", spec.ProbeTimeoutSeconds},
		)
	case ModeJLinkMemprobe:
		return nonZeroPhases(
			declaredPhase{"HIL_PROBE_BOOT_S", spec.ProbeBootSeconds},
			declaredPhase{"HIL_PROBE_SECONDS", spec.ProbeSeconds},
		)
	case ModeAlive:
		return nonZeroPhases(declaredPhase{"HIL_BOOT_S", spec.BootSeconds})
	default:
		return nil
	}
}

func nonZeroPhases(phases ...declaredPhase) []declaredPhase {
	declared := make([]declaredPhase, 0, len(phases))
	for _, phase := range phases {
		if phase.seconds > 0 {
			declared = append(declared, phase)
		}
	}
	return declared
}

// phaseNames names what was actually declared, so the refusal points at the
// lines to change rather than at the mode.
func phaseNames(spec Spec) string {
	names := ""
	for i, phase := range declaredPhases(spec) {
		if i > 0 {
			names += " plus "
		}
		names += fmt.Sprintf("%s=%d", phase.key, phase.seconds)
	}
	return names
}
