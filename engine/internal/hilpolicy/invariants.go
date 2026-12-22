// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hilpolicy

import (
	"math"
	"strings"
	"unicode"
)

// declared_spelling.go and declared_value.go both hold the same line: this
// reader and the shell that sources the same file have to agree about
// whether the app declared a timeout at all. Both of them judge the NAME.
// Neither of them judges whether what carries the name is an assignment.
//
// It is whitespace that decides that, and the shell is strict about it. A
// name, then "=", with nothing between them, is an assignment. Anything else
// is not:
//
//	HIL_TIMEOUT_S =180
//
// is the command HIL_TIMEOUT_S run with the argument "=180", which sets
// nothing and fails with "command not found", and
//
//	HIL_TIMEOUT_S= 180
//
// assigns the EMPTY string and then runs 180 as a command, so the bench
// runner's HIL_TIMEOUT_S:-30 falls through to the default because an empty
// value is what :- exists to catch. Either way the shell leaves the bench on
// 30s.
//
// This reader trimmed both sides before comparing, so it read 180 from both
// lines and reported a declaration the shell never made. That is the
// disagreement the other two doors exist to prevent, arriving through the one
// line shape they both pass: the key spells the name exactly, so the spelling
// door is satisfied, and the line carries an "=", so the value door is not
// asked. An app whose observe step needs three minutes then runs under 30s
// and is reported timed out, while the control plane's own audit record says
// the bound came from hil.conf and was 180.
//
// So a line that names HIL_TIMEOUT_S around an "=" a shell would not read as
// an assignment is a declaration this reader cannot read, and it is refused
// with the line named rather than quietly taken, which is how every other
// refusal in this reader already behaves. The boundary is the one the other
// doors draw: this is asked only once the key spells HIL_TIMEOUT_S and
// nothing else, so HIL_MODE = uart_scrape and RA8_HIL_TIMEOUT_S = 180 are
// still skipped in silence, and an unread spelling is still reported as an
// unread spelling rather than as spacing.

// shellAssignsHere reports whether key and value, as they were written either
// side of the first "=" of a hil.conf line, form an assignment a shell
// sourcing that line would make.
//
// The line has already been trimmed, so leading space on key and trailing
// space on value are not this rule's business. What is left is the two
// positions the shell reads: the byte before the "=" and the byte after it.
func shellAssignsHere(key, value string) bool {
	if key == "" {
		return false
	}
	if strings.TrimRightFunc(key, unicode.IsSpace) != key {
		return false
	}
	return strings.TrimLeftFunc(value, unicode.IsSpace) == value
}

// The four doors before this one all hold the same line: this reader and the
// shell that sources the same file have to agree about whether the app
// declared a timeout at all. They judge the name, the "=", and the value.
// None of them judges whether the line RUNS.
//
// A hil.conf is sourced, so it is a shell script and may carry shell
// structure. This reader is line-oriented: it trims each line and asks what
// the trimmed text says. That reading is exactly right for a flat file of
// assignments, which is every hil.conf today, and it is wrong the moment an
// assignment sits inside a block the shell may not enter:
//
//	if [ "$HIL_MODE" = uart_scrape ]; then
//	  HIL_TIMEOUT_S=180
//	fi
//
// Trimmed, the middle line is indistinguishable from a top-level assignment,
// so this reader returns 180 with no reservation while the shell assigns 180
// only when the condition holds. A block whose condition is false leaves the
// bench on the runner's own fallback, which is 30s in run_local.sh and 10s in
// all.sh, and the control plane's audit record says the bound came from
// hil.conf and was 180. That is the disagreement the other doors exist to
// prevent, arriving through the one shape all four of them pass: the key
// spells the name exactly, the "=" assigns, and the value resolves cleanly.
//
// The same reading is wrong in the other direction inside a loop or a
// function body, where the line may run many times or not at all, and inside
// a subshell, where it never reaches the sourcing shell whatever happens.
//
// So a HIL_TIMEOUT_S statement read inside a block this reader cannot decide
// is a declaration it cannot read, and it is refused with the line named
// rather than quietly taken, which is how every other refusal here already
// behaves. This reader does not evaluate the condition: deciding whether the
// block runs would mean evaluating shell syntax, which is the thing
// DeclaredTimeout deliberately does not do.
//
// The boundary keeps this off every file that has no structure at all. Depth
// is counted only from block words standing in COMMAND position, so a value
// reading "if" or an app named "done" is not structure, and a file with no
// block words is exactly as flat to this rule as it was before. Structure
// this reader cannot account for is refused rather than assumed flat: a
// closer with nothing open, and a file whose blocks are still open when the
// scan ends, both mean the depth beside the declaration was not the shell's.
//
// What it cannot see is a block opened by syntax rather than a word, which a
// hil.conf has no reason to carry: a bare "(" subshell, and a "&&" or "||"
// guard. Those are named here rather than claimed. The guard, at least, the
// spelling door already catches, since a line reading `[ -n "$X" ] &&
// HIL_TIMEOUT_S=180` splits on its first "=" into a key that is not the name.

// blockOpeners are the words that, in command position, open a block whose
// body this line-oriented reader cannot decide the fate of.
var blockOpeners = map[string]bool{
	"if": true, "for": true, "while": true, "until": true,
	"case": true, "select": true, "{": true,
}

// blockClosers are the words that close one.
var blockClosers = map[string]bool{
	"fi": true, "done": true, "esac": true, "}": true,
}

// blockRunners introduce the body of a block already counted, so the word
// after them is itself in command position.
var blockRunners = map[string]bool{
	"then": true, "do": true, "else": true, "elif": true,
	"!": true, "time": true,
}

// blockDepthAfter reports the block depth a shell sourcing the file would be
// at once it has read line, given the depth it was at before. A closer with
// nothing open reports -1, which is structure this reader cannot account for.
func blockDepthAfter(line string, depth int) int {
	if depth < 0 {
		return depth
	}
	for _, word := range commandWords(line) {
		switch {
		case blockOpeners[word]:
			depth++
		case blockClosers[word]:
			depth--
			if depth < 0 {
				return -1
			}
		}
	}
	return depth
}

// commandWords reports the words of line that stand where a shell reads a
// command, which is the start of the line, the start of each segment a ";",
// "&", or "|" opens, and whatever follows a word that introduces a block
// body. A "{" or "}" standing alone as a word is reported wherever it sits,
// so that a function body opening after its name is counted.
func commandWords(line string) []string {
	var words []string
	atCommand := true
	for _, segment := range shellSegments(line) {
		for index, word := range segment {
			switch {
			case word == "{" || word == "}":
				words = append(words, word)
			case index == 0 || atCommand:
				words = append(words, word)
			}
			atCommand = (index == 0 || atCommand) && blockRunners[word]
		}
		atCommand = true
	}
	return words
}

// shellSegments splits line into the runs of words a shell would read as
// separate commands, honouring quotes and stopping at a comment. Quoting is
// what keeps a value out of this: `HIL_EXPECT="if it boots"` carries no
// command word at all.
func shellSegments(line string) [][]string {
	var (
		segments [][]string
		words    []string
		word     strings.Builder
		quote    byte
	)
	endWord := func() {
		if word.Len() > 0 {
			words = append(words, word.String())
			word.Reset()
		}
	}
	endSegment := func() {
		endWord()
		if len(words) > 0 {
			segments = append(segments, words)
			words = nil
		}
	}
	for index := 0; index < len(line); index++ {
		character := line[index]
		switch {
		case quote != 0:
			if character == quote {
				quote = 0
			}
			word.WriteByte(character)
		case character == '\'' || character == '"':
			quote = character
			word.WriteByte(character)
		case character == '#' && word.Len() == 0:
			endSegment()
			return segments
		case isBlank(character):
			endWord()
		case character == ';' || character == '&' || character == '|':
			endSegment()
		default:
			word.WriteByte(character)
		}
	}
	endSegment()
	return segments
}

// The three doors before this one all hold the same line: this reader and the
// shell that sources the same file have to agree about whether the app
// declared a timeout at all. They judge the NAME, and the one before this one
// judges whether the "=" is an assignment. None of them judges the VALUE, and
// the value is where the same disagreement comes back.
//
// Once the key spells HIL_TIMEOUT_S and the "=" assigns, this reader handed
// everything after the "=" to strconv.Atoi with nothing but a trim. A shell
// hands that text to its own word splitter first, and two ordinary things a
// config meant for sourcing does are invisible to Atoi:
//
//	HIL_TIMEOUT_S=180 # three minutes
//	HIL_TIMEOUT_S="180"
//
// The shell assigns 180 in both. Atoi sees "180 # three minutes" and `"180"`,
// fails on each, and DeclaredTimeout returns `invalid HIL_TIMEOUT_S`. So an
// app whose configuration the bench reads perfectly cannot be read here at
// all, and the error names the wrong thing: the value is 180 and is not
// invalid. That refusal is the mirror of the failure the other doors catch.
// They catch this reader accepting a declaration the shell never made; this
// one catches it refusing a declaration the shell makes cleanly. Both end the
// same way, with the two readers disagreeing about the declared bound.
//
// What is asked here is what the shell would assign, which is one word:
// everything from after the "=" up to the first unquoted blank, with one
// matched quote pair per run removed, and an unquoted "#" that begins a later
// word discarded as the comment it is. Note the boundary the shell itself
// draws and this follows: a "#" is a comment only at the start of a word, so
// HIL_TIMEOUT_S=180#x assigns the literal "180#x" and is not a comment.
//
// Everything this reader cannot resolve without evaluating shell syntax fails
// closed as an unreadable declaration rather than being guessed at, which is
// how every other refusal here already behaves: an unterminated quote, a "$"
// or backtick or backslash this reader deliberately does not expand, and a
// second word after the value, which the shell reads as a COMMAND run with
// HIL_TIMEOUT_S in its environment and not as an assignment the sourcing
// shell keeps at all. A value that resolves and is still not a number in
// bounds is not this rule's business: it stays the invalid value it always
// was.

// valueTheShellAssigns reports the text a shell sourcing the line would
// assign, given the raw text written after the first "=" of a hil.conf line
// whose key spells HIL_TIMEOUT_S and whose "=" already assigns.
//
// readable is false when resolving it would take evaluating shell syntax this
// reader does not evaluate, which is a declaration to refuse and name, not a
// value to guess.
func valueTheShellAssigns(raw string) (value string, readable bool) {
	var assigned strings.Builder
	var quote byte
	index := 0
	for index < len(raw) {
		character := raw[index]
		switch {
		case quote == 0 && isBlank(character):
			// The word, and the assignment with it, ends here.
			return afterTheWord(assigned.String(), raw[index:])
		case character == '\\' || character == '$' || character == '`':
			return "", false
		case quote == 0 && (character == '\'' || character == '"'):
			quote = character
		case quote != 0 && character == quote:
			quote = 0
		default:
			assigned.WriteByte(character)
		}
		index++
	}
	if quote != 0 {
		return "", false
	}
	return assigned.String(), true
}

// afterTheWord judges what follows the assigned word. Nothing but blanks is
// the ordinary case, and a "#" beginning the next word is a comment the shell
// discards. Anything else is a second word, which is a different statement
// from an assignment.
func afterTheWord(assigned, rest string) (string, bool) {
	trimmed := strings.TrimLeft(rest, " \t")
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return assigned, true
	}
	return "", false
}

// isBlank reports whether b separates words on a hil.conf line. The line was
// read by a scanner splitting on newlines and then trimmed, so a space and a
// tab are the two that can still be here.
func isBlank(b byte) bool {
	return b == ' ' || b == '\t'
}

// Decision exists for audit: it carries the chosen bound and the evidence
// behind it so a reader can work out later why the bench waited as long as it
// did. Two things could overrule that evidence without leaving a mark.
//
// The FLOOR. Choose raises its answer to the declared fallback, so an app
// declaring HIL_TIMEOUT_S=600 over observations that settle around 30s gets
// 600. The record still said source "observed" beside a mean, a maximum and a
// standard deviation that are all an order of magnitude smaller, which is
// arithmetic nobody can reproduce: every number in the audit record is
// truthful and none of them chose the bound.
//
// The CEILING, and this is the one that costs a run. Choose clamps at
// MaximumSeconds, so evidence demanding 4900s comes back as 3600 with source
// "observed" and a maximum observed of 3500. The bound is now BELOW what the
// observations asked for, the observe step is cut off mid-run, and it is
// reported timed out: the exact failure declared_present.go and
// declared_spelling.go both exist to keep a config from causing. That censored
// observation then feeds the next decision, the 1.5x headroom pushes the
// demand higher still, and every later run clamps to the same 3600 while the
// record goes on describing evidence that never chose anything.
//
// So the decision states what chose it. EvidenceSeconds is what the
// observations alone demanded before either bound was applied, and the two
// flags say which one overruled them. Source is left exactly as it was: it
// names where the numbers came from, and the existing readers of it
// (hilspec.Decide, and the catalog rule that holds an observation timeout
// inside its deadline) are entitled to the answer they already have.
//
// Only the observed path sets any of this. When Choose falls back for want of
// MinimumSamples, Source already says "hil.conf" or "default" and there is no
// evidence to be overruled.
//
// The two flags cannot both be true. A declared fallback is bounded by
// MaximumSeconds before it reaches here, so a bound raised to the floor is at
// or under the ceiling by construction; the test sweep pins that rather than
// this comment claiming it.
func boundFromEvidence(evidence float64, fallback int) (seconds int, raisedToFallback, clippedToMaximum bool) {
	bound := evidence
	if float64(fallback) > bound {
		bound, raisedToFallback = float64(fallback), true
	}
	if bound > MaximumSeconds {
		bound, clippedToMaximum = MaximumSeconds, true
	}
	return int(math.Ceil(bound)), raisedToFallback, clippedToMaximum
}
