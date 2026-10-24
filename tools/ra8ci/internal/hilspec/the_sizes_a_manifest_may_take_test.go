package hilspec

import (
	"errors"
	"strings"
	"testing"
)

// commentLines builds a manifest of exactly total bytes from comment lines,
// so the parser reads it whole and only its size is under test.
func commentLines(total int) string {
	var builder strings.Builder
	for builder.Len() < total {
		width := 200
		if rest := total - builder.Len(); rest < width+1 {
			width = rest - 1
		}
		if width < 1 {
			builder.WriteString("\n")
			continue
		}
		builder.WriteString("#" + strings.Repeat("c", width-1) + "\n")
	}
	return builder.String()
}

// The size rule is the only check that answers with the bare sentinel; every
// later check wraps it with the path and the reason.
func failsTheSizeRule(err error) bool {
	return err != nil && err.Error() == ErrInvalidManifest.Error()
}

func TestAManifestAtItsByteBoundPassesTheSizeRuleAndOnePastFailsIt(t *testing.T) {
	atLimit := commentLines(maxManifestBytes)
	if len(atLimit) != maxManifestBytes {
		t.Fatalf("built %d bytes", len(atLimit))
	}
	if _, err := Parse(strings.NewReader(atLimit), "examples/bounded/hil.conf"); failsTheSizeRule(err) {
		t.Fatalf("manifest of %d bytes failed the size rule", maxManifestBytes)
	}
	onePast := commentLines(maxManifestBytes + 1)
	if _, err := Parse(strings.NewReader(onePast), "examples/bounded/hil.conf"); !failsTheSizeRule(err) {
		t.Fatalf("manifest of %d bytes passed the size rule: %v", maxManifestBytes+1, err)
	}
}

// maxLineBytes counts the newline: a line whose text and newline together are
// maxLineBytes long is read, and one byte more is refused as too long.
func TestALineAtItsByteBoundIsReadAndOnePastIsRefused(t *testing.T) {
	const tooLong = "token too long"
	atLimit := "#" + strings.Repeat("c", maxLineBytes-2) + "\n"
	if len(atLimit) != maxLineBytes {
		t.Fatalf("built %d bytes", len(atLimit))
	}
	if _, err := Parse(strings.NewReader(atLimit), "examples/bounded/hil.conf"); err != nil &&
		strings.Contains(err.Error(), tooLong) {
		t.Fatalf("line of %d bytes refused as too long: %v", maxLineBytes, err)
	}
	onePast := "#" + strings.Repeat("c", maxLineBytes-1) + "\n"
	_, err := Parse(strings.NewReader(onePast), "examples/bounded/hil.conf")
	if !errors.Is(err, ErrInvalidManifest) || !strings.Contains(err.Error(), tooLong) {
		t.Fatalf("line of %d bytes: %v", maxLineBytes+1, err)
	}
}
