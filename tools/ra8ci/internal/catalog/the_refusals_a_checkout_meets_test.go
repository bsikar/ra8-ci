// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// The canonicalizer and digest parser decide whether a manifest is even a
// document before its digest is weighed, refusing ahead of anything expensive.

func TestADigestIsRefusedUnlessItIsSixtyFourLowercaseHex(t *testing.T) {
	sound := strings.Repeat("ab", 32)
	if digest, err := parseDigest("  " + sound + "\n"); err != nil || digest != sound {
		t.Fatalf("a padded sound digest was refused: %q %v", digest, err)
	}
	for name, value := range map[string]string{
		"empty":            "",
		"too short":        strings.Repeat("ab", 31),
		"too long":         strings.Repeat("ab", 33),
		"uppercase hex":    strings.ToUpper(sound),
		"not hex at all":   strings.Repeat("zz", 32),
		"hex with a space": strings.Repeat("ab", 31) + " c",
	} {
		if _, err := parseDigest(value); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("a %s digest was not refused: %v", name, err)
		}
	}
}

// Uppercase is refused even though it decodes as hex, because the digest is
// compared as text against a lowercase encoding.
func TestAnUppercaseDigestDecodesAsHexAndIsStillRefused(t *testing.T) {
	upper := strings.ToUpper(strings.Repeat("ab", 32))
	if _, err := parseDigest(upper); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("an uppercase digest was accepted: %v", err)
	}
}

func TestADocumentWithAnythingAfterItIsRefused(t *testing.T) {
	for name, raw := range map[string]string{
		"a second object":  `{"a":1} {"b":2}`,
		"a trailing list":  `{"a":1} []`,
		"a trailing word":  `{"a":1} true`,
		"a trailing brace": `{"a":1} }`,
	} {
		if _, err := CanonicalJSON([]byte(raw)); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("%s after the document was not refused: %v", name, err)
		}
	}
}

func TestADocumentThatIsNotOneValueIsRefused(t *testing.T) {
	for name, raw := range map[string]string{
		"empty":            ``,
		"only whitespace":  "  \n\t",
		"an unclosed list": `[1, 2`,
		"a bare closer":    `}`,
		"a duplicate key":  `{"a":1,"a":2}`,
	} {
		if _, err := CanonicalJSON([]byte(raw)); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("%s was not refused: %v", name, err)
		}
	}
}

// A duplicate key is refused wherever it sits, because a decoder that keeps
// the last one would canonicalize two different documents to the same bytes.
func TestADuplicateKeyIsRefusedAtEveryDepth(t *testing.T) {
	for name, raw := range map[string]string{
		"at the top":     `{"a":1,"a":2}`,
		"one level down": `{"outer":{"a":1,"a":2}}`,
		"inside a list":  `{"items":[{"a":1,"a":2}]}`,
	} {
		if _, err := CanonicalJSON([]byte(raw)); !errors.Is(err, ErrInvalidCatalog) {
			t.Fatalf("a duplicate key %s was not refused: %v", name, err)
		}
	}
}

func TestCanonicalJSONSortsKeysAndDropsWhitespace(t *testing.T) {
	canonical, err := CanonicalJSON([]byte("{\n  \"b\": 2,\n  \"a\": [1, {\"d\": 4, \"c\": 3}]\n}"))
	if err != nil {
		t.Fatalf("a sound document was refused: %v", err)
	}
	if got := string(canonical); got != `{"a":[1,{"c":3,"d":4}],"b":2}` {
		t.Fatalf("canonical form is %s", got)
	}
}

// expectEOF is the guard behind both of those: a decoder already at the end
// says so, and one holding another value refuses by name.
func TestADecoderHoldingAnotherValueIsRefusedByName(t *testing.T) {
	spent := json.NewDecoder(strings.NewReader(`{"a":1}`))
	var first any
	if err := spent.Decode(&first); err != nil {
		t.Fatalf("the first value would not decode: %v", err)
	}
	if err := expectEOF(spent); err != nil {
		t.Fatalf("a spent decoder was refused: %v", err)
	}
	holding := json.NewDecoder(strings.NewReader(`{"a":1} 7`))
	if err := holding.Decode(&first); err != nil {
		t.Fatalf("the first value would not decode: %v", err)
	}
	err := expectEOF(holding)
	if !errors.Is(err, ErrInvalidCatalog) || !strings.Contains(err.Error(), "trailing JSON value") {
		t.Fatalf("a decoder holding another value was not refused by name: %v", err)
	}
}
