// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	embedded "github.com/bsikar/ra8ci/catalog"
)

// A disagreement a manifest can carry that every check ahead of it is happy
// with, because it is internally consistent: a manifest that names one task
// twice.

// rewrittenManifest hands back the embedded manifest with its task list
// replaced, digested to match, so the only thing under test is the list.
func rewrittenManifest(t *testing.T, rewrite func([]json.RawMessage) []json.RawMessage) []byte {
	t.Helper()
	var document map[string]json.RawMessage
	if err := json.Unmarshal(embedded.Manifest(), &document); err != nil {
		t.Fatal(err)
	}
	var tasks []json.RawMessage
	if err := json.Unmarshal(document["tasks"], &tasks); err != nil {
		t.Fatal(err)
	}
	replaced, err := json.Marshal(rewrite(tasks))
	if err != nil {
		t.Fatal(err)
	}
	document["tasks"] = replaced
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A manifest may not name one task twice. Both copies are valid on their own
// and the document is valid JSON, so nothing before the task table catches
// it: the refusal has to come from the table itself, and it has to name the
// task rather than silently keeping whichever copy was read last.
func TestParseRefusesAManifestThatNamesOneTaskTwice(t *testing.T) {
	raw := rewrittenManifest(t, func(tasks []json.RawMessage) []json.RawMessage {
		return append(tasks, tasks[0])
	})

	_, err := Parse(raw, digestOf(t, raw))
	if !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("a manifest naming one task twice answered %v, want an invalid catalog", err)
	}
	if !strings.Contains(err.Error(), "duplicate task") {
		t.Fatalf("the refusal does not say what is wrong: %v", err)
	}
}
