//go:build linux

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package executor

import (
	"testing"
)

func TestEscapedDescendantsAtMaxTreeProcessesAndOnePast(t *testing.T) {
	const leader = 10_000
	atLimit := escapedDescendants(leader, aForkBomb(leader, maxTreeProcesses))
	if len(atLimit) != maxTreeProcesses {
		t.Fatalf("chain of %d descendants returned %d, want %d",
			maxTreeProcesses, len(atLimit), maxTreeProcesses)
	}

	onePast := escapedDescendants(leader, aForkBomb(leader, maxTreeProcesses+1))
	if len(onePast) != maxTreeProcesses {
		t.Fatalf("chain of %d descendants returned %d, want capped at %d",
			maxTreeProcesses+1, len(onePast), maxTreeProcesses)
	}
	if holds(onePast, leader+maxTreeProcesses+1) {
		t.Fatalf("descendant %d past maxTreeProcesses (%d) was walked",
			maxTreeProcesses+1, maxTreeProcesses)
	}
}

func TestMergeEscapedDescendantsAtMaxTreeProcessesAndOnePast(t *testing.T) {
	first := make([]treeProcess, 0, maxTreeProcesses)
	for i := 0; i < maxTreeProcesses; i++ {
		first = append(first, escapee(20_000+i, uint64(i+1)))
	}
	atLimit := mergeEscapedDescendants(first, nil)
	if len(atLimit) != maxTreeProcesses {
		t.Fatalf("merge of %d entries returned %d, want %d",
			maxTreeProcesses, len(atLimit), maxTreeProcesses)
	}

	extra := escapee(20_000+maxTreeProcesses+1, uint64(maxTreeProcesses+1))
	onePast := mergeEscapedDescendants(first, []treeProcess{extra})
	if len(onePast) != maxTreeProcesses {
		t.Fatalf("merge of %d entries returned %d, want capped at %d",
			maxTreeProcesses+1, len(onePast), maxTreeProcesses)
	}
	if holds(onePast, extra.PID) {
		t.Fatalf("entry %d past maxTreeProcesses (%d) was retained",
			maxTreeProcesses+1, maxTreeProcesses)
	}
}
