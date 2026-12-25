//go:build linux

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package executor

import (
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"
)

func TestExecutorEscapeesMergeAndSignalLinuxW21(t *testing.T) {
	// mergeEscapedDescendants: empty, dedup identical (PID, StartTicks), preserve same PID with different StartTicks.
	if got := mergeEscapedDescendants(nil, nil); len(got) != 0 {
		t.Fatalf("mergeEscapedDescendants(nil, nil) = %v, want empty", got)
	}
	a := []treeProcess{{PID: 100, StartTicks: 10}, {PID: 101, StartTicks: 20}}
	b := []treeProcess{{PID: 100, StartTicks: 10}, {PID: 100, StartTicks: 99}, {PID: 102, StartTicks: 30}}
	merged := mergeEscapedDescendants(a, b)
	if len(merged) != 4 {
		t.Fatalf("mergeEscapedDescendants len = %d, want 4 (%+v)", len(merged), merged)
	}

	// Cap at maxTreeProcesses.
	bigFirst := make([]treeProcess, maxTreeProcesses+10)
	for i := range bigFirst {
		bigFirst[i] = treeProcess{PID: i + 10, StartTicks: uint64(i + 1)}
	}
	capped := mergeEscapedDescendants(bigFirst, []treeProcess{{PID: 999999, StartTicks: 1}})
	if len(capped) != maxTreeProcesses {
		t.Fatalf("capped merge len = %d, want %d", len(capped), maxTreeProcesses)
	}

	// escapeesBeforeTheKill merges known entries with snapshot of an unused leader PID.
	known := []treeProcess{{PID: 100, StartTicks: 10}}
	refreshed := escapeesBeforeTheKill(99999999, known)
	if len(refreshed) < 1 || refreshed[0].PID != 100 {
		t.Fatalf("escapeesBeforeTheKill = %+v", refreshed)
	}

	// signalEscapedDescendants: skips PID <= 1, skips self, skips missing/mismatched StartTicks,
	// and delivers SIGKILL to a real spawned child with exact (PID, StartTicks).
	self := os.Getpid()
	selfProc, ok := readProcess(self)
	if !ok {
		t.Fatalf("readProcess(self=%d) failed", self)
	}
	delivered, err := signalEscapedDescendants([]treeProcess{
		{PID: 0, StartTicks: 1},
		{PID: 1, StartTicks: 1},
		{PID: self, StartTicks: selfProc.StartTicks},
		{PID: 99999999, StartTicks: 1},
	}, syscall.SIGTERM)
	if delivered != 0 || err != nil {
		t.Fatalf("safe-skip signalEscapedDescendants = (%d, %v), want (0, nil)", delivered, err)
	}

	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start /bin/sleep: %v", err)
	}
	childPID := cmd.Process.Pid
	childProc, ok := readProcess(childPID)
	if !ok {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("readProcess(child=%d) failed", childPID)
	}

	// Mismatched StartTicks must NOT signal the child.
	delivered, err = signalEscapedDescendants([]treeProcess{
		{PID: childPID, StartTicks: childProc.StartTicks + 12345},
	}, syscall.SIGKILL)
	if delivered != 0 || err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("mismatched StartTicks delivered = (%d, %v), want (0, nil)", delivered, err)
	}

	// Matching (PID, StartTicks) must deliver SIGKILL and terminate the child.
	delivered, err = signalEscapedDescendants([]treeProcess{childProc}, syscall.SIGKILL)
	_ = cmd.Wait()
	if delivered != 1 || err != nil {
		t.Fatalf("matching signalEscapedDescendants = (%d, %v), want (1, nil)", delivered, err)
	}

	// Concurrent -race stress on merge, snapshot, and proc stat parsing.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			got := mergeEscapedDescendants(a, b)
			if len(got) != 4 {
				t.Errorf("worker %d merge len = %d", id, len(got))
			}
			_ = escapeesBeforeTheKill(self, known)
			_, _ = parseProcStat(1234, []byte("1234 (bash) S 1 1234 1234 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 55555 0 0"))
		}(i)
	}
	wg.Wait()
}

func FuzzExecutorEscapeesMergeW21(f *testing.F) {
	f.Add(100, uint64(10), 100, uint64(10), "42 (cmd (1)) S 1 42 42 0 0 0 0 0 0 0 0 0 0 0 0 0 1 0 98765 0")
	f.Add(200, uint64(20), 200, uint64(21), "bad-stat-line")
	f.Add(0, uint64(0), -1, uint64(5), "7 (a) R 1 2")

	f.Fuzz(func(t *testing.T, pid1 int, ticks1 uint64, pid2 int, ticks2 uint64, statLine string) {
		if len(statLine) > 512 {
			return
		}
		first := []treeProcess{{PID: pid1, StartTicks: ticks1}}
		second := []treeProcess{{PID: pid2, StartTicks: ticks2}, {PID: pid1, StartTicks: ticks1}}
		merged := mergeEscapedDescendants(first, second)
		if len(merged) == 0 || len(merged) > 2 {
			t.Fatalf("unexpected merged len %d", len(merged))
		}
		if pid1 == pid2 && ticks1 == ticks2 && len(merged) != 1 {
			t.Fatalf("duplicate identity not deduplicated: %+v", merged)
		}
		if (pid1 != pid2 || ticks1 != ticks2) && len(merged) != 2 {
			t.Fatalf("distinct identities dropped: %+v", merged)
		}
		_, _ = parseProcStat(pid1, []byte(statLine))
	})
}
