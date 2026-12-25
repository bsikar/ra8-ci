// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

//go:build linux

package executor

import (
	"bytes"
	"context"
	"os"
	"sync"
	"testing"
	"time"
)

func TestLinuxProcTreeAndRunCommand(t *testing.T) {
	// parseProcStat with spaces and nested parentheses in comm.
	statLine := []byte("4242 (my (weird) proc) S 100 4242 100 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 98765 0 0")
	proc, ok := parseProcStat(4242, statLine)
	if !ok || proc.PID != 4242 || proc.PPID != 100 || proc.PGID != 4242 || proc.StartTicks != 98765 {
		t.Fatalf("parseProcStat valid got %+v ok=%v", proc, ok)
	}
	for _, bad := range [][]byte{
		[]byte("no-close-paren"),
		[]byte("1 (x) S"),
		[]byte("1 (x) S bad 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 99"),
	} {
		if _, ok := parseProcStat(10, bad); ok {
			t.Errorf("parseProcStat(%q) expected ok=false", string(bad))
		}
	}

	// readProcess on current PID & procTable live sanity.
	self, ok := readProcess(os.Getpid())
	if !ok || self.PID != os.Getpid() {
		t.Fatalf("readProcess(self) failed: %+v ok=%v", self, ok)
	}
	tbl := procTable()
	if _, found := tbl[os.Getpid()]; !found {
		t.Fatalf("procTable missing current PID %d", os.Getpid())
	}

	// escapedDescendants excludes leader's own PGID, catches escaped new-PGID children & grandchildren.
	synthetic := map[int]treeProcess{
		100: {PID: 100, PPID: 1, PGID: 100, StartTicks: 10},
		101: {PID: 101, PPID: 100, PGID: 100, StartTicks: 11}, // same PGID -> covered by group signal
		102: {PID: 102, PPID: 100, PGID: 102, StartTicks: 12}, // escaped PGID
		103: {PID: 103, PPID: 101, PGID: 103, StartTicks: 13}, // grandchild in escaped PGID
		200: {PID: 200, PPID: 1, PGID: 200, StartTicks: 14},   // unrelated
	}
	esc := escapedDescendants(100, synthetic)
	if len(esc) != 2 {
		t.Fatalf("expected 2 escaped descendants, got %+v", esc)
	}
	if escapedDescendants(1, synthetic) != nil || escapedDescendants(999, synthetic) != nil {
		t.Fatalf("invalid leader must return nil")
	}

	// runCommand success, nonzero exit, and timeout cancellation.
	var outBuf, errBuf bytes.Buffer
	env := []string{"PATH=" + os.Getenv("PATH")}
	dir := t.TempDir()
	res, err := runCommand(context.Background(), "/bin/sh", []string{"-c", "echo hi; echo err >&2"}, dir, env, &outBuf, &errBuf, 100*time.Millisecond)
	if err != nil || res.ExitCode != 0 || res.TimedOut || res.Cancelled || !bytes.Contains(outBuf.Bytes(), []byte("hi")) || !bytes.Contains(errBuf.Bytes(), []byte("err")) {
		t.Fatalf("runCommand echo failed: res=%+v err=%v out=%q errOut=%q", res, err, outBuf.String(), errBuf.String())
	}
	outBuf.Reset()
	errBuf.Reset()
	res, err = runCommand(context.Background(), "/bin/sh", []string{"-c", "exit 7"}, dir, env, &outBuf, &errBuf, 100*time.Millisecond)
	if err != nil || res.ExitCode != 7 || res.TimedOut || res.Cancelled {
		t.Fatalf("runCommand exit 7 got res=%+v err=%v", res, err)
	}
	tctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	res, _ = runCommand(tctx, "/bin/sh", []string{"-c", "sleep 5"}, dir, env, &outBuf, &errBuf, 100*time.Millisecond)
	if !res.TimedOut {
		t.Fatalf("expected TimedOut=true on sleep 5, got %+v", res)
	}

	// Concurrent parseProcStat & escapedDescendants under -race.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := parseProcStat(4242, statLine); !ok {
				t.Errorf("concurrent parseProcStat failed")
			}
			if got := escapedDescendants(100, synthetic); len(got) != 2 {
				t.Errorf("concurrent escapedDescendants len=%d", len(got))
			}
		}()
	}
	wg.Wait()
}

func FuzzParseProcStat(f *testing.F) {
	f.Add(100, []byte("100 (bash) S 1 100 100 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 42 0 0"))
	f.Add(1, []byte("1 ((a) b) R 0 1 1 0 0 0 0 0 0 0 0 0 0 0 0 0 1 0 5"))
	f.Add(0, []byte{})
	f.Fuzz(func(_ *testing.T, pid int, data []byte) {
		_, _ = parseProcStat(pid, data)
	})
}
