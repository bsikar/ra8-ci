// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package spool

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// MaxUnsyncedRuns is how many local runs the spool holds while it cannot
// reach the plane. A run counts from its start record until its sync receipt,
// so a crashed run that never finished still takes a place: it is evidence
// that has not been filed.
const MaxUnsyncedRuns = 256

// MaxRecordBytes bounds one encoded record. Arguments and step results are
// already bounded by the catalog; this is the floor under all of them, so a
// record that somehow grew past it is refused before anything is written.
const MaxRecordBytes = 1 << 20

// ErrSpoolFull is the refusal Begin gives when the spool already holds
// MaxUnsyncedRuns runs that have not been filed with the plane.
var ErrSpoolFull = errors.New("offline spool is full")

// unsyncedRuns counts runs with a start record and no sync receipt. It reads
// directory names only, so a full spool is judged without opening a record.
func (s *Spool) unsyncedRuns() (int, error) {
	files, err := os.ReadDir(s.directory)
	if err != nil {
		return 0, err
	}
	started := map[string]bool{}
	synced := map[string]bool{}
	for _, file := range files {
		name := file.Name()
		switch {
		case strings.HasSuffix(name, ".started.json"):
			started[strings.TrimSuffix(name, ".started.json")] = true
		case strings.HasSuffix(name, ".synced.json"):
			synced[strings.TrimSuffix(name, ".synced.json")] = true
		}
	}
	count := 0
	for id := range started {
		if !synced[id] {
			count++
		}
	}
	return count, nil
}

// checkRoomForARun refuses a new run when the spool is already full.
func (s *Spool) checkRoomForARun() error {
	count, err := s.unsyncedRuns()
	if err != nil {
		return err
	}
	if count >= MaxUnsyncedRuns {
		return fmt.Errorf("%w: %d runs are waiting to sync, the most it keeps; run benchci sync first", ErrSpoolFull, count)
	}
	return nil
}
