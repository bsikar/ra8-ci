// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"context"
	"errors"
	"sync"
)

type keyLockEntry struct {
	mu   sync.Mutex
	refs int
}

// lockKey serializes concurrent Layer-1/2 reads and writes for the same
// logical object key without holding s.mu during backend I/O.
func (s *Store) lockKey(key string) func() {
	s.keyLocksMu.Lock()
	if s.keyLocks == nil {
		s.keyLocks = make(map[string]*keyLockEntry)
	}
	entry, ok := s.keyLocks[key]
	if !ok {
		entry = &keyLockEntry{}
		s.keyLocks[key] = entry
	}
	entry.refs++
	s.keyLocksMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		s.keyLocksMu.Lock()
		entry.refs--
		if entry.refs == 0 && s.keyLocks[key] == entry {
			delete(s.keyLocks, key)
		}
		s.keyLocksMu.Unlock()
	}
}

func (s *Store) queuePendingDelete(key string) {
	if key == "" {
		return
	}
	s.mu.Lock()
	if s.pendingDeleteKeys == nil {
		s.pendingDeleteKeys = make(map[string]struct{})
	}
	s.pendingDeleteKeys[key] = struct{}{}
	s.mu.Unlock()
}

func (s *Store) retryPendingDeletes(ctx context.Context) {
	s.mu.Lock()
	if len(s.pendingDeleteKeys) == 0 {
		s.mu.Unlock()
		return
	}
	keys := make([]string, 0, len(s.pendingDeleteKeys))
	for k := range s.pendingDeleteKeys {
		keys = append(keys, k)
	}
	s.mu.Unlock()

	var succeeded []string
	for _, k := range keys {
		err := s.backend.Delete(ctx, k)
		if err == nil || errors.Is(err, errNotFound) {
			succeeded = append(succeeded, k)
		}
	}
	if len(succeeded) > 0 {
		s.mu.Lock()
		for _, k := range succeeded {
			delete(s.pendingDeleteKeys, k)
		}
		s.mu.Unlock()
	}
}

func (s *Store) pendingDeleteCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pendingDeleteKeys)
}
