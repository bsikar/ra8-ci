//go:build linux

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/board"
)

func serveGrantedTakeAtDuration(t *testing.T, class board.Class, duration time.Duration) http.HandlerFunc {
	t.Helper()
	var requestID, leaseID string
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			state := readyBoard(pinnedBoard)
			if requestID != "" {
				state = boardHoldingALease(leaseID, requestID)
				state.Lease.Class = class
				state.Lease.RequestedDuration = duration
				state.Lease.ExpiresAt = state.Lease.GrantedAt.Add(duration)
			}
			_ = json.NewEncoder(w).Encode(state)
			return
		}
		body := map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		requestID, _ = body["request_id"].(string)
		leaseID, _ = body["lease_id"].(string)
		granted := boardHoldingALease(leaseID, requestID)
		granted.Lease.Class = class
		granted.Lease.RequestedDuration = duration
		granted.Lease.ExpiresAt = granted.Lease.GrantedAt.Add(duration)
		_ = json.NewEncoder(w).Encode(map[string]any{"snapshot": granted})
	}
}

func TestBoardTakeGrantsAtExactMaxDurationAndRefusesOneSecondPast(t *testing.T) {
	for _, row := range []struct {
		flag        string
		class       board.Class
		maxDuration time.Duration
	}{
		{flag: "human", class: board.ClassHuman, maxDuration: 8 * time.Hour},
		{flag: "ci", class: board.ClassCI, maxDuration: 2 * time.Hour},
		{flag: "agent", class: board.ClassAI, maxDuration: time.Hour},
	} {
		t.Run(row.flag, func(t *testing.T) {
			privateConfigHome(t)
			servingBoard(t, serveGrantedTakeAtDuration(t, row.class, row.maxDuration))
			if _, err := spoken(t, func() error {
				return boardTakeCommand(context.Background(),
					[]string{pinnedBoard, "--class", row.flag, "--why", "ceiling", "--duration", row.maxDuration.String()})
			}); err != nil {
				t.Fatalf("grant at maxDuration (%s) failed: %v", row.maxDuration, err)
			}
			want := fmt.Sprintf("board lease duration must be a whole number of seconds between 1s and %s", row.maxDuration)
			_, err := spoken(t, func() error {
				return boardTakeCommand(context.Background(),
					[]string{pinnedBoard, "--class", row.flag, "--why", "ceiling", "--duration", (row.maxDuration + time.Second).String()})
			})
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("duration %s got %v, want %q", row.maxDuration+time.Second, err, want)
			}
		})
	}
}
