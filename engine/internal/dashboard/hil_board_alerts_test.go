// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"context"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
)

type fakeBoardStoreReader struct {
	fakeStoreReader
	boards []board.Snapshot
}

func (f *fakeBoardStoreReader) ListDashboardBoards(_ context.Context) ([]board.Snapshot, error) {
	return f.boards, nil
}

func TestDashboardHILBoardDisconnectAndRecoveryAlerts(t *testing.T) {
	now := time.Date(2026, 12, 16, 7, 0, 0, 0, time.UTC)
	st := &fakeBoardStoreReader{
		boards: []board.Snapshot{
			{
				BoardID:        "ek-ra8d2",
				Phase:          board.Active,
				Generation:     4,
				AgentHighWater: 4,
				Lease: &board.Lease{
					ID:                "lease-ek",
					WaiterID:          "w-ek",
					Holder:            "star-hil",
					Class:             board.ClassCI,
					Reason:            "ek-ra8d2 hil test",
					Generation:        4,
					GrantedAt:         now.Add(-10 * time.Minute),
					RequestedDuration: 25 * time.Minute,
					DeadlineVersion:   1,
					LastHeartbeatAt:   now.Add(-5 * time.Minute),
					ExpiresAt:         now.Add(15 * time.Minute),
				},
			},
			{
				BoardID:        "fpb-ra8e1",
				Phase:          board.RecoveryRequired,
				Generation:     2,
				AgentHighWater: 2,
				Lease: &board.Lease{
					ID:                "lease-e1",
					WaiterID:          "w-e1",
					Holder:            "star-hil",
					Class:             board.ClassCI,
					Reason:            "fpb-ra8e1 hil test",
					Generation:        2,
					GrantedAt:         now.Add(-20 * time.Minute),
					RequestedDuration: 18 * time.Minute,
					DeadlineVersion:   1,
					ExpiresAt:         now.Add(-2 * time.Minute),
				},
			},
			{
				BoardID:        "fpb-ra4t1",
				Phase:          board.Quarantined,
				Generation:     3,
				AgentHighWater: 5,
			},
		},
	}

	h, err := NewHandler(st, Config{
		ConfigDir:              t.TempDir(),
		Now:                    func() time.Time { return now },
		BoardHeartbeatInterval: time.Minute,
	})
	if err != nil {
		t.Fatalf("NewHandler() error = %v", err)
	}
	ov, err := h.BuildOverview(context.Background())
	if err != nil {
		t.Fatalf("BuildOverview() error = %v", err)
	}
	if len(ov.Boards) != 3 {
		t.Fatalf("Boards = %d, want 3", len(ov.Boards))
	}

	seen := make(map[string]AlertItem)
	for _, a := range ov.Alerts {
		seen[a.InstanceID+":"+a.Category] = a
	}
	if a, ok := seen["ek-ra8d2:board_heartbeat_overdue"]; !ok || a.Severity != "warning" {
		t.Fatalf("missing overdue heartbeat alert for ek-ra8d2: %+v", ov.Alerts)
	}
	if a, ok := seen["fpb-ra8e1:board_recovery"]; !ok || a.Severity != "warning" {
		t.Fatalf("missing recovery alert for fpb-ra8e1: %+v", ov.Alerts)
	}
	if a, ok := seen["fpb-ra4t1:board_quarantined"]; !ok || a.Severity != "critical" {
		t.Fatalf("missing quarantined critical alert for fpb-ra4t1: %+v", ov.Alerts)
	}

	// Healthy ready or beating board produces no board alerts.
	st.boards = []board.Snapshot{
		{
			BoardID:        "ek-ra8d2",
			Phase:          board.Active,
			Generation:     4,
			AgentHighWater: 4,
			Lease: &board.Lease{
				ID:                "lease-ek",
				WaiterID:          "w-ek",
				Holder:            "star-hil",
				Class:             board.ClassCI,
				Reason:            "ek-ra8d2 hil test",
				Generation:        4,
				GrantedAt:         now.Add(-2 * time.Minute),
				RequestedDuration: 17 * time.Minute,
				DeadlineVersion:   1,
				LastHeartbeatAt:   now.Add(-30 * time.Second),
				ExpiresAt:         now.Add(15 * time.Minute),
			},
		},
	}
	ovOK, err := h.BuildOverview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ovOK.Alerts) != 0 {
		t.Fatalf("expected 0 alerts for healthy board, got %+v", ovOK.Alerts)
	}
}
