// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func TestIsStaleUnknownOutcomeCloningVsOtherTransitionalStates(t *testing.T) {
	now := time.Date(2026, 12, 13, 4, 30, 0, 0, time.UTC)

	cases := []struct {
		name string
		row  store.DashboardVM
		want bool
	}{
		{
			name: "cloning_at_10m_not_stale",
			row:  store.DashboardVM{State: "cloning", UnknownOutcome: true, UpdatedAt: now.Add(-10 * time.Minute)},
			want: false,
		},
		{
			name: "cloning_at_16m_stale",
			row:  store.DashboardVM{State: "cloning", UnknownOutcome: true, UpdatedAt: now.Add(-16 * time.Minute)},
			want: true,
		},
		{
			name: "starting_at_6m_stale",
			row:  store.DashboardVM{State: "starting", UnknownOutcome: true, UpdatedAt: now.Add(-6 * time.Minute)},
			want: true,
		},
		{
			name: "released_never_stale",
			row:  store.DashboardVM{State: "released", UnknownOutcome: true, UpdatedAt: now.Add(-30 * time.Minute)},
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isStaleUnknownOutcome(tc.row, now); got != tc.want {
				t.Fatalf("isStaleUnknownOutcome(%+v) = %v, want %v", tc.row, got, tc.want)
			}
		})
	}
}
