// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"testing"
	"time"

	"github.com/actions/scaleset"

	"github.com/bsikar/benchci/internal/github"
)

func TestRunnerlessCancellationMatchesZeroFinishTimeCancellations(t *testing.T) {
	start := time.Date(2026, 12, 4, 3, 6, 14, 0, time.UTC)
	finish := time.Date(2026, 12, 4, 3, 20, 19, 0, time.UTC)

	cases := []struct {
		name string
		job  github.Job
		want bool
	}{
		{
			name: "unassigned canceled with zero times",
			job: github.Job{
				Kind:   scaleset.MessageTypeJobCompleted,
				Result: "canceled",
			},
			want: true,
		},
		{
			name: "stale runner canceled with start time but zero finish time",
			job: github.Job{
				Kind:       scaleset.MessageTypeJobCompleted,
				Result:     "canceled",
				RunnerID:   26,
				RunnerName: "runner-9027",
				StartTime:  start,
			},
			want: true,
		},
		{
			name: "canceled with non-zero finish time requires drain",
			job: github.Job{
				Kind:       scaleset.MessageTypeJobCompleted,
				Result:     "canceled",
				RunnerID:   26,
				RunnerName: "runner-9027",
				StartTime:  start,
				FinishTime: finish,
			},
			want: false,
		},
		{
			name: "failed with zero finish time is rejected",
			job: github.Job{
				Kind:   scaleset.MessageTypeJobCompleted,
				Result: "failed",
			},
			want: false,
		},
		{
			name: "assigned event is not a cancellation",
			job: github.Job{
				Kind:   scaleset.MessageTypeJobAssigned,
				Result: "canceled",
			},
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := runnerlessCancellation(tc.job); got != tc.want {
				t.Fatalf("runnerlessCancellation() = %v, want %v", got, tc.want)
			}
		})
	}

	h := newCapacityTestHandler(nil)
	staleCancel := github.Job{
		Kind:          scaleset.MessageTypeJobCompleted,
		JobID:         "89db1081-0752-5869-b3e9-b609e685dd2e",
		Result:        "canceled",
		RunnerID:      26,
		RunnerName:    "runner-9027",
		WorkflowRunID: 47256629671,
		Owner:         "example",
		Repository:    "emulator",
		StartTime:     start,
	}
	if err := h.completed(context.Background(), staleCancel); err != nil {
		t.Fatalf("completed(zero-FinishTime canceled) error = %v", err)
	}
}
