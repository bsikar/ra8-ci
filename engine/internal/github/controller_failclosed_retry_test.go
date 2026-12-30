// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/actions/scaleset"
	"github.com/google/uuid"
)

type flakyDispatchHandler struct {
	mu        sync.Mutex
	attempts  map[string]int
	failUntil map[string]int
	succeeded []string
}

func (h *flakyDispatchHandler) Process(_ context.Context, msg Message) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, j := range msg.Assigned {
		h.attempts[j.JobID]++
		if h.attempts[j.JobID] <= h.failUntil[j.JobID] {
			return errors.New("transient provider 503 timeout")
		}
		h.succeeded = append(h.succeeded, j.JobID)
	}
	return nil
}

func (h *flakyDispatchHandler) Reconcile(context.Context, Statistics) error { return nil }

func TestControllerRetriesTransientDispatchErrorWithBoundedBackoff(t *testing.T) {
	stopErr := errors.New("stop loop")
	handler := &flakyDispatchHandler{
		attempts:  map[string]int{},
		failUntil: map[string]int{"job-flaky": 2},
	}
	inbox := &trackingInbox{}
	now := time.Now().UTC()
	var nowMu sync.Mutex
	poll := 0
	client := &stubListenerClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(context.Context, int, int) (*scaleset.RunnerScaleSetMessage, error) {
			poll++
			switch poll {
			case 1:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  501,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobAssignedMessages: []*scaleset.JobAssigned{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-flaky", WorkflowRunID: 1, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
					},
				}, nil
			case 2, 3:
				nowMu.Lock()
				now = now.Add(5 * time.Second)
				nowMu.Unlock()
				return nil, nil
			default:
				return nil, stopErr
			}
		},
	}

	ctrl, err := NewController(client, inbox, handler, stubAdmission{}, 7, 4, time.Minute)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	ctrl.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	ctrl.retryBackoff = func(int) time.Duration { return time.Second }

	if err := ctrl.Run(context.Background()); !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() = %v, want %v", err, stopErr)
	}
	if handler.attempts["job-flaky"] != 3 {
		t.Fatalf("attempts = %d, want 3 (2 transient failures + 1 success)", handler.attempts["job-flaky"])
	}
	if !slices.Equal(handler.succeeded, []string{"job-flaky"}) {
		t.Fatalf("succeeded = %v, want [job-flaky]", handler.succeeded)
	}
	if !slices.Equal(inbox.marked, []int{501}) {
		t.Fatalf("inbox.marked = %v, want [501]", inbox.marked)
	}
}

func TestControllerDropsTransientErrorAfterMaxRetries(t *testing.T) {
	stopErr := errors.New("stop loop")
	handler := &flakyDispatchHandler{
		attempts:  map[string]int{},
		failUntil: map[string]int{"job-always-fails": 99},
	}
	inbox := &trackingInbox{}
	poll := 0
	client := &stubListenerClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(context.Context, int, int) (*scaleset.RunnerScaleSetMessage, error) {
			poll++
			if poll == 1 {
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  601,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobAssignedMessages: []*scaleset.JobAssigned{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-always-fails", WorkflowRunID: 1, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
					},
				}, nil
			}
			if poll <= 5 {
				return nil, nil
			}
			return nil, stopErr
		},
	}

	ctrl, err := NewController(client, inbox, handler, stubAdmission{}, 7, 4, time.Minute)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	ctrl.maxDispatchRetries = 3
	ctrl.retryBackoff = func(int) time.Duration { return 0 }

	if err := ctrl.Run(context.Background()); !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() = %v, want %v", err, stopErr)
	}
	if handler.attempts["job-always-fails"] != 3 {
		t.Fatalf("attempts = %d, want 3 (bounded retries)", handler.attempts["job-always-fails"])
	}
	if !slices.Equal(inbox.marked, []int{601}) {
		t.Fatalf("inbox.marked = %v, want [601] after retry exhaustion", inbox.marked)
	}
}
