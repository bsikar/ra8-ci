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
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/google/uuid"
)

type scriptedDispatchHandler struct {
	mu           sync.Mutex
	errorsByJob  map[string]error
	assignedSeen []string
	startedSeen  []string
	completed    []string
	clearCapOnce bool
}

func (h *scriptedDispatchHandler) Process(_ context.Context, msg Message) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, job := range msg.Started {
		h.startedSeen = append(h.startedSeen, job.JobID)
	}
	for _, job := range msg.Completed {
		h.completed = append(h.completed, job.JobID)
		if h.clearCapOnce {
			for id, err := range h.errorsByJob {
				if errors.Is(err, store.ErrCapacityReached) {
					delete(h.errorsByJob, id)
				}
			}
			h.clearCapOnce = false
		}
	}
	for _, job := range msg.Assigned {
		if err, ok := h.errorsByJob[job.JobID]; ok && err != nil {
			return err
		}
		h.assignedSeen = append(h.assignedSeen, job.JobID)
	}
	return nil
}

func (h *scriptedDispatchHandler) Reconcile(context.Context, Statistics) error { return nil }

func TestControllerIsolatesSingleJobDispatchErrorWithoutCrashing(t *testing.T) {
	stopErr := errors.New("stop loop")
	handler := &scriptedDispatchHandler{
		errorsByJob: map[string]error{
			"job-ssh-timeout": errors.New("post-boot Ansible readiness and JIT bootstrap: timed out waiting for disposable guest SSH"),
		},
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
			switch poll {
			case 1:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  101,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobAssignedMessages: []*scaleset.JobAssigned{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-ok-1", WorkflowRunID: 1, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-ssh-timeout", WorkflowRunID: 2, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-ok-2", WorkflowRunID: 3, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
					},
				}, nil
			case 2:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  102,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobAssignedMessages: []*scaleset.JobAssigned{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-next-poll", WorkflowRunID: 4, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
					},
				}, nil
			default:
				return nil, stopErr
			}
		},
	}

	ctrl, err := NewController(client, inbox, handler, stubAdmission{}, 7, 4, time.Minute)
	if err != nil {
		t.Fatalf("NewController() error = %v", err)
	}
	if err := ctrl.Run(context.Background()); !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}
	slices.Sort(handler.assignedSeen)
	wantAssigned := []string{"job-next-poll", "job-ok-1", "job-ok-2"}
	if !slices.Equal(handler.assignedSeen, wantAssigned) {
		t.Fatalf("assignedSeen = %v, want %v", handler.assignedSeen, wantAssigned)
	}
	if !slices.Equal(inbox.marked, []int{101, 102}) {
		t.Fatalf("inbox.marked = %v, want [101 102]", inbox.marked)
	}
}

func TestControllerIsolatesSingleJobErrorWhilePreservingDeferredJobs(t *testing.T) {
	stopErr := errors.New("stop loop")
	handler := &scriptedDispatchHandler{
		errorsByJob: map[string]error{
			"job-bad-vm":   errors.New("Connection timed out during banner exchange"),
			"job-deferred": store.ErrCapacityReached,
		},
		clearCapOnce: true,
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
			switch poll {
			case 1:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  201,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobAssignedMessages: []*scaleset.JobAssigned{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-ok", WorkflowRunID: 1, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-bad-vm", WorkflowRunID: 2, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-deferred", WorkflowRunID: 3, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
					},
				}, nil
			case 2:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  202,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobCompletedMessages: []*scaleset.JobCompleted{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-ok", WorkflowRunID: 1, OwnerName: "bsikar", RepositoryName: "ra8-firmware", FinishTime: time.Now().UTC()}, Result: "succeeded"},
					},
				}, nil
			default:
				return nil, stopErr
			}
		},
	}

	ctrl, err := NewController(client, inbox, handler, stubAdmission{}, 7, 4, time.Minute)
	if err != nil {
		t.Fatalf("NewController() error = %v", err)
	}
	if err := ctrl.Run(context.Background()); !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}
	slices.Sort(handler.assignedSeen)
	wantAssigned := []string{"job-deferred", "job-ok"}
	if !slices.Equal(handler.assignedSeen, wantAssigned) {
		t.Fatalf("assignedSeen = %v, want %v", handler.assignedSeen, wantAssigned)
	}
	if !slices.Equal(inbox.marked, []int{202, 201}) {
		t.Fatalf("inbox.marked = %v, want [202 201]", inbox.marked)
	}
}

func TestControllerFailsClosedOnStoreUnavailableDuringDispatch(t *testing.T) {
	handler := &scriptedDispatchHandler{
		errorsByJob: map[string]error{
			"job-db-down": store.ErrUnavailable,
		},
	}
	inbox := &trackingInbox{}
	client := &stubListenerClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(context.Context, int, int) (*scaleset.RunnerScaleSetMessage, error) {
			return &scaleset.RunnerScaleSetMessage{
				MessageID:  301,
				Statistics: &scaleset.RunnerScaleSetStatistic{},
				JobAssignedMessages: []*scaleset.JobAssigned{
					{JobMessageBase: scaleset.JobMessageBase{JobID: "job-db-down", WorkflowRunID: 1, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
				},
			}, nil
		},
	}

	ctrl, err := NewController(client, inbox, handler, stubAdmission{}, 7, 4, time.Minute)
	if err != nil {
		t.Fatalf("NewController() error = %v", err)
	}
	err = ctrl.Run(context.Background())
	if !errors.Is(err, store.ErrUnavailable) {
		t.Fatalf("ctrl.Run() error = %v, want store.ErrUnavailable", err)
	}
	if len(inbox.marked) != 0 {
		t.Fatalf("inbox.marked = %v, want empty on store outage", inbox.marked)
	}
}

func TestControllerFailsClosedOnParentCancelDuringDispatch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	handler := &scriptedDispatchHandler{
		errorsByJob: map[string]error{
			"job-shutdown": errors.New("interrupted"),
		},
	}
	inbox := &trackingInbox{}
	client := &stubListenerClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(context.Context, int, int) (*scaleset.RunnerScaleSetMessage, error) {
			cancel()
			return &scaleset.RunnerScaleSetMessage{
				MessageID:  302,
				Statistics: &scaleset.RunnerScaleSetStatistic{},
				JobAssignedMessages: []*scaleset.JobAssigned{
					{JobMessageBase: scaleset.JobMessageBase{JobID: "job-shutdown", WorkflowRunID: 1, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
				},
			}, nil
		},
	}

	ctrl, err := NewController(client, inbox, handler, stubAdmission{}, 7, 4, time.Minute)
	if err != nil {
		t.Fatalf("NewController() error = %v", err)
	}
	err = ctrl.Run(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ctrl.Run() error = %v, want context.Canceled", err)
	}
	if len(inbox.marked) != 0 {
		t.Fatalf("inbox.marked = %v, want empty on cancel", inbox.marked)
	}
}

func TestControllerPrunesAssignedWhenLiveMessageContainsCompletedOrStarted(t *testing.T) {
	stopErr := errors.New("stop loop")
	handler := &scriptedDispatchHandler{}
	inbox := &completedLookupInbox{
		completed: map[string]struct{}{
			"job-durable-done": {},
		},
	}
	var acquired []int64
	poll := 0
	client := &admissionStubClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		acquireJobs: func(_ context.Context, ids []int64) ([]int64, error) {
			acquired = append(acquired, ids...)
			return ids, nil
		},
		getMessage: func(context.Context, int, int) (*scaleset.RunnerScaleSetMessage, error) {
			poll++
			if poll == 1 {
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  401,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobAvailableMessages: []*scaleset.JobAvailable{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-done", RunnerRequestID: 11, WorkflowRunID: 1, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-avail-fresh", RunnerRequestID: 12, WorkflowRunID: 2, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
					},
					JobAssignedMessages: []*scaleset.JobAssigned{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-done", WorkflowRunID: 1, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-canceled", WorkflowRunID: 3, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-started", WorkflowRunID: 4, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-durable-done", WorkflowRunID: 5, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-fresh", WorkflowRunID: 6, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
					},
					JobStartedMessages: []*scaleset.JobStarted{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-done", WorkflowRunID: 1, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}, RunnerID: 100, RunnerName: "runner-hv-fw-01"},
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-started", WorkflowRunID: 4, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}, RunnerID: 101, RunnerName: "runner-hv-fw-02"},
					},
					JobCompletedMessages: []*scaleset.JobCompleted{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-done", WorkflowRunID: 1, OwnerName: "bsikar", RepositoryName: "ra8-firmware", FinishTime: time.Now().UTC()}, RunnerID: 100, RunnerName: "runner-hv-fw-01", Result: "succeeded"},
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-canceled", WorkflowRunID: 3, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}, Result: "canceled"},
					},
				}, nil
			}
			return nil, stopErr
		},
	}

	ctrl, err := NewController(client, inbox, handler, stubAdmission{}, 7, 4, time.Minute)
	if err != nil {
		t.Fatalf("NewController() error = %v", err)
	}
	if err := ctrl.Run(context.Background()); !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}
	if !slices.Equal(acquired, []int64{12}) {
		t.Fatalf("acquired = %v, want [12]", acquired)
	}
	if !slices.Equal(handler.assignedSeen, []string{"job-fresh"}) {
		t.Fatalf("assignedSeen = %v, want [job-fresh]", handler.assignedSeen)
	}
	if !slices.Equal(handler.startedSeen, []string{"job-started"}) {
		t.Fatalf("startedSeen = %v, want [job-started]", handler.startedSeen)
	}
	slices.Sort(handler.completed)
	wantCompleted := []string{"job-canceled", "job-done"}
	if !slices.Equal(handler.completed, wantCompleted) {
		t.Fatalf("completed = %v, want %v", handler.completed, wantCompleted)
	}
	if !slices.Equal(inbox.marked, []int{401}) {
		t.Fatalf("inbox.marked = %v, want [401]", inbox.marked)
	}
}
