// SPDX-License-Identifier: MIT

package github

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"fmt"
	"slices"

	"github.com/actions/scaleset"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/google/uuid"
)

type stubListenerClient struct {
	session    scaleset.RunnerScaleSetSession
	getMessage func(ctx context.Context, lastMessageID, maxCapacity int) (*scaleset.RunnerScaleSetMessage, error)
}

func (c *stubListenerClient) GetMessage(ctx context.Context, lastMessageID, maxCapacity int) (*scaleset.RunnerScaleSetMessage, error) {
	return c.getMessage(ctx, lastMessageID, maxCapacity)
}

func (c *stubListenerClient) DeleteMessage(context.Context, int) error {
	return nil
}

func (c *stubListenerClient) AcquireJobs(context.Context, []int64) ([]int64, error) {
	return nil, nil
}

func (c *stubListenerClient) Session() scaleset.RunnerScaleSetSession {
	return c.session
}

type stubInbox struct{}

func (stubInbox) Save(context.Context, Message) error             { return nil }
func (stubInbox) Pending(context.Context, int) ([]Message, error) { return nil, nil }
func (stubInbox) MarkProcessed(context.Context, Message) error    { return nil }

type stubHandler struct{}

func (stubHandler) Process(context.Context, Message) error      { return nil }
func (stubHandler) Reconcile(context.Context, Statistics) error { return nil }

type stubAdmission struct{}

func (stubAdmission) Allow(context.Context, Job) error { return nil }

func TestControllerSetCapacityFuncClampsGetMessageCapacity(t *testing.T) {
	stopErr := errors.New("stop loop")
	var observedCaps []int

	dynamicResults := []struct {
		cap int
		err error
	}{
		{cap: 2},
		{cap: 0},
		{cap: 9},                       // exceeds maxRunners=5 -> stays 5
		{cap: -1},                      // negative -> fail closed to 0
		{err: errors.New("db glitch")}, // error -> fail closed to 0
	}

	client := &stubListenerClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(_ context.Context, _ int, maxCapacity int) (*scaleset.RunnerScaleSetMessage, error) {
			observedCaps = append(observedCaps, maxCapacity)
			if len(observedCaps) >= len(dynamicResults) {
				return nil, stopErr
			}
			return &scaleset.RunnerScaleSetMessage{
				MessageID:  len(observedCaps),
				Statistics: &scaleset.RunnerScaleSetStatistic{},
			}, nil
		},
	}

	ctrl, err := NewController(client, stubInbox{}, stubHandler{}, stubAdmission{}, 7, 5, time.Minute)
	if err != nil {
		t.Fatalf("NewController() error = %v", err)
	}

	idx := 0
	cs := &ControllerSession{controller: ctrl}
	cs.SetCapacityFunc(func(context.Context) (int, error) {
		res := dynamicResults[idx]
		idx++
		return res.cap, res.err
	})

	err = ctrl.Run(context.Background())
	if !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}

	want := []int{2, 0, 5, 0, 0}
	if len(observedCaps) != len(want) {
		t.Fatalf("observed maxCapacity calls = %v, want %v", observedCaps, want)
	}
	for i := range want {
		if observedCaps[i] != want[i] {
			t.Fatalf("call %d maxCapacity = %d, want %d (all=%v)", i, observedCaps[i], want[i], observedCaps)
		}
	}
}

type capacityBackpressureHandler struct {
	mu           sync.Mutex
	atCapacity   bool
	processed    []string
	reconcileCnt int
}

func (h *capacityBackpressureHandler) Process(_ context.Context, msg Message) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, job := range msg.Completed {
		h.processed = append(h.processed, "completed:"+job.JobID)
		h.atCapacity = false
	}
	for _, job := range msg.Assigned {
		if h.atCapacity {
			return fmt.Errorf("%w: active=4 limit=4", store.ErrCapacityReached)
		}
		h.processed = append(h.processed, "assigned:"+job.JobID)
	}
	return nil
}

func (h *capacityBackpressureHandler) Reconcile(context.Context, Statistics) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reconcileCnt++
	return nil
}

type trackingInbox struct {
	marked []int
}

func (i *trackingInbox) Save(context.Context, Message) error             { return nil }
func (i *trackingInbox) Pending(context.Context, int) ([]Message, error) { return nil, nil }
func (i *trackingInbox) MarkProcessed(_ context.Context, msg Message) error {
	i.marked = append(i.marked, msg.MessageID)
	return nil
}

func TestControllerDefersAssignedOnErrCapacityReachedAndDrainsAfterCompletion(t *testing.T) {
	stopErr := errors.New("stop loop")
	var observedCaps []int

	handler := &capacityBackpressureHandler{atCapacity: true}
	inbox := &trackingInbox{}

	poll := 0
	client := &stubListenerClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(_ context.Context, _ int, maxCapacity int) (*scaleset.RunnerScaleSetMessage, error) {
			poll++
			observedCaps = append(observedCaps, maxCapacity)
			switch poll {
			case 1:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  1,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobAssignedMessages: []*scaleset.JobAssigned{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-deferred", WorkflowRunID: 100, OwnerName: "bsikar", RepositoryName: "ra8-emulator"}},
					},
				}, nil
			case 2:
				if len(inbox.marked) != 0 {
					t.Fatalf("deferred message 1 marked processed too early: %v", inbox.marked)
				}
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  2,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobCompletedMessages: []*scaleset.JobCompleted{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-prev", WorkflowRunID: 99, OwnerName: "bsikar", RepositoryName: "ra8-emulator"}, Result: "succeeded"},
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

	err = ctrl.Run(context.Background())
	if !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}

	if !slices.Equal(observedCaps, []int{4, 0, 4}) {
		t.Fatalf("observed GetMessage maxCapacity = %v, want [4 0 4]", observedCaps)
	}
	if !slices.Equal(handler.processed, []string{"completed:job-prev", "assigned:job-deferred"}) {
		t.Fatalf("processed order = %v, want [completed:job-prev assigned:job-deferred]", handler.processed)
	}
	if !slices.Equal(inbox.marked, []int{2, 1}) {
		t.Fatalf("inbox.marked = %v, want [2 1]", inbox.marked)
	}
}

func TestControllerPrunesDeferredJobOnRunnerlessCancellation(t *testing.T) {
	stopErr := errors.New("stop loop")
	var observedCaps []int

	handler := &capacityBackpressureHandler{atCapacity: true}
	inbox := &trackingInbox{}

	poll := 0
	client := &stubListenerClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(_ context.Context, _ int, maxCapacity int) (*scaleset.RunnerScaleSetMessage, error) {
			poll++
			observedCaps = append(observedCaps, maxCapacity)
			switch poll {
			case 1:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  1,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobAssignedMessages: []*scaleset.JobAssigned{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-deferred-cancel", WorkflowRunID: 100, OwnerName: "bsikar", RepositoryName: "ra8-emulator"}},
					},
				}, nil
			case 2:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  2,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobCompletedMessages: []*scaleset.JobCompleted{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-deferred-cancel", WorkflowRunID: 100, OwnerName: "bsikar", RepositoryName: "ra8-emulator", FinishTime: time.Now().UTC()}, Result: "canceled"},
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

	err = ctrl.Run(context.Background())
	if !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}
	if !slices.Equal(observedCaps, []int{4, 0, 4}) {
		t.Fatalf("observed GetMessage maxCapacity = %v, want [4 0 4]", observedCaps)
	}
	if !slices.Equal(handler.processed, []string{"completed:job-deferred-cancel"}) {
		t.Fatalf("processed = %v, want [completed:job-deferred-cancel]", handler.processed)
	}
	if !slices.Equal(inbox.marked, []int{1, 2}) {
		t.Fatalf("inbox.marked = %v, want [1 2]", inbox.marked)
	}
}

func TestControllerPrunesDeferredJobOnNonCancelCompletion(t *testing.T) {
	stopErr := errors.New("stop loop")
	var observedCaps []int

	handler := &capacityBackpressureHandler{atCapacity: true}
	inbox := &trackingInbox{}

	poll := 0
	client := &stubListenerClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(_ context.Context, _ int, maxCapacity int) (*scaleset.RunnerScaleSetMessage, error) {
			poll++
			observedCaps = append(observedCaps, maxCapacity)
			switch poll {
			case 1:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  1,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobAssignedMessages: []*scaleset.JobAssigned{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-completed-elsewhere", WorkflowRunID: 100, OwnerName: "bsikar", RepositoryName: "ra8-emulator"}},
					},
				}, nil
			case 2:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  2,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobCompletedMessages: []*scaleset.JobCompleted{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-completed-elsewhere", WorkflowRunID: 100, OwnerName: "bsikar", RepositoryName: "ra8-emulator", FinishTime: time.Now().UTC()}, RunnerID: 32, RunnerName: "runner-9023", Result: "failed"},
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

	err = ctrl.Run(context.Background())
	if !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}
	if !slices.Equal(observedCaps, []int{4, 0, 4}) {
		t.Fatalf("observed GetMessage maxCapacity = %v, want [4 0 4]", observedCaps)
	}
	if !slices.Equal(handler.processed, []string{"completed:job-completed-elsewhere"}) {
		t.Fatalf("processed = %v, want [completed:job-completed-elsewhere]", handler.processed)
	}
	if !slices.Equal(inbox.marked, []int{1, 2}) {
		t.Fatalf("inbox.marked = %v, want [1 2]", inbox.marked)
	}
}

type barrierFanOutHandler struct {
	arrived chan struct{}
	release chan struct{}
}

func (h *barrierFanOutHandler) Process(ctx context.Context, msg Message) error {
	if len(msg.Assigned) == 0 {
		return nil
	}
	h.arrived <- struct{}{}
	select {
	case <-h.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *barrierFanOutHandler) Reconcile(context.Context, Statistics) error { return nil }

func TestControllerParallelAssignedFanOut(t *testing.T) {
	stopErr := errors.New("stop loop")
	handler := &barrierFanOutHandler{
		arrived: make(chan struct{}, 4),
		release: make(chan struct{}),
	}
	inbox := &trackingInbox{}
	var poll int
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
					MessageID:  1,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobAssignedMessages: []*scaleset.JobAssigned{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "j1", WorkflowRunID: 1, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
						{JobMessageBase: scaleset.JobMessageBase{JobID: "j2", WorkflowRunID: 1, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
						{JobMessageBase: scaleset.JobMessageBase{JobID: "j3", WorkflowRunID: 1, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
						{JobMessageBase: scaleset.JobMessageBase{JobID: "j4", WorkflowRunID: 1, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
					},
				}, nil
			default:
				return nil, stopErr
			}
		},
	}
	ctrl, err := NewController(client, inbox, handler, stubAdmission{}, 7, 4, 5*time.Second)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- ctrl.Run(context.Background()) }()

	for i := 0; i < 4; i++ {
		select {
		case <-handler.arrived:
		case <-time.After(2 * time.Second):
			close(handler.release)
			t.Fatalf("expected all 4 assigned jobs to run concurrently, only %d arrived", i)
		}
	}
	close(handler.release)

	err = <-done
	if !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}
	if !slices.Equal(inbox.marked, []int{1}) {
		t.Fatalf("inbox.marked = %v, want [1]", inbox.marked)
	}
}

type spendCapBackpressureHandler struct {
	blocked bool
}

func (h *spendCapBackpressureHandler) Process(_ context.Context, msg Message) error {
	if len(msg.Assigned) > 0 && h.blocked {
		return fmt.Errorf("%w: spend_24h_usd=26.0000 daily_spend_cap_usd=25.00", store.ErrCloudSpendCapReached)
	}
	return nil
}

func (h *spendCapBackpressureHandler) Reconcile(context.Context, Statistics) error { return nil }

func TestControllerDefersAssignedOnCloudSpendCapReached(t *testing.T) {
	stopErr := errors.New("stop loop")
	var observedCaps []int
	handler := &spendCapBackpressureHandler{blocked: true}
	inbox := &trackingInbox{}
	poll := 0
	client := &stubListenerClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(_ context.Context, _ int, maxCapacity int) (*scaleset.RunnerScaleSetMessage, error) {
			poll++
			observedCaps = append(observedCaps, maxCapacity)
			if poll == 1 {
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  1,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobAssignedMessages: []*scaleset.JobAssigned{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-spend-capped", WorkflowRunID: 101, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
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
	err = ctrl.Run(context.Background())
	if !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v (must defer cleanly, not hard-fail)", err, stopErr)
	}
	if !slices.Equal(observedCaps, []int{4, 0}) {
		t.Fatalf("observed GetMessage maxCapacity = %v, want [4 0]", observedCaps)
	}
	if len(inbox.marked) != 0 {
		t.Fatalf("deferred message marked processed: %v", inbox.marked)
	}
}

type reconcileOrderInbox struct {
	pending []Message
	marked  []int
}

func (i *reconcileOrderInbox) Save(context.Context, Message) error { return nil }

func (i *reconcileOrderInbox) Pending(context.Context, int) ([]Message, error) {
	remaining := make([]Message, 0, len(i.pending))
	for _, msg := range i.pending {
		if !slices.Contains(i.marked, msg.MessageID) {
			remaining = append(remaining, msg)
		}
	}
	return remaining, nil
}

func (i *reconcileOrderInbox) MarkProcessed(_ context.Context, msg Message) error {
	i.marked = append(i.marked, msg.MessageID)
	return nil
}

type reconcileOrderHandler struct {
	mu     sync.Mutex
	events []string
}

func (h *reconcileOrderHandler) Process(_ context.Context, msg Message) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, job := range msg.Assigned {
		h.events = append(h.events, "process:"+job.JobID)
	}
	return nil
}

func (h *reconcileOrderHandler) Reconcile(context.Context, Statistics) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = append(h.events, "reconcile")
	return nil
}

func TestControllerReconcilesBeforeReplayAtStartup(t *testing.T) {
	stopErr := errors.New("stop loop")
	handler := &reconcileOrderHandler{}
	inbox := &reconcileOrderInbox{
		pending: []Message{
			{
				ScaleSetID: 7,
				SessionID:  uuid.New().String(),
				MessageID:  41,
				Assigned: []Job{
					{Kind: scaleset.MessageTypeJobAssigned, JobID: "replayed-job", WorkflowRunID: 101, Owner: "bsikar", Repository: "ra8-firmware"},
				},
			},
		},
	}
	client := &stubListenerClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(context.Context, int, int) (*scaleset.RunnerScaleSetMessage, error) {
			return nil, stopErr
		},
	}

	ctrl, err := NewController(client, inbox, handler, stubAdmission{}, 7, 4, time.Minute)
	if err != nil {
		t.Fatalf("NewController() error = %v", err)
	}
	err = ctrl.Run(context.Background())
	if !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}
	want := []string{"reconcile", "process:replayed-job"}
	if !slices.Equal(handler.events, want) {
		t.Fatalf("startup event order = %v, want %v", handler.events, want)
	}
}

func TestControllerReconcilesPeriodicallyUnderContinuousMessages(t *testing.T) {
	stopErr := errors.New("stop loop")
	handler := &reconcileOrderHandler{}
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
			if poll > 3 {
				return nil, stopErr
			}
			time.Sleep(12 * time.Millisecond)
			return &scaleset.RunnerScaleSetMessage{
				MessageID:  poll,
				Statistics: &scaleset.RunnerScaleSetStatistic{},
				JobAssignedMessages: []*scaleset.JobAssigned{
					{JobMessageBase: scaleset.JobMessageBase{JobID: fmt.Sprintf("job-%d", poll), WorkflowRunID: int64(poll), OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
				},
			}, nil
		},
	}

	ctrl, err := NewController(client, inbox, handler, stubAdmission{}, 7, 4, time.Minute)
	if err != nil {
		t.Fatalf("NewController() error = %v", err)
	}
	ctrl.reconcileInterval = 10 * time.Millisecond

	err = ctrl.Run(context.Background())
	if !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}
	reconciles := 0
	for _, ev := range handler.events {
		if ev == "reconcile" {
			reconciles++
		}
	}
	if reconciles < 2 {
		t.Fatalf("reconcile count under continuous non-nil polls = %d (events=%v), want >= 2", reconciles, handler.events)
	}
}

type completedLookupInbox struct {
	reconcileOrderInbox
	completed map[string]struct{}
}

func (i *completedLookupInbox) CompletedJobIDs(_ context.Context, jobIDs []string) (map[string]struct{}, error) {
	out := make(map[string]struct{})
	for _, id := range jobIDs {
		if _, ok := i.completed[id]; ok {
			out[id] = struct{}{}
		}
	}
	return out, nil
}

func TestControllerReplayPrunesCompletedJobsAcrossRestart(t *testing.T) {
	stopErr := errors.New("stop loop")
	handler := &capacityBackpressureHandler{atCapacity: true}
	inbox := &completedLookupInbox{
		reconcileOrderInbox: reconcileOrderInbox{
			pending: []Message{
				{
					ScaleSetID: 7,
					SessionID:  uuid.New().String(),
					MessageID:  245,
					Assigned: []Job{
						{Kind: scaleset.MessageTypeJobAssigned, JobID: "done-job-1", WorkflowRunID: 201, Owner: "bsikar", Repository: "ra8-firmware"},
						{Kind: scaleset.MessageTypeJobAssigned, JobID: "done-job-2", WorkflowRunID: 202, Owner: "bsikar", Repository: "ra8-firmware"},
					},
				},
			},
		},
		completed: map[string]struct{}{
			"done-job-1": {},
			"done-job-2": {},
		},
	}

	var observedCaps []int
	client := &stubListenerClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(_ context.Context, _ int, maxCapacity int) (*scaleset.RunnerScaleSetMessage, error) {
			observedCaps = append(observedCaps, maxCapacity)
			return nil, stopErr
		},
	}

	ctrl, err := NewController(client, inbox, handler, stubAdmission{}, 7, 4, time.Minute)
	if err != nil {
		t.Fatalf("NewController() error = %v", err)
	}
	err = ctrl.Run(context.Background())
	if !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}
	if !slices.Equal(inbox.marked, []int{245}) {
		t.Fatalf("inbox.marked = %v, want [245]", inbox.marked)
	}
	if len(handler.processed) != 0 {
		t.Fatalf("handler.processed = %v, want empty (all jobs already completed)", handler.processed)
	}
	if !slices.Equal(observedCaps, []int{4}) {
		t.Fatalf("observed GetMessage maxCapacity = %v, want [4] (must not clamp to 0)", observedCaps)
	}
}

func TestControllerReplayPrunesPartialCompletedJobsAcrossRestart(t *testing.T) {
	stopErr := errors.New("stop loop")
	handler := &reconcileOrderHandler{}
	inbox := &completedLookupInbox{
		reconcileOrderInbox: reconcileOrderInbox{
			pending: []Message{
				{
					ScaleSetID: 7,
					SessionID:  uuid.New().String(),
					MessageID:  246,
					Assigned: []Job{
						{Kind: scaleset.MessageTypeJobAssigned, JobID: "already-done", WorkflowRunID: 201, Owner: "bsikar", Repository: "ra8-firmware"},
						{Kind: scaleset.MessageTypeJobAssigned, JobID: "still-active", WorkflowRunID: 202, Owner: "bsikar", Repository: "ra8-firmware"},
					},
				},
			},
		},
		completed: map[string]struct{}{
			"already-done": {},
		},
	}

	client := &stubListenerClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(context.Context, int, int) (*scaleset.RunnerScaleSetMessage, error) {
			return nil, stopErr
		},
	}

	ctrl, err := NewController(client, inbox, handler, stubAdmission{}, 7, 4, time.Minute)
	if err != nil {
		t.Fatalf("NewController() error = %v", err)
	}
	err = ctrl.Run(context.Background())
	if !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}
	want := []string{"reconcile", "process:still-active"}
	if !slices.Equal(handler.events, want) {
		t.Fatalf("events = %v, want %v", handler.events, want)
	}
	if !slices.Equal(inbox.marked, []int{246}) {
		t.Fatalf("inbox.marked = %v, want [246]", inbox.marked)
	}
}

func TestControllerPollsGitHubBeforeDrainingDeferredFromReplay(t *testing.T) {
	stopErr := errors.New("stop loop")
	handler := &capacityBackpressureHandler{atCapacity: true}
	inbox := &reconcileOrderInbox{
		pending: []Message{
			{
				ScaleSetID: 7,
				SessionID:  uuid.New().String(),
				MessageID:  248,
				Assigned: []Job{
					{Kind: scaleset.MessageTypeJobAssigned, JobID: "stale-deferred-job", WorkflowRunID: 301, Owner: "bsikar", Repository: "ra8-firmware"},
				},
			},
		},
	}

	var observedCaps []int
	poll := 0
	client := &stubListenerClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(_ context.Context, _ int, maxCapacity int) (*scaleset.RunnerScaleSetMessage, error) {
			poll++
			observedCaps = append(observedCaps, maxCapacity)
			// Capacity opens before the first GetMessage; if drainDeferred ran
			// before GetMessage it would erroneously dispatch stale-deferred-job.
			handler.mu.Lock()
			handler.atCapacity = false
			handler.mu.Unlock()
			if poll == 1 {
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  249,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobCompletedMessages: []*scaleset.JobCompleted{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "stale-deferred-job", WorkflowRunID: 301, OwnerName: "bsikar", RepositoryName: "ra8-firmware", FinishTime: time.Now().UTC()}, Result: "canceled"},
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
	err = ctrl.Run(context.Background())
	if !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}
	if !slices.Equal(observedCaps, []int{0, 4}) {
		t.Fatalf("observed GetMessage maxCapacity = %v, want [0 4]", observedCaps)
	}
	if !slices.Equal(handler.processed, []string{"completed:stale-deferred-job"}) {
		t.Fatalf("handler.processed = %v, want [completed:stale-deferred-job] (must not dispatch canceled deferred job)", handler.processed)
	}
	if !slices.Equal(inbox.marked, []int{248, 249}) {
		t.Fatalf("inbox.marked = %v, want [248 249]", inbox.marked)
	}
}

func TestControllerDrainsDeferredOnEmptyPollAfterCapacityOpens(t *testing.T) {
	stopErr := errors.New("stop loop")
	handler := &capacityBackpressureHandler{atCapacity: true}
	inbox := &trackingInbox{}

	var observedCaps []int
	poll := 0
	client := &stubListenerClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(_ context.Context, _ int, maxCapacity int) (*scaleset.RunnerScaleSetMessage, error) {
			poll++
			observedCaps = append(observedCaps, maxCapacity)
			switch poll {
			case 1:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  1,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobAssignedMessages: []*scaleset.JobAssigned{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "deferred-until-reap", WorkflowRunID: 401, OwnerName: "bsikar", RepositoryName: "ra8-firmware"}},
					},
				}, nil
			case 2:
				// Simulate background unclaimed reaper freeing a slot while no
				// new GitHub message is pending.
				handler.mu.Lock()
				handler.atCapacity = false
				handler.mu.Unlock()
				return nil, nil
			default:
				return nil, stopErr
			}
		},
	}

	ctrl, err := NewController(client, inbox, handler, stubAdmission{}, 7, 4, time.Minute)
	if err != nil {
		t.Fatalf("NewController() error = %v", err)
	}
	err = ctrl.Run(context.Background())
	if !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}
	if !slices.Equal(observedCaps, []int{4, 0, 4}) {
		t.Fatalf("observed GetMessage maxCapacity = %v, want [4 0 4]", observedCaps)
	}
	if !slices.Equal(handler.processed, []string{"assigned:deferred-until-reap"}) {
		t.Fatalf("handler.processed = %v, want [assigned:deferred-until-reap]", handler.processed)
	}
	if !slices.Equal(inbox.marked, []int{1}) {
		t.Fatalf("inbox.marked = %v, want [1]", inbox.marked)
	}
}

func TestControllerPrunesDeferredJobOnCrossJobStart(t *testing.T) {
	stopErr := errors.New("stop loop")
	var observedCaps []int

	handler := &capacityBackpressureHandler{atCapacity: true}
	inbox := &trackingInbox{}

	// Message 1: job-a and job-b are assigned while at capacity -> both deferred.
	// Message 2: GitHub hands job-b to a runner provisioned for another job (JobStarted(job-b)).
	// job-b must be pruned from c.deferred immediately while job-a remains deferred (no duplicate
	// dispatch of job-b).
	// Message 3: JobCompleted(job-b) frees capacity -> job-a drains cleanly without re-dispatching job-b.
	poll := 0
	client := &stubListenerClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(_ context.Context, _ int, maxCapacity int) (*scaleset.RunnerScaleSetMessage, error) {
			poll++
			observedCaps = append(observedCaps, maxCapacity)
			switch poll {
			case 1:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  1,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobAssignedMessages: []*scaleset.JobAssigned{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-a", WorkflowRunID: 100, OwnerName: "bsikar", RepositoryName: "ra8-emulator"}},
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-b", WorkflowRunID: 100, OwnerName: "bsikar", RepositoryName: "ra8-emulator"}},
					},
				}, nil
			case 2:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  2,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobStartedMessages: []*scaleset.JobStarted{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-b", WorkflowRunID: 100, OwnerName: "bsikar", RepositoryName: "ra8-emulator"}, RunnerID: 41, RunnerName: "runner-9021"},
					},
				}, nil
			case 3:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  3,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobCompletedMessages: []*scaleset.JobCompleted{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-b", WorkflowRunID: 100, OwnerName: "bsikar", RepositoryName: "ra8-emulator"}, RunnerID: 41, RunnerName: "runner-9021", Result: "succeeded"},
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

	err = ctrl.Run(context.Background())
	if !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}
	if len(ctrl.deferred) != 0 {
		t.Fatalf("expected deferred queue empty, got %+v", ctrl.deferred)
	}
	if !slices.Equal(observedCaps, []int{4, 0, 0, 4}) {
		t.Fatalf("observed GetMessage maxCapacity = %v, want [4 0 0 4]", observedCaps)
	}
	if !slices.Equal(handler.processed, []string{"completed:job-b", "assigned:job-a"}) {
		t.Fatalf("handler.processed = %v, want [completed:job-b assigned:job-a]", handler.processed)
	}
	if !slices.Equal(inbox.marked, []int{2, 3, 1}) {
		t.Fatalf("inbox.marked = %v, want [2 3 1]", inbox.marked)
	}
}

func TestControllerPrunesSingleDeferredJobImmediatelyOnCrossJobStart(t *testing.T) {
	stopErr := errors.New("stop loop")
	var observedCaps []int

	handler := &capacityBackpressureHandler{atCapacity: true}
	inbox := &trackingInbox{}

	// Single deferred job-b picked up by a runner provisioned for another job:
	// JobStarted(job-b) must prune c.deferred immediately and restore maxCapacity
	// without waiting for JobCompleted(job-b).
	poll := 0
	client := &stubListenerClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(_ context.Context, _ int, maxCapacity int) (*scaleset.RunnerScaleSetMessage, error) {
			poll++
			observedCaps = append(observedCaps, maxCapacity)
			switch poll {
			case 1:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  1,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobAssignedMessages: []*scaleset.JobAssigned{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-b", WorkflowRunID: 100, OwnerName: "bsikar", RepositoryName: "ra8-emulator"}},
					},
				}, nil
			case 2:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  2,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobStartedMessages: []*scaleset.JobStarted{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "job-b", WorkflowRunID: 100, OwnerName: "bsikar", RepositoryName: "ra8-emulator"}, RunnerID: 41, RunnerName: "runner-9021"},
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

	err = ctrl.Run(context.Background())
	if !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}
	if len(ctrl.deferred) != 0 {
		t.Fatalf("expected deferred queue empty after JobStarted, got %+v", ctrl.deferred)
	}
	if !slices.Equal(observedCaps, []int{4, 0, 4}) {
		t.Fatalf("observed GetMessage maxCapacity = %v, want [4 0 4]", observedCaps)
	}
	if len(handler.processed) != 0 {
		t.Fatalf("handler.processed = %v, want empty (no duplicate dispatch)", handler.processed)
	}
	if !slices.Equal(inbox.marked, []int{1, 2}) {
		t.Fatalf("inbox.marked = %v, want [1 2]", inbox.marked)
	}
}
