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

type acquireTrackingClient struct {
	mu          sync.Mutex
	session     scaleset.RunnerScaleSetSession
	messages    []*scaleset.RunnerScaleSetMessage
	pollIdx     int
	acquiredIDs [][]int64
	stopErr     error
}

func (c *acquireTrackingClient) GetMessage(_ context.Context, _, _ int) (*scaleset.RunnerScaleSetMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pollIdx >= len(c.messages) {
		return nil, c.stopErr
	}
	msg := c.messages[c.pollIdx]
	c.pollIdx++
	return msg, nil
}

func (c *acquireTrackingClient) DeleteMessage(context.Context, int) error { return nil }

func (c *acquireTrackingClient) AcquireJobs(_ context.Context, ids []int64) ([]int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := append([]int64(nil), ids...)
	c.acquiredIDs = append(c.acquiredIDs, cp)
	return cp, nil
}

func (c *acquireTrackingClient) Session() scaleset.RunnerScaleSetSession { return c.session }

type acquireTrackingInbox struct {
	mu        sync.Mutex
	processed []int
}

func (i *acquireTrackingInbox) Save(context.Context, Message) error             { return nil }
func (i *acquireTrackingInbox) Pending(context.Context, int) ([]Message, error) { return nil, nil }
func (i *acquireTrackingInbox) MarkProcessed(_ context.Context, m Message) error {
	i.mu.Lock()
	i.processed = append(i.processed, m.MessageID)
	i.mu.Unlock()
	return nil
}

type callbackHandler struct {
	onProcess func(Message) error
}

func (h *callbackHandler) Process(_ context.Context, m Message) error {
	if h.onProcess != nil {
		return h.onProcess(m)
	}
	return nil
}
func (h *callbackHandler) Reconcile(context.Context, Statistics) error { return nil }

func TestControllerAcquireGateDefersConflictingBranchAndUnblocksOnStarted(t *testing.T) {
	mainRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	prRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4569/merge"
	stopErr := errors.New("done")

	var mu sync.Mutex
	prUnclaimed := true

	client := &acquireTrackingClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 5},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		messages: []*scaleset.RunnerScaleSetMessage{
			{
				MessageID:  1,
				Statistics: &scaleset.RunnerScaleSetStatistic{},
				JobAvailableMessages: []*scaleset.JobAvailable{
					{
						JobMessageBase: scaleset.JobMessageBase{
							MessageType:     scaleset.MessageTypeJobAvailable,
							RunnerRequestID: 101,
							RepositoryName:  "ra8-firmware",
							OwnerName:       "bsikar",
							JobID:           "eil-fpb-ra4t1",
							JobWorkflowRef:  mainRef,
							WorkflowRunID:   51268394313,
						},
					},
				},
			},
			{
				MessageID:  2,
				Statistics: &scaleset.RunnerScaleSetStatistic{},
				JobStartedMessages: []*scaleset.JobStarted{
					{
						JobMessageBase: scaleset.JobMessageBase{
							MessageType:     scaleset.MessageTypeJobStarted,
							RunnerRequestID: 99,
							RepositoryName:  "ra8-firmware",
							OwnerName:       "bsikar",
							JobID:           "pr-4569-job",
							JobWorkflowRef:  prRef,
							WorkflowRunID:   51268000001,
						},
						RunnerID:   77,
						RunnerName: "runner-gcp-fw-2",
					},
				},
			},
		},
		stopErr: stopErr,
	}

	inbox := &acquireTrackingInbox{}
	handler := &callbackHandler{
		onProcess: func(m Message) error {
			if len(m.Started) > 0 && m.Started[0].JobID == "pr-4569-job" {
				mu.Lock()
				prUnclaimed = false
				mu.Unlock()
			}
			return nil
		},
	}

	ctrl, err := NewController(client, inbox, handler, stubAdmission{}, 5, 6, time.Minute)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	ctrl.SetAcquireGate(func(_ context.Context, job Job, _ []Job) error {
		mu.Lock()
		defer mu.Unlock()
		if prUnclaimed && job.WorkflowRef == mainRef {
			return store.ErrCapacityReached
		}
		return nil
	})

	err = ctrl.Run(context.Background())
	if !errors.Is(err, stopErr) {
		t.Fatalf("Run() err = %v, want %v", err, stopErr)
	}

	client.mu.Lock()
	acquired := slices.Clone(client.acquiredIDs)
	client.mu.Unlock()
	if len(acquired) != 1 || len(acquired[0]) != 1 || acquired[0][0] != 101 {
		t.Fatalf("acquiredIDs = %v, want [[101]] after PR runner was claimed", acquired)
	}
	inbox.mu.Lock()
	proc := slices.Clone(inbox.processed)
	inbox.mu.Unlock()
	if !slices.Contains(proc, 1) || !slices.Contains(proc, 2) {
		t.Fatalf("processed message IDs = %v, want both 1 and 2", proc)
	}
}

func TestControllerAcquireGatePartitionsMixedBatchAndPrunesCanceled(t *testing.T) {
	mainRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	prRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4569/merge"
	stopErr := errors.New("done")

	client := &acquireTrackingClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 5},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		messages: []*scaleset.RunnerScaleSetMessage{
			{
				MessageID:  10,
				Statistics: &scaleset.RunnerScaleSetStatistic{},
				JobAvailableMessages: []*scaleset.JobAvailable{
					{
						JobMessageBase: scaleset.JobMessageBase{
							MessageType:     scaleset.MessageTypeJobAvailable,
							RunnerRequestID: 201,
							RepositoryName:  "ra8-firmware",
							OwnerName:       "bsikar",
							JobID:           "pr-job",
							JobWorkflowRef:  prRef,
							WorkflowRunID:   1,
						},
					},
					{
						JobMessageBase: scaleset.JobMessageBase{
							MessageType:     scaleset.MessageTypeJobAvailable,
							RunnerRequestID: 202,
							RepositoryName:  "ra8-firmware",
							OwnerName:       "bsikar",
							JobID:           "main-job",
							JobWorkflowRef:  mainRef,
							WorkflowRunID:   2,
						},
					},
				},
			},
			// main-job gets canceled while deferred -> should be pruned cleanly.
			{
				MessageID:  11,
				Statistics: &scaleset.RunnerScaleSetStatistic{},
				JobCompletedMessages: []*scaleset.JobCompleted{
					{
						JobMessageBase: scaleset.JobMessageBase{
							MessageType:    scaleset.MessageTypeJobCompleted,
							RepositoryName: "ra8-firmware",
							OwnerName:      "bsikar",
							JobID:          "main-job",
							JobWorkflowRef: mainRef,
							WorkflowRunID:  2,
						},
						Result: "canceled",
					},
				},
			},
		},
		stopErr: stopErr,
	}

	inbox := &acquireTrackingInbox{}
	ctrl, err := NewController(client, inbox, stubHandler{}, stubAdmission{}, 5, 6, time.Minute)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	ctrl.SetAcquireGate(func(_ context.Context, job Job, batch []Job) error {
		for _, prior := range batch {
			if prior.WorkflowRef != job.WorkflowRef {
				return store.ErrCapacityReached
			}
		}
		return nil
	})

	err = ctrl.Run(context.Background())
	if !errors.Is(err, stopErr) {
		t.Fatalf("Run() err = %v, want %v", err, stopErr)
	}
	if len(client.acquiredIDs) != 1 || len(client.acquiredIDs[0]) != 1 || client.acquiredIDs[0][0] != 201 {
		t.Fatalf("acquiredIDs = %v, want only [[201]] (main-job deferred then pruned on cancel)", client.acquiredIDs)
	}
	if len(ctrl.deferred) != 0 {
		t.Fatalf("expected deferred queue to be empty after cancel prune, got %d", len(ctrl.deferred))
	}
	if !slices.Contains(inbox.processed, 10) || !slices.Contains(inbox.processed, 11) {
		t.Fatalf("processed = %v, want both 10 and 11", inbox.processed)
	}
}

func TestControllerAcquireGateCrossMessageInFlightAndTTL(t *testing.T) {
	mainRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	prRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4569/merge"
	stopErr := errors.New("done")

	var mu sync.Mutex
	now := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)

	// Message 1: AcquireJobs([mainJob]) -> recorded in inFlightAcquired (no DB row yet).
	// Message 2: Available=[prJob] arrives BEFORE Assigned(mainJob) -> must defer prJob!
	// Message 3: Assigned=[mainJob] dispatched -> clears mainJob from inFlightAcquired (now DB owns isolation).
	// Message 4: Started=[mainJob] -> drains deferred prJob cleanly!
	var mainDispatched bool
	var mainClaimed bool

	client := &acquireTrackingClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 5},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		messages: []*scaleset.RunnerScaleSetMessage{
			{
				MessageID:  1,
				Statistics: &scaleset.RunnerScaleSetStatistic{},
				JobAvailableMessages: []*scaleset.JobAvailable{
					{
						JobMessageBase: scaleset.JobMessageBase{
							MessageType:     scaleset.MessageTypeJobAvailable,
							RunnerRequestID: 301,
							RepositoryName:  "ra8-firmware",
							OwnerName:       "bsikar",
							JobID:           "main-eil",
							JobWorkflowRef:  mainRef,
							WorkflowRunID:   10,
						},
					},
				},
			},
			{
				MessageID:  2,
				Statistics: &scaleset.RunnerScaleSetStatistic{},
				JobAvailableMessages: []*scaleset.JobAvailable{
					{
						JobMessageBase: scaleset.JobMessageBase{
							MessageType:     scaleset.MessageTypeJobAvailable,
							RunnerRequestID: 302,
							RepositoryName:  "ra8-firmware",
							OwnerName:       "bsikar",
							JobID:           "pr-4569-job",
							JobWorkflowRef:  prRef,
							WorkflowRunID:   11,
						},
					},
				},
			},
			{
				MessageID:  3,
				Statistics: &scaleset.RunnerScaleSetStatistic{},
				JobAssignedMessages: []*scaleset.JobAssigned{
					{
						JobMessageBase: scaleset.JobMessageBase{
							MessageType:     scaleset.MessageTypeJobAssigned,
							RunnerRequestID: 301,
							RepositoryName:  "ra8-firmware",
							OwnerName:       "bsikar",
							JobID:           "main-eil",
							JobWorkflowRef:  mainRef,
							WorkflowRunID:   10,
						},
					},
				},
			},
			{
				MessageID:  4,
				Statistics: &scaleset.RunnerScaleSetStatistic{},
				JobStartedMessages: []*scaleset.JobStarted{
					{
						JobMessageBase: scaleset.JobMessageBase{
							MessageType:     scaleset.MessageTypeJobStarted,
							RunnerRequestID: 301,
							RepositoryName:  "ra8-firmware",
							OwnerName:       "bsikar",
							JobID:           "main-eil",
							JobWorkflowRef:  mainRef,
							WorkflowRunID:   10,
						},
						RunnerID:   55,
						RunnerName: "runner-az-fw-1",
					},
				},
			},
		},
		stopErr: stopErr,
	}

	inbox := &acquireTrackingInbox{}
	handler := &callbackHandler{
		onProcess: func(m Message) error {
			mu.Lock()
			defer mu.Unlock()
			for _, j := range m.Assigned {
				if j.JobID == "main-eil" {
					mainDispatched = true
				}
			}
			for _, j := range m.Started {
				if j.JobID == "main-eil" {
					mainClaimed = true
				}
			}
			return nil
		},
	}

	ctrl, err := NewController(client, inbox, handler, stubAdmission{}, 5, 6, time.Minute)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	ctrl.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	ctrl.inFlightTTL = 2 * time.Minute
	ctrl.SetAcquireGate(func(_ context.Context, job Job, batch []Job) error {
		for _, prior := range batch {
			if prior.WorkflowRef != "" && prior.WorkflowRef != job.WorkflowRef {
				return store.ErrCapacityReached
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if mainDispatched && !mainClaimed && job.WorkflowRef == prRef {
			return store.ErrCapacityReached
		}
		return nil
	})

	err = ctrl.Run(context.Background())
	if !errors.Is(err, stopErr) {
		t.Fatalf("Run() err = %v, want %v", err, stopErr)
	}

	client.mu.Lock()
	acquired := slices.Clone(client.acquiredIDs)
	client.mu.Unlock()
	if len(acquired) != 2 || !slices.Equal(acquired[0], []int64{301}) || !slices.Equal(acquired[1], []int64{302}) {
		t.Fatalf("acquiredIDs = %v, want [[301], [302]] (302 deferred until 301 claimed)", acquired)
	}

	// Verify TTL expiry prevents a silently dropped acquired job from wedging forever.
	ctrl.recordInFlightAcquired([]Job{{JobID: "ghost-main", RunnerRequestID: 999, WorkflowRef: mainRef}})
	mu.Lock()
	now = now.Add(3 * time.Minute)
	mu.Unlock()
	batch := ctrl.activeAcquireBatch(nil, nil)
	if len(batch) != 0 {
		t.Fatalf("expected expired inFlightAcquired entry to be pruned, got %+v", batch)
	}
}

func TestControllerAcquireGateSameMessageAssignedBlocksConflictingAvailable(t *testing.T) {
	mainRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	prRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4569/merge"
	stopErr := errors.New("done")

	client := &acquireTrackingClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 5},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		messages: []*scaleset.RunnerScaleSetMessage{
			{
				MessageID:  20,
				Statistics: &scaleset.RunnerScaleSetStatistic{},
				JobAssignedMessages: []*scaleset.JobAssigned{
					{
						JobMessageBase: scaleset.JobMessageBase{
							MessageType:     scaleset.MessageTypeJobAssigned,
							RunnerRequestID: 401,
							RepositoryName:  "ra8-firmware",
							OwnerName:       "bsikar",
							JobID:           "main-assigned",
							JobWorkflowRef:  mainRef,
							WorkflowRunID:   20,
						},
					},
				},
				JobAvailableMessages: []*scaleset.JobAvailable{
					{
						JobMessageBase: scaleset.JobMessageBase{
							MessageType:     scaleset.MessageTypeJobAvailable,
							RunnerRequestID: 402,
							RepositoryName:  "ra8-firmware",
							OwnerName:       "bsikar",
							JobID:           "pr-available",
							JobWorkflowRef:  prRef,
							WorkflowRunID:   21,
						},
					},
				},
			},
		},
		stopErr: stopErr,
	}

	inbox := &acquireTrackingInbox{}
	ctrl, err := NewController(client, inbox, stubHandler{}, stubAdmission{}, 5, 6, time.Minute)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	ctrl.SetAcquireGate(func(_ context.Context, job Job, batch []Job) error {
		for _, prior := range batch {
			if prior.WorkflowRef != "" && prior.WorkflowRef != job.WorkflowRef {
				return store.ErrCapacityReached
			}
		}
		return nil
	})

	err = ctrl.Run(context.Background())
	if !errors.Is(err, stopErr) {
		t.Fatalf("Run() err = %v, want %v", err, stopErr)
	}
	if len(client.acquiredIDs) != 0 {
		t.Fatalf("acquiredIDs = %v, want empty (pr-available blocked by same-message main-assigned)", client.acquiredIDs)
	}
	if len(ctrl.deferred) != 1 || len(ctrl.deferred[0].Available) != 1 || ctrl.deferred[0].Available[0].JobID != "pr-available" {
		t.Fatalf("deferred = %+v, want [pr-available]", ctrl.deferred)
	}
}
