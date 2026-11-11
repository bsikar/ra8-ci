// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/actions/scaleset"
	"github.com/bsikar/ra8ci/internal/store"
	"github.com/google/uuid"
)

type durableInboxBackend struct {
	rows      []store.GitHubMessage
	processed map[string]bool
}

func (b *durableInboxBackend) key(set, session, id string) string {
	return set + "/" + session + "/" + id
}

func (b *durableInboxBackend) SaveGitHubMessage(_ context.Context, set, session, id string, payload json.RawMessage) error {
	for _, existing := range b.rows {
		if existing.ScaleSetID == set && existing.SessionID == session && existing.MessageID == id {
			if !bytes.Equal(existing.Payload, payload) {
				return store.ErrConflict
			}
			return nil
		}
	}
	b.rows = append(b.rows, store.GitHubMessage{
		ScaleSetID: set, SessionID: session, MessageID: id, Payload: append(json.RawMessage(nil), payload...),
	})
	return nil
}

func (b *durableInboxBackend) MarkGitHubMessageProcessed(_ context.Context, set, session, id string) error {
	for _, existing := range b.rows {
		if existing.ScaleSetID == set && existing.SessionID == session && existing.MessageID == id {
			if b.processed == nil {
				b.processed = make(map[string]bool)
			}
			b.processed[b.key(set, session, id)] = true
			return nil
		}
	}
	return store.ErrNotFound
}

func (b *durableInboxBackend) ListPendingGitHubMessagesForScaleSet(_ context.Context, set string, limit int) ([]store.GitHubMessage, error) {
	var pending []store.GitHubMessage
	for _, existing := range b.rows {
		if existing.ScaleSetID != set || b.processed[b.key(existing.ScaleSetID, existing.SessionID, existing.MessageID)] {
			continue
		}
		pending = append(pending, existing)
		if len(pending) >= limit {
			break
		}
	}
	return pending, nil
}

type stopOnPollClient struct {
	session  scaleset.RunnerScaleSetSession
	cancel   context.CancelFunc
	acquired [][]int64
	polls    int
}

func (c *stopOnPollClient) GetMessage(context.Context, int, int) (*scaleset.RunnerScaleSetMessage, error) {
	c.polls++
	c.cancel()
	return nil, nil
}

func (c *stopOnPollClient) DeleteMessage(context.Context, int) error {
	return errors.New("replay must not re-acknowledge upstream session messages")
}

func (c *stopOnPollClient) AcquireJobs(_ context.Context, ids []int64) ([]int64, error) {
	c.acquired = append(c.acquired, append([]int64(nil), ids...))
	return ids, nil
}

func (c *stopOnPollClient) Session() scaleset.RunnerScaleSetSession { return c.session }

type restartOrderHandler struct {
	polls      *int
	pollAtWork int
	messages   []Message
	reconciled int
}

func (h *restartOrderHandler) Process(_ context.Context, msg Message) error {
	h.pollAtWork = *h.polls
	h.messages = append(h.messages, msg)
	return nil
}

func (h *restartOrderHandler) Reconcile(context.Context, Statistics) error {
	h.reconciled++
	return nil
}

func crashBeforeInboxProcessed(t *testing.T, backend *durableInboxBackend) {
	t.Helper()
	firstInbox, err := NewStoreInbox(backend, 42)
	if err != nil {
		t.Fatal(err)
	}
	upstream := testClient()
	guarded, err := NewGuardedClient(upstream, firstInbox, 42)
	if err != nil {
		t.Fatal(err)
	}
	polled, err := guarded.GetMessage(context.Background(), 0, 2)
	if err != nil || polled == nil {
		t.Fatalf("GetMessage = %+v, %v", polled, err)
	}
	if err := guarded.DeleteMessage(context.Background(), polled.MessageID); err != nil {
		t.Fatalf("DeleteMessage = %v", err)
	}
	pending, err := firstInbox.Pending(context.Background(), 10)
	if err != nil || len(pending) != 1 || pending[0].MessageID != 7 {
		t.Fatalf("pending before restart = %+v, %v", pending, err)
	}
}

func TestGitHubInboxRestartContractReplaysSavedMessageBeforePolling(t *testing.T) {
	backend := &durableInboxBackend{}
	crashBeforeInboxProcessed(t, backend)

	resumedInbox, err := NewStoreInbox(backend, 42)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resumedClient := &stopOnPollClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:  uuid.New(),
			Statistics: &scaleset.RunnerScaleSetStatistic{TotalIdleRunners: 1},
		},
		cancel: cancel,
	}
	handler := &restartOrderHandler{polls: &resumedClient.polls}
	controller, err := NewController(resumedClient, resumedInbox, handler, testAdmission{}, 42, 2, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := controller.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled after first idle poll", err)
	}
	if handler.pollAtWork != 0 || len(handler.messages) != 1 || handler.messages[0].MessageID != 7 {
		t.Fatalf("pollAtWork=%d messages=%+v", handler.pollAtWork, handler.messages)
	}
	if len(resumedClient.acquired) != 1 || len(resumedClient.acquired[0]) != 1 || resumedClient.acquired[0][0] != 91 {
		t.Fatalf("acquired = %v, want [[91]]", resumedClient.acquired)
	}
	if handler.reconciled != 1 || resumedClient.polls != 1 {
		t.Fatalf("reconciled=%d polls=%d", handler.reconciled, resumedClient.polls)
	}
	if pending, err := resumedInbox.Pending(context.Background(), 10); err != nil || len(pending) != 0 {
		t.Fatalf("pending after replay = %+v, %v", pending, err)
	}
}
