// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/actions/scaleset"
	"github.com/google/uuid"
)

type admissionStubClient struct {
	session     scaleset.RunnerScaleSetSession
	getMessage  func(ctx context.Context, lastMessageID, maxCapacity int) (*scaleset.RunnerScaleSetMessage, error)
	acquireJobs func(ctx context.Context, ids []int64) ([]int64, error)
	deleteMsg   func(ctx context.Context, messageID int) error
}

func (c *admissionStubClient) GetMessage(ctx context.Context, lastMessageID, maxCapacity int) (*scaleset.RunnerScaleSetMessage, error) {
	return c.getMessage(ctx, lastMessageID, maxCapacity)
}

func (c *admissionStubClient) DeleteMessage(ctx context.Context, messageID int) error {
	if c.deleteMsg != nil {
		return c.deleteMsg(ctx, messageID)
	}
	return nil
}

func (c *admissionStubClient) AcquireJobs(ctx context.Context, ids []int64) ([]int64, error) {
	if c.acquireJobs != nil {
		return c.acquireJobs(ctx, ids)
	}
	return ids, nil
}

func (c *admissionStubClient) Session() scaleset.RunnerScaleSetSession {
	return c.session
}

type selectiveAdmission struct {
	allow func(context.Context, Job) error
}

func (a selectiveAdmission) Allow(ctx context.Context, job Job) error {
	return a.allow(ctx, job)
}

type recordingInbox struct {
	saved     []Message
	processed []Message
}

func (i *recordingInbox) Save(_ context.Context, msg Message) error {
	i.saved = append(i.saved, msg)
	return nil
}

func (i *recordingInbox) Pending(context.Context, int) ([]Message, error) {
	return nil, nil
}

func (i *recordingInbox) MarkProcessed(_ context.Context, msg Message) error {
	i.processed = append(i.processed, msg)
	return nil
}

type recordingHandler struct {
	mu       sync.Mutex
	messages []Message
}

func (h *recordingHandler) Process(_ context.Context, msg Message) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.messages = append(h.messages, msg)
	return nil
}

func (h *recordingHandler) Reconcile(context.Context, Statistics) error {
	return nil
}

func TestControllerDropsRejectedAvailableAndAssignedWithoutWedging(t *testing.T) {
	stopErr := errors.New("stop loop")
	var acquired []int64
	var deleted []int
	calls := 0

	client := &admissionStubClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(context.Context, int, int) (*scaleset.RunnerScaleSetMessage, error) {
			calls++
			switch calls {
			case 1:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  10,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobAvailableMessages: []*scaleset.JobAvailable{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "stale-pr-avail", RunnerRequestID: 101, WorkflowRunID: 500, OwnerName: "bsikar", RepositoryName: "ra8-firmware", JobWorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4344/merge", EventName: "pull_request"}},
						{JobMessageBase: scaleset.JobMessageBase{JobID: "good-main-avail", RunnerRequestID: 102, WorkflowRunID: 501, OwnerName: "bsikar", RepositoryName: "ra8-firmware", JobWorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main", EventName: "push"}},
					},
					JobAssignedMessages: []*scaleset.JobAssigned{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "stale-pr-assigned", WorkflowRunID: 500, OwnerName: "bsikar", RepositoryName: "ra8-firmware", JobWorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4344/merge", EventName: "pull_request"}},
					},
				}, nil
			case 2:
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  11,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobAvailableMessages: []*scaleset.JobAvailable{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "only-rejected", RunnerRequestID: 103, WorkflowRunID: 500, OwnerName: "bsikar", RepositoryName: "ra8-firmware", JobWorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4344/merge", EventName: "pull_request"}},
					},
				}, nil
			default:
				return nil, stopErr
			}
		},
		acquireJobs: func(_ context.Context, ids []int64) ([]int64, error) {
			acquired = append(acquired, ids...)
			return ids, nil
		},
		deleteMsg: func(_ context.Context, messageID int) error {
			deleted = append(deleted, messageID)
			return nil
		},
	}

	inbox := &recordingInbox{}
	handler := &recordingHandler{}
	adm := selectiveAdmission{allow: func(_ context.Context, job Job) error {
		if strings.Contains(job.WorkflowRef, "refs/pull/4344/merge") {
			return rejectJob(errors.New("GitHub workflow metadata does not match the scale-set job"))
		}
		return nil
	}}

	ctrl, err := NewController(client, inbox, handler, adm, 7, 4, time.Minute)
	if err != nil {
		t.Fatalf("NewController() error = %v", err)
	}
	if err := ctrl.Run(context.Background()); !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}
	if !slices.Equal(acquired, []int64{102}) {
		t.Fatalf("acquired IDs = %v, want [102]", acquired)
	}
	if !slices.Equal(deleted, []int{10, 11}) {
		t.Fatalf("deleted messages = %v, want [10 11]", deleted)
	}
	if len(inbox.processed) != 2 {
		t.Fatalf("processed count = %d, want 2", len(inbox.processed))
	}
}

func TestControllerPreservesStartedAndCompletedEventsOnRejectedPRRef(t *testing.T) {
	stopErr := errors.New("stop loop")
	var deleted []int
	calls := 0

	client := &admissionStubClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(context.Context, int, int) (*scaleset.RunnerScaleSetMessage, error) {
			calls++
			if calls == 1 {
				return &scaleset.RunnerScaleSetMessage{
					MessageID:  20,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobStartedMessages: []*scaleset.JobStarted{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "pr-started", WorkflowRunID: 500, OwnerName: "bsikar", RepositoryName: "ra8-firmware", JobWorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4344/merge", EventName: "pull_request"}},
					},
					JobCompletedMessages: []*scaleset.JobCompleted{
						{JobMessageBase: scaleset.JobMessageBase{JobID: "pr-completed", WorkflowRunID: 500, OwnerName: "bsikar", RepositoryName: "ra8-firmware", JobWorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4344/merge", EventName: "pull_request"}, Result: "succeeded"},
					},
				}, nil
			}
			return nil, stopErr
		},
		deleteMsg: func(_ context.Context, messageID int) error {
			deleted = append(deleted, messageID)
			return nil
		},
	}

	inbox := &recordingInbox{}
	handler := &recordingHandler{}
	adm := selectiveAdmission{allow: func(_ context.Context, _ Job) error {
		return rejectJob(errors.New("should not block teardown"))
	}}

	ctrl, err := NewController(client, inbox, handler, adm, 7, 4, time.Minute)
	if err != nil {
		t.Fatalf("NewController() error = %v", err)
	}
	if err := ctrl.Run(context.Background()); !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, stopErr)
	}
	if !slices.Equal(deleted, []int{20}) {
		t.Fatalf("deleted messages = %v, want [20]", deleted)
	}
	if len(handler.messages) != 1 || len(handler.messages[0].Started) != 1 || len(handler.messages[0].Completed) != 1 {
		t.Fatalf("handler did not receive preserved Started/Completed: %+v", handler.messages)
	}
}

func TestControllerStopsWithoutDeletingOnTransientAdmissionError(t *testing.T) {
	transientErr := errors.New("github api 503")
	deleted := false

	client := &admissionStubClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &scaleset.RunnerScaleSet{ID: 7},
			Statistics:     &scaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(context.Context, int, int) (*scaleset.RunnerScaleSetMessage, error) {
			return &scaleset.RunnerScaleSetMessage{
				MessageID:  30,
				Statistics: &scaleset.RunnerScaleSetStatistic{},
				JobAvailableMessages: []*scaleset.JobAvailable{
					{JobMessageBase: scaleset.JobMessageBase{JobID: "good-pr", RunnerRequestID: 201, WorkflowRunID: 600, OwnerName: "bsikar", RepositoryName: "ra8-firmware", JobWorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4344/merge", EventName: "pull_request"}},
				},
			}, nil
		},
		deleteMsg: func(context.Context, int) error {
			deleted = true
			return nil
		},
	}

	adm := selectiveAdmission{allow: func(context.Context, Job) error {
		return transientErr
	}}
	ctrl, err := NewController(client, &recordingInbox{}, &recordingHandler{}, adm, 7, 4, time.Minute)
	if err != nil {
		t.Fatalf("NewController() error = %v", err)
	}
	if err := ctrl.Run(context.Background()); !errors.Is(err, transientErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v", err, transientErr)
	}
	if deleted {
		t.Fatal("DeleteMessage was called on transient admission error")
	}
}

func TestMetadataResolverReturnsErrJobRejectedForClosedPRWithoutPullRequests(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/bsikar/ra8-firmware/actions/runs/48218795090":
			_, _ = w.Write([]byte(`{"id":48218795090,"run_attempt":1,"head_sha":"97aeb315ff4d34b79681778c024ddd7cdd68fce2","head_branch":"ci/eil-to-hil-disjoint-build","path":".github/workflows/ci.yml","event":"pull_request","repository":{"id":1,"full_name":"bsikar/ra8-firmware"},"pull_requests":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	apiURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	res := MetadataResolver{
		config: MetadataConfig{Owner: "bsikar", Repository: "ra8-firmware"},
		apiURL: apiURL,
		client: server.Client(),
		tokens: &appInstallation{token: "fixture", tokenTill: time.Now().Add(time.Hour)},
	}
	_, err = res.ResolvePullRequestBaseBranch(context.Background(), Job{
		Owner:         "bsikar",
		Repository:    "ra8-firmware",
		WorkflowRunID: 48218795090,
		WorkflowRef:   "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4344/merge",
		EventName:     "pull_request",
		DisplayName:   "test-suites (1)",
		JobID:         "job-1",
	})
	if !errors.Is(err, ErrJobRejected) {
		t.Fatalf("ResolvePullRequestBaseBranch() error = %v, want errors.Is(_, ErrJobRejected)", err)
	}
}
