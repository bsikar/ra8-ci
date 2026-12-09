// SPDX-License-Identifier: MIT

package scaler

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type stubLedger struct {
	Ledger
	reserveFn func(context.Context, string, store.RunnerVMInput, time.Duration) (store.RunnerVM, bool, error)
}

func (l *stubLedger) GetRunnerVMByJob(context.Context, int64, string) (store.RunnerVM, error) {
	return store.RunnerVM{}, store.ErrNotFound
}

func (l *stubLedger) GetRunnerVMByExternalRunner(context.Context, int64, int64, string) (store.RunnerVM, error) {
	return store.RunnerVM{}, store.ErrNotFound
}

func (l *stubLedger) ExpireUnclaimedRunnerVM(_ context.Context, _ string, _ string) (store.RunnerVM, bool, error) {
	return store.RunnerVM{}, false, nil
}

func (l *stubLedger) ReserveRunnerVM(ctx context.Context, actor string, in store.RunnerVMInput, lease time.Duration) (store.RunnerVM, bool, error) {
	return l.reserveFn(ctx, actor, in, lease)
}

type stubMetadata struct{}

func (stubMetadata) Resolve(_ context.Context, job github.Job) (Metadata, error) {
	return Metadata{
		JobID:           job.JobID,
		WorkflowRunID:   job.WorkflowRunID,
		WorkflowAttempt: 1,
		Repository:      job.Owner + "/" + job.Repository,
		CommitSHA:       strings.Repeat("a", 40),
	}, nil
}

func newCapacityTestHandler(reserveFn func(context.Context, string, store.RunnerVMInput, time.Duration) (store.RunnerVM, bool, error)) *Handler {
	return &Handler{
		config: Options{
			Actor:          "controller",
			ScaleSetID:     1,
			Provider:       "proxmox",
			InstanceIDs:    []string{"370", "372"},
			InstanceNames:  map[string]string{"370": "isolated-worker-1", "372": "isolated-worker-2"},
			Location:       "node",
			Scope:          "disposable",
			Storage:        "storage",
			TemplateID:     "371",
			TemplateName:   "guest-template",
			TemplateDigest: strings.Repeat("b", 40),
		},
		ledger:   &stubLedger{reserveFn: reserveFn},
		metadata: stubMetadata{},
	}
}

func sampleCapacityTestJob() github.Job {
	return github.Job{
		JobID:           "job-1",
		RunnerRequestID: 10,
		WorkflowRunID:   42,
		Owner:           "example",
		Repository:      "firmware",
		WorkflowRef:     "example/firmware/.github/workflows/ci.yml@refs/heads/main",
	}
}

func TestHandlerReservationReturnsErrCapacityReachedPromptly(t *testing.T) {
	attempts := 0
	h := newCapacityTestHandler(func(_ context.Context, _ string, _ store.RunnerVMInput, _ time.Duration) (store.RunnerVM, bool, error) {
		attempts++
		return store.RunnerVM{}, false, fmt.Errorf("%w: active=4 limit=4", store.ErrCapacityReached)
	})

	start := time.Now()
	_, err := h.reservation(context.Background(), sampleCapacityTestJob())
	elapsed := time.Since(start)
	if !errors.Is(err, store.ErrCapacityReached) {
		t.Fatalf("reservation() error = %v, want store.ErrCapacityReached", err)
	}
	if attempts != 1 {
		t.Fatalf("ReserveRunnerVM attempts = %d, want 1 (must return without blocking)", attempts)
	}
	if elapsed >= 100*time.Millisecond {
		t.Fatalf("reservation() took %s, expected prompt non-blocking return", elapsed)
	}
}

func TestHandlerReservationSucceedsWhenCapacityAvailable(t *testing.T) {
	wantID := "0195a3f1-7b4d-7000-8000-000000000099"
	h := newCapacityTestHandler(func(_ context.Context, _ string, in store.RunnerVMInput, _ time.Duration) (store.RunnerVM, bool, error) {
		return store.RunnerVM{ID: wantID, RunnerVMInput: in}, true, nil
	})

	vm, err := h.reservation(context.Background(), sampleCapacityTestJob())
	if err != nil {
		t.Fatalf("reservation() error = %v", err)
	}
	if vm.ID != wantID {
		t.Fatalf("reserved vm.ID = %q, want %q", vm.ID, wantID)
	}
}
