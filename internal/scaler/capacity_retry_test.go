// SPDX-License-Identifier: MIT

package scaler

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/benchci/internal/github"
	"github.com/bsikar/benchci/internal/store"
)

type stubLedger struct {
	Ledger
	reserveFn func(context.Context, string, store.RunnerVMInput, time.Duration) (store.RunnerVM, bool, error)
}

func (l *stubLedger) GetRunnerVMByJob(context.Context, int64, string) (store.RunnerVM, error) {
	return store.RunnerVM{}, store.ErrNotFound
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
			InstanceIDs:    []string{"370"},
			InstanceNames:  map[string]string{"370": "isolated-worker"},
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

func TestHandlerReservationRetriesOnErrCapacityReached(t *testing.T) {
	attempts := 0
	wantID := "0195a3f1-7b4d-7000-8000-000000000099"
	h := newCapacityTestHandler(func(_ context.Context, _ string, in store.RunnerVMInput, _ time.Duration) (store.RunnerVM, bool, error) {
		attempts++
		if attempts < 3 {
			return store.RunnerVM{}, false, fmt.Errorf("%w: active=1 limit=1", store.ErrCapacityReached)
		}
		return store.RunnerVM{ID: wantID, RunnerVMInput: in}, true, nil
	})
	h.capacityRetryWait = 5 * time.Millisecond

	vm, err := h.reservation(context.Background(), sampleCapacityTestJob())
	if err != nil {
		t.Fatalf("reservation() error = %v", err)
	}
	if attempts != 3 {
		t.Fatalf("ReserveRunnerVM attempts = %d, want 3", attempts)
	}
	if vm.ID != wantID {
		t.Fatalf("reserved vm.ID = %q, want %q", vm.ID, wantID)
	}
}

func TestHandlerReservationCapacityRetryRespectsContextCancel(t *testing.T) {
	attempts := 0
	h := newCapacityTestHandler(func(_ context.Context, _ string, _ store.RunnerVMInput, _ time.Duration) (store.RunnerVM, bool, error) {
		attempts++
		return store.RunnerVM{}, false, fmt.Errorf("%w: active=1 limit=1", store.ErrCapacityReached)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := h.reservation(ctx, sampleCapacityTestJob())
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("reservation() error = %v, want context.DeadlineExceeded", err)
	}
	if attempts != 1 {
		t.Fatalf("ReserveRunnerVM attempts = %d, want 1", attempts)
	}
	if elapsed >= time.Second {
		t.Fatalf("reservation() took %s, expected prompt cancellation before 3s retry", elapsed)
	}
}
