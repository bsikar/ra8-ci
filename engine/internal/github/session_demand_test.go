// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/actions/scaleset"
	"github.com/bsikar/ra8-ci/engine/internal/demand"
	"github.com/google/uuid"
)

type stubMetadataSource struct {
	meta JobMetadata
	err  error
}

func (s stubMetadataSource) Resolve(_ context.Context, _ Job) (JobMetadata, error) {
	return s.meta, s.err
}

type stubDemandRecorder struct {
	events []demand.Event
}

func (r *stubDemandRecorder) Record(_ context.Context, event demand.Event) error {
	r.events = append(r.events, event)
	return nil
}

func TestControllerSessionObserveDemandRecordsEnabledScaleSetJobs(t *testing.T) {
	stopErr := errors.New("stop loop")
	closed := false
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
					MessageID:  55,
					Statistics: &scaleset.RunnerScaleSetStatistic{},
					JobAssignedMessages: []*scaleset.JobAssigned{
						{
							JobMessageBase: scaleset.JobMessageBase{
								JobID:          "1001",
								WorkflowRunID:  42,
								OwnerName:      "bsikar",
								RepositoryName: "ra8-firmware",
								JobDisplayName: "hil-ek-ra8d2",
								JobWorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
								RequestLabels:  []string{"ra8-ci"},
								QueueTime:      time.Date(2026, 12, 16, 6, 0, 0, 0, time.UTC),
							},
						},
					},
				}, nil
			}
			return nil, stopErr
		},
	}

	sess := &Session{
		Client:     client,
		close:      func(context.Context) error { closed = true; return nil },
		scaleSetID: 7,
	}
	handler := &scriptedDispatchHandler{}
	cs, err := composeControllerSession(sess, &trackingInbox{}, stubAdmission{}, 4, time.Minute,
		func(*Session) (Handler, error) { return handler, nil })
	if err != nil {
		t.Fatalf("ComposeControllerSession() error = %v", err)
	}

	rec := &stubDemandRecorder{}
	reg, err := demand.NewRegistry(rec, demand.ScaleSetAdapter)
	if err != nil {
		t.Fatalf("demand.NewRegistry() error = %v", err)
	}
	want := []string{demand.ReconcileAdapter, demand.ScaleSetAdapter, demand.WebhookAdapter}
	slices.Sort(want)
	if got := reg.Adapters(); !slices.Equal(got, want) {
		t.Fatalf("Registry.Adapters() = %v, want %v", got, want)
	}
	source, err := NewScaleSetSource(reg, stubMetadataSource{
		meta: JobMetadata{
			JobID:           "1001",
			WorkflowRunID:   42,
			WorkflowAttempt: 1,
			CommitSHA:       "0123456789abcdef0123456789abcdef01234567",
		},
	})
	if err != nil {
		t.Fatalf("NewScaleSetSource() error = %v", err)
	}

	var reports []ScaleSetReport
	if err := cs.ObserveDemand(source, func(rep ScaleSetReport, obsErr error) {
		if obsErr != nil {
			t.Errorf("unexpected observation error: %v", obsErr)
		}
		reports = append(reports, rep)
	}); err != nil {
		t.Fatalf("ObserveDemand() error = %v", err)
	}

	if err := cs.Run(context.Background()); !errors.Is(err, stopErr) {
		t.Fatalf("ControllerSession.Run() error = %v, want %v", err, stopErr)
	}
	if !closed {
		t.Fatal("expected ControllerSession.Run to close remote session")
	}
	if len(reports) != 1 || reports[0].Scanned != 1 || reports[0].Recorded != 1 || reports[0].Failed != 0 {
		t.Fatalf("reports = %+v, want [{Scanned:1 Recorded:1 Failed:0}]", reports)
	}
	if len(rec.events) != 1 || rec.events[0].Adapter != demand.ScaleSetAdapter || rec.events[0].JobID != 1001 {
		t.Fatalf("recorded demand events = %+v, want 1 actions-scale-set event for job 1001", rec.events)
	}
}
