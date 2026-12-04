// SPDX-License-Identifier: MIT

package github

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/actions/scaleset"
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
		{cap: -1},                      // negative -> stays 5
		{err: errors.New("db glitch")}, // error -> stays 5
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

	want := []int{2, 0, 5, 5, 5}
	if len(observedCaps) != len(want) {
		t.Fatalf("observed maxCapacity calls = %v, want %v", observedCaps, want)
	}
	for i := range want {
		if observedCaps[i] != want[i] {
			t.Fatalf("call %d maxCapacity = %d, want %d (all=%v)", i, observedCaps[i], want[i], observedCaps)
		}
	}
}
