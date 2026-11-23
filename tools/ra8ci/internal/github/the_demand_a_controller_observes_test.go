// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/demand"
)

type observerStub struct {
	calls    int
	messages []Message
	report   ScaleSetReport
	err      error
	order    *[]string
}

func (o *observerStub) Observe(_ context.Context, message Message) (ScaleSetReport, error) {
	o.calls++
	o.messages = append(o.messages, message)
	if o.order != nil {
		*o.order = append(*o.order, "observe")
	}
	return o.report, o.err
}

type orderedHandler struct {
	order *[]string
}

func (h *orderedHandler) Process(_ context.Context, _ Message) error {
	*h.order = append(*h.order, "handle")
	return nil
}

func (h *orderedHandler) Reconcile(_ context.Context, _ Statistics) error {
	return nil
}

func observedController(t *testing.T, handler Handler) (*Controller, *fakeInbox, Message) {
	t.Helper()
	inbox := &fakeInbox{}
	controller, err := NewController(testClient(), inbox, handler, testAdmission{}, 42, 2, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	message := Message{ScaleSetID: 42, SessionID: "s-1", MessageID: 9, Started: []Job{scaleSetJob()}}
	inbox.pending = append(inbox.pending, message)
	return controller, inbox, message
}

func TestAProcessedMessageIsObservedOnceAfterTheHandler(t *testing.T) {
	var order []string
	controller, inbox, message := observedController(t, &orderedHandler{order: &order})
	observer := &observerStub{
		order:  &order,
		report: ScaleSetReport{Scanned: 1, Recorded: 1},
	}
	var gotReport ScaleSetReport
	var gotErr error
	var reported int
	if err := controller.ObserveDemand(observer, func(report ScaleSetReport, err error) {
		reported++
		gotReport = report
		gotErr = err
	}); err != nil {
		t.Fatal(err)
	}
	if err := controller.process(context.Background(), message); err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 || order[0] != "handle" || order[1] != "observe" {
		t.Fatalf("order = %v, want [handle observe]", order)
	}
	if observer.calls != 1 || observer.messages[0].MessageID != 9 {
		t.Fatalf("calls = %d, messages = %+v", observer.calls, observer.messages)
	}
	if reported != 1 || gotReport != (ScaleSetReport{Scanned: 1, Recorded: 1}) || gotErr != nil {
		t.Fatalf("reported = %d, report = %+v, err = %v", reported, gotReport, gotErr)
	}
	if len(inbox.pending) != 0 {
		t.Fatalf("pending = %d, want 0", len(inbox.pending))
	}
}

func TestAnObservationThatFailsDoesNotFailTheMessage(t *testing.T) {
	controller, inbox, message := observedController(t, &testHandler{})
	sentinel := errors.New("metadata unavailable")
	wantReport := ScaleSetReport{Scanned: 1, Failed: 1}
	observer := &observerStub{
		report: wantReport,
		err:    sentinel,
	}
	var gotReport ScaleSetReport
	var gotErr error
	if err := controller.ObserveDemand(observer, func(report ScaleSetReport, err error) {
		gotReport = report
		gotErr = err
	}); err != nil {
		t.Fatal(err)
	}
	if err := controller.process(context.Background(), message); err != nil {
		t.Fatalf("process = %v, want nil despite observer failure", err)
	}
	if len(inbox.pending) != 0 {
		t.Fatalf("pending = %d, want 0", len(inbox.pending))
	}
	if !errors.Is(gotErr, sentinel) || gotReport != wantReport {
		t.Fatalf("callback got report=%+v err=%v, want %+v and %v", gotReport, gotErr, wantReport, sentinel)
	}
}

func TestAMessageTheHandlerRefusedIsNotObserved(t *testing.T) {
	controller, inbox, message := observedController(t, &testHandler{err: errors.New("proxmox unavailable")})
	observer := &observerStub{}
	if err := controller.ObserveDemand(observer, nil); err != nil {
		t.Fatal(err)
	}
	if err := controller.process(context.Background(), message); err == nil {
		t.Fatal("handler failure swallowed")
	}
	if observer.calls != 0 {
		t.Fatalf("observer calls = %d, want 0", observer.calls)
	}
	if len(inbox.pending) != 1 {
		t.Fatalf("pending = %d, want 1", len(inbox.pending))
	}
}

func TestNoObserverLeavesProcessingAsItWas(t *testing.T) {
	controller, inbox, message := observedController(t, &testHandler{})
	if err := controller.process(context.Background(), message); err != nil {
		t.Fatal(err)
	}
	if len(inbox.pending) != 0 {
		t.Fatalf("pending = %d, want 0", len(inbox.pending))
	}
}

func TestObservingDemandRequiresAnObserver(t *testing.T) {
	controller, _, _ := observedController(t, &testHandler{})
	if err := controller.ObserveDemand(nil, nil); err == nil {
		t.Fatal("nil observer accepted")
	}
	if err := (*Controller)(nil).ObserveDemand(&observerStub{}, nil); err == nil {
		t.Fatal("nil controller accepted")
	}
	if err := (*ControllerSession)(nil).ObserveDemand(&observerStub{}, nil); err == nil {
		t.Fatal("nil controller session accepted")
	}
}

func TestADisabledScaleSetSourceReadsNothingForTheController(t *testing.T) {
	recorder := &demandRecorderStub{}
	registry, err := demand.NewRegistry(recorder) // no ScaleSetAdapter
	if err != nil {
		t.Fatal(err)
	}
	metadata := &metadataStub{meta: scaleSetMetadata()}
	source, err := NewScaleSetSource(registry, metadata)
	if err != nil {
		t.Fatal(err)
	}
	controller, _, message := observedController(t, &testHandler{})
	if err := controller.ObserveDemand(source, nil); err != nil {
		t.Fatal(err)
	}
	if err := controller.process(context.Background(), message); err != nil {
		t.Fatal(err)
	}
	if metadata.calls != 0 {
		t.Fatalf("metadata calls = %d, want 0", metadata.calls)
	}
	if len(recorder.events) != 0 {
		t.Fatalf("recorded events = %d, want 0", len(recorder.events))
	}
}

func TestOneJobSeenByBothAdaptersIsOneUnitOfDemand(t *testing.T) {
	source, recorder := enabledScaleSetSource(t, &metadataStub{meta: scaleSetMetadata()})
	controller, _, message := observedController(t, &testHandler{})
	if err := controller.ObserveDemand(source, nil); err != nil {
		t.Fatal(err)
	}
	if err := controller.process(context.Background(), message); err != nil {
		t.Fatal(err)
	}
	if len(recorder.events) != 1 {
		t.Fatalf("recorded %d scale-set events, want 1", len(recorder.events))
	}
	scaleSet := recorder.events[0]

	const payload = `{"action":"in_progress","workflow_job":{"id":884422,"run_id":77,"run_attempt":2,"name":"build","workflow_name":"ci","head_sha":"0123456789abcdef0123456789abcdef01234567","status":"in_progress","conclusion":null,"labels":["ra8-lab"],"runner_name":"ra8-lab-01","created_at":"2026-09-24T12:00:00Z","started_at":"2026-09-24T12:02:00Z","completed_at":null},"repository":{"name":"ra8-firmware","full_name":"fixture-owner/ra8-firmware","owner":{"login":"fixture-owner"}}}`
	webhook, err := demand.NormalizeWorkflowJob(demand.WebhookAdapter, "delivery-1", []byte(payload), scaleSetQueuedAt.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("normalize webhook workflow_job: %v", err)
	}
	if webhook.Adapter != demand.WebhookAdapter {
		t.Fatalf("webhook adapter = %q, want %q", webhook.Adapter, demand.WebhookAdapter)
	}
	if scaleSet.Adapter != demand.ScaleSetAdapter {
		t.Fatalf("scale-set adapter = %q, want %q", scaleSet.Adapter, demand.ScaleSetAdapter)
	}
	if webhook.Key() != "884422/2" {
		t.Fatalf("webhook key = %q, want 884422/2", webhook.Key())
	}
	if scaleSet.Key() != "884422/2" {
		t.Fatalf("scale-set key = %q, want 884422/2", scaleSet.Key())
	}
	if webhook.Key() != scaleSet.Key() {
		t.Fatalf("webhook key %q and scale-set key %q differ; one job would become two rows", webhook.Key(), scaleSet.Key())
	}
}
