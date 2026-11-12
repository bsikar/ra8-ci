// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package demand

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestReconcilePassSourceFailuresAtMaxMinusOneAndMax(t *testing.T) {
	completed := JobSnapshot{
		Phase:       PhaseCompleted,
		Conclusion:  "success",
		StartedAt:   reconcileBase,
		CompletedAt: reconcileBase.Add(time.Minute),
	}

	under := &fakeJobs{jobs: map[int64]JobSnapshot{}, fail: map[int64]error{}}
	underEvents := make([]Event, 0, maxReconcileFailures)
	for i := range int64(maxReconcileFailures - 1) {
		under.fail[200+i] = errors.New("503")
		underEvents = append(underEvents, queuedDemand(200+i, 1, reconcileBase))
	}
	healthyID := int64(200 + maxReconcileFailures - 1)
	under.jobs[healthyID] = completed
	underEvents = append(underEvents, queuedDemand(healthyID, 1, reconcileBase))

	report, err := reconcilerFor(t, under, newMemoryDemand(underEvents...), reconcileBase.Add(30*time.Minute)).Pass(context.Background())
	if err == nil || strings.Contains(err.Error(), "abandoned") {
		t.Fatalf("pass with %d failures got %v, want non-abandoned first failure", maxReconcileFailures-1, err)
	}
	if report.Failed != maxReconcileFailures-1 || report.Advanced != 1 || len(under.calls) != maxReconcileFailures {
		t.Fatalf("under-ceiling pass report=%+v calls=%d", report, len(under.calls))
	}

	atCap := &fakeJobs{jobs: map[int64]JobSnapshot{}, fail: map[int64]error{}}
	capEvents := make([]Event, 0, maxReconcileFailures+1)
	for i := range int64(maxReconcileFailures) {
		atCap.fail[300+i] = errors.New("503")
		capEvents = append(capEvents, queuedDemand(300+i, 1, reconcileBase))
	}
	unreachableID := int64(300 + maxReconcileFailures)
	atCap.jobs[unreachableID] = completed
	capEvents = append(capEvents, queuedDemand(unreachableID, 1, reconcileBase))

	report, err = reconcilerFor(t, atCap, newMemoryDemand(capEvents...), reconcileBase.Add(30*time.Minute)).Pass(context.Background())
	wantPrefix := fmt.Sprintf("reconciliation abandoned after %d source failures:", maxReconcileFailures)
	if err == nil || !strings.HasPrefix(err.Error(), wantPrefix) {
		t.Fatalf("pass at %d failures got %v, want prefix %q", maxReconcileFailures, err, wantPrefix)
	}
	if report.Failed != maxReconcileFailures || report.Advanced != 0 || len(atCap.calls) != maxReconcileFailures {
		t.Fatalf("at-ceiling pass report=%+v calls=%d, want %d calls before item %d",
			report, len(atCap.calls), maxReconcileFailures, maxReconcileFailures+1)
	}
}
