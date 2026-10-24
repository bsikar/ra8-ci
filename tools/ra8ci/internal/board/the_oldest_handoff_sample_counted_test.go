package board

import (
	"testing"
	"time"
)

// The sample-age bound is held at its value and refused one nanosecond past
// it: a sample exactly MaxHandoffSampleAge old still counts, one a nanosecond
// older is set aside as stale. Only the sample's age changes.
func TestAHandoffSampleAtItsAgeBoundCountsAndOnePastIsStale(t *testing.T) {
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	cohort, bounds := testCohort(), testBounds()
	sample := func(age time.Duration) []YieldSample {
		neutral := now.Add(-age)
		return []YieldSample{{Cohort: cohort, RequestedAt: neutral.Add(-10 * time.Second), NeutralAt: neutral}}
	}
	if estimate := mustEstimate(t, cohort, bounds, sample(MaxHandoffSampleAge), now); estimate.Stale != 0 {
		t.Fatalf("sample %s old counted as stale", MaxHandoffSampleAge)
	}
	if estimate := mustEstimate(t, cohort, bounds, sample(MaxHandoffSampleAge+time.Nanosecond), now); estimate.Stale != 1 {
		t.Fatalf("sample %s old not counted as stale: %+v", MaxHandoffSampleAge+time.Nanosecond, estimate)
	}
}
