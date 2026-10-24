package neutral

import (
	"testing"
	"time"
)

// The observation-age bound is held at its value and refused one nanosecond
// past it.
func TestAnObservationAtItsAgeBoundIsFreshAndOnePastIsNot(t *testing.T) {
	signedAt := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	if !checkObservationIsFresh(signedAt.Add(-maxObservationAge), signedAt) {
		t.Fatalf("observation %s old refused", maxObservationAge)
	}
	if checkObservationIsFresh(signedAt.Add(-maxObservationAge-time.Nanosecond), signedAt) {
		t.Fatalf("observation %s old accepted", maxObservationAge+time.Nanosecond)
	}
}
