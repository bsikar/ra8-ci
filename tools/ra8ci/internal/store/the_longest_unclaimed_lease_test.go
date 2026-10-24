package store

import (
	"testing"
	"time"
)

// The unclaimed-lease bound is held at its value and refused one nanosecond
// past it.
func TestAnUnclaimedLeaseAtItsBoundIsValidAndOnePastIsNot(t *testing.T) {
	if !ValidUnclaimedLease(MaxUnclaimedLease) {
		t.Fatalf("lease of %s refused", MaxUnclaimedLease)
	}
	if ValidUnclaimedLease(MaxUnclaimedLease + time.Nanosecond) {
		t.Fatalf("lease of %s accepted", MaxUnclaimedLease+time.Nanosecond)
	}
}
