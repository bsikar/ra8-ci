package board

import (
	"strings"
	"testing"
	"time"
)

// The heartbeat-interval bound is held at its value and refused one
// nanosecond past it. The snapshot is the same in both calls, so only the
// interval decides whether the range rule fires.
func TestAHeartbeatIntervalAtItsBoundPassesTheRangeRuleAndOnePastFailsIt(t *testing.T) {
	const rangeRule = "heartbeat interval out of range"
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	if _, err := ObserveHolderLiveness(Snapshot{}, now, MaxHeartbeatInterval); err != nil &&
		strings.Contains(err.Error(), rangeRule) {
		t.Fatalf("interval of %s failed the range rule: %v", MaxHeartbeatInterval, err)
	}
	_, err := ObserveHolderLiveness(Snapshot{}, now, MaxHeartbeatInterval+time.Nanosecond)
	if err == nil || !strings.Contains(err.Error(), rangeRule) {
		t.Fatalf("interval of %s passed the range rule: %v", MaxHeartbeatInterval+time.Nanosecond, err)
	}
}
