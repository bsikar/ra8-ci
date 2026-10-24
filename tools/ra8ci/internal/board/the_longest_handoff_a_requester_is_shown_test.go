package board

import (
	"strings"
	"testing"
	"time"
)

// The shown-handoff bound is held at its value and refused one nanosecond
// past it. The snapshot and actor are the same in both calls, so only the
// shown target decides whether the range rule fires.
func TestAShownHandoffAtItsBoundPassesTheRangeRuleAndOnePastFailsIt(t *testing.T) {
	const rangeRule = "shown handoff target is out of range"
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	request := func(target time.Duration) error {
		var events []Event
		return requestYield(&Snapshot{}, RequestYield{Actor: "human", ShownTarget: target}, now, &events)
	}
	if err := request(MaxHandoffBound); err != nil && strings.Contains(err.Error(), rangeRule) {
		t.Fatalf("shown target of %s failed the range rule: %v", MaxHandoffBound, err)
	}
	if err := request(MaxHandoffBound + time.Nanosecond); err == nil || !strings.Contains(err.Error(), rangeRule) {
		t.Fatalf("shown target of %s passed the range rule: %v", MaxHandoffBound+time.Nanosecond, err)
	}
}
