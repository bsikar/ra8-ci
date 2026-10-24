package board

import (
	"testing"
	"time"
)

// The clock-offset bound is held at its value and refused one nanosecond past
// it. The expiry is far enough away that only the offset rule can refuse.
func TestAClockOffsetAtItsBoundIsUsedAndOnePastIsRefused(t *testing.T) {
	now := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	expiry := now.Add(time.Hour)
	if _, err := calculateDeadline(expiry, now, MaxClockOffset); err != nil {
		t.Fatalf("offset of %s refused: %v", MaxClockOffset, err)
	}
	_, err := calculateDeadline(expiry, now, MaxClockOffset+time.Nanosecond)
	var boardErr *Error
	if err == nil || !asBoardError(err, &boardErr) || boardErr.Code != InvalidArgument {
		t.Fatalf("offset of %s: %v", MaxClockOffset+time.Nanosecond, err)
	}
}
