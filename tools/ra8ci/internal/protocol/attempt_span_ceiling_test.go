// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package protocol

import (
	"errors"
	"strings"
	"testing"
)

func TestAttemptSpanAtAllowanceBoundaryAndOneNanosecondPast(t *testing.T) {
	atLimit := attemptSpanReceipt(t)
	widen(&atLimit, maxAttemptSpan+clockDisagreement)
	if err := atLimit.Validate(); err != nil {
		t.Fatalf("span at maxAttemptSpan+clockDisagreement refused: %v", err)
	}

	onePast := attemptSpanReceipt(t)
	widen(&onePast, maxAttemptSpan+1+clockDisagreement)
	err := onePast.Validate()
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "any grant can allow") {
		t.Fatalf("span at maxAttemptSpan+1+clockDisagreement got %v, want grant-span ErrInvalid", err)
	}

	atDuration := attemptSpanReceipt(t)
	atDuration.DurationNS = int64(maxAttemptSpan + clockDisagreement)
	if err := checkAttemptFitsADeadlineAGrantCouldIssue(atDuration); err != nil {
		t.Fatalf("DurationNS at maxAttemptSpan+clockDisagreement refused: %v", err)
	}

	overDuration := attemptSpanReceipt(t)
	overDuration.DurationNS = int64(maxAttemptSpan + 1 + clockDisagreement)
	err = checkAttemptFitsADeadlineAGrantCouldIssue(overDuration)
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "any grant can allow") {
		t.Fatalf("DurationNS at maxAttemptSpan+1+clockDisagreement got %v, want grant-span ErrInvalid", err)
	}
}
