// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaleset

import (
	"errors"
	"testing"
)

func TestUnknownOutcomeErrorNilSafety(t *testing.T) {
	var nilErr *UnknownOutcomeError
	if got := nilErr.Error(); got != "" {
		t.Fatalf("nil UnknownOutcomeError.Error() = %q, want empty", got)
	}
	if got := nilErr.Unwrap(); got != nil {
		t.Fatalf("nil UnknownOutcomeError.Unwrap() = %v, want nil", got)
	}

	cause := errors.New("network timeout")
	err := &UnknownOutcomeError{
		OperationID:    "op-1",
		ProviderTaskID: "task-1",
		Cause:          cause,
	}
	if !errors.Is(err, ErrUnknownOutcome) || !errors.Is(err, cause) {
		t.Fatalf("UnknownOutcomeError unwrap broken: %v", err)
	}
}
