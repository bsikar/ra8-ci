// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"testing"
)

func TestWithOnReservedHook(t *testing.T) {
	NotifySlotReserved(context.Background())

	called := 0
	ctx := WithOnReserved(context.Background(), func() {
		called++
	})
	NotifySlotReserved(ctx)
	if called != 1 {
		t.Fatalf("onReserved called %d times, want 1", called)
	}

	if got := WithOnReserved(context.Background(), nil); got == nil {
		t.Fatal("WithOnReserved(ctx, nil) returned nil context")
	}
}
