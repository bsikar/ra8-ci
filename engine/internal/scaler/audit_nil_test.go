// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
)

func TestHandlerNilContextAndReceiverGuards(t *testing.T) {
	var nilHandler *Handler
	if err := nilHandler.Process(nil, github.Message{ScaleSetID: 1}); err == nil {
		t.Fatal("expected error on nil Handler.Process")
	}
	if err := nilHandler.Reconcile(nil, github.Statistics{}); err == nil {
		t.Fatal("expected error on nil Handler.Reconcile")
	}
	if _, err := nilHandler.ReapUnclaimed(nil, nil); err == nil {
		t.Fatal("expected error on nil Handler.ReapUnclaimed")
	}
	if _, err := nilHandler.ExpiredUnclaimed(nil, time.Now()); err == nil {
		t.Fatal("expected error on nil Handler.ExpiredUnclaimed")
	}

	h := &Handler{config: Options{ScaleSetID: 7}}
	if err := h.Process(nil, github.Message{ScaleSetID: 7}); err == nil {
		t.Fatal("expected error on Process with nil context")
	}
	if err := h.Reconcile(nil, github.Statistics{}); err == nil {
		t.Fatal("expected error on Reconcile with nil context")
	}
	if _, err := h.ReapUnclaimed(nil, nil); err == nil {
		t.Fatal("expected error on ReapUnclaimed with nil context")
	}
	if _, err := h.ExpiredUnclaimed(nil, time.Now()); err == nil {
		t.Fatal("expected error on ExpiredUnclaimed with nil context")
	}
}
