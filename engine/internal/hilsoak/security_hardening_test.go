// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hilsoak

import (
	"context"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/boardclient"
)

func TestClientBoardLeaserAndOrchestratorNilGuards(t *testing.T) {
	var nilLeaser *ClientBoardLeaser
	emptyLeaser := &ClientBoardLeaser{}
	tok := boardclient.LeaseToken{BoardID: "ek-ra8d2"}

	for _, leaser := range []*ClientBoardLeaser{nilLeaser, emptyLeaser} {
		if _, err := leaser.Heartbeat(context.Background(), tok); err == nil {
			t.Fatal("Heartbeat with nil client should return error")
		}
		if _, err := leaser.Extend(context.Background(), tok, time.Now().Add(time.Minute), "test"); err == nil {
			t.Fatal("Extend with nil client should return error")
		}
		if _, err := leaser.Checkpoint(context.Background(), tok); err == nil {
			t.Fatal("Checkpoint with nil client should return error")
		}
		if _, err := leaser.Free(context.Background(), tok); err == nil {
			t.Fatal("Free with nil client should return error")
		}
	}

	orch := &Orchestrator{Leaser: emptyLeaser, Runner: &fakeSoakRunner{}}
	if _, err := orch.Run(nil, Config{}); err == nil {
		t.Fatal("Orchestrator.Run accepted nil context")
	}
}

type fakeSoakRunner struct{}

func (f *fakeSoakRunner) RunIteration(_ context.Context, _ BoardSpec, iter int) (IterationResult, error) {
	return IterationResult{Iteration: iter, Passed: true}, nil
}
