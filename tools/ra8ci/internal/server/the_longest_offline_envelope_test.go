package server

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/spool"
	"github.com/bsikar/ra8ci/internal/store"
)

// The offline-envelope bound is held at its value and refused one nanosecond
// past it. Both records state a start and a finish, so only the span changes.
func TestAnOfflineEnvelopeAtItsBoundIsStatedAndOnePastIsRefused(t *testing.T) {
	started := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	entry := func(span time.Duration) spool.Entry {
		finished := started.Add(span)
		return spool.Entry{StartedAt: started, FinishedAt: &finished}
	}
	if err := checkLocalEnvelopeIsStated(entry(maxLocalEnvelope)); err != nil {
		t.Fatalf("envelope of %s refused: %v", maxLocalEnvelope, err)
	}
	err := checkLocalEnvelopeIsStated(entry(maxLocalEnvelope + time.Nanosecond))
	if !errors.Is(err, store.ErrInvalid) || !strings.Contains(err.Error(), "envelope") {
		t.Fatalf("envelope of %s: %v", maxLocalEnvelope+time.Nanosecond, err)
	}
}
