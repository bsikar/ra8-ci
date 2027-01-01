// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type boardLister interface {
	ListBoards(context.Context) ([]board.Snapshot, error)
}

type boardLeaseSummary struct {
	ID            string    `json:"id"`
	WaiterID      string    `json:"waiter_id"`
	Holder        string    `json:"holder"`
	Class         string    `json:"class"`
	RestorePolicy string    `json:"restore_policy,omitempty"`
	Reason        string    `json:"reason"`
	Generation    uint64    `json:"generation"`
	GrantedAt     time.Time `json:"granted_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type boardListItem struct {
	BoardID                      string             `json:"board_id"`
	Phase                        board.Phase        `json:"phase"`
	Generation                   uint64             `json:"generation"`
	Version                      uint64             `json:"version"`
	QueueDepth                   int                `json:"queue_depth"`
	HaltPreservedHandoffEligible bool               `json:"halt_preserved_handoff_eligible"`
	Lease                        *boardLeaseSummary `json:"lease,omitempty"`
	Snapshot                     board.Snapshot     `json:"snapshot"`
}

type boardListResponse struct {
	GeneratedAt time.Time       `json:"generated_at"`
	Boards      []boardListItem `json:"boards"`
}

type boardWaiterView struct {
	ID              string    `json:"id"`
	LeaseID         string    `json:"lease_id"`
	Holder          string    `json:"holder"`
	Class           string    `json:"class"`
	RestorePolicy   string    `json:"restore_policy,omitempty"`
	Reason          string    `json:"reason"`
	DurationSeconds int64     `json:"duration_seconds"`
	Sequence        uint64    `json:"sequence"`
	QueuedAt        time.Time `json:"queued_at"`
}

type boardYieldOverview struct {
	Active                       bool       `json:"active"`
	RequestedAt                  *time.Time `json:"requested_at"`
	HandoffTargetSeconds         float64    `json:"handoff_target_seconds"`
	ExpectedNeutralAt            *time.Time `json:"expected_neutral_at"`
	Overdue                      bool       `json:"overdue"`
	HaltPreservedHandoffEligible bool       `json:"halt_preserved_handoff_eligible"`
	NextWaiterClass              string     `json:"next_waiter_class,omitempty"`
}

type boardTelemetryOverview struct {
	StreamURL         string     `json:"stream_url"`
	EventsStreamURL   string     `json:"events_stream_url"`
	Ready             bool       `json:"ready"`
	ActiveSubscribers int        `json:"active_subscribers"`
	EventSubscribers  int        `json:"event_subscribers"`
	FramesPublished   uint64     `json:"frames_published"`
	FramesDropped     uint64     `json:"frames_dropped"`
	LastFrameAt       *time.Time `json:"last_frame_at"`
}

type boardOverviewResponse struct {
	GeneratedAt time.Time              `json:"generated_at"`
	BoardID     string                 `json:"board_id"`
	Snapshot    board.Snapshot         `json:"snapshot"`
	Liveness    holderLivenessView     `json:"liveness"`
	Waiters     []boardWaiterView      `json:"waiters"`
	Yield       boardYieldOverview     `json:"yield"`
	Telemetry   boardTelemetryOverview `json:"telemetry"`
}

func boardClassName(class board.Class, restorePolicy string) string {
	switch class {
	case board.ClassHuman:
		if restorePolicy == board.RestorePolicyHaltPreservedHuman {
			return "human_inspect"
		}
		return "human"
	case board.ClassCI:
		return "ci"
	case board.ClassAI:
		return "agent"
	default:
		return "unknown"
	}
}

func makeBoardListItem(snap board.Snapshot) boardListItem {
	item := boardListItem{
		BoardID:                      snap.BoardID,
		Phase:                        snap.Phase,
		Generation:                   snap.Generation,
		Version:                      snap.Version,
		QueueDepth:                   len(snap.Queue),
		HaltPreservedHandoffEligible: board.HaltPreservedHandoffEligible(snap),
		Snapshot:                     snap,
	}
	if snap.Lease != nil {
		item.Lease = &boardLeaseSummary{
			ID:            snap.Lease.ID,
			WaiterID:      snap.Lease.WaiterID,
			Holder:        snap.Lease.Holder,
			Class:         boardClassName(snap.Lease.Class, snap.Lease.RestorePolicy),
			RestorePolicy: snap.Lease.RestorePolicy,
			Reason:        snap.Lease.Reason,
			Generation:    snap.Lease.Generation,
			GrantedAt:     snap.Lease.GrantedAt,
			ExpiresAt:     snap.Lease.ExpiresAt,
		}
	}
	return item
}

func (h *boardHTTP) listBoards(w http.ResponseWriter, r *http.Request) {
	items := make([]boardListItem, 0)
	if h.repositories != nil {
		ids := make([]string, 0, len(h.repositories))
		for id := range h.repositories {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			repo := h.repositories[id]
			_, err := h.store.AuthorizeBoardPeer(r.Context(), r.TLS, repo, id)
			if errors.Is(err, store.ErrUnavailable) {
				problem(w, http.StatusServiceUnavailable, "unavailable", "authorization service unavailable", true)
				return
			}
			if err != nil {
				continue
			}
			snap, err := h.store.GetBoard(r.Context(), id)
			if errors.Is(err, store.ErrNotFound) {
				snap, _ = board.New(id)
			} else if err != nil {
				writeBoardError(w, err)
				return
			}
			items = append(items, makeBoardListItem(snap))
		}
	} else if lister, ok := h.store.(boardLister); ok && h.repository != "" {
		snaps, err := lister.ListBoards(r.Context())
		if err != nil {
			writeBoardError(w, err)
			return
		}
		for _, snap := range snaps {
			_, err := h.store.AuthorizeBoardPeer(r.Context(), r.TLS, h.repository, snap.BoardID)
			if errors.Is(err, store.ErrUnavailable) {
				problem(w, http.StatusServiceUnavailable, "unavailable", "authorization service unavailable", true)
				return
			}
			if err != nil {
				continue
			}
			items = append(items, makeBoardListItem(snap))
		}
	}
	if len(items) == 0 {
		if auditErr := h.store.AuditDenied(r.Context(), certificateActor(r), "board.list", "*"); auditErr != nil {
			problem(w, http.StatusServiceUnavailable, "unavailable", "authorization audit unavailable", true)
			return
		}
		problem(w, http.StatusNotFound, "denied", "board not found or access denied", false)
		return
	}
	writeJSON(w, http.StatusOK, boardListResponse{
		GeneratedAt: time.Now().UTC(),
		Boards:      items,
	})
}

func (h *boardHTTP) overview(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.authorize(w, r, "board.overview"); !ok {
		return
	}
	boardID := r.PathValue("board_id")
	snapshot, err := h.store.GetBoard(r.Context(), boardID)
	if err != nil {
		writeBoardError(w, err)
		return
	}
	now := time.Now().UTC()
	liveness, err := board.ObserveHolderLiveness(snapshot, now, h.heartbeatInterval)
	if err != nil {
		writeBoardError(w, err)
		return
	}

	waiters := make([]boardWaiterView, 0, len(snapshot.Queue))
	for _, wt := range snapshot.Queue {
		waiters = append(waiters, boardWaiterView{
			ID:              wt.ID,
			LeaseID:         wt.LeaseID,
			Holder:          wt.Holder,
			Class:           boardClassName(wt.Class, wt.RestorePolicy),
			RestorePolicy:   wt.RestorePolicy,
			Reason:          wt.Reason,
			DurationSeconds: int64(wt.Duration / time.Second),
			Sequence:        wt.Sequence,
			QueuedAt:        wt.QueuedAt,
		})
	}

	yieldView := boardYieldOverview{
		Active:                       snapshot.Phase == board.YieldRequested || snapshot.Phase == board.Draining,
		HaltPreservedHandoffEligible: board.HaltPreservedHandoffEligible(snapshot),
	}
	if next, ok := board.NextWaiter(snapshot.Queue); ok {
		yieldView.NextWaiterClass = boardClassName(next.Class, next.RestorePolicy)
	}
	if snapshot.Lease != nil && !snapshot.Lease.YieldRequestedAt.IsZero() {
		reqAt := snapshot.Lease.YieldRequestedAt
		yieldView.RequestedAt = &reqAt
		if snapshot.Lease.HandoffTarget > 0 {
			yieldView.HandoffTargetSeconds = snapshot.Lease.HandoffTarget.Seconds()
			expected := reqAt.Add(snapshot.Lease.HandoffTarget)
			yieldView.ExpectedNeutralAt = &expected
			yieldView.Overdue = now.After(expected)
		}
	}

	tStats := h.telemetryHub.boardStats(boardID)
	writeJSON(w, http.StatusOK, boardOverviewResponse{
		GeneratedAt: now,
		BoardID:     boardID,
		Snapshot:    snapshot,
		Liveness:    newHolderLivenessView(liveness),
		Waiters:     waiters,
		Yield:       yieldView,
		Telemetry: boardTelemetryOverview{
			StreamURL:         "/v1/boards/" + boardID + "/telemetry/stream",
			EventsStreamURL:   "/v1/boards/" + boardID + "/events/stream",
			Ready:             snapshot.Phase != board.Quarantined && snapshot.Phase != board.Recovering && snapshot.Phase != board.RecoveryRequired,
			ActiveSubscribers: tStats.ActiveSubscribers,
			EventSubscribers:  h.eventsHub.subscriberCount(boardID),
			FramesPublished:   tStats.FramesPublished,
			FramesDropped:     tStats.FramesDropped,
			LastFrameAt:       tStats.LastFrameAt,
		},
	})
}
