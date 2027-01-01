// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/boardapi"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

const (
	defaultStreamKeepalive        = 15 * time.Second
	defaultStreamSubscriberBuffer = 64
	maxStreamSubscribersPerBoard  = 64
	maxTelemetryFrameBytes        = 16 << 10
)

// BoardEventMessage is emitted to SSE subscribers on GET /v1/boards/{id}/events/stream
// whenever a board state, lease, yield, or takeover transition commits.
type BoardEventMessage struct {
	Sequence                     uint64         `json:"sequence"`
	BoardID                      string         `json:"board_id"`
	OccurredAt                   time.Time      `json:"occurred_at"`
	Phase                        board.Phase    `json:"phase"`
	Generation                   uint64         `json:"generation"`
	Version                      uint64         `json:"version"`
	QueueDepth                   int            `json:"queue_depth"`
	HaltPreservedHandoffEligible bool           `json:"halt_preserved_handoff_eligible"`
	Snapshot                     board.Snapshot `json:"snapshot"`
	Events                       []board.Event  `json:"events"`
}

// BoardTelemetryFrame is one read-only VCOM/telemetry tee frame streamed on
// GET /v1/boards/{id}/telemetry/stream.
type BoardTelemetryFrame struct {
	Sequence    uint64    `json:"sequence"`
	BoardID     string    `json:"board_id"`
	Channel     string    `json:"channel"`
	Encoding    string    `json:"encoding"`
	Data        string    `json:"data"`
	Generation  uint64    `json:"generation,omitempty"`
	LeaseID     string    `json:"lease_id,omitempty"`
	PublishedBy string    `json:"published_by,omitempty"`
	RecordedAt  time.Time `json:"recorded_at"`
}

type boardTelemetryStats struct {
	ActiveSubscribers int
	FramesPublished   uint64
	FramesDropped     uint64
	LastFrameAt       *time.Time
}

type boardEventHub struct {
	mu        sync.RWMutex
	bufSize   int
	maxSubs   int
	nextSubID uint64
	nextSeq   uint64
	subs      map[string]map[uint64]chan BoardEventMessage
}

func newBoardEventHub(bufSize int) *boardEventHub {
	if bufSize <= 0 {
		bufSize = defaultStreamSubscriberBuffer
	}
	return &boardEventHub{
		bufSize: bufSize,
		maxSubs: maxStreamSubscribersPerBoard,
		subs:    make(map[string]map[uint64]chan BoardEventMessage),
	}
}

func (hub *boardEventHub) subscribe(boardID string) (<-chan BoardEventMessage, func(), bool) {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	boardSubs := hub.subs[boardID]
	if len(boardSubs) >= hub.maxSubs {
		return nil, nil, false
	}
	if boardSubs == nil {
		boardSubs = make(map[uint64]chan BoardEventMessage)
		hub.subs[boardID] = boardSubs
	}
	hub.nextSubID++
	id := hub.nextSubID
	ch := make(chan BoardEventMessage, hub.bufSize)
	boardSubs[id] = ch
	unsub := func() {
		hub.mu.Lock()
		defer hub.mu.Unlock()
		if cur := hub.subs[boardID]; cur != nil {
			delete(cur, id)
			if len(cur) == 0 {
				delete(hub.subs, boardID)
			}
		}
	}
	return ch, unsub, true
}

func (hub *boardEventHub) publish(boardID string, snapshot board.Snapshot, events []board.Event) BoardEventMessage {
	hub.mu.Lock()
	hub.nextSeq++
	msg := BoardEventMessage{
		Sequence:                     hub.nextSeq,
		BoardID:                      boardID,
		OccurredAt:                   time.Now().UTC(),
		Phase:                        snapshot.Phase,
		Generation:                   snapshot.Generation,
		Version:                      snapshot.Version,
		QueueDepth:                   len(snapshot.Queue),
		HaltPreservedHandoffEligible: board.HaltPreservedHandoffEligible(snapshot),
		Snapshot:                     snapshot,
		Events:                       append([]board.Event(nil), events...),
	}
	for _, ch := range hub.subs[boardID] {
		select {
		case ch <- msg:
		default:
		}
	}
	hub.mu.Unlock()
	return msg
}

func (hub *boardEventHub) subscriberCount(boardID string) int {
	hub.mu.RLock()
	defer hub.mu.RUnlock()
	return len(hub.subs[boardID])
}

type boardTelemetryState struct {
	published   uint64
	dropped     uint64
	lastFrameAt time.Time
}

type boardTelemetryHub struct {
	mu        sync.RWMutex
	bufSize   int
	maxSubs   int
	nextSubID uint64
	nextSeq   uint64
	subs      map[string]map[uint64]chan BoardTelemetryFrame
	stats     map[string]*boardTelemetryState
}

func newBoardTelemetryHub(bufSize int) *boardTelemetryHub {
	if bufSize <= 0 {
		bufSize = defaultStreamSubscriberBuffer
	}
	return &boardTelemetryHub{
		bufSize: bufSize,
		maxSubs: maxStreamSubscribersPerBoard,
		subs:    make(map[string]map[uint64]chan BoardTelemetryFrame),
		stats:   make(map[string]*boardTelemetryState),
	}
}

func (hub *boardTelemetryHub) subscribe(boardID string) (<-chan BoardTelemetryFrame, func(), bool) {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	boardSubs := hub.subs[boardID]
	if len(boardSubs) >= hub.maxSubs {
		return nil, nil, false
	}
	if boardSubs == nil {
		boardSubs = make(map[uint64]chan BoardTelemetryFrame)
		hub.subs[boardID] = boardSubs
	}
	hub.nextSubID++
	id := hub.nextSubID
	ch := make(chan BoardTelemetryFrame, hub.bufSize)
	boardSubs[id] = ch
	unsub := func() {
		hub.mu.Lock()
		defer hub.mu.Unlock()
		if cur := hub.subs[boardID]; cur != nil {
			delete(cur, id)
			if len(cur) == 0 {
				delete(hub.subs, boardID)
			}
		}
	}
	return ch, unsub, true
}

func (hub *boardTelemetryHub) publish(boardID string, frame BoardTelemetryFrame) (BoardTelemetryFrame, int) {
	hub.mu.Lock()
	defer hub.mu.Unlock()
	hub.nextSeq++
	frame.Sequence = hub.nextSeq
	frame.BoardID = boardID
	if frame.Channel == "" {
		frame.Channel = "vcom"
	}
	if frame.Encoding == "" {
		frame.Encoding = "utf8"
	}
	if frame.RecordedAt.IsZero() {
		frame.RecordedAt = time.Now().UTC()
	}
	st := hub.stats[boardID]
	if st == nil {
		st = &boardTelemetryState{}
		hub.stats[boardID] = st
	}
	st.published++
	st.lastFrameAt = frame.RecordedAt
	delivered := 0
	for _, ch := range hub.subs[boardID] {
		select {
		case ch <- frame:
			delivered++
		default:
			st.dropped++
		}
	}
	return frame, delivered
}

func (hub *boardTelemetryHub) boardStats(boardID string) boardTelemetryStats {
	hub.mu.RLock()
	defer hub.mu.RUnlock()
	out := boardTelemetryStats{
		ActiveSubscribers: len(hub.subs[boardID]),
	}
	if st := hub.stats[boardID]; st != nil {
		out.FramesPublished = st.published
		out.FramesDropped = st.dropped
		if !st.lastFrameAt.IsZero() {
			t := st.lastFrameAt
			out.LastFrameAt = &t
		}
	}
	return out
}

type boardTelemetryAuthorizer interface {
	CanPublishBoardTelemetry(store.BoardActor) bool
}

func validTelemetryChannel(channel string) bool {
	if channel == "" || len(channel) > 32 {
		return false
	}
	for _, r := range channel {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

func writeSSEHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
}

func writeSSEEvent(w http.ResponseWriter, flusher http.Flusher, id uint64, eventName string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if id > 0 {
		if _, err := fmt.Fprintf(w, "id: %d\n", id); err != nil {
			return err
		}
	}
	if eventName != "" {
		if _, err := fmt.Fprintf(w, "event: %s\n", eventName); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(w, "data: %s\n\n", raw); err != nil {
		return err
	}
	flusher.Flush()
	return nil
}

func (h *boardHTTP) eventsStream(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.authorize(w, r, "board.events.stream"); !ok {
		return
	}
	boardID := r.PathValue("board_id")
	snapshot, err := h.store.GetBoard(r.Context(), boardID)
	if err != nil {
		writeBoardError(w, err)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		problem(w, http.StatusInternalServerError, "unavailable", "streaming unsupported", false)
		return
	}
	ch, unsub, ok := h.eventsHub.subscribe(boardID)
	if !ok {
		problem(w, http.StatusTooManyRequests, "unavailable", "too many event subscribers for board", true)
		return
	}
	defer unsub()

	writeSSEHeaders(w)
	if err := writeSSEEvent(w, flusher, 0, "snapshot", snapshot); err != nil {
		return
	}

	ticker := time.NewTicker(h.streamKeepalive)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			if err := writeSSEEvent(w, flusher, msg.Sequence, "board_event", msg); err != nil {
				return
			}
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (h *boardHTTP) telemetryStream(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.authorize(w, r, "board.telemetry.stream"); !ok {
		return
	}
	boardID := r.PathValue("board_id")
	if _, err := h.store.GetBoard(r.Context(), boardID); err != nil {
		writeBoardError(w, err)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		problem(w, http.StatusInternalServerError, "unavailable", "streaming unsupported", false)
		return
	}
	ch, unsub, ok := h.telemetryHub.subscribe(boardID)
	if !ok {
		problem(w, http.StatusTooManyRequests, "unavailable", "too many telemetry subscribers for board", true)
		return
	}
	defer unsub()

	writeSSEHeaders(w)
	if err := writeSSEEvent(w, flusher, 0, "ready", map[string]any{
		"board_id":  boardID,
		"stream":    "telemetry",
		"read_only": true,
	}); err != nil {
		return
	}

	ticker := time.NewTicker(h.streamKeepalive)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case frame := <-ch:
			if err := writeSSEEvent(w, flusher, frame.Sequence, "telemetry", frame); err != nil {
				return
			}
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (h *boardHTTP) telemetryPublish(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.authorize(w, r, "board.telemetry.publish")
	if !ok {
		return
	}
	boardID := r.PathValue("board_id")
	canPublish := actor.CanPublishTelemetry()
	if authz, hasCustom := h.store.(boardTelemetryAuthorizer); hasCustom {
		canPublish = authz.CanPublishBoardTelemetry(actor)
	}
	if !canPublish {
		if auditErr := h.store.AuditDenied(r.Context(), certificateActor(r), "board.telemetry.publish", boardID); auditErr != nil {
			problem(w, http.StatusServiceUnavailable, "unavailable", "authorization audit unavailable", true)
			return
		}
		problem(w, http.StatusForbidden, "denied", "only board agents or operators may publish board telemetry", false)
		return
	}
	var req boardapi.TelemetryFrameRequest
	if !decodeBoardJSON(w, r, &req) {
		return
	}
	channel := req.Channel
	if channel == "" {
		channel = "vcom"
	}
	encoding := req.Encoding
	if encoding == "" {
		encoding = "utf8"
	}
	if !validTelemetryChannel(channel) || (encoding != "utf8" && encoding != "base64") ||
		len(req.Data) == 0 || len(req.Data) > maxTelemetryFrameBytes ||
		(req.LeaseID != "" && !store.ValidID(req.LeaseID)) {
		problem(w, http.StatusBadRequest, "invalid_argument", "invalid board telemetry frame", false)
		return
	}
	if encoding == "base64" {
		if _, err := base64.StdEncoding.DecodeString(req.Data); err != nil {
			problem(w, http.StatusBadRequest, "invalid_argument", "invalid base64 telemetry payload", false)
			return
		}
	}
	published, delivered := h.telemetryHub.publish(boardID, BoardTelemetryFrame{
		Channel:     channel,
		Encoding:    encoding,
		Data:        req.Data,
		Generation:  req.Generation,
		LeaseID:     req.LeaseID,
		PublishedBy: actor.ID(),
	})
	writeJSON(w, http.StatusAccepted, struct {
		Sequence   uint64    `json:"sequence"`
		BoardID    string    `json:"board_id"`
		Channel    string    `json:"channel"`
		Delivered  int       `json:"delivered"`
		RecordedAt time.Time `json:"recorded_at"`
	}{
		Sequence:   published.Sequence,
		BoardID:    published.BoardID,
		Channel:    published.Channel,
		Delivered:  delivered,
		RecordedAt: published.RecordedAt,
	})
}

// PublishBoardEvents fans out committed board transition events to active SSE
// subscribers on GET /v1/boards/{id}/events/stream.
func (s *Server) PublishBoardEvents(boardID string, snapshot board.Snapshot, events []board.Event) {
	if s != nil && s.boardHandler != nil {
		s.boardHandler.eventsHub.publish(boardID, snapshot, events)
	}
}

// PublishBoardTelemetry injects a read-only VCOM/telemetry frame into the
// board's SSE tee on GET /v1/boards/{id}/telemetry/stream without blocking.
func (s *Server) PublishBoardTelemetry(boardID string, frame BoardTelemetryFrame) (BoardTelemetryFrame, int) {
	if s == nil || s.boardHandler == nil {
		return BoardTelemetryFrame{}, 0
	}
	return s.boardHandler.telemetryHub.publish(boardID, frame)
}
