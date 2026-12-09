package server

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/bsikar/ra8-ci/engine/internal/boardapi"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type durableBoardHILClaims interface {
	ClaimNextBoardHILAttempt(context.Context, store.BoardActor, string, store.StartAttemptInput, store.HILDefinitionCatalog, string) (*store.BoardHILAssignment, error)
}

type durableBoardHILFinisher interface {
	CompleteBoardHILAttempt(context.Context, store.BoardActor, store.BoardHILCompletion, store.HILDefinitionCatalog, string) error
}

func (h *boardHTTP) completeHILAttempt(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.authorize(w, r, "board.hil.complete")
	if !ok {
		return
	}
	st, ok := h.store.(durableBoardHILFinisher)
	if !ok || h.catalog == nil || h.catalog.Digest() == "" {
		problem(w, http.StatusServiceUnavailable, "unavailable", "lease-bound HIL completion is not configured", true)
		return
	}
	attemptID := r.PathValue("attempt_id")
	if !store.ValidID(attemptID) {
		problem(w, http.StatusBadRequest, "invalid_argument", "invalid HIL attempt ID", false)
		return
	}
	var req boardapi.CompleteHILAttemptRequest
	if !decodeBoardJSON(w, r, &req) {
		return
	}
	if !store.ValidID(req.LeaseID) || req.Generation == 0 {
		problem(w, http.StatusBadRequest, "invalid_argument", "invalid HIL lease identity", false)
		return
	}
	err := st.CompleteBoardHILAttempt(r.Context(), actor, store.BoardHILCompletion{
		AttemptID: attemptID, LeaseID: req.LeaseID, Generation: req.Generation,
		Result: req.Result, ChildExitCode: req.ChildExitCode, HitDeadline: req.HitDeadline,
		EvidenceComplete: req.EvidenceComplete, Reason: req.Reason, Steps: req.Steps,
	}, h.catalog, h.trustedCommit)
	if err != nil {
		writeBoardError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"attempt_id": attemptID, "result": req.Result})
}

func (h *boardHTTP) claimNextHILAttempt(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.authorize(w, r, "board.hil.claim")
	if !ok {
		return
	}
	st, ok := h.store.(durableBoardHILClaims)
	if !ok || h.catalog == nil || h.catalog.Digest() == "" || !protocol.ValidCommit(h.trustedCommit) {
		problem(w, http.StatusServiceUnavailable, "unavailable", "lease-aware HIL dispatch is not configured", true)
		return
	}
	var req boardapi.ClaimHILAttemptRequest
	if !decodeBoardJSON(w, r, &req) {
		return
	}
	if !store.ValidID(req.LeaseID) || req.Host == "" || req.HostCores < 1 ||
		req.HostRAMBytes < 1 || req.HostLoad < 0 || len(req.HostFacts) == 0 || !json.Valid(req.HostFacts) {
		problem(w, http.StatusBadRequest, "invalid_argument", "invalid HIL claim request", false)
		return
	}
	assignment, err := st.ClaimNextBoardHILAttempt(r.Context(), actor, req.LeaseID,
		store.StartAttemptInput{Engine: "board-agent", Host: req.Host, HostCores: req.HostCores,
			HostRAMBytes: req.HostRAMBytes, HostLoad: req.HostLoad, HostFacts: req.HostFacts},
		h.catalog, h.trustedCommit)
	if err != nil {
		writeBoardError(w, err)
		return
	}
	if assignment == nil {
		writeJSON(w, http.StatusOK, map[string]any{"assignment": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"assignment": assignment})
}
