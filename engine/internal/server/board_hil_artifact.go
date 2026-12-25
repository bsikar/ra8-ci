// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"context"
	"net/http"
	"strconv"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type durableBoardHILArtifactReader interface {
	ReadBoardPinnedArtifact(context.Context, store.BoardActor, string, string, store.HILDefinitionCatalog) ([]byte, error)
}

// fetchHILArtifact serves the bytes of the artifact the catalog pinned to a
// claimed HIL attempt. The query parameter only names the path the caller
// asks for; the store re-derives every fact it checks from the record.
func (h *boardHTTP) fetchHILArtifact(w http.ResponseWriter, r *http.Request) {
	actor, ok := h.authorize(w, r, "board.hil.artifact")
	if !ok {
		return
	}
	st, ok := h.store.(durableBoardHILArtifactReader)
	if !ok || h.catalog == nil || h.catalog.Digest() == "" {
		problem(w, http.StatusServiceUnavailable, "unavailable", "pinned artifact serving is not configured", true)
		return
	}
	attemptID := r.PathValue("attempt_id")
	if !store.ValidID(attemptID) {
		problem(w, http.StatusBadRequest, "invalid_argument", "invalid HIL attempt ID", false)
		return
	}
	data, err := st.ReadBoardPinnedArtifact(r.Context(), actor, attemptID,
		r.URL.Query().Get("path"), h.catalog)
	if err != nil {
		writeBoardError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	_, _ = w.Write(data)
}
