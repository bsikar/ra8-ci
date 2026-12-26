// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"encoding/json"
	"os"

	"github.com/bsikar/ra8-ci/engine/internal/github"
)

func (h *Handler) emitConcurrencyGuardrailBlocked(job github.Job, reason string, limit int, err error) {
	payload := map[string]any{
		"event":        "provider_concurrency_cap_reached",
		"provider":     h.config.Provider,
		"location":     h.config.Location,
		"scale_set_id": h.config.ScaleSetID,
		"job_id":       job.JobID,
		"workflow_ref": job.WorkflowRef,
		"reason":       reason,
		"limit":        limit,
		"error":        err.Error(),
	}
	if h.config.Repository != "" {
		payload["repository"] = h.config.Repository
	}
	if h.config.OnConcurrencyGuardrailBlocked != nil {
		h.config.OnConcurrencyGuardrailBlocked(payload)
		return
	}
	if line, mErr := json.Marshal(payload); mErr == nil {
		_, _ = os.Stderr.Write(append(line, '\n'))
	}
}
