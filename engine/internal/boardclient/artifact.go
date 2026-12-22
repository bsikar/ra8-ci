// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardclient

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// artifactTransferLimit bounds one pinned artifact download. Artifacts are
// declared up to the store's per-artifact ceiling, so the limit sits just
// above it and an oversized server answer becomes a client error, not a
// memory event.
const artifactTransferLimit = 1 << 26 // 64 MiB

// FetchPinnedArtifact downloads the bytes of the artifact the server pinned
// to a claimed HIL attempt. The board-agent certificate authenticates the
// request; the server re-derives from its own record what the caller may
// read, so the path here is a request, never an authority.
func (c *Client) FetchPinnedArtifact(ctx context.Context, boardID, attemptID, path string) ([]byte, error) {
	if c == nil || c.http == nil || c.base == nil || !validBoardID(boardID) ||
		!validBoardID(attemptID) || path == "" || strings.HasPrefix(path, "/") ||
		strings.Contains(path, "..") {
		return nil, ErrInvalidConfig
	}
	endpoint := *c.base
	endpoint.Path = boardPath(boardID, "/hil-attempts/"+url.PathEscape(attemptID)+"/artifact")
	endpoint.RawQuery = url.Values{"path": {path}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: HTTP request: %v", ErrInvalidRequest, err)
	}
	if id := correlationIDFrom(ctx); validCorrelationID(id) {
		req.Header.Set(correlationHeader, id)
	} else if minted := newCorrelationID(); minted != "" {
		req.Header.Set(correlationHeader, minted)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var problem struct {
			Code          string `json:"code"`
			Detail        string `json:"detail"`
			Retryable     bool   `json:"retryable"`
			CorrelationID string `json:"correlation_id"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes+1)).Decode(&problem)
		return nil, &httpError{Status: resp.StatusCode, Code: problem.Code,
			Detail: problem.Detail, Retryable: problem.Retryable,
			CorrelationID: servedCorrelationID(resp.Header.Get(correlationHeader), problem.CorrelationID)}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, artifactTransferLimit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > artifactTransferLimit {
		return nil, fmt.Errorf("%w: pinned artifact exceeds the transfer limit", ErrInvalidRequest)
	}
	return data, nil
}
