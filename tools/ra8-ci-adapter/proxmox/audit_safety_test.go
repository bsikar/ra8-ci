// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

func TestClientRequestGuardsNilClientAndContext(t *testing.T) {
	var nilClient *Client
	if _, err := nilClient.request(context.Background(), http.MethodGet, "/version", nil, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for nil Client, got %v", err)
	}
	c := &Client{httpClient: &http.Client{}}
	if _, err := c.request(nil, http.MethodGet, "/version", nil, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for nil context, got %v", err)
	}
}
