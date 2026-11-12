// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestReadTerraformStateBodyLiteralMaxAndOnePast(t *testing.T) {
	atLimit := strings.Repeat("s", maxTerraformStateBody)
	read, ok, resp := readBody(t, io.NopCloser(strings.NewReader(atLimit)))
	if !ok || len(read) != maxTerraformStateBody {
		t.Fatalf("state body at %d bytes: ok=%v len=%d code=%d", maxTerraformStateBody, ok, len(read), resp.Code)
	}

	onePast := strings.Repeat("s", maxTerraformStateBody+1)
	read, ok, resp = readBody(t, io.NopCloser(strings.NewReader(onePast)))
	if ok || read != nil || resp.Code != http.StatusBadRequest {
		t.Fatalf("state body at %d bytes: ok=%v len=%d code=%d", maxTerraformStateBody+1, ok, len(read), resp.Code)
	}
}
