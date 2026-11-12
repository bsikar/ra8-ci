// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package agent

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/protocol"
)

func paddedAcceptBody(t *testing.T, size int) []byte {
	t.Helper()
	head := `{"schema_version":2,"assignment_version":1,"fencing_token":1,"accepted":true`
	tail := `}`
	pad := size - len(head) - len(tail)
	if pad < 0 {
		t.Fatalf("size %d too small for AcceptResponse JSON", size)
	}
	body := []byte(head + strings.Repeat(" ", pad) + tail)
	if len(body) != size {
		t.Fatalf("built %d bytes, want %d", len(body), size)
	}
	return body
}

func TestPostMaxHTTPResponseWithContentLength(t *testing.T) {
	atLimit := paddedAcceptBody(t, maxHTTPResponse)
	client, _ := countingPlane(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(atLimit)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(atLimit)
	})
	var accepted protocol.AcceptResponse
	status, err := client.post(context.Background(), "/v1/agents/me/ack", struct{}{}, &accepted, false)
	if err != nil || status != http.StatusOK || !accepted.Accepted {
		t.Fatalf("response of %d bytes rejected: status=%d accepted=%+v err=%v",
			maxHTTPResponse, status, accepted, err)
	}

	onePast := paddedAcceptBody(t, maxHTTPResponse+1)
	overClient, _ := countingPlane(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(onePast)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(onePast)
	})
	status, err = overClient.post(context.Background(), "/v1/agents/me/ack", struct{}{}, &accepted, false)
	if status != http.StatusOK || !errors.Is(err, ErrServerProtocol) || !strings.Contains(err.Error(), "oversized response") {
		t.Fatalf("response of %d bytes got status=%d err=%v, want oversized ErrServerProtocol",
			maxHTTPResponse+1, status, err)
	}
}

func TestPostMaxHTTPResponseChunked(t *testing.T) {
	atLimit := paddedAcceptBody(t, maxHTTPResponse)
	client, _ := countingPlane(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			_, _ = w.Write(atLimit[:64])
			flusher.Flush()
			_, _ = w.Write(atLimit[64:])
			flusher.Flush()
			return
		}
		_, _ = w.Write(atLimit)
	})
	var accepted protocol.AcceptResponse
	if _, err := client.post(context.Background(), "/v1/agents/me/ack", struct{}{}, &accepted, false); err != nil {
		t.Fatalf("chunked response of %d bytes rejected: %v", maxHTTPResponse, err)
	}

	onePast := paddedAcceptBody(t, maxHTTPResponse+1)
	overClient, _ := countingPlane(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			_, _ = w.Write(onePast[:64])
			flusher.Flush()
			_, _ = w.Write(onePast[64:])
			flusher.Flush()
			return
		}
		_, _ = w.Write(onePast)
	})
	status, err := overClient.post(context.Background(), "/v1/agents/me/ack", struct{}{}, &accepted, false)
	if status != http.StatusOK || !errors.Is(err, ErrServerProtocol) || !strings.Contains(err.Error(), "exceeds limit") {
		t.Fatalf("chunked response of %d bytes got status=%d err=%v", maxHTTPResponse+1, status, err)
	}
}
