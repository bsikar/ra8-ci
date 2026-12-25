// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCacheProbeRefusesRedirects(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"total_bytes":123}`))
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/metrics", http.StatusFound)
	}))
	defer redirector.Close()

	h, err := NewHandler(&fakeStoreReader{}, Config{
		CacheMetricsURL: redirector.URL,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	if _, err := h.fetchCacheMetricsURL(context.Background()); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("fetchCacheMetricsURL err = %v, want HTTP 302 error", err)
	}
	if got := targetHits.Load(); got != 0 {
		t.Fatalf("dashboard cache probe followed redirect %d time(s)", got)
	}
}
