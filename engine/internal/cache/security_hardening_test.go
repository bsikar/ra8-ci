// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestStaticTokensImmutableAndConcurrentAuth(t *testing.T) {
	st, err := NewStore(context.Background(), Config{Backend: "local", RootDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	callerMap := map[string]TokenClaims{
		"secret-read-token-1": {
			Version:    1,
			Repository: "bsikar/ra8-ci",
			Scope:      ScopeRead,
			ExpiresAt:  time.Now().UTC().Add(time.Hour).Unix(),
		},
		"secret-metrics-token": {
			Version:    1,
			Repository: "*",
			Scope:      scopeMetrics,
			ExpiresAt:  time.Now().UTC().Add(time.Hour).Unix(),
		},
	}
	h, err := NewHandler(ServerConfig{
		Store:        st,
		StaticTokens: callerMap,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// Mutate caller's map concurrently while serving authenticated requests.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			callerMap["injected-later"] = TokenClaims{Version: 1, Repository: "*", Scope: scopeMetrics}
			delete(callerMap, "secret-metrics-token")
			callerMap["secret-metrics-token"] = TokenClaims{Version: 1, Repository: "*", Scope: scopeMetrics}
		}
	}()

	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				req := httptest.NewRequest(http.MethodGet, "/v1/cache/metrics", nil)
				req.Header.Set("Authorization", "Bearer secret-metrics-token")
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("valid static token returned %d, want 200", rec.Code)
					return
				}
				if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
					t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
					return
				}

				badReq := httptest.NewRequest(http.MethodGet, "/v1/cache/metrics", nil)
				badReq.Header.Set("Authorization", "Bearer injected-later")
				badRec := httptest.NewRecorder()
				h.ServeHTTP(badRec, badReq)
				if badRec.Code != http.StatusUnauthorized {
					t.Errorf("caller-mutated token returned %d, want 401", badRec.Code)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestVerifyTokenRejectsTrailingJSON(t *testing.T) {
	key := make([]byte, MinKeyBytes)
	for i := range key {
		key[i] = byte(i + 1)
	}
	exp := time.Now().UTC().Add(time.Hour).Unix()
	raw := []byte(`{"v":1,"repo":"bsikar/ra8-ci","scope":"read","exp":` +
		strconvFormatInt64(exp) + `}{"smuggled":true}`)
	payload := base64.RawURLEncoding.EncodeToString(raw)
	sig := base64.RawURLEncoding.EncodeToString(computeTokenMAC(key, payload))
	tok := payload + "." + sig

	if _, err := VerifyToken(key, tok, time.Now().UTC()); err == nil {
		t.Fatal("VerifyToken accepted payload with trailing JSON")
	}
}

func strconvFormatInt64(v int64) string {
	// Avoid importing strconv solely for one test line.
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [32]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func TestCacheClientRefusesRedirects(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/leaked", http.StatusFound)
	}))
	defer redirector.Close()

	client, err := NewClient(ClientConfig{
		BaseURL:        redirector.URL,
		Token:          "super-secret-bearer-token",
		RequestTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := client.GetMetrics(context.Background()); err == nil {
		t.Fatal("GetMetrics unexpectedly succeeded across redirect")
	}
	if got := targetHits.Load(); got != 0 {
		t.Fatalf("cache client followed redirect to target %d time(s)", got)
	}
}

func TestBackendHTTPClientRefusesRedirectsAndBoundsTransport(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/backend-leaked", http.StatusFound)
	}))
	defer redirector.Close()

	client, err := buildBackendHTTPClient("")
	if err != nil {
		t.Fatalf("buildBackendHTTPClient: %v", err)
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", client.Transport)
	}
	if tr.DialContext == nil {
		t.Fatal("backend transport missing DialContext timeout")
	}
	if tr.ResponseHeaderTimeout <= 0 {
		t.Fatal("backend transport missing ResponseHeaderTimeout")
	}
	resp, err := client.Get(redirector.URL)
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302 (ErrUseLastResponse)", resp.StatusCode)
	}
	if got := targetHits.Load(); got != 0 {
		t.Fatalf("backend client followed redirect %d time(s)", got)
	}
}
