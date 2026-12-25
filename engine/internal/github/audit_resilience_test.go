// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/actions/scaleset"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestMetadataRetryHandles429RetryAfterAndCap(t *testing.T) {
	var attempts atomic.Int32
	var recorded []time.Duration
	var mu sync.Mutex

	resolver := &MetadataResolver{
		client: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				n := attempts.Add(1)
				if n == 1 {
					return &http.Response{
						StatusCode: http.StatusTooManyRequests,
						Header:     http.Header{"Retry-After": []string{"3"}},
						Body:       io.NopCloser(strings.NewReader("rate limited")),
					}, nil
				}
				if n == 2 {
					return &http.Response{
						StatusCode: http.StatusTooManyRequests,
						Header:     http.Header{"Retry-After": []string{"120"}},
						Body:       io.NopCloser(strings.NewReader("still limited")),
					}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
				}, nil
			}),
		},
		sleep: func(_ context.Context, d time.Duration) error {
			mu.Lock()
			recorded = append(recorded, d)
			mu.Unlock()
			return nil
		},
	}

	resp, err := resolver.doRequestWithRetry(context.Background(), func() (*http.Request, error) {
		return http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.github.com/repos/o/r/actions/runs/1", nil)
	})
	if err != nil {
		t.Fatalf("expected 429 retry to succeed on 3rd attempt: %v", err)
	}
	defer drainAndCloseBody(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d", resp.StatusCode)
	}
	if len(recorded) != 2 || recorded[0] != 3*time.Second || recorded[1] != maxMetadataRetryAfter {
		t.Fatalf("unexpected retry backoffs: %v (want [3s, %v])", recorded, maxMetadataRetryAfter)
	}
}

type nilSessionClient struct{}

func (nilSessionClient) Session() scaleset.RunnerScaleSetSession {
	return scaleset.RunnerScaleSetSession{}
}
func (nilSessionClient) GetMessage(context.Context, int, int) (*scaleset.RunnerScaleSetMessage, error) {
	return nil, nil
}
func (nilSessionClient) DeleteMessage(context.Context, int) error              { return nil }
func (nilSessionClient) AcquireJobs(context.Context, []int64) ([]int64, error) { return nil, nil }

func TestControllerRunGuardsNilReceiverContextAndSession(t *testing.T) {
	var nilCtrl *Controller
	if err := nilCtrl.Run(context.Background()); err == nil {
		t.Fatal("expected error for nil Controller")
	}
	c := &Controller{client: nilSessionClient{}}
	if err := c.Run(nil); err == nil {
		t.Fatal("expected error for nil context")
	}
	if err := c.Run(context.Background()); err == nil {
		t.Fatal("expected error for nil session")
	}
}
