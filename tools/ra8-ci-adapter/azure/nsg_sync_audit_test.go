// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
)

func TestNSGSyncerRefusesRedirectsAndOversizedBodies(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		_, _ = w.Write([]byte("198.51.100.10"))
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	oversized := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("1", maxPublicIPBodyBytes+16)))
	}))
	defer oversized.Close()

	syncer := &nsgSyncer{httpClient: &http.Client{Timeout: 5 * time.Second}}
	if _, err := syncer.fetchPublicIPv4CIDR(context.Background(), redirector.URL); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable on HTTP redirect, got %v", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("expected redirect target to never be contacted, got %d hits", targetHits.Load())
	}
	if _, err := syncer.fetchPublicIPv4CIDR(context.Background(), oversized.URL); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid on oversized IP body, got %v", err)
	}
}

type stubNSGNetwork struct {
	NetworkAPI
	mu    sync.Mutex
	calls int
}

func (s *stubNSGNetwork) GetSecurityRule(_ context.Context, _, _, _ string) (armnetwork.SecurityRule, error) {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	return buildAllowLabSSHRule("198.51.100.42/32"), nil
}

func TestEnsureLabSSHAccessLazyInitIsRaceFreeAndGuardsNilNetwork(t *testing.T) {
	cNilNet := &Client{cfg: ProviderConfig{AutoSyncSSHCIDR: true}}
	if err := cNilNet.ensureLabSSHAccess(context.Background(), RegionConfig{Location: "eastus"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for nil network client, got %v", err)
	}

	ipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("198.51.100.42"))
	}))
	defer ipSrv.Close()

	netStub := &stubNSGNetwork{}
	c := &Client{
		cfg: ProviderConfig{
			AutoSyncSSHCIDR: true,
			Regions:         []RegionConfig{{Location: "eastus", ResourceGroup: "rg"}},
		},
		network: netStub,
		now:     func() time.Time { return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC) },
		nsgSync: nil, // Exercise lazy concurrent initialization under -race!
	}

	// Pre-swap default URLs via syncer after concurrent getOrInitNSGSyncer check.
	var wg sync.WaitGroup
	syncers := make([]*nsgSyncer, 12)
	for i := range syncers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			syncers[idx] = c.getOrInitNSGSyncer()
		}(i)
	}
	wg.Wait()
	for i := 1; i < len(syncers); i++ {
		if syncers[i] == nil || syncers[i] != syncers[0] {
			t.Fatalf("expected all goroutines to receive identical nsgSyncer instance")
		}
	}
	syncers[0].lookupURLs = []string{ipSrv.URL}

	errCh := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errCh <- c.ensureLabSSHAccess(context.Background(), c.cfg.Regions[0])
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent ensureLabSSHAccess failed: %v", err)
		}
	}
}
