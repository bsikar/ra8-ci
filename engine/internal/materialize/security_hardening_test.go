// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package materialize

import (
	"net/http"
	"net/url"
	"testing"
)

func TestArchiveHTTPClientRefusesHTTPSDowngradeAndExcessiveRedirects(t *testing.T) {
	client := newArchiveHTTPClient()
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", client.Transport)
	}
	if tr.DialContext == nil || tr.TLSHandshakeTimeout <= 0 || tr.ResponseHeaderTimeout <= 0 {
		t.Fatal("materialize transport must bound dial, TLS, and response header timeouts")
	}

	httpsOrig := &http.Request{URL: &url.URL{Scheme: "https", Host: "github.com"}, Header: http.Header{}}
	httpDest := &http.Request{URL: &url.URL{Scheme: "http", Host: "evil.example"}, Header: http.Header{}}
	if err := client.CheckRedirect(httpDest, []*http.Request{httpsOrig}); err == nil {
		t.Fatal("CheckRedirect allowed HTTPS-to-HTTP downgrade")
	}

	httpsDest := &http.Request{
		URL:    &url.URL{Scheme: "https", Host: "codeload.github.com"},
		Header: http.Header{"Authorization": []string{"Bearer secret"}},
	}
	if err := client.CheckRedirect(httpsDest, []*http.Request{httpsOrig}); err != nil {
		t.Fatalf("CheckRedirect rejected valid HTTPS hop: %v", err)
	}
	if got := httpsDest.Header.Get("Authorization"); got != "" {
		t.Fatalf("CheckRedirect failed to strip Authorization header: %q", got)
	}

	tooMany := []*http.Request{httpsOrig, httpsOrig, httpsOrig}
	if err := client.CheckRedirect(httpsDest, tooMany); err == nil {
		t.Fatal("CheckRedirect allowed more than maxArchiveRedirects hops")
	}
}
