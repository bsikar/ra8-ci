// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package correlate

import (
	"context"
	"strings"
	"sync"
	"testing"
)

func TestValidWithIDOutgoingAndServed(t *testing.T) {
	if Header != "X-Correlation-Id" {
		t.Fatalf("unexpected header constant %q", Header)
	}

	validIDs := []string{
		"a",
		"0123456789abcdef0123456789abcdef",
		"req-A_Z.0~9",
		strings.Repeat("x", maxID),
	}
	for _, id := range validIDs {
		if !Valid(id) {
			t.Errorf("Valid(%q) = false, want true", id)
		}
	}

	invalidIDs := []string{
		"",
		strings.Repeat("x", maxID+1),
		"has space",
		"line\nbreak",
		"line\rbreak",
		"tab\there",
		"slash/not-allowed",
		"colon:nope",
		"nul\x00byte",
		"non-ascii-\xc3\xa9",
	}
	for _, id := range invalidIDs {
		if Valid(id) {
			t.Errorf("Valid(%q) = true, want false", id)
		}
	}

	// Nil context and invalid ID handling.
	if got := IDFrom(nil); got != "" {
		t.Fatalf("IDFrom(nil) = %q, want empty", got)
	}
	if ctx, ok := WithID(nil, "valid-id"); ok || ctx != nil {
		t.Fatalf("WithID(nil, valid) must return (nil, false)")
	}
	base := context.Background()
	if ctx, ok := WithID(base, "bad id"); ok || ctx != base {
		t.Fatalf("WithID(base, invalid) must return (base, false)")
	}

	// Valid pinning + Outgoing reuse.
	pinned, ok := WithID(base, "build-123_abc.1~ok")
	if !ok || IDFrom(pinned) != "build-123_abc.1~ok" {
		t.Fatalf("pinned id mismatch: ok=%v got=%q", ok, IDFrom(pinned))
	}
	if got := Outgoing(pinned); got != "build-123_abc.1~ok" {
		t.Fatalf("Outgoing(pinned) = %q, want pinned id", got)
	}

	// Unpinned Outgoing mints a valid fresh 32-hex identifier.
	minted1 := Outgoing(base)
	minted2 := Outgoing(nil)
	if !Valid(minted1) || len(minted1) != idBytes*2 || !Valid(minted2) || minted1 == minted2 {
		t.Fatalf("unexpected minted ids: %q %q", minted1, minted2)
	}

	// Served priority: valid header > valid body > "".
	if got := Served("hdr-1", "body-1"); got != "hdr-1" {
		t.Fatalf("Served(valid, valid) = %q, want hdr-1", got)
	}
	if got := Served("bad\nhdr", "body-1"); got != "body-1" {
		t.Fatalf("Served(invalid, valid) = %q, want body-1", got)
	}
	if got := Served("", "bad body"); got != "" {
		t.Fatalf("Served(invalid, invalid) = %q, want empty", got)
	}
}

func TestCorrelateConcurrency(t *testing.T) {
	const workers = 16
	const perWorker = 32
	results := make(chan string, workers*perWorker)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			pin := "worker-" + string(rune('a'+(id%26)))
			ctx, ok := WithID(context.Background(), pin)
			if !ok || Outgoing(ctx) != pin {
				t.Errorf("worker %d pin mismatch", id)
			}
			for j := 0; j < perWorker; j++ {
				minted := New()
				if !Valid(minted) {
					t.Errorf("invalid minted id %q", minted)
				}
				results <- minted
			}
		}(i)
	}
	wg.Wait()
	close(results)

	seen := make(map[string]bool, workers*perWorker)
	for id := range results {
		if seen[id] {
			t.Fatalf("duplicate minted correlation id %q", id)
		}
		seen[id] = true
	}
}

func FuzzValidAndServed(f *testing.F) {
	f.Add("abc-123_456.789~0", "fallback-id")
	f.Add("bad\r\ninject", "ok_body")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, header, body string) {
		got := Served(header, body)
		if got != "" && !Valid(got) {
			t.Fatalf("Served returned invalid id %q", got)
		}
		if Valid(header) && got != header {
			t.Fatalf("Served did not prefer valid header %q (got %q)", header, got)
		}
		ctx, ok := WithID(context.Background(), header)
		if ok != Valid(header) {
			t.Fatalf("WithID ok=%v != Valid(%q)=%v", ok, header, Valid(header))
		}
		if ok && IDFrom(ctx) != header {
			t.Fatalf("IDFrom mismatch: got %q want %q", IDFrom(ctx), header)
		}
	})
}
