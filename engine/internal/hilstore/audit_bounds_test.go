// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hilstore

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestStoreNilGuardsAndBoundedSidecarFallback(t *testing.T) {
	var nilStore *Store
	key := Key{
		Owner: "bsikar",
		Repo:  "ra8-firmware",
		Board: "ek-ra8d2",
		RunID: "12345",
		SHA:   strings.Repeat("a", 40),
		Name:  "blink.elf",
	}
	if _, err := nilStore.Put(key, bytes.NewReader([]byte("x")), "", time.Now()); err == nil {
		t.Fatal("expected nil Store.Put error")
	}
	if _, _, _, _, err := nilStore.Get(key); err == nil {
		t.Fatal("expected nil Store.Get error")
	}

	root := t.TempDir()
	st, err := New(Config{RootDir: root, MaxFileBytes: 1024})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	putRes, err := st.Put(key, bytes.NewReader([]byte("hello-elf")), "", time.Now().UTC())
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	// Replace sidecar with an oversized file; Get must ignore it and safely re-hash dstPath.
	sc := st.sidecarPath(key)
	if err := os.WriteFile(sc, bytes.Repeat([]byte("a"), maxSidecarBytes+64), 0o600); err != nil {
		t.Fatal(err)
	}
	f, _, digest, _, err := st.Get(key)
	if err != nil {
		t.Fatalf("Get with oversized sidecar failed: %v", err)
	}
	_ = f.Close()
	if digest != putRes.SHA256 {
		t.Fatalf("digest = %s, want %s", digest, putRes.SHA256)
	}

	// Replace sidecar with a symlink pointing outside; readBoundedSidecar must refuse it.
	if runtime.GOOS != "windows" {
		outside := filepath.Join(t.TempDir(), "fake.sha256")
		if err := os.WriteFile(outside, []byte(strings.Repeat("f", 64)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(sc)
		if err := os.Symlink(outside, sc); err != nil {
			t.Fatal(err)
		}
		f2, _, digest2, _, err := st.Get(key)
		if err != nil {
			t.Fatalf("Get with symlink sidecar failed: %v", err)
		}
		_ = f2.Close()
		if digest2 != putRes.SHA256 {
			t.Fatalf("symlink sidecar was trusted: got %s, want %s", digest2, putRes.SHA256)
		}
	}
}
