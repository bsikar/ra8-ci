// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package fuzz

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestReadBoundedArtifactAndSeedRejectSymlinks(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.bin")
	if err := os.WriteFile(realFile, []byte("payload"), 0o600); err != nil {
		t.Fatalf("write real file: %v", err)
	}
	linkPath := filepath.Join(dir, "link.bin")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Skipf("symlinks unsupported on host: %v", err)
	}

	if _, err := readBoundedArtifact(linkPath); err == nil {
		t.Fatal("readBoundedArtifact followed symlink")
	}
	if _, _, ok, err := readSeedFile(linkPath, 1024); err != nil || ok {
		t.Fatalf("readSeedFile on symlink returned ok=%v err=%v, want ok=false err=nil", ok, err)
	}
}

func TestYouTrackClientEnforcesNoRedirectOnCallerClient(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
	}))
	defer redirector.Close()

	callerClient := &http.Client{}
	yt, err := NewYouTrackClient(YouTrackConfig{
		BaseURL:    redirector.URL,
		Token:      "yt-secret-token",
		Project:    "RA8EMU",
		HTTPClient: callerClient,
	})
	if err != nil {
		t.Fatalf("NewYouTrackClient: %v", err)
	}
	if callerClient.CheckRedirect != nil {
		t.Fatal("NewYouTrackClient mutated caller's http.Client")
	}
	_, err = yt.FileOrUpdateCrash(context.Background(), CrashArtifact{
		Signature:  "sig-test",
		TargetName: "emu",
	})
	if err == nil {
		t.Fatal("FileOrUpdateCrash unexpectedly succeeded across redirect")
	}
	if got := targetHits.Load(); got != 0 {
		t.Fatalf("YouTrack client followed redirect %d time(s)", got)
	}
}
