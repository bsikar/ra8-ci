// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/boardclient"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type stubArtifactClient struct {
	data        []byte
	err         error
	gotBoard    string
	gotAttempt  string
	gotArtifact string
}

func (s *stubArtifactClient) FetchPinnedArtifact(_ context.Context, boardID, attemptID, path string) ([]byte, error) {
	s.gotBoard, s.gotAttempt, s.gotArtifact = boardID, attemptID, path
	return s.data, s.err
}

type bareStatusClient struct{}

func (bareStatusClient) Status(context.Context, string) (board.Snapshot, error) {
	return board.Snapshot{}, nil
}
func (bareStatusClient) AcknowledgeGrant(context.Context, boardclient.LeaseToken) (board.Snapshot, error) {
	return board.Snapshot{}, nil
}
func (bareStatusClient) ObserveAgentGeneration(context.Context, string, uint64) (board.Snapshot, error) {
	return board.Snapshot{}, nil
}

func artifactAgent(stub *stubArtifactClient) *Agent {
	return &Agent{boardID: "b1", client: struct {
		bareStatusClient
		*stubArtifactClient
	}{stubArtifactClient: stub}}
}

func pinnedAssignment(artifactPath, artifactAttempt string, data []byte) store.BoardHILAssignment {
	sum := sha256.Sum256(data)
	hil := &catalog.HILTask{BoardID: "b1"}
	hil.Artifact = catalog.HILArtifact{FromTask: "build-fw", Path: artifactPath}
	return store.BoardHILAssignment{
		Attempt:            store.Attempt{ID: "hil-attempt-1", State: "running"},
		Task:               catalog.Task{Scope: "hil", HIL: hil},
		ArtifactAttemptID:  artifactAttempt,
		ArtifactPath:       artifactPath,
		ArtifactSHA256:     hex.EncodeToString(sum[:]),
		ArtifactTotalBytes: int64(len(data)),
	}
}

func TestFetchAndPinArtifactWritesVerifiedBytes(t *testing.T) {
	root := t.TempDir()
	data := []byte("firmware image bytes")
	stub := &stubArtifactClient{data: data}
	a := artifactAgent(stub)
	assignment := pinnedAssignment("out/fw.bin", "build-attempt-1", data)
	if err := a.fetchAndPinArtifact(context.Background(), root, assignment); err != nil {
		t.Fatalf("fetchAndPinArtifact: %v", err)
	}
	if stub.gotBoard != "b1" || stub.gotAttempt != "hil-attempt-1" || stub.gotArtifact != "out/fw.bin" {
		t.Fatalf("fetch arguments: %q %q %q", stub.gotBoard, stub.gotAttempt, stub.gotArtifact)
	}
	written, err := os.ReadFile(filepath.Join(root, "out", "fw.bin"))
	if err != nil || string(written) != string(data) {
		t.Fatalf("verified bytes not written: %v", err)
	}
}

func TestFetchAndPinArtifactRefusesDigestMismatch(t *testing.T) {
	root := t.TempDir()
	stub := &stubArtifactClient{data: []byte("tampered image bytes")}
	a := artifactAgent(stub)
	assignment := pinnedAssignment("out/fw.bin", "build-attempt-1", []byte("firmware image bytes"))
	if err := a.fetchAndPinArtifact(context.Background(), root, assignment); err == nil ||
		!strings.Contains(err.Error(), "digest") {
		t.Fatalf("expected digest refusal, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "out", "fw.bin")); !os.IsNotExist(err) {
		t.Fatalf("unverified bytes reached the checkout: %v", err)
	}
}

func TestFetchAndPinArtifactRefusesLengthMismatch(t *testing.T) {
	root := t.TempDir()
	data := []byte("firmware image bytes")
	stub := &stubArtifactClient{data: data[:len(data)-1]}
	a := artifactAgent(stub)
	assignment := pinnedAssignment("out/fw.bin", "build-attempt-1", data)
	if err := a.fetchAndPinArtifact(context.Background(), root, assignment); err == nil ||
		!strings.Contains(err.Error(), "bytes") {
		t.Fatalf("expected length refusal, got %v", err)
	}
}

func TestFetchAndPinArtifactRefusesMissingPin(t *testing.T) {
	a := artifactAgent(&stubArtifactClient{})
	assignment := pinnedAssignment("", "", []byte("firmware image bytes"))
	if err := a.fetchAndPinArtifact(context.Background(), t.TempDir(), assignment); err == nil ||
		!strings.Contains(err.Error(), "did not pin") {
		t.Fatalf("expected missing-pin refusal, got %v", err)
	}
}

func TestFetchAndPinArtifactRefusesCatalogDisagreement(t *testing.T) {
	a := artifactAgent(&stubArtifactClient{data: []byte("firmware image bytes")})
	assignment := pinnedAssignment("out/fw.bin", "build-attempt-1", []byte("firmware image bytes"))
	assignment.ArtifactPath = "out/other.bin"
	if err := a.fetchAndPinArtifact(context.Background(), t.TempDir(), assignment); err == nil ||
		!strings.Contains(err.Error(), "disagree") {
		t.Fatalf("expected catalog disagreement refusal, got %v", err)
	}
}

func TestFetchAndPinArtifactRefusesCheckoutEscape(t *testing.T) {
	a := artifactAgent(&stubArtifactClient{data: []byte("firmware image bytes")})
	assignment := pinnedAssignment("../escape.bin", "build-attempt-1", []byte("firmware image bytes"))
	if err := a.fetchAndPinArtifact(context.Background(), t.TempDir(), assignment); err == nil ||
		!strings.Contains(err.Error(), "escapes") {
		t.Fatalf("expected checkout escape refusal, got %v", err)
	}
}

func TestFetchAndPinArtifactConfinesDirectoryWrites(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	if err := os.Symlink(other, filepath.Join(root, "out")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("directory symlink unavailable: %v", err)
		}
		t.Fatal(err)
	}
	data := []byte("verified firmware")
	a := artifactAgent(&stubArtifactClient{data: data})
	if err := a.fetchAndPinArtifact(context.Background(), root, pinnedAssignment("out/fw.bin", "build-attempt", data)); err == nil {
		t.Fatal("staging accepted a directory outside the checkout")
	}
	if entries, err := os.ReadDir(other); err != nil || len(entries) != 0 {
		t.Fatalf("staging changed the directory outside the checkout: %v", err)
	}
}

func TestFetchAndPinArtifactReplacesExistingEntry(t *testing.T) {
	root := t.TempDir()
	old := filepath.Join(root, "previous.bin")
	if err := os.WriteFile(old, []byte("previous bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "fw.bin")
	if err := os.Link(old, target); err != nil {
		t.Fatal(err)
	}
	data := []byte("verified firmware")
	a := artifactAgent(&stubArtifactClient{data: data})
	if err := a.fetchAndPinArtifact(context.Background(), root, pinnedAssignment("fw.bin", "build-attempt", data)); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{target: string(data), old: "previous bytes"} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Errorf("read %s = %q, %v, want %q", filepath.Base(path), got, err, want)
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 2 {
		t.Fatalf("unexpected files after staging: %v, %v", entries, err)
	}
}
