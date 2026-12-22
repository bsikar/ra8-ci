// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

// The reviewed grant map is the only door board dispatch opens. These tests
// hold the three behaviours a cutover depends on: an omitted board is denied
// without reaching the store, a mapped board reaches its own repository
// grant, and an unset deployment file (or an empty grant map) leaves every
// board denied rather than opening a fallback.
const reviewableManifest = `{"schema_version":1,"tasks":[{"name":"zig-abi","version":1,"tier":"required","scope":"safe-local-read-only","os":["linux"],"capabilities":[],"args_schema":{"positional":[],"flags":[]},"deadline_seconds":1800,"board_policy":"none","steps":[{"name":"abi","program":"zig","args":["build","abi"]}],"outputs":[],"retry":{"max_attempts":1},"resource_hints":{}}]}`

func reviewedCatalog(t *testing.T) *catalog.Catalog {
	t.Helper()
	raw := []byte(reviewableManifest)
	canonical, err := catalog.CanonicalJSON(raw)
	if err != nil {
		t.Fatalf("canonicalize reviewable manifest: %v", err)
	}
	digest := sha256.Sum256(canonical)
	cat, err := catalog.Parse(raw, hex.EncodeToString(digest[:]))
	if err != nil {
		t.Fatalf("parse reviewable manifest: %v", err)
	}
	return cat
}

type recordingBoardStore struct {
	authorizeCalls []string
	authorizeErr   error
	deniedBoards   []string
}

func (s *recordingBoardStore) AuthorizeBoardPeer(_ context.Context, _ *tls.ConnectionState, repository, boardID string) (store.BoardActor, error) {
	s.authorizeCalls = append(s.authorizeCalls, repository+"|"+boardID)
	if s.authorizeErr != nil {
		return store.BoardActor{}, s.authorizeErr
	}
	return store.BoardActor{}, nil
}

func (s *recordingBoardStore) GetBoard(context.Context, string) (board.Snapshot, error) {
	return board.Snapshot{}, nil
}

func (s *recordingBoardStore) ApplyBoardCommand(context.Context, store.BoardActor, board.Command, uint64, *store.NeutralSubmission, store.NeutralReceiptVerifier, time.Time) (board.Snapshot, []board.Event, error) {
	return board.Snapshot{}, nil, store.ErrDenied
}

func (s *recordingBoardStore) IssueBoardNeutralChallenge(context.Context, store.BoardActor, uint64, string) (store.NeutralChallenge, error) {
	return store.NeutralChallenge{}, store.ErrDenied
}

func (s *recordingBoardStore) AuditDenied(_ context.Context, _, _, target string) error {
	s.deniedBoards = append(s.deniedBoards, target)
	return nil
}

func boardRequest(t *testing.T, mux *http.ServeMux, boardID string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "/v1/boards/"+boardID, nil)
	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, request)
	return recorder
}

func TestLoadBoardRepositoriesWithoutDeploymentFile(t *testing.T) {
	repositories, err := loadBoardRepositories("")
	if err != nil {
		t.Fatalf("an unset deployment file must not be an error: %v", err)
	}
	if repositories != nil {
		t.Fatalf("an unset deployment file must grant nothing, got %v", repositories)
	}
}

func TestLoadDeploymentRequiresAVersionAndAGrantMap(t *testing.T) {
	cases := map[string]string{
		"no version":        "board_repositories:\n  bench-a: owner/repo\n",
		"null grant map":    "version: 1\nboard_repositories:\n",
		"missing grant map": "version: 1\ntargets: {}\n",
	}
	for name, document := range cases {
		path := filepath.Join(t.TempDir(), "deployment.yml")
		if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
			t.Fatalf("write %s case: %v", name, err)
		}
		if _, err := LoadDeployment(path); err == nil {
			t.Fatalf("%s: expected a refusal, got none", name)
		}
	}
	path := filepath.Join(t.TempDir(), "deployment.yml")
	empty := "version: 1\nboard_repositories: {}\n"
	if err := os.WriteFile(path, []byte(empty), 0o600); err != nil {
		t.Fatalf("write empty grant map: %v", err)
	}
	config, err := LoadDeployment(path)
	if err != nil {
		t.Fatalf("an explicit empty grant map is valid deny-by-default, got %v", err)
	}
	if config.BoardRepositories == nil || len(config.BoardRepositories) != 0 {
		t.Fatalf("empty grant map must stay a non-nil empty map, got %#v", config.BoardRepositories)
	}
}

func TestGrantMapDeniesAnOmittedBoard(t *testing.T) {
	mux := http.NewServeMux()
	st := &recordingBoardStore{}
	err := registerBoardRoutes(mux, st, nil, "", boardAuthPolicy{Repositories: map[string]string{"bench-a": "owner/repo"}})
	if err != nil {
		t.Fatalf("register board routes: %v", err)
	}
	recorder := boardRequest(t, mux, "bench-b")
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("an omitted board must be denied with 404, got %d", recorder.Code)
	}
	if !strings.Contains(recorder.Body.String(), "denied") {
		t.Fatalf("an omitted board must be refused as denied, got %q", recorder.Body.String())
	}
	if len(st.authorizeCalls) != 0 {
		t.Fatalf("an omitted board must never reach the store, authorize saw %v", st.authorizeCalls)
	}
	if len(st.deniedBoards) != 1 || st.deniedBoards[0] != "bench-b" {
		t.Fatalf("the denial must be audited once for the omitted board, got %v", st.deniedBoards)
	}
}

func TestGrantMapGrantsAMappedBoard(t *testing.T) {
	mux := http.NewServeMux()
	st := &recordingBoardStore{}
	err := registerBoardRoutes(mux, st, nil, "", boardAuthPolicy{Repositories: map[string]string{"bench-a": "owner/repo"}})
	if err != nil {
		t.Fatalf("register board routes: %v", err)
	}
	recorder := boardRequest(t, mux, "bench-a")
	if recorder.Code != http.StatusOK {
		t.Fatalf("a mapped board must be granted with 200, got %d: %s", recorder.Code, recorder.Body.String())
	}
	if len(st.authorizeCalls) != 1 || st.authorizeCalls[0] != "owner/repo|bench-a" {
		t.Fatalf("a mapped board must be authorized against its own repository grant, got %v", st.authorizeCalls)
	}
}

func TestAnEmptyGrantMapDisablesBoardDispatch(t *testing.T) {
	mux := http.NewServeMux()
	st := &recordingBoardStore{}
	err := registerBoardRoutes(mux, st, nil, "", boardAuthPolicy{Repositories: map[string]string{}})
	if err != nil {
		t.Fatalf("an empty grant map is valid deny-by-default, got %v", err)
	}
	for _, boardID := range []string{"bench-a", "bench-b"} {
		recorder := boardRequest(t, mux, boardID)
		if recorder.Code != http.StatusNotFound {
			t.Fatalf("an empty grant map must deny %s with 404, got %d", boardID, recorder.Code)
		}
	}
	if len(st.authorizeCalls) != 0 {
		t.Fatalf("an empty grant map must never reach the store, authorize saw %v", st.authorizeCalls)
	}
}

func TestNilGrantMapWithoutRepositoryIsRefusedAtRegistration(t *testing.T) {
	mux := http.NewServeMux()
	err := registerBoardRoutes(mux, &recordingBoardStore{}, nil, "", boardAuthPolicy{})
	if !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("a nil grant map with no repository fallback must be refused at registration, got %v", err)
	}
}

func TestDeploymentFileGrantsReachThePolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deployment.yml")
	document := "version: 1\nboard_repositories:\n  bench-a: owner/repo\ntargets: {}\n"
	if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
		t.Fatalf("write deployment file: %v", err)
	}
	repositories, err := loadBoardRepositories(path)
	if err != nil {
		t.Fatalf("load deployment file: %v", err)
	}
	mux := http.NewServeMux()
	st := &recordingBoardStore{}
	if err := registerBoardRoutes(mux, st, nil, "", boardAuthPolicy{Repositories: repositories}); err != nil {
		t.Fatalf("register board routes: %v", err)
	}
	if recorder := boardRequest(t, mux, "bench-a"); recorder.Code != http.StatusOK {
		t.Fatalf("a mapped board from the deployment file must be granted with 200, got %d", recorder.Code)
	}
	if recorder := boardRequest(t, mux, "bench-b"); recorder.Code != http.StatusNotFound {
		t.Fatalf("a board the deployment file omits must be denied with 404, got %d", recorder.Code)
	}
	if len(st.authorizeCalls) != 1 || st.authorizeCalls[0] != "owner/repo|bench-a" {
		t.Fatalf("only the mapped board may reach the store, authorize saw %v", st.authorizeCalls)
	}
}
