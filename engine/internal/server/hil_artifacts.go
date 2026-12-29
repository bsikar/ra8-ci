// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/hilstore"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

const hilArtifactRoutePattern = "/v1/hil-artifacts/{owner}/{repo}/{board}/{run_id}/{sha}/{name}"

func (s *Server) registerHILArtifactRoutes() {
	s.mux.HandleFunc("GET "+hilArtifactRoutePattern, s.getHILArtifact)
	s.mux.HandleFunc("HEAD "+hilArtifactRoutePattern, s.getHILArtifact)
	s.mux.HandleFunc("PUT "+hilArtifactRoutePattern, s.putHILArtifactMTLS)

	s.uploadMux.HandleFunc("GET /health/live", s.live)
	s.uploadMux.HandleFunc("PUT "+hilArtifactRoutePattern, s.putHILArtifactUpload)
}

func parseHILArtifactRouteKey(r *http.Request) (hilstore.Key, string, error) {
	key, err := hilstore.ValidateKey(hilstore.Key{
		Owner: r.PathValue("owner"),
		Repo:  r.PathValue("repo"),
		Board: r.PathValue("board"),
		RunID: r.PathValue("run_id"),
		SHA:   r.PathValue("sha"),
		Name:  r.PathValue("name"),
	})
	if err != nil {
		return hilstore.Key{}, "", err
	}
	return key, key.Owner + "/" + key.Repo, nil
}

func (s *Server) checkHILBoardRepository(board, repository string) bool {
	if len(s.boardRepositories) == 0 {
		return false
	}
	bound, ok := s.boardRepositories[board]
	return ok && bound == repository
}

func (s *Server) getHILArtifact(w http.ResponseWriter, r *http.Request) {
	key, repository, err := parseHILArtifactRouteKey(r)
	if err != nil {
		problem(w, http.StatusBadRequest, "invalid_argument", "invalid HIL artifact path", false)
		return
	}
	if _, err := s.auth.Authorize(r, repository, store.PermissionRead); err != nil {
		s.deny(w, r, "hil_artifact.read", repository+"/"+key.Board, err)
		return
	}
	if s.hilStore == nil {
		problem(w, http.StatusServiceUnavailable, "unavailable", "HIL artifact store is not configured", true)
		return
	}
	if !s.checkHILBoardRepository(key.Board, repository) {
		s.denyAuditAction(w, r, certificateActor(r), "hil_artifact.read", repository+"/"+key.Board, http.StatusNotFound, "not_found", "board not bound to repository")
		return
	}
	f, _, digest, modTime, err := s.hilStore.Get(key)
	if err != nil {
		if errors.Is(err, hilstore.ErrNotFound) {
			problem(w, http.StatusNotFound, "not_found", "HIL artifact not found", false)
			return
		}
		problem(w, http.StatusInternalServerError, "internal", "failed to open HIL artifact", true)
		return
	}
	defer f.Close()

	contentType := "application/octet-stream"
	if strings.HasSuffix(key.Name, ".json") {
		contentType = "application/json"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Artifact-SHA256", digest)
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, key.Name, modTime, f)
}

func (s *Server) putHILArtifactMTLS(w http.ResponseWriter, r *http.Request) {
	key, repository, err := parseHILArtifactRouteKey(r)
	if err != nil {
		problem(w, http.StatusBadRequest, "invalid_argument", "invalid HIL artifact path", false)
		return
	}
	if _, err := s.auth.Authorize(r, repository, store.PermissionSubmit); err != nil {
		s.deny(w, r, "hil_artifact.write", repository+"/"+key.Board, err)
		return
	}
	if s.hilStore == nil {
		problem(w, http.StatusServiceUnavailable, "unavailable", "HIL artifact store is not configured", true)
		return
	}
	if !s.checkHILBoardRepository(key.Board, repository) {
		s.denyAuditAction(w, r, certificateActor(r), "hil_artifact.write", repository+"/"+key.Board, http.StatusNotFound, "not_found", "board not bound to repository")
		return
	}
	s.commitHILArtifactPut(w, r, key)
}

func (s *Server) putHILArtifactUpload(w http.ResponseWriter, r *http.Request) {
	key, repository, err := parseHILArtifactRouteKey(r)
	if err != nil {
		problem(w, http.StatusBadRequest, "invalid_argument", "invalid HIL artifact path", false)
		return
	}
	target := repository + "/" + key.Board + "/" + key.RunID
	if s.hilStore == nil || len(s.hilUploadKey) < hilstore.MinKeyBytes || s.runnerLookup == nil {
		problem(w, http.StatusServiceUnavailable, "unavailable", "HIL artifact upload endpoint is not configured", true)
		return
	}
	token, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok {
		s.denyAuditAction(w, r, "unverified-hil-uploader", "hil_artifact.upload", target, http.StatusUnauthorized, "unauthorized", "missing bearer upload token")
		return
	}
	claims, err := hilstore.VerifyUploadToken(s.hilUploadKey, token, time.Now().UTC())
	if err != nil {
		s.denyAuditAction(w, r, "unverified-hil-uploader", "hil_artifact.upload", target, http.StatusUnauthorized, "unauthorized", "invalid or expired upload token")
		return
	}
	actor := "hil-upload-vm:" + claims.ReservationID
	if claims.Repository != repository ||
		strconv.FormatInt(claims.WorkflowRunID, 10) != key.RunID ||
		!strings.EqualFold(claims.CommitSHA, key.SHA) {
		s.denyAuditAction(w, r, actor, "hil_artifact.upload", target, http.StatusForbidden, "denied", "upload token scope does not match artifact path")
		return
	}
	if !s.checkHILBoardRepository(key.Board, repository) {
		s.denyAuditAction(w, r, actor, "hil_artifact.upload", target, http.StatusForbidden, "denied", "board is not bound to repository")
		return
	}
	if !s.authorizeActiveUploadVM(r.Context(), w, r, actor, target, claims, key) {
		return
	}
	s.commitHILArtifactPut(w, r, key)
}

func (s *Server) authorizeActiveUploadVM(ctx context.Context, w http.ResponseWriter, r *http.Request, actor, target string, claims hilstore.UploadTokenClaims, key hilstore.Key) bool {
	vm, err := s.runnerLookup.GetRunnerVM(ctx, claims.ReservationID)
	if err != nil {
		if errors.Is(err, store.ErrUnavailable) {
			problem(w, http.StatusServiceUnavailable, "unavailable", "runner reservation store unavailable", true)
			return false
		}
		s.denyAuditAction(w, r, actor, "hil_artifact.upload", target, http.StatusForbidden, "denied", "runner reservation not active")
		return false
	}
	if vm.Repository != claims.Repository ||
		vm.WorkflowRunID != claims.WorkflowRunID ||
		!strings.EqualFold(vm.CommitSHA, claims.CommitSHA) ||
		(vm.State != "running" && vm.State != "registered") ||
		vm.CleanupRequested ||
		vm.EndedAt != nil {
		s.denyAuditAction(w, r, actor, "hil_artifact.upload", target, http.StatusForbidden, "denied", "runner VM reservation is no longer eligible to upload")
		return false
	}
	if len(s.hilUploadAllowedRefs) == 0 || !slices.Contains(s.hilUploadAllowedRefs, vm.WorkflowRef) {
		s.denyAuditAction(w, r, actor, "hil_artifact.upload", target, http.StatusForbidden, "denied", "workflow ref is not allowlisted for HIL artifact upload")
		return false
	}
	return true
}

func (s *Server) commitHILArtifactPut(w http.ResponseWriter, r *http.Request, key hilstore.Key) {
	expectedSHA := strings.TrimSpace(r.Header.Get("X-Artifact-SHA256"))
	r.Body = http.MaxBytesReader(w, r.Body, s.hilStore.MaxFileBytes()+1)
	defer r.Body.Close()

	res, err := s.hilStore.Put(key, r.Body, expectedSHA, time.Now().UTC())
	if err != nil {
		var maxErr *http.MaxBytesError
		switch {
		case errors.Is(err, hilstore.ErrInvalid), errors.Is(err, hilstore.ErrDigestMismatch):
			problem(w, http.StatusBadRequest, "invalid_argument", err.Error(), false)
		case errors.Is(err, hilstore.ErrTooLarge), errors.As(err, &maxErr):
			problem(w, http.StatusRequestEntityTooLarge, "too_large", "HIL artifact exceeds maximum size", false)
		case errors.Is(err, hilstore.ErrConflict):
			problem(w, http.StatusConflict, "conflict", "HIL artifact already exists with a different digest", false)
		default:
			problem(w, http.StatusInternalServerError, "internal", "failed to persist HIL artifact", true)
		}
		return
	}
	status := http.StatusCreated
	if res.AlreadyExists {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{
		"sha256":         res.SHA256,
		"size_bytes":     res.SizeBytes,
		"already_exists": res.AlreadyExists,
		"owner":          key.Owner,
		"repo":           key.Repo,
		"board":          key.Board,
		"run_id":         key.RunID,
		"sha":            key.SHA,
		"name":           key.Name,
	})
}

func (s *Server) denyAuditAction(w http.ResponseWriter, r *http.Request, actor, action, target string, status int, code, msg string) {
	auditor := s.denialAudit()
	if auditor == nil || auditor.AuditDenied(r.Context(), actor, action, target) != nil {
		problem(w, http.StatusServiceUnavailable, "unavailable", "authorization audit unavailable", true)
		return
	}
	problem(w, status, code, msg, false)
}

func bearerToken(header string) (string, bool) {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(rest)
	return tok, tok != ""
}
