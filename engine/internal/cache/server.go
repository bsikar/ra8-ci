// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ServerConfig configures the authenticated HTTP cache server handler.
type ServerConfig struct {
	Store            *Store
	AuthKey          []byte
	StaticTokens     map[string]TokenClaims
	AllowUnauthLocal bool
	MetricsFile      string
	Now              func() time.Time
}

// Handler serves authenticated HTTP GET/HEAD/PUT cache routes and metrics.
type Handler struct {
	store            *Store
	authKey          []byte
	staticTokens     map[string]TokenClaims
	allowUnauthLocal bool
	metricsFile      string
	now              func() time.Time
	mux              *http.ServeMux
}

// NewHandler constructs the cache HTTP handler.
func NewHandler(cfg ServerConfig) (*Handler, error) {
	if cfg.Store == nil {
		return nil, errors.New("cache handler requires a store")
	}
	if len(cfg.AuthKey) < MinKeyBytes && len(cfg.StaticTokens) == 0 && !cfg.AllowUnauthLocal {
		return nil, errors.New("cache handler requires HMAC auth key or static tokens")
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	h := &Handler{
		store:            cfg.Store,
		authKey:          append([]byte(nil), cfg.AuthKey...),
		staticTokens:     cfg.StaticTokens,
		allowUnauthLocal: cfg.AllowUnauthLocal,
		metricsFile:      strings.TrimSpace(cfg.MetricsFile),
		now:              nowFn,
		mux:              http.NewServeMux(),
	}
	h.mux.HandleFunc("GET /health/live", h.handleLive)
	h.mux.HandleFunc("GET /v1/cache/metrics", h.handleMetrics)
	h.mux.HandleFunc("POST /v1/cache/prune", h.handlePrune)
	h.mux.HandleFunc("GET /v1/cache/{owner}/{repo}/blobs/{sha256}", h.handleGetBlob)
	h.mux.HandleFunc("HEAD /v1/cache/{owner}/{repo}/blobs/{sha256}", h.handleHeadBlob)
	h.mux.HandleFunc("PUT /v1/cache/{owner}/{repo}/blobs/{sha256}", h.handlePutBlob)
	h.mux.HandleFunc("GET /v1/cache/{owner}/{repo}/manifests/{key}", h.handleGetManifest)
	h.mux.HandleFunc("PUT /v1/cache/{owner}/{repo}/manifests/{key}", h.handlePutManifest)
	h.mux.HandleFunc("DELETE /v1/cache/{owner}/{repo}/manifests/{key}", h.handleDeleteManifest)
	return h, nil
}

// ServeHTTP dispatches cache HTTP requests.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) handleLive(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) authenticate(r *http.Request) (TokenClaims, error) {
	tok, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok {
		return TokenClaims{}, errInvalidToken
	}
	if h.staticTokens != nil {
		if claims, exists := h.staticTokens[tok]; exists {
			return claims, nil
		}
	}
	if len(h.authKey) >= MinKeyBytes {
		return VerifyToken(h.authKey, tok, h.now().UTC())
	}
	return TokenClaims{}, errInvalidToken
}

func (h *Handler) authorizeRepo(w http.ResponseWriter, r *http.Request, write bool) (string, string, string, bool) {
	owner := r.PathValue("owner")
	repo := r.PathValue("repo")
	repoSlug, err := validateRepo(owner, repo)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		return "", "", "", false
	}
	claims, err := h.authenticate(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid cache bearer token")
		return "", "", "", false
	}
	if !claims.Allows(repoSlug, write) {
		writeError(w, http.StatusForbidden, "forbidden", "token does not grant access to target repository")
		return "", "", "", false
	}
	return owner, repo, repoSlug, true
}

func (h *Handler) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !h.allowUnauthLocal {
		claims, err := h.authenticate(r)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid cache bearer token")
			return
		}
		if claims.Scope != scopeMetrics {
			writeError(w, http.StatusForbidden, "forbidden", "metrics endpoint requires metrics scope")
			return
		}
	}
	writeJSON(w, http.StatusOK, h.store.Metrics())
}

func (h *Handler) handlePrune(w http.ResponseWriter, r *http.Request) {
	if !h.allowUnauthLocal {
		claims, err := h.authenticate(r)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid cache bearer token")
			return
		}
		if claims.Scope != scopeMetrics {
			writeError(w, http.StatusForbidden, "forbidden", "prune endpoint requires metrics scope")
			return
		}
	}
	stats, err := h.store.Prune(r.Context(), h.now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	h.flushMetrics()
	writeJSON(w, http.StatusOK, stats)
}

func (h *Handler) handleGetBlob(w http.ResponseWriter, r *http.Request) {
	owner, repo, _, ok := h.authorizeRepo(w, r, false)
	if !ok {
		return
	}
	shaHex := strings.ToLower(strings.TrimSpace(r.PathValue("sha256")))
	rc, size, err := h.store.GetBlob(r.Context(), owner, repo, shaHex)
	h.flushMetrics()
	if err != nil {
		switch {
		case errors.Is(err, errInvalid):
			writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		case errors.Is(err, errNotFound), errors.Is(err, errCorruptObject):
			writeError(w, http.StatusNotFound, "not_found", "cache blob not found")
		default:
			writeError(w, http.StatusInternalServerError, "internal", "cache read failed")
		}
		return
	}
	defer rc.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("X-Cache-SHA256", shaHex)
	w.Header().Set("ETag", `"`+shaHex+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

func (h *Handler) handleHeadBlob(w http.ResponseWriter, r *http.Request) {
	owner, repo, _, ok := h.authorizeRepo(w, r, false)
	if !ok {
		return
	}
	shaHex := strings.ToLower(strings.TrimSpace(r.PathValue("sha256")))
	size, found, err := h.store.HeadBlob(r.Context(), owner, repo, shaHex)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}
	if !found {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("X-Cache-SHA256", shaHex)
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) handlePutBlob(w http.ResponseWriter, r *http.Request) {
	owner, repo, _, ok := h.authorizeRepo(w, r, true)
	if !ok {
		return
	}
	shaHex := strings.ToLower(strings.TrimSpace(r.PathValue("sha256")))
	if hdr := strings.TrimSpace(r.Header.Get("X-Cache-SHA256")); hdr != "" && !strings.EqualFold(hdr, shaHex) {
		writeError(w, http.StatusBadRequest, "digest_mismatch", "X-Cache-SHA256 header does not match path digest")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, h.store.MaxObjectBytes()+1)
	defer r.Body.Close()

	res, err := h.store.PutBlob(r.Context(), owner, repo, shaHex, r.Body)
	h.flushMetrics()
	if err != nil {
		var maxErr *http.MaxBytesError
		switch {
		case errors.Is(err, errInvalid), errors.Is(err, errDigestMismatch):
			writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		case errors.Is(err, errTooLarge), errors.As(err, &maxErr):
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", "cache object exceeds max size")
		default:
			writeError(w, http.StatusInternalServerError, "internal", "cache write failed")
		}
		return
	}
	status := http.StatusCreated
	if res.AlreadyExists {
		status = http.StatusOK
	}
	writeJSON(w, status, res)
}

func (h *Handler) handleGetManifest(w http.ResponseWriter, r *http.Request) {
	owner, repo, _, ok := h.authorizeRepo(w, r, false)
	if !ok {
		return
	}
	m, err := h.store.GetManifest(r.Context(), owner, repo, r.PathValue("key"))
	h.flushMetrics()
	if err != nil {
		switch {
		case errors.Is(err, errInvalid):
			writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		case errors.Is(err, errNotFound), errors.Is(err, errCorruptObject):
			writeError(w, http.StatusNotFound, "not_found", "cache manifest not found")
		default:
			writeError(w, http.StatusInternalServerError, "internal", "manifest lookup failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, m)
}

func (h *Handler) handlePutManifest(w http.ResponseWriter, r *http.Request) {
	owner, repo, _, ok := h.authorizeRepo(w, r, true)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	defer r.Body.Close()
	var m Manifest
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", "invalid manifest JSON")
		return
	}
	saved, err := h.store.PutManifest(r.Context(), owner, repo, r.PathValue("key"), m)
	h.flushMetrics()
	if err != nil {
		switch {
		case errors.Is(err, errInvalid):
			writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		case errors.Is(err, errNotFound):
			writeError(w, http.StatusFailedDependency, "missing_blob", err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "internal", "manifest store failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (h *Handler) handleDeleteManifest(w http.ResponseWriter, r *http.Request) {
	owner, repo, _, ok := h.authorizeRepo(w, r, true)
	if !ok {
		return
	}
	if err := h.store.DeleteManifest(r.Context(), owner, repo, r.PathValue("key")); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *Handler) flushMetrics() {
	if h.metricsFile != "" {
		_ = h.store.WriteMetricsFile(h.metricsFile)
	}
}

func bearerToken(header string) (string, bool) {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(rest)
	return tok, tok != ""
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{
		"error":   code,
		"message": msg,
	})
}
