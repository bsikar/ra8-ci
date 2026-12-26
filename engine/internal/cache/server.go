// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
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

type staticTokenEntry struct {
	token  []byte
	claims TokenClaims
}

// Handler serves authenticated HTTP GET/HEAD/PUT/POST cache routes and metrics.
type Handler struct {
	store            *Store
	authKey          []byte
	staticTokens     []staticTokenEntry
	allowUnauthLocal bool
	metricsFile      string
	now              func() time.Time
	mux              *http.ServeMux
}

// NewHandler constructs the cache HTTP handler covering Layers 1, 2, and 3.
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
	var staticEntries []staticTokenEntry
	if len(cfg.StaticTokens) > 0 {
		keys := make([]string, 0, len(cfg.StaticTokens))
		for k := range cfg.StaticTokens {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		staticEntries = make([]staticTokenEntry, 0, len(keys))
		for _, k := range keys {
			if k == "" {
				continue
			}
			staticEntries = append(staticEntries, staticTokenEntry{
				token:  []byte(k),
				claims: cfg.StaticTokens[k],
			})
		}
	}
	h := &Handler{
		store:            cfg.Store,
		authKey:          append([]byte(nil), cfg.AuthKey...),
		staticTokens:     staticEntries,
		allowUnauthLocal: cfg.AllowUnauthLocal,
		metricsFile:      strings.TrimSpace(cfg.MetricsFile),
		now:              nowFn,
		mux:              http.NewServeMux(),
	}
	h.mux.HandleFunc("GET /health/live", h.handleLive)
	h.mux.HandleFunc("GET /v1/cache/metrics", h.handleMetrics)
	h.mux.HandleFunc("POST /v1/cache/prune", h.handlePrune)

	// Layer 1: Shared immutable Zig package store (cross-repo read, readwrite publish).
	h.mux.HandleFunc("GET /v1/cache/shared/zig-pkg/{pkg}", h.handleGetSharedPkg)
	h.mux.HandleFunc("HEAD /v1/cache/shared/zig-pkg/{pkg}", h.handleHeadSharedPkg)
	h.mux.HandleFunc("PUT /v1/cache/shared/zig-pkg/{pkg}", h.handlePutSharedPkg)

	// Layer 2: Repo-isolated compiled harness & tool artifacts (.zst).
	h.mux.HandleFunc("GET /v1/cache/{owner}/{repo}/artifacts/{name}/{key}", h.handleGetArtifact)
	h.mux.HandleFunc("HEAD /v1/cache/{owner}/{repo}/artifacts/{name}/{key}", h.handleHeadArtifact)
	h.mux.HandleFunc("PUT /v1/cache/{owner}/{repo}/artifacts/{name}/{key}", h.handlePutArtifact)

	// Layer 3: Repo-isolated CAS blobs, batch missing query, and manifests.
	h.mux.HandleFunc("POST /v1/cache/{owner}/{repo}/blobs/missing", h.handleMissingBlobs)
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
	w.Header().Set("X-Content-Type-Options", "nosniff")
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
	if len(h.staticTokens) > 0 {
		tokBytes := []byte(tok)
		var matched TokenClaims
		found := false
		for _, entry := range h.staticTokens {
			if subtle.ConstantTimeCompare(tokBytes, entry.token) == 1 {
				matched = entry.claims
				found = true
			}
		}
		if found {
			return matched, nil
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

func (h *Handler) authorizeShared(w http.ResponseWriter, r *http.Request, write bool) bool {
	claims, err := h.authenticate(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid cache bearer token")
		return false
	}
	allowed := claims.AllowsSharedRead()
	if write {
		allowed = claims.AllowsSharedWrite()
	}
	if !allowed {
		writeError(w, http.StatusForbidden, "forbidden", "token lacks permission for shared zig package store")
		return false
	}
	return true
}

// isDirectLoopback reports whether r arrived directly from a loopback peer
// without passing through a reverse proxy (which could otherwise spoof loopback
// RemoteAddr while forwarding untrusted remote traffic).
func isDirectLoopback(r *http.Request) bool {
	if r == nil {
		return false
	}
	if strings.TrimSpace(r.Header.Get("X-Forwarded-For")) != "" ||
		strings.TrimSpace(r.Header.Get("X-Real-IP")) != "" ||
		strings.TrimSpace(r.Header.Get("Forwarded")) != "" {
		return false
	}
	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

func (h *Handler) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !(h.allowUnauthLocal && isDirectLoopback(r)) {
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
	if !(h.allowUnauthLocal && isDirectLoopback(r)) {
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

func (h *Handler) handleGetSharedPkg(w http.ResponseWriter, r *http.Request) {
	if !h.authorizeShared(w, r, false) {
		return
	}
	rc, size, shaHex, err := h.store.GetSharedPkg(r.Context(), r.PathValue("pkg"))
	if err != nil {
		switch {
		case errors.Is(err, errInvalid):
			writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		case errors.Is(err, errNotFound), errors.Is(err, errCorruptObject):
			writeError(w, http.StatusNotFound, "not_found", "shared zig package not found")
		default:
			writeError(w, http.StatusInternalServerError, "internal", "shared zig package read failed")
		}
		return
	}
	defer rc.Close()

	w.Header().Set("Content-Type", "application/zstd")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("X-Cache-SHA256", shaHex)
	w.Header().Set("ETag", `"`+shaHex+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

func (h *Handler) handleHeadSharedPkg(w http.ResponseWriter, r *http.Request) {
	if !h.authorizeShared(w, r, false) {
		return
	}
	size, shaHex, found, err := h.store.HeadSharedPkg(r.Context(), r.PathValue("pkg"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}
	if !found {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	if shaHex != "" {
		w.Header().Set("X-Cache-SHA256", shaHex)
		w.Header().Set("ETag", `"`+shaHex+`"`)
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) handlePutSharedPkg(w http.ResponseWriter, r *http.Request) {
	if !h.authorizeShared(w, r, true) {
		return
	}
	expectedSHA := strings.TrimSpace(r.Header.Get("X-Cache-SHA256"))
	r.Body = http.MaxBytesReader(w, r.Body, h.store.MaxObjectBytes()+1)
	defer r.Body.Close()

	res, err := h.store.PutSharedPkg(r.Context(), r.PathValue("pkg"), expectedSHA, r.Body)
	if err != nil {
		h.writePutError(w, err)
		return
	}
	status := http.StatusCreated
	if res.AlreadyExists {
		status = http.StatusOK
	}
	writeJSON(w, status, res)
}

func (h *Handler) handleGetArtifact(w http.ResponseWriter, r *http.Request) {
	owner, repo, _, ok := h.authorizeRepo(w, r, false)
	if !ok {
		return
	}
	rc, size, shaHex, err := h.store.GetArtifact(r.Context(), owner, repo, r.PathValue("name"), r.PathValue("key"))
	if err != nil {
		switch {
		case errors.Is(err, errInvalid):
			writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		case errors.Is(err, errNotFound), errors.Is(err, errCorruptObject):
			writeError(w, http.StatusNotFound, "not_found", "cache artifact not found")
		default:
			writeError(w, http.StatusInternalServerError, "internal", "artifact read failed")
		}
		return
	}
	defer rc.Close()

	w.Header().Set("Content-Type", "application/zstd")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("X-Cache-SHA256", shaHex)
	w.Header().Set("ETag", `"`+shaHex+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

func (h *Handler) handleHeadArtifact(w http.ResponseWriter, r *http.Request) {
	owner, repo, _, ok := h.authorizeRepo(w, r, false)
	if !ok {
		return
	}
	size, shaHex, found, err := h.store.HeadArtifact(r.Context(), owner, repo, r.PathValue("name"), r.PathValue("key"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
		return
	}
	if !found {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	if shaHex != "" {
		w.Header().Set("X-Cache-SHA256", shaHex)
		w.Header().Set("ETag", `"`+shaHex+`"`)
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) handlePutArtifact(w http.ResponseWriter, r *http.Request) {
	owner, repo, _, ok := h.authorizeRepo(w, r, true)
	if !ok {
		return
	}
	expectedSHA := strings.TrimSpace(r.Header.Get("X-Cache-SHA256"))
	r.Body = http.MaxBytesReader(w, r.Body, h.store.MaxObjectBytes()+1)
	defer r.Body.Close()

	res, err := h.store.PutArtifact(r.Context(), owner, repo, r.PathValue("name"), r.PathValue("key"), expectedSHA, r.Body)
	if err != nil {
		h.writePutError(w, err)
		return
	}
	status := http.StatusCreated
	if res.AlreadyExists {
		status = http.StatusOK
	}
	writeJSON(w, status, res)
}

func (h *Handler) handleMissingBlobs(w http.ResponseWriter, r *http.Request) {
	owner, repo, _, ok := h.authorizeRepo(w, r, false)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	defer r.Body.Close()
	var req MissingBlobsRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", "invalid missing-blobs JSON request")
		return
	}
	resp, err := h.store.MissingBlobs(r.Context(), owner, repo, req.Digests)
	if err != nil {
		if errors.Is(err, errInvalid) {
			writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "internal", "missing-blobs check failed")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) handleGetBlob(w http.ResponseWriter, r *http.Request) {
	owner, repo, _, ok := h.authorizeRepo(w, r, false)
	if !ok {
		return
	}
	shaHex := strings.ToLower(strings.TrimSpace(r.PathValue("sha256")))
	rc, size, err := h.store.GetBlob(r.Context(), owner, repo, shaHex)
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
	if err != nil {
		h.writePutError(w, err)
		return
	}
	status := http.StatusCreated
	if res.AlreadyExists {
		status = http.StatusOK
	}
	writeJSON(w, status, res)
}

func (h *Handler) writePutError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	switch {
	case errors.Is(err, errInvalid), errors.Is(err, errDigestMismatch):
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
	case errors.Is(err, errImmutableConflict):
		writeError(w, http.StatusConflict, "immutable_conflict", err.Error())
	case errors.Is(err, errTooLarge), errors.As(err, &maxErr):
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", "cache object exceeds max size")
	default:
		writeError(w, http.StatusInternalServerError, "internal", "cache write failed")
	}
}

func (h *Handler) handleGetManifest(w http.ResponseWriter, r *http.Request) {
	owner, repo, _, ok := h.authorizeRepo(w, r, false)
	if !ok {
		return
	}
	m, err := h.store.GetManifest(r.Context(), owner, repo, r.PathValue("key"))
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
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	defer r.Body.Close()
	var m Manifest
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", "invalid manifest JSON")
		return
	}
	saved, err := h.store.PutManifest(r.Context(), owner, repo, r.PathValue("key"), m)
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
