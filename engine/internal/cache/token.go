// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/privatefile"
)

const (
	tokenTag        = "ra8-ci-cache-token-v1:"
	maxKeyFileBytes = 4096
	maxTokenBytes   = 4096

	ScopeRead      = "read"
	ScopeReadWrite = "readwrite"
	scopeMetrics   = "metrics"
)

var tokenRepoPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// TokenClaims binds an HMAC-SHA256 cache token to a repository, scope, and expiry.
type TokenClaims struct {
	Version       int    `json:"v"`
	ReservationID string `json:"res,omitempty"`
	Repository    string `json:"repo"`
	Scope         string `json:"scope"`
	ExpiresAt     int64  `json:"exp"`
}

// decodeKey validates and decodes a base64-encoded HMAC signing key.
func decodeKey(raw []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, fmt.Errorf("%w: cache signing key is empty", errInvalid)
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: decode cache signing key: %v", errInvalid, err)
	}
	if len(decoded) < MinKeyBytes {
		clear(decoded)
		return nil, fmt.Errorf("%w: cache signing key must be at least %d bytes", errInvalid, MinKeyBytes)
	}
	return decoded, nil
}

// LoadKeyFile reads an owner-only base64 HMAC signing key file.
func LoadKeyFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: cache key path is required", errInvalid)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat cache key: %w", err)
	}
	if !info.Mode().IsRegular() || privatefile.Check(path) != nil {
		return nil, errors.New("cache signing key must be a regular file readable only by its owner")
	}
	handle, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open cache key: %w", err)
	}
	defer handle.Close()
	opened, err := handle.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() < 1 || opened.Size() > maxKeyFileBytes ||
		privatefile.CheckFile(handle) != nil {
		return nil, errors.New("cache signing key changed or exceeds policy bounds")
	}
	encoded, err := io.ReadAll(io.LimitReader(handle, maxKeyFileBytes+1))
	defer clear(encoded)
	if err != nil || int64(len(encoded)) != opened.Size() {
		return nil, errors.New("read cache signing key")
	}
	return decodeKey(encoded)
}

func validateClaims(claims TokenClaims) (TokenClaims, error) {
	if claims.Version != 1 || claims.ExpiresAt <= 0 {
		return TokenClaims{}, fmt.Errorf("%w: invalid token version or expiry", errInvalid)
	}
	switch claims.Scope {
	case ScopeRead, ScopeReadWrite:
		if !tokenRepoPattern.MatchString(claims.Repository) {
			return TokenClaims{}, fmt.Errorf("%w: repository-scoped token requires owner/repo", errInvalid)
		}
	case scopeMetrics:
		if claims.Repository != "*" && !tokenRepoPattern.MatchString(claims.Repository) {
			return TokenClaims{}, fmt.Errorf("%w: invalid metrics token repository", errInvalid)
		}
	default:
		return TokenClaims{}, fmt.Errorf("%w: unsupported token scope %q", errInvalid, claims.Scope)
	}
	return claims, nil
}

// SignToken marshals and HMAC-SHA256-signs TokenClaims.
func SignToken(key []byte, claims TokenClaims) (string, error) {
	if len(key) < MinKeyBytes {
		return "", fmt.Errorf("%w: HMAC key too short", errInvalid)
	}
	norm, err := validateClaims(claims)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(norm)
	if err != nil {
		return "", fmt.Errorf("marshal cache token claims: %w", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	sig := base64.RawURLEncoding.EncodeToString(computeTokenMAC(key, payload))
	return payload + "." + sig, nil
}

// VerifyToken checks signature, structure, and expiration of token at now.
func VerifyToken(key []byte, token string, now time.Time) (TokenClaims, error) {
	if len(key) < MinKeyBytes || len(token) == 0 || len(token) > maxTokenBytes {
		return TokenClaims{}, errInvalidToken
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	payload, sigText, ok := strings.Cut(token, ".")
	if !ok || payload == "" || sigText == "" || strings.Contains(sigText, ".") {
		return TokenClaims{}, errInvalidToken
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(sigText)
	if err != nil {
		return TokenClaims{}, errInvalidToken
	}
	if !hmac.Equal(gotSig, computeTokenMAC(key, payload)) {
		return TokenClaims{}, errInvalidToken
	}
	rawClaims, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return TokenClaims{}, errInvalidToken
	}
	var claims TokenClaims
	dec := json.NewDecoder(strings.NewReader(string(rawClaims)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&claims); err != nil {
		return TokenClaims{}, errInvalidToken
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return TokenClaims{}, errInvalidToken
	}
	norm, err := validateClaims(claims)
	if err != nil {
		return TokenClaims{}, errInvalidToken
	}
	if now.Unix() >= norm.ExpiresAt {
		return TokenClaims{}, errInvalidToken
	}
	return norm, nil
}

// Allows reports whether claims permit access to targetRepo for writing (when write=true).
func (c TokenClaims) Allows(targetRepo string, write bool) bool {
	if c.Scope == scopeMetrics {
		return false
	}
	if write && c.Scope != ScopeReadWrite {
		return false
	}
	return c.Repository == targetRepo
}

// AllowsSharedRead reports whether claims permit cross-repository read access to
// immutable Layer-1 Zig packages (safe because Zig --system verifies package hashes).
func (c TokenClaims) AllowsSharedRead() bool {
	return c.Scope == ScopeRead || c.Scope == ScopeReadWrite
}

// AllowsSharedWrite reports whether claims permit publishing new immutable
// Layer-1 Zig packages. Read-only PR tokens are rejected.
func (c TokenClaims) AllowsSharedWrite() bool {
	return c.Scope == ScopeReadWrite
}

func computeTokenMAC(key []byte, payload string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(tokenTag))
	_, _ = mac.Write([]byte(payload))
	return mac.Sum(nil)
}
