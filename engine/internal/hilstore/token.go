// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hilstore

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
	// MinKeyBytes is the minimum decoded HMAC key length for HIL upload tokens.
	MinKeyBytes     = 32
	maxKeyFileBytes = 4096
	uploadTokenTag  = "ra8-ci-hil-upload-v1:"
	maxTokenBytes   = 8192
)

var (
	// ErrInvalidToken indicates a malformed, expired, or unauthentic upload token.
	errInvalidToken = errors.New("hilstore: invalid upload token")

	tokenRepoPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	tokenSHAPattern  = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

// UploadTokenClaims binds one temporary upload token to a live VM reservation,
// repository, workflow run ID, commit SHA, and expiration timestamp.
type UploadTokenClaims struct {
	Version       int    `json:"v"`
	ReservationID string `json:"res"`
	Repository    string `json:"repo"`
	WorkflowRunID int64  `json:"run"`
	CommitSHA     string `json:"sha"`
	ExpiresAt     int64  `json:"exp"`
}

// decodeKey validates and decodes a base64-encoded HMAC key.
func decodeKey(raw []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, fmt.Errorf("%w: upload key is empty", ErrInvalid)
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: decode upload key: %v", ErrInvalid, err)
	}
	if len(decoded) < MinKeyBytes {
		clear(decoded)
		return nil, fmt.Errorf("%w: upload key must be at least %d bytes", ErrInvalid, MinKeyBytes)
	}
	return decoded, nil
}

// LoadKeyFile reads a owner-only regular file containing a base64 HMAC key.
func LoadKeyFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: upload key path is required", ErrInvalid)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat HIL upload key: %w", err)
	}
	if !info.Mode().IsRegular() || privatefile.Check(path) != nil {
		return nil, errors.New("HIL upload key must be a regular file readable only by its owner")
	}
	handle, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open HIL upload key: %w", err)
	}
	defer handle.Close()
	opened, err := handle.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() < 1 || opened.Size() > maxKeyFileBytes ||
		privatefile.CheckFile(handle) != nil {
		return nil, errors.New("HIL upload key changed or exceeds policy bounds")
	}
	encoded, err := io.ReadAll(io.LimitReader(handle, maxKeyFileBytes+1))
	defer clear(encoded)
	if err != nil || int64(len(encoded)) != opened.Size() {
		return nil, errors.New("read HIL upload key")
	}
	return decodeKey(encoded)
}

func validateClaims(claims UploadTokenClaims) (UploadTokenClaims, error) {
	if claims.Version != 1 ||
		strings.TrimSpace(claims.ReservationID) == "" ||
		!tokenRepoPattern.MatchString(claims.Repository) ||
		claims.WorkflowRunID <= 0 ||
		!tokenSHAPattern.MatchString(claims.CommitSHA) ||
		claims.ExpiresAt <= 0 {
		return UploadTokenClaims{}, fmt.Errorf("%w: incomplete upload token claims", ErrInvalid)
	}
	claims.CommitSHA = strings.ToLower(claims.CommitSHA)
	return claims, nil
}

// SignUploadToken marshals and HMAC-SHA256-signs UploadTokenClaims.
func SignUploadToken(key []byte, claims UploadTokenClaims) (string, error) {
	if len(key) < MinKeyBytes {
		return "", fmt.Errorf("%w: HMAC key too short", ErrInvalid)
	}
	norm, err := validateClaims(claims)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(norm)
	if err != nil {
		return "", fmt.Errorf("marshal upload token claims: %w", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := computeTokenMAC(key, payload)
	sig := base64.RawURLEncoding.EncodeToString(mac)
	return payload + "." + sig, nil
}

// VerifyUploadToken verifies signature, structure, and expiration of token at now.
func VerifyUploadToken(key []byte, token string, now time.Time) (UploadTokenClaims, error) {
	if len(key) < MinKeyBytes || len(token) == 0 || len(token) > maxTokenBytes {
		return UploadTokenClaims{}, errInvalidToken
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	payload, sigText, ok := strings.Cut(token, ".")
	if !ok || payload == "" || sigText == "" || strings.Contains(sigText, ".") {
		return UploadTokenClaims{}, errInvalidToken
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(sigText)
	if err != nil {
		return UploadTokenClaims{}, errInvalidToken
	}
	wantMAC := computeTokenMAC(key, payload)
	if !hmac.Equal(gotSig, wantMAC) {
		return UploadTokenClaims{}, errInvalidToken
	}
	rawClaims, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return UploadTokenClaims{}, errInvalidToken
	}
	var claims UploadTokenClaims
	dec := json.NewDecoder(strings.NewReader(string(rawClaims)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&claims); err != nil {
		return UploadTokenClaims{}, errInvalidToken
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return UploadTokenClaims{}, errInvalidToken
	}
	norm, err := validateClaims(claims)
	if err != nil {
		return UploadTokenClaims{}, errInvalidToken
	}
	if now.Unix() >= norm.ExpiresAt {
		return UploadTokenClaims{}, errInvalidToken
	}
	return norm, nil
}

func computeTokenMAC(key []byte, payload string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(uploadTokenTag))
	_, _ = mac.Write([]byte(payload))
	return mac.Sum(nil)
}
