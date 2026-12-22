// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hilstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func shaHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestStorePutGetIdempotencyAndConflict(t *testing.T) {
	st, err := New(Config{
		RootDir:       filepath.Join(t.TempDir(), "hil-artifacts"),
		MaxFileBytes:  1024,
		MaxTotalBytes: 4096,
		TTL:           time.Hour,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	key := Key{
		Owner: "bsikar",
		Repo:  "ra8-firmware",
		Board: "ek-ra8d2",
		RunID: "12345",
		SHA:   strings.Repeat("Ab", 20),
		Name:  "blink.elf",
	}
	payload := []byte("ELF-PAYLOAD-ONE")
	digest := shaHex(payload)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	res, err := st.Put(key, bytes.NewReader(payload), digest, now)
	if err != nil {
		t.Fatalf("Put() error = %v", err)
	}
	if res.SHA256 != digest || res.SizeBytes != int64(len(payload)) || res.AlreadyExists {
		t.Fatalf("unexpected Put() result: %+v", res)
	}

	// Idempotent repeat upload with same bytes and digest returns AlreadyExists.
	repeat, err := st.Put(key, bytes.NewReader(payload), digest, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("repeat Put() error = %v", err)
	}
	if !repeat.AlreadyExists || repeat.SHA256 != digest {
		t.Fatalf("expected AlreadyExists on identical upload, got %+v", repeat)
	}

	// Overwriting same key with different bytes returns ErrConflict.
	if _, err := st.Put(key, strings.NewReader("DIFFERENT"), "", now.Add(2*time.Minute)); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflict Put() error = %v, want ErrConflict", err)
	}

	// Declared digest mismatch returns ErrDigestMismatch.
	badKey := key
	badKey.Name = "other.elf"
	if _, err := st.Put(badKey, bytes.NewReader(payload), strings.Repeat("0", 64), now); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("bad digest Put() error = %v, want ErrDigestMismatch", err)
	}

	// Exceeding MaxFileBytes returns ErrTooLarge.
	bigKey := key
	bigKey.Name = "big.elf"
	if _, err := st.Put(bigKey, bytes.NewReader(bytes.Repeat([]byte("A"), 1025)), "", now); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized Put() error = %v, want ErrTooLarge", err)
	}

	f, size, gotSHA, _, err := st.Get(key)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	defer f.Close()
	gotBytes, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if size != int64(len(payload)) || gotSHA != digest || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("Get() mismatch: size=%d sha=%s bytes=%q", size, gotSHA, gotBytes)
	}
}

func TestStoreRejectsUnsafeKeys(t *testing.T) {
	badKeys := []Key{
		{Owner: "../etc", Repo: "r", Board: "ek-ra8d2", RunID: "1", SHA: "abcdef1", Name: "a"},
		{Owner: "o", Repo: "a..b", Board: "ek-ra8d2", RunID: "1", SHA: "abcdef1", Name: "a"},
		{Owner: "o", Repo: "r", Board: "A", RunID: "1", SHA: "abcdef1", Name: "a"},
		{Owner: "o", Repo: "r", Board: "ek-ra8d2", RunID: "1", SHA: "nothex", Name: "a"},
		{Owner: "o", Repo: "r", Board: "ek-ra8d2", RunID: "1", SHA: "abcdef1", Name: "a.sha256"},
		{Owner: "o", Repo: "r", Board: "ek-ra8d2", RunID: "1", SHA: "abcdef1", Name: ".tmp-x"},
	}
	for _, k := range badKeys {
		if _, err := ValidateKey(k); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ValidateKey(%+v) error = %v, want ErrInvalid", k, err)
		}
	}
}

func TestStorePruneTTLsAndLRUQuotaByBundle(t *testing.T) {
	st, err := New(Config{
		RootDir:       filepath.Join(t.TempDir(), "hil-artifacts"),
		MaxFileBytes:  1024,
		MaxTotalBytes: 250,
		TTL:           2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	kExpired := Key{Owner: "bsikar", Repo: "ra8-firmware", Board: "ek-ra8d2", RunID: "1", SHA: "1111111", Name: "a.elf"}
	kOldest := Key{Owner: "bsikar", Repo: "ra8-firmware", Board: "ek-ra8d2", RunID: "2", SHA: "2222222", Name: "a.elf"}
	kNewest := Key{Owner: "bsikar", Repo: "ra8-firmware", Board: "ek-ra8d2", RunID: "3", SHA: "3333333", Name: "a.elf"}
	kNewestManifest := Key{Owner: "bsikar", Repo: "ra8-firmware", Board: "ek-ra8d2", RunID: "3", SHA: "3333333", Name: "hil-manifest.json"}

	if _, err := st.Put(kExpired, bytes.NewReader(bytes.Repeat([]byte("x"), 60)), "", t0); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(kOldest, bytes.NewReader(bytes.Repeat([]byte("y"), 80)), "", t0.Add(90*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(kNewest, bytes.NewReader(bytes.Repeat([]byte("z"), 80)), "", t0.Add(150*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(kNewestManifest, bytes.NewReader([]byte(`{"ok":1}`)), "", t0.Add(150*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// Put at t0+150m already pruned expired/over-quota bundles automatically;
	// explicit Prune at t0+3h keeps only kNewest (218 bytes <= 250).
	stats, err := st.Prune(t0.Add(3 * time.Hour))
	if err != nil {
		t.Fatalf("Prune() error = %v", err)
	}
	if stats.RemainingBytes > 250 {
		t.Fatalf("expected RemainingBytes <= 250 after prune, got %+v", stats)
	}
	if _, _, _, _, err := st.Get(kExpired); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired bundle still readable: %v", err)
	}
	if _, _, _, _, err := st.Get(kOldest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("LRU bundle still readable: %v", err)
	}
	f, _, _, _, err := st.Get(kNewest)
	if err != nil {
		t.Fatalf("newest bundle should survive pruning: %v", err)
	}
	_ = f.Close()
	fm, _, _, _, err := st.Get(kNewestManifest)
	if err != nil {
		t.Fatalf("newest bundle manifest should survive atomically: %v", err)
	}
	_ = fm.Close()
}

func TestTokenSignVerifyAndLoadKeyFile(t *testing.T) {
	rawKey := bytes.Repeat([]byte{0x42}, 32)
	b64 := base64.StdEncoding.EncodeToString(rawKey)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "upload.key")
	if err := os.WriteFile(keyPath, []byte(b64+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadKeyFile(keyPath)
	if err != nil {
		t.Fatalf("LoadKeyFile() error = %v", err)
	}
	if !bytes.Equal(loaded, rawKey) {
		t.Fatal("loaded key bytes mismatch")
	}

	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyFile(keyPath); err == nil {
		t.Fatal("world-readable key file was accepted")
	}

	now := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)
	claims := UploadTokenClaims{
		Version:       1,
		ReservationID: "01a2530f-dc99-7943-9382-53475b504a32",
		Repository:    "bsikar/ra8-firmware",
		WorkflowRunID: 998877,
		CommitSHA:     strings.Repeat("ab", 20),
		ExpiresAt:     now.Add(15 * time.Minute).Unix(),
	}
	tok, err := SignUploadToken(loaded, claims)
	if err != nil {
		t.Fatalf("SignUploadToken() error = %v", err)
	}
	got, err := VerifyUploadToken(loaded, tok, now.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("VerifyUploadToken() error = %v", err)
	}
	if got != claims {
		t.Fatalf("VerifyUploadToken() = %+v, want %+v", got, claims)
	}
	if _, err := VerifyUploadToken(loaded, tok, now.Add(15*time.Minute)); !errors.Is(err, errInvalidToken) {
		t.Fatalf("expired token error = %v, want ErrInvalidToken", err)
	}
	if _, err := VerifyUploadToken(loaded, tok+"tamper", now); !errors.Is(err, errInvalidToken) {
		t.Fatalf("tampered token error = %v, want ErrInvalidToken", err)
	}
}
