// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package neutral

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/testprivatefile"
)

func writePaddedProfile(t *testing.T, path string, size int) []byte {
	t.Helper()
	base, err := json.Marshal(validProfileFixture())
	if err != nil || len(base) < 2 || base[len(base)-1] != '}' {
		t.Fatalf("marshal valid profile: %v", err)
	}
	pad := size - len(base)
	if pad < 0 {
		t.Fatalf("size %d smaller than %d-byte profile", size, len(base))
	}
	raw := make([]byte, 0, size)
	raw = append(raw, base[:len(base)-1]...)
	raw = append(raw, strings.Repeat(" ", pad)...)
	raw = append(raw, '}')
	if len(raw) != size {
		t.Fatalf("built %d bytes, want %d", len(raw), size)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := testprivatefile.OwnerOnly(path); err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestLoadProfileAtMaxProfileBytesAndOnePast(t *testing.T) {
	dir := t.TempDir()
	atPath := filepath.Join(dir, "at-limit.json")
	raw := writePaddedProfile(t, atPath, MaxProfileBytes)
	profile, digest, err := LoadProfile(atPath)
	if err != nil || profile.BoardID != "ek-ra8d2" {
		t.Fatalf("profile at %d bytes rejected: profile=%+v err=%v", MaxProfileBytes, profile, err)
	}
	sum := sha256.Sum256(raw)
	if digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("digest = %s, want %x", digest, sum)
	}

	overPath := filepath.Join(dir, "one-past.json")
	writePaddedProfile(t, overPath, MaxProfileBytes+1)
	if _, _, err := LoadProfile(overPath); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("profile at %d bytes got %v, want ErrInvalidProfile", MaxProfileBytes+1, err)
	}
}
