// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hilstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func w36TestKey(seed byte) []byte {
	k := make([]byte, MinKeyBytes)
	for i := range k {
		k[i] = seed + byte(i)
	}
	return k
}

func w36ValidKey(name string) Key {
	return Key{
		Owner: "bsikar",
		Repo:  "ra8-firmware",
		Board: "ek-ra8d2",
		RunID: "run-w36-1",
		SHA:   strings.Repeat("a", 40),
		Name:  name,
	}
}

func TestHilstoreW36NewAndMaxFileBytes(t *testing.T) {
	if _, err := New(Config{RootDir: ""}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for empty RootDir, got %v", err)
	}
	if _, err := New(Config{RootDir: "relative/path"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for relative RootDir, got %v", err)
	}

	tmp := t.TempDir()
	fileAsRoot := filepath.Join(tmp, "file-not-dir")
	if err := os.WriteFile(fileAsRoot, []byte("x"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if _, err := New(Config{RootDir: fileAsRoot}); err == nil {
		t.Fatal("expected error for file-as-root")
	}

	realDir := filepath.Join(tmp, "real")
	if err := os.MkdirAll(realDir, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	symRoot := filepath.Join(tmp, "sym")
	if err := os.Symlink(realDir, symRoot); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := New(Config{RootDir: symRoot}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for symlink RootDir, got %v", err)
	}

	st, err := New(Config{RootDir: filepath.Join(tmp, "defaults")})
	if err != nil {
		t.Fatalf("New defaults: %v", err)
	}
	if st.MaxFileBytes() != defaultMaxFileBytes {
		t.Fatalf("MaxFileBytes() = %d, want %d", st.MaxFileBytes(), defaultMaxFileBytes)
	}

	stCustom, err := New(Config{RootDir: filepath.Join(tmp, "custom"), MaxFileBytes: 4096})
	if err != nil {
		t.Fatalf("New custom: %v", err)
	}
	if stCustom.MaxFileBytes() != 4096 {
		t.Fatalf("MaxFileBytes() = %d, want 4096", stCustom.MaxFileBytes())
	}
}

func TestHilstoreW36PutGetPruneAndSidecarFallbacks(t *testing.T) {
	var nilStore *Store
	if _, err := nilStore.Put(w36ValidKey("a.elf"), bytes.NewReader([]byte("x")), "", time.Now()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil store Put: got %v", err)
	}
	if _, _, _, _, err := nilStore.Get(w36ValidKey("a.elf")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil store Get: got %v", err)
	}

	root := filepath.Join(t.TempDir(), "hil")
	st, err := New(Config{
		RootDir:       root,
		MaxFileBytes:  64,
		MaxTotalBytes: 220,
		TTL:           2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	k := w36ValidKey("blink.elf")
	if _, err := st.Put(k, nil, "", time.Now()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil reader: got %v", err)
	}
	if _, err := st.Put(k, bytes.NewReader([]byte("abc")), "not-a-sha", time.Now()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad expected sha: got %v", err)
	}
	if _, err := st.Put(w36ValidKey("bad.sha256"), bytes.NewReader([]byte("abc")), "", time.Now()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("reserved .sha256 name: got %v", err)
	}
	if _, err := st.Put(w36ValidKey(".tmp-x"), bytes.NewReader([]byte("abc")), "", time.Now()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("reserved .tmp- name: got %v", err)
	}
	if _, err := st.Put(k, bytes.NewReader(bytes.Repeat([]byte("z"), 65)), "", time.Now()); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized Put: got %v", err)
	}
	if _, err := st.Put(k, bytes.NewReader([]byte("abc")), strings.Repeat("0", 64), time.Now()); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("digest mismatch: got %v", err)
	}

	baseNow := time.Now().UTC().Truncate(time.Second)
	payload := bytes.Repeat([]byte("A"), 32)
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	res1, err := st.Put(k, bytes.NewReader(payload), strings.ToUpper(hexSum), baseNow)
	if err != nil || res1.AlreadyExists || res1.SHA256 != hexSum || res1.SizeBytes != 32 {
		t.Fatalf("first Put unexpected: res=%+v err=%v", res1, err)
	}
	res2, err := st.Put(k, bytes.NewReader(payload), hexSum, time.Time{})
	if err != nil || !res2.AlreadyExists || res2.SHA256 != hexSum {
		t.Fatalf("idempotent Put unexpected: res=%+v err=%v", res2, err)
	}
	if _, err := st.Put(k, bytes.NewReader([]byte("different-payload")), "", baseNow); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflict Put: got %v", err)
	}

	sidecar := st.sidecarPath(k)
	if err := os.WriteFile(sidecar, []byte("corrupt-not-hex\n"), 0o640); err != nil {
		t.Fatalf("corrupt sidecar: %v", err)
	}
	rc, gotSize, gotDigest, _, err := st.Get(k)
	if err != nil {
		t.Fatalf("Get with corrupt sidecar: %v", err)
	}
	gotBody, _ := io.ReadAll(rc)
	_ = rc.Close()
	if gotSize != 32 || gotDigest != hexSum || !bytes.Equal(gotBody, payload) {
		t.Fatalf("Get mismatch: size=%d digest=%s", gotSize, gotDigest)
	}

	_ = os.Remove(sidecar)
	if err := os.Symlink(st.artifactPath(k), sidecar); err != nil {
		t.Fatalf("symlink sidecar: %v", err)
	}
	if _, ok := readBoundedSidecar(sidecar); ok {
		t.Fatal("expected symlink sidecar to be rejected")
	}
	_ = os.Remove(sidecar)

	if _, _, _, _, err := st.Get(w36ValidKey("missing.elf")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing Get: got %v", err)
	}
	if _, _, _, _, err := st.Get(Key{Owner: "../bad"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid key Get: got %v", err)
	}

	kDir := w36ValidKey("subdir.elf")
	if err := os.MkdirAll(st.artifactPath(kDir), 0o750); err != nil {
		t.Fatalf("mkdir artifact dir: %v", err)
	}
	if _, err := readOrHashDigest(st.artifactPath(kDir), st.sidecarPath(kDir), 64); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-regular readOrHashDigest: got %v", err)
	}
	_ = os.RemoveAll(st.artifactPath(kDir))

	staleRootTmp := filepath.Join(root, ".tmp-stale-root")
	if err := os.WriteFile(staleRootTmp, []byte("tmp"), 0o600); err != nil {
		t.Fatalf("write stale root tmp: %v", err)
	}
	oldTime := baseNow.Add(-3 * time.Hour)
	_ = os.Chtimes(staleRootTmp, oldTime, oldTime)

	staleBundleTmp := filepath.Join(st.bundleDir(k), ".tmp-stale-bundle")
	if err := os.WriteFile(staleBundleTmp, []byte("tmp"), 0o600); err != nil {
		t.Fatalf("write stale bundle tmp: %v", err)
	}
	_ = os.Chtimes(staleBundleTmp, oldTime, oldTime)

	k2 := w36ValidKey("b2.elf")
	k2.RunID = "run-w36-2"
	if _, err := st.Put(k2, bytes.NewReader(bytes.Repeat([]byte("B"), 40)), "", baseNow.Add(10*time.Minute)); err != nil {
		t.Fatalf("Put k2: %v", err)
	}
	k3 := w36ValidKey("b3.elf")
	k3.RunID = "run-w36-3"
	if _, err := st.Put(k3, bytes.NewReader(bytes.Repeat([]byte("C"), 45)), "", baseNow.Add(20*time.Minute)); err != nil {
		t.Fatalf("Put k3: %v", err)
	}

	stats, err := st.Prune(baseNow.Add(30 * time.Minute))
	if err != nil {
		t.Fatalf("Prune quota: %v", err)
	}
	if stats.RemainingBytes > 220 {
		t.Fatalf("unexpected quota Prune stats: %+v", stats)
	}
	if _, err := os.Stat(staleRootTmp); !os.IsNotExist(err) {
		t.Fatalf("expected stale root tmp removed, err=%v", err)
	}

	statsAll, err := st.Prune(baseNow.Add(5 * time.Hour))
	if err != nil {
		t.Fatalf("Prune TTL: %v", err)
	}
	if statsAll.RemainingBytes != 0 {
		t.Fatalf("expected 0 remaining after TTL expiry, got %+v", statsAll)
	}
}

func TestHilstoreW36TokenAndLoadKeyFileBranches(t *testing.T) {
	if _, err := decodeKey([]byte("   ")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty decodeKey: got %v", err)
	}
	if _, err := decodeKey([]byte("not-valid-base64!!!")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad b64 decodeKey: got %v", err)
	}
	shortB64 := base64.StdEncoding.EncodeToString([]byte("short"))
	if _, err := decodeKey([]byte(shortB64)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("short decodeKey: got %v", err)
	}

	if _, err := LoadKeyFile(""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty LoadKeyFile: got %v", err)
	}
	tmp := t.TempDir()
	if _, err := LoadKeyFile(filepath.Join(tmp, "missing.key")); err == nil {
		t.Fatal("expected error for missing key file")
	}
	if _, err := LoadKeyFile(tmp); err == nil {
		t.Fatal("expected error for directory key file")
	}

	keyBytes := w36TestKey(0x10)
	keyPath := filepath.Join(tmp, "upload.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(keyBytes)+"\n"), 0o644); err != nil {
		t.Fatalf("write 0644 key: %v", err)
	}
	if _, err := LoadKeyFile(keyPath); err == nil {
		t.Fatal("expected error for 0644 non-private key file")
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatalf("chmod 0600: %v", err)
	}
	loaded, err := LoadKeyFile(keyPath)
	if err != nil || !bytes.Equal(loaded, keyBytes) {
		t.Fatalf("LoadKeyFile valid failed: err=%v len=%d", err, len(loaded))
	}

	bigPath := filepath.Join(tmp, "big.key")
	if err := os.WriteFile(bigPath, bytes.Repeat([]byte("A"), maxKeyFileBytes+16), 0o600); err != nil {
		t.Fatalf("write big key: %v", err)
	}
	if _, err := LoadKeyFile(bigPath); err == nil {
		t.Fatal("expected error for oversized key file")
	}

	validClaims := UploadTokenClaims{
		Version:       1,
		ReservationID: "res-w36",
		Repository:    "bsikar/ra8-firmware",
		WorkflowRunID: 99,
		CommitSHA:     strings.Repeat("F", 40),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}
	if _, err := SignUploadToken([]byte("short"), validClaims); !errors.Is(err, ErrInvalid) {
		t.Fatalf("short key sign: got %v", err)
	}
	badClaims := []UploadTokenClaims{
		{Version: 2, ReservationID: "r", Repository: "a/b", WorkflowRunID: 1, CommitSHA: strings.Repeat("a", 40), ExpiresAt: 10},
		{Version: 1, ReservationID: " ", Repository: "a/b", WorkflowRunID: 1, CommitSHA: strings.Repeat("a", 40), ExpiresAt: 10},
		{Version: 1, ReservationID: "r", Repository: "invalid", WorkflowRunID: 1, CommitSHA: strings.Repeat("a", 40), ExpiresAt: 10},
		{Version: 1, ReservationID: "r", Repository: "a/b", WorkflowRunID: 0, CommitSHA: strings.Repeat("a", 40), ExpiresAt: 10},
		{Version: 1, ReservationID: "r", Repository: "a/b", WorkflowRunID: 1, CommitSHA: "short", ExpiresAt: 10},
		{Version: 1, ReservationID: "r", Repository: "a/b", WorkflowRunID: 1, CommitSHA: strings.Repeat("a", 40), ExpiresAt: 0},
	}
	for i, c := range badClaims {
		if _, err := SignUploadToken(keyBytes, c); !errors.Is(err, ErrInvalid) {
			t.Fatalf("badClaims[%d]: got %v", i, err)
		}
	}

	tok, err := SignUploadToken(keyBytes, validClaims)
	if err != nil {
		t.Fatalf("SignUploadToken: %v", err)
	}
	got, err := VerifyUploadToken(keyBytes, tok, time.Time{})
	if err != nil || got.CommitSHA != strings.Repeat("f", 40) {
		t.Fatalf("VerifyUploadToken valid: got=%+v err=%v", got, err)
	}

	if _, err := VerifyUploadToken([]byte("short"), tok, time.Now()); err == nil {
		t.Fatal("expected error for short key")
	}
	if _, err := VerifyUploadToken(keyBytes, "", time.Now()); err == nil {
		t.Fatal("expected error for empty token")
	}
	if _, err := VerifyUploadToken(keyBytes, strings.Repeat("a", maxTokenBytes+1), time.Now()); err == nil {
		t.Fatal("expected error for oversized token")
	}
	if _, err := VerifyUploadToken(keyBytes, "nodot", time.Now()); err == nil {
		t.Fatal("expected error for missing dot")
	}
	if _, err := VerifyUploadToken(keyBytes, "a.b.c", time.Now()); err == nil {
		t.Fatal("expected error for extra dot")
	}
	if _, err := VerifyUploadToken(keyBytes, "abc.!!!", time.Now()); err == nil {
		t.Fatal("expected error for invalid sig b64")
	}
	if _, err := VerifyUploadToken(w36TestKey(0x99), tok, time.Now()); err == nil {
		t.Fatal("expected error for wrong key MAC")
	}
	if _, err := VerifyUploadToken(keyBytes, tok, time.Unix(validClaims.ExpiresAt, 0)); err == nil {
		t.Fatal("expected error for expired token")
	}

	signRaw := func(raw string) string {
		p := base64.RawURLEncoding.EncodeToString([]byte(raw))
		return p + "." + base64.RawURLEncoding.EncodeToString(computeTokenMAC(keyBytes, p))
	}
	for _, raw := range []string{
		"{not-json",
		`{"v":1,"res":"r","repo":"a/b","run":1,"sha":"` + strings.Repeat("a", 40) + `","exp":9999999999,"extra":1}`,
		`{"v":1,"res":"r","repo":"a/b","run":1,"sha":"` + strings.Repeat("a", 40) + `","exp":9999999999}{"x":1}`,
		`{"v":9,"res":"r","repo":"a/b","run":1,"sha":"` + strings.Repeat("a", 40) + `","exp":9999999999}`,
	} {
		if _, err := VerifyUploadToken(keyBytes, signRaw(raw), time.Unix(100, 0)); err == nil {
			t.Fatalf("expected VerifyUploadToken rejection for %s", raw)
		}
	}
	badPayload := "!!!not-b64!!!"
	badPayloadTok := badPayload + "." + base64.RawURLEncoding.EncodeToString(computeTokenMAC(keyBytes, badPayload))
	if _, err := VerifyUploadToken(keyBytes, badPayloadTok, time.Unix(100, 0)); err == nil {
		t.Fatal("expected rejection for invalid base64 payload")
	}
}

func TestHilstoreW36ConcurrentPutGetPruneRace(t *testing.T) {
	st, err := New(Config{
		RootDir:       filepath.Join(t.TempDir(), "race"),
		MaxFileBytes:  4096,
		MaxTotalBytes: 2048,
		TTL:           time.Hour,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	now := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 12; i++ {
				k := w36ValidKey(fmt.Sprintf("fw-%d.elf", i%4))
				k.RunID = fmt.Sprintf("run-%d", (id+i)%6)
				body := []byte(fmt.Sprintf("payload-run-%s-name-%s", k.RunID, k.Name))
				if _, err := st.Put(k, bytes.NewReader(body), "", now.Add(time.Duration(i)*time.Minute)); err != nil {
					if !errors.Is(err, ErrConflict) {
						t.Errorf("Put unexpected err: %v", err)
					}
				}
				if rc, _, _, _, err := st.Get(k); err == nil {
					_, _ = io.ReadAll(rc)
					_ = rc.Close()
				}
				if i%4 == 0 {
					_, _ = st.Prune(now.Add(time.Duration(i) * time.Minute))
				}
			}
		}(g)
	}
	wg.Wait()
}

func FuzzHilstoreVerifyTokenW36(f *testing.F) {
	key := w36TestKey(0x42)
	validTok, _ := SignUploadToken(key, UploadTokenClaims{
		Version:       1,
		ReservationID: "res-1",
		Repository:    "bsikar/ra8-firmware",
		WorkflowRunID: 7,
		CommitSHA:     strings.Repeat("b", 40),
		ExpiresAt:     2_000_000_000,
	})
	f.Add(validTok, int64(1_700_000_000))
	f.Add("", int64(0))
	f.Add("abc.def", int64(100))
	f.Add("a.b.c", int64(100))

	f.Fuzz(func(t *testing.T, tok string, unixNow int64) {
		claims, err := VerifyUploadToken(key, tok, time.Unix(unixNow, 0))
		if err == nil {
			if claims.Version != 1 || claims.WorkflowRunID <= 0 || claims.ExpiresAt <= unixNow {
				t.Fatalf("VerifyUploadToken returned invalid claims: %+v at %d", claims, unixNow)
			}
		}
	})
}

func FuzzHilstoreValidateKeyW36(f *testing.F) {
	f.Add("bsikar", "ra8-firmware", "ek-ra8d2", "run-1", strings.Repeat("a", 40), "app.elf")
	f.Add("../etc", "ra8-firmware", "ek-ra8d2", "run-1", strings.Repeat("a", 40), "app.elf")
	f.Add("bsikar", "ra8-firmware", "ek-ra8d2", "run-1", strings.Repeat("a", 40), "app.elf.sha256")
	f.Add("bsikar", "ra8-firmware", "ek-ra8d2", "run-1", strings.Repeat("a", 40), ".tmp-abc")

	f.Fuzz(func(t *testing.T, owner, repo, board, runID, sha, name string) {
		norm, err := ValidateKey(Key{
			Owner: owner,
			Repo:  repo,
			Board: board,
			RunID: runID,
			SHA:   sha,
			Name:  name,
		})
		if err == nil {
			for _, seg := range []string{norm.Owner, norm.Repo, norm.Board, norm.RunID, norm.SHA, norm.Name} {
				if strings.Contains(seg, "..") || strings.ContainsAny(seg, "/\\\x00") {
					t.Fatalf("ValidateKey accepted unsafe segment %q", seg)
				}
			}
			if norm.SHA != strings.ToLower(norm.SHA) {
				t.Fatalf("ValidateKey did not lowercase SHA %q", norm.SHA)
			}
		}
	})
}
