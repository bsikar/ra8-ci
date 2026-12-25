// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package mtls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestLoadIdentityRejectsOversizedAndWorldReadableKey(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-mtls-client"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPath := filepath.Join(dir, "client.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPath := filepath.Join(dir, "client.key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	if _, err := LoadClientIdentity(certPath, keyPath, now); err != nil {
		t.Fatalf("LoadClientIdentity valid pair failed: %v", err)
	}

	// Oversized key PEM (> 256 KiB) must be refused before parsing.
	bigKey := filepath.Join(dir, "big.key")
	if err := os.WriteFile(bigKey, bytes.Repeat([]byte("A"), int(maxKeyPEMBytes)+64), 0o600); err != nil {
		t.Fatalf("write big key: %v", err)
	}
	if _, err := LoadClientIdentity(certPath, bigKey, now); !errors.Is(err, ErrIdentity) {
		t.Fatalf("oversized key err = %v, want ErrIdentity", err)
	}

	// Oversized cert PEM (> 1 MiB) must be refused before parsing.
	bigCert := filepath.Join(dir, "big.pem")
	if err := os.WriteFile(bigCert, bytes.Repeat([]byte("A"), int(maxCertPEMBytes)+64), 0o644); err != nil {
		t.Fatalf("write big cert: %v", err)
	}
	if _, err := LoadClientIdentity(bigCert, keyPath, now); !errors.Is(err, ErrIdentity) {
		t.Fatalf("oversized cert err = %v, want ErrIdentity", err)
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(keyPath, 0o644); err != nil {
			t.Fatalf("chmod key: %v", err)
		}
		if _, err := LoadClientIdentity(certPath, keyPath, now); !errors.Is(err, ErrIdentity) {
			t.Fatalf("world-readable key err = %v, want ErrIdentity", err)
		}
	}
}
