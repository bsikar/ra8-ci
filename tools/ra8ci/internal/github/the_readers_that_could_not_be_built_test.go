// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/bsikar/ra8ci/internal/testprivatefile"
)

// badKeyFiles returns a PEM that is not a key and a path with no file at it.
func badKeyFiles(t *testing.T) []string {
	t.Helper()
	unreadable := filepath.Join(t.TempDir(), "app.pem")
	if err := os.WriteFile(unreadable, []byte(
		"-----BEGIN RSA PRIVATE KEY-----\nnot a key\n-----END RSA PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := testprivatefile.OwnerOnly(unreadable); err != nil {
		t.Fatalf("make %s owner-only: %v", unreadable, err)
	}
	return []string{unreadable, filepath.Join(t.TempDir(), "absent.pem")}
}

// soundKeyFile writes an App key a constructor will accept.
func soundKeyFile(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "app.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key),
	}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := testprivatefile.OwnerOnly(keyPath); err != nil {
		t.Fatalf("make %s owner-only: %v", keyPath, err)
	}
	return keyPath
}
