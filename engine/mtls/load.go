// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package mtls

import (
	"crypto/tls"
	"fmt"
	"io"
	"os"
	"time"
)

const (
	maxCertPEMBytes int64 = 1 << 20
	maxKeyPEMBytes  int64 = 256 << 10
)

func loadBoundedKeyPair(certFile, keyFile string) (tls.Certificate, error) {
	certHandle, err := os.Open(certFile)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%w: open certificate %s: %v", ErrIdentity, certFile, err)
	}
	defer certHandle.Close()
	certInfo, err := certHandle.Stat()
	if err != nil || !certInfo.Mode().IsRegular() || certInfo.Size() > maxCertPEMBytes {
		return tls.Certificate{}, fmt.Errorf("%w: certificate %s must be a regular file of at most 1 MiB", ErrIdentity, certFile)
	}
	certPEM, err := io.ReadAll(io.LimitReader(certHandle, maxCertPEMBytes+1))
	if err != nil || int64(len(certPEM)) > maxCertPEMBytes {
		return tls.Certificate{}, fmt.Errorf("%w: read certificate %s exceeds size limit", ErrIdentity, certFile)
	}

	keyHandle, err := os.Open(keyFile)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%w: open private key %s: %v", ErrIdentity, keyFile, err)
	}
	defer keyHandle.Close()
	if err := checkPrivateKeyFileAccess(keyHandle, keyFile); err != nil {
		return tls.Certificate{}, err
	}
	keyInfo, err := keyHandle.Stat()
	if err != nil || !keyInfo.Mode().IsRegular() || keyInfo.Size() > maxKeyPEMBytes {
		return tls.Certificate{}, fmt.Errorf("%w: private key %s must be a regular file of at most 256 KiB", ErrIdentity, keyFile)
	}
	keyPEM, err := io.ReadAll(io.LimitReader(keyHandle, maxKeyPEMBytes+1))
	defer clear(keyPEM)
	if err != nil || int64(len(keyPEM)) > maxKeyPEMBytes {
		return tls.Certificate{}, fmt.Errorf("%w: read private key %s exceeds size limit", ErrIdentity, keyFile)
	}

	identity, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%w: load key pair: %v", ErrIdentity, err)
	}
	return identity, nil
}

// LoadClientIdentity reads a key pair from disk and refuses one this process
// must not present as its own client identity.
//
// tls.LoadX509KeyPair on its own answers one question: does this key match
// this certificate. Every caller in this tree that loads an identity has to
// ask the rest of the questions too, and a caller that forgets gets an opaque
// handshake failure at the first request instead of a refusal naming the
// certificate. Pairing the load with the check in one call is what keeps a
// new call site from starting out with only half of it.
func LoadClientIdentity(certFile, keyFile string, now time.Time) (tls.Certificate, error) {
	if certFile == "" || keyFile == "" {
		return tls.Certificate{}, fmt.Errorf("%w: a certificate path and a key path are both required", ErrIdentity)
	}
	// Before parsing: validate permissions on the already-open key descriptor so
	// the same inode checked for owner-only mode is the one parsed into TLS, and
	// clear the temporary PEM key buffer before returning.
	identity, err := loadBoundedKeyPair(certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := ValidateClientIdentity(identity, now); err != nil {
		return tls.Certificate{}, err
	}
	return identity, nil
}

// LoadServerIdentity reads a key pair from disk and refuses one this process
// must not present as its own server identity. Same pairing as
// LoadClientIdentity, for the same reason: a call site that loads without
// checking gets a handshake failure instead of a refusal naming the
// certificate.
func LoadServerIdentity(certFile, keyFile string, now time.Time) (tls.Certificate, error) {
	if certFile == "" || keyFile == "" {
		return tls.Certificate{}, fmt.Errorf("%w: a certificate path and a key path are both required", ErrIdentity)
	}
	// Same reading as the client side: validate permissions on the open key
	// descriptor and zero the temporary PEM key buffer after parsing.
	identity, err := loadBoundedKeyPair(certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := ValidateServerIdentity(identity, now); err != nil {
		return tls.Certificate{}, err
	}
	return identity, nil
}
