// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeTestMTLSBundle(t *testing.T, notAfter time.Time) (certPath, keyPath, caPath string) {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-tf-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caPath = filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644); err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "test-tf-client"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	certPath = filepath.Join(dir, "client.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPath = filepath.Join(dir, "client.key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, caPath
}

func TestProvisionHTTPBackendEnvAndOverlayConcurrency(t *testing.T) {
	certPath, keyPath, caPath := writeTestMTLSBundle(t, time.Now().UTC().Add(24*time.Hour))
	resID := "0195f000-0000-7000-8000-000000000070"
	validCfg := HTTPBackendConfig{
		ServerURL:             "https://ci.example.invalid:8443",
		ReservationID:         resID,
		ClientCertificateFile: certPath,
		ClientPrivateKeyFile:  keyPath,
		ServerCABundleFile:    caPath,
		OperationTimeout:      5 * time.Minute,
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			env, err := httpBackendEnvironment(validCfg)
			if err != nil {
				t.Errorf("httpBackendEnvironment valid: %v", err)
				return
			}
			merged, err := overlayEnvironment(
				[]string{"PATH=/usr/bin", "TF_DATA_DIR=/tmp/d", "TF_VAR_sneaky=1", "TF_HTTP_ADDRESS=http://evil"},
				env,
			)
			if err != nil {
				t.Errorf("overlayEnvironment: %v", err)
				return
			}
			for _, kv := range merged {
				if strings.HasPrefix(kv, "TF_VAR_sneaky=") || kv == "TF_HTTP_ADDRESS=http://evil" {
					t.Errorf("overlayEnvironment leaked inherited override %q", kv)
				}
			}
		}()
	}
	wg.Wait()

	// Reject malformed URLs, missing port, HTTP scheme, query/fragment, bad reservation ID, short-lived certs.
	badURLs := []string{
		"",
		"http://ci.example.invalid:8443",
		"https://ci.example.invalid",
		"https://user:pass@ci.example.invalid:8443",
		"https://ci.example.invalid:8443?x=1",
		"https://ci.example.invalid:8443#frag",
		"https://ci.example.invalid:8443/../escape",
	}
	for _, u := range badURLs {
		cfg := validCfg
		cfg.ServerURL = u
		if _, err := httpBackendEnvironment(cfg); err == nil {
			t.Fatalf("httpBackendEnvironment must reject URL %q", u)
		}
	}
	badIDCfg := validCfg
	badIDCfg.ReservationID = "not-a-uuid"
	if _, err := httpBackendEnvironment(badIDCfg); err == nil {
		t.Fatal("httpBackendEnvironment must reject invalid reservation ID")
	}

	// Certificate expiring before OperationTimeout must fail.
	shortCert, shortKey, shortCA := writeTestMTLSBundle(t, time.Now().UTC().Add(30*time.Second))
	shortCfg := validCfg
	shortCfg.ClientCertificateFile = shortCert
	shortCfg.ClientPrivateKeyFile = shortKey
	shortCfg.ServerCABundleFile = shortCA
	shortCfg.OperationTimeout = 10 * time.Minute
	if _, err := httpBackendEnvironment(shortCfg); err == nil {
		t.Fatal("httpBackendEnvironment must reject certificate expiring before OperationTimeout")
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(keyPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := httpBackendEnvironment(validCfg); err == nil {
			t.Fatal("httpBackendEnvironment must reject world-readable private key")
		}
	}

	// overlayEnvironment boundary errors.
	if _, err := overlayEnvironment([]string{"NO_EQUALS"}, nil); err == nil {
		t.Fatal("overlayEnvironment must reject malformed entry")
	}
	if _, err := overlayEnvironment([]string{"A=1", "A=2"}, nil); err == nil {
		t.Fatal("overlayEnvironment must reject duplicate base key")
	}
}

func FuzzProvisionOverlayAndBackendURL(f *testing.F) {
	f.Add("https://ci.example.invalid:8443", "TF_VAR_a=1", "TF_IN_AUTOMATION=1")
	f.Add("http://example.invalid:80", "BAD KEY=1", "A=2")
	f.Add("https://127.0.0.1:443", "TF_DATA_DIR=/x", "TF_HTTP_RETRY_MAX=1")

	f.Fuzz(func(t *testing.T, serverURL, baseKV, overlayKV string) {
		_, _ = httpBackendEnvironment(HTTPBackendConfig{
			ServerURL:             serverURL,
			ReservationID:         "0195f000-0000-7000-8000-000000000070",
			ClientCertificateFile: "/nonexistent/cert",
			ClientPrivateKeyFile:  "/nonexistent/key",
			ServerCABundleFile:    "/nonexistent/ca",
		})
		_, _ = overlayEnvironment([]string{baseKV}, []string{overlayKV})
	})
}
