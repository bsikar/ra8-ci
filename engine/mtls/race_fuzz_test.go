// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package mtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type certSpec struct {
	cn       string
	isCA     bool
	maxPath  int
	setPath  bool
	ku       x509.KeyUsage
	eku      []x509.ExtKeyUsage
	notBef   time.Time
	notAft   time.Time
	extraExt []pkix.Extension
}

func makeCert(t *testing.T, spec certSpec, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, []byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano() + 1),
		Subject:               pkix.Name{CommonName: spec.cn},
		NotBefore:             spec.notBef,
		NotAfter:              spec.notAft,
		BasicConstraintsValid: true,
		IsCA:                  spec.isCA,
		MaxPathLen:            -1,
		KeyUsage:              spec.ku,
		ExtKeyUsage:           spec.eku,
		ExtraExtensions:       spec.extraExt,
	}
	if spec.setPath {
		tmpl.MaxPathLen = spec.maxPath
		tmpl.MaxPathLenZero = spec.maxPath == 0
	}
	signerCert := tmpl
	signerKey := key
	if parent != nil {
		signerCert = parent
		signerKey = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatalf("create cert %s: %v", spec.cn, err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert %s: %v", spec.cn, err)
	}
	return parsed, der, key
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestIdentityValidationChainsAndLoaders(t *testing.T) {
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	validWindow := func(s *certSpec) {
		s.notBef = now.Add(-time.Hour)
		s.notAft = now.Add(24 * time.Hour)
	}

	// Nil / empty helpers.
	if Fingerprint(nil) != "" {
		t.Fatalf("Fingerprint(nil) must be empty")
	}
	if _, err := Leaf(tls.Certificate{}); !errors.Is(err, ErrIdentity) {
		t.Fatalf("empty Leaf expected ErrIdentity, got %v", err)
	}
	if _, err := Leaf(tls.Certificate{Certificate: [][]byte{[]byte("bad-der")}}); !errors.Is(err, ErrIdentity) {
		t.Fatalf("corrupt Leaf expected ErrIdentity, got %v", err)
	}
	if _, err := LoadClientIdentity("", "k", now); !errors.Is(err, ErrIdentity) {
		t.Fatalf("empty cert path must fail")
	}
	if _, err := LoadServerIdentity("c", "", now); !errors.Is(err, ErrIdentity) {
		t.Fatalf("empty key path must fail")
	}

	// Build Root -> Inter1 -> Inter2 -> Leaf chains.
	rootSpec := certSpec{cn: "ra8-root", isCA: true, ku: x509.KeyUsageCertSign}
	validWindow(&rootSpec)
	root, rootDER, rootKey := makeCert(t, rootSpec, nil, nil)

	interSpec := certSpec{cn: "ra8-inter", isCA: true, ku: x509.KeyUsageCertSign}
	validWindow(&interSpec)
	inter, interDER, interKey := makeCert(t, interSpec, root, rootKey)

	clientSpec := certSpec{
		cn:  "ra8-client",
		ku:  x509.KeyUsageDigitalSignature,
		eku: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	validWindow(&clientSpec)
	clientLeaf, clientDER, clientKey := makeCert(t, clientSpec, inter, interKey)

	serverSpec := certSpec{
		cn:  "ra8-server",
		ku:  x509.KeyUsageDigitalSignature,
		eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	validWindow(&serverSpec)
	serverLeaf, serverDER, serverKey := makeCert(t, serverSpec, inter, interKey)

	clientID := tls.Certificate{Certificate: [][]byte{clientDER, interDER}, PrivateKey: clientKey}
	serverID := tls.Certificate{Certificate: [][]byte{serverDER, interDER}, PrivateKey: serverKey}

	if err := ValidateClientIdentity(clientID, now); err != nil {
		t.Fatalf("valid client chain failed: %v", err)
	}
	if err := ValidateServerIdentity(serverID, now); err != nil {
		t.Fatalf("valid server chain failed: %v", err)
	}
	if len(Fingerprint(clientLeaf)) != 64 || len(Fingerprint(serverLeaf)) != 64 {
		t.Fatalf("unexpected fingerprint length")
	}

	// Wrong role EKU rejected.
	if err := ValidateClientIdentity(serverID, now); !errors.Is(err, ErrIdentity) {
		t.Fatalf("server cert as client must fail, got %v", err)
	}
	if err := ValidateServerIdentity(clientID, now); !errors.Is(err, ErrIdentity) {
		t.Fatalf("client cert as server must fail, got %v", err)
	}

	// CA as leaf rejected.
	caAsLeaf := tls.Certificate{Certificate: [][]byte{rootDER}, PrivateKey: rootKey}
	if err := ValidateClientIdentity(caAsLeaf, now); !errors.Is(err, ErrIdentity) {
		t.Fatalf("CA as client leaf must fail")
	}
	if err := ValidateServerIdentity(caAsLeaf, now); !errors.Is(err, ErrIdentity) {
		t.Fatalf("CA as server leaf must fail")
	}

	// Validity window edges: before NotBefore and at/after NotAfter.
	if err := ValidateClientIdentity(clientID, now.Add(-2*time.Hour)); !errors.Is(err, ErrIdentity) {
		t.Fatalf("not-yet-valid client must fail")
	}
	if err := ValidateClientIdentity(clientID, now.Add(24*time.Hour)); !errors.Is(err, ErrIdentity) {
		t.Fatalf("expired client must fail")
	}
	if err := ValidateServerIdentity(serverID, now.Add(-2*time.Hour)); !errors.Is(err, ErrIdentity) {
		t.Fatalf("not-yet-valid server must fail")
	}
	if err := ValidateServerIdentity(serverID, now.Add(24*time.Hour)); !errors.Is(err, ErrIdentity) {
		t.Fatalf("expired server must fail")
	}

	// Missing KeyUsageDigitalSignature rejected.
	noSigSpec := certSpec{cn: "no-sig", ku: x509.KeyUsageKeyEncipherment, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}
	validWindow(&noSigSpec)
	_, noSigDER, noSigKey := makeCert(t, noSigSpec, inter, interKey)
	if err := ValidateClientIdentity(tls.Certificate{Certificate: [][]byte{noSigDER}, PrivateKey: noSigKey}, now); !errors.Is(err, ErrIdentity) {
		t.Fatalf("missing digital signature usage must fail")
	}
	if err := ValidateServerIdentity(tls.Certificate{Certificate: [][]byte{noSigDER}, PrivateKey: noSigKey}, now); !errors.Is(err, ErrIdentity) {
		t.Fatalf("missing digital signature usage on server must fail")
	}

	// Unhandled critical extension rejected.
	critExt := []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 99}, Critical: true, Value: []byte{5, 0}}}
	critSpec := clientSpec
	critSpec.extraExt = critExt
	_, critDER, critKey := makeCert(t, critSpec, inter, interKey)
	if err := ValidateClientIdentity(tls.Certificate{Certificate: [][]byte{critDER}, PrivateKey: critKey}, now); !errors.Is(err, ErrIdentity) {
		t.Fatalf("unhandled critical extension must fail")
	}

	// Unverifiable signature algorithm direct check.
	for _, alg := range []x509.SignatureAlgorithm{x509.UnknownSignatureAlgorithm, x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1} {
		if err := checkSignatureIsVerifiable(&x509.Certificate{SignatureAlgorithm: alg}, "leaf", "client"); !errors.Is(err, ErrIdentity) {
			t.Errorf("signature algorithm %v must fail", alg)
		}
	}

	// Chain validation failures: non-CA link, non-signing CA link, expired link, wrong issuer, pathLenConstraint exceeded.
	if err := ValidateClientIdentity(tls.Certificate{Certificate: [][]byte{clientDER, serverDER}, PrivateKey: clientKey}, now); !errors.Is(err, ErrIdentity) {
		t.Fatalf("non-CA intermediate must fail")
	}

	noCertSignSpec := certSpec{cn: "no-sign-ca", isCA: true, ku: x509.KeyUsageCRLSign}
	validWindow(&noCertSignSpec)
	_, noCertSignDER, _ := makeCert(t, noCertSignSpec, root, rootKey)
	if err := ValidateClientIdentity(tls.Certificate{Certificate: [][]byte{clientDER, noCertSignDER}, PrivateKey: clientKey}, now); !errors.Is(err, ErrIdentity) {
		t.Fatalf("CA without KeyUsageCertSign in chain must fail")
	}

	expInterSpec := certSpec{cn: "exp-inter", isCA: true, ku: x509.KeyUsageCertSign, notBef: now.Add(-48 * time.Hour), notAft: now.Add(-time.Hour)}
	_, expInterDER, _ := makeCert(t, expInterSpec, root, rootKey)
	if err := ValidateClientIdentity(tls.Certificate{Certificate: [][]byte{clientDER, expInterDER}, PrivateKey: clientKey}, now); !errors.Is(err, ErrIdentity) {
		t.Fatalf("expired intermediate must fail")
	}

	// Unrelated CA (wrong subject) -> broken path.
	otherCASpec := certSpec{cn: "unrelated-ca", isCA: true, ku: x509.KeyUsageCertSign}
	validWindow(&otherCASpec)
	_, otherCADER, _ := makeCert(t, otherCASpec, nil, nil)
	if err := ValidateClientIdentity(tls.Certificate{Certificate: [][]byte{clientDER, otherCADER}, PrivateKey: clientKey}, now); !errors.Is(err, ErrIdentity) {
		t.Fatalf("unrelated CA in chain must fail path check")
	}

	// Same subject name as real intermediate, different key -> signature check fails.
	spoofInterSpec := certSpec{cn: "ra8-inter", isCA: true, ku: x509.KeyUsageCertSign}
	validWindow(&spoofInterSpec)
	_, spoofInterDER, _ := makeCert(t, spoofInterSpec, nil, nil)
	if err := ValidateClientIdentity(tls.Certificate{Certificate: [][]byte{clientDER, spoofInterDER}, PrivateKey: clientKey}, now); !errors.Is(err, ErrIdentity) {
		t.Fatalf("same-subject wrong-key intermediate must fail signature check")
	}

	// pathLenConstraint=0 violated when a second intermediate sits underneath.
	tightRootSpec := certSpec{cn: "tight-root", isCA: true, ku: x509.KeyUsageCertSign, setPath: true, maxPath: 0}
	validWindow(&tightRootSpec)
	tightRoot, tightRootDER, tightRootKey := makeCert(t, tightRootSpec, nil, nil)
	subInter, subInterDER, subInterKey := makeCert(t, interSpec, tightRoot, tightRootKey)
	_, deepLeafDER, deepLeafKey := makeCert(t, clientSpec, subInter, subInterKey)
	deepID := tls.Certificate{Certificate: [][]byte{deepLeafDER, subInterDER, tightRootDER}, PrivateKey: deepLeafKey}
	if err := ValidateClientIdentity(deepID, now); !errors.Is(err, ErrIdentity) {
		t.Fatalf("chain exceeding MaxPathLen=0 must fail")
	}

	// LoadServerIdentity on disk.
	dir := t.TempDir()
	srvCertPath := filepath.Join(dir, "server.pem")
	srvKeyPath := filepath.Join(dir, "server.key")
	if err := os.WriteFile(srvCertPath, append(pemCert(serverDER), pemCert(interDER)...), 0o644); err != nil {
		t.Fatalf("write server cert: %v", err)
	}
	srvKeyDER, err := x509.MarshalECPrivateKey(serverKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	if err := os.WriteFile(srvKeyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER}), 0o600); err != nil {
		t.Fatalf("write server key: %v", err)
	}
	if _, err := LoadServerIdentity(srvCertPath, srvKeyPath, now); err != nil {
		t.Fatalf("LoadServerIdentity valid failed: %v", err)
	}
}

func TestAuthorityBundlesLiveSourcesAndConcurrency(t *testing.T) {
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)

	liveCA := certSpec{cn: "live-ca", isCA: true, ku: x509.KeyUsageCertSign, notBef: now.Add(-time.Hour), notAft: now.Add(2 * time.Hour)}
	liveCert, liveDER, liveKey := makeCert(t, liveCA, nil, nil)

	expCA := certSpec{cn: "old-ca", isCA: true, ku: x509.KeyUsageCertSign, notBef: now.Add(-48 * time.Hour), notAft: now.Add(-time.Hour)}
	_, expDER, _ := makeCert(t, expCA, nil, nil)

	leafSpec := certSpec{cn: "leaf", ku: x509.KeyUsageDigitalSignature, notBef: now.Add(-time.Hour), notAft: now.Add(2 * time.Hour)}
	_, leafDER, leafKey := makeCert(t, leafSpec, liveCert, liveKey)

	noSignCA := certSpec{cn: "nosign-ca", isCA: true, ku: x509.KeyUsageCRLSign, notBef: now.Add(-time.Hour), notAft: now.Add(2 * time.Hour)}
	_, noSignDER, _ := makeCert(t, noSignCA, nil, nil)

	critCA := liveCA
	critCA.extraExt = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 98}, Critical: true, Value: []byte{5, 0}}}
	_, critCADER, _ := makeCert(t, critCA, nil, nil)

	// Rotation bundle (expired + live) is accepted.
	rotBundle := append(pemCert(expDER), pemCert(liveDER)...)
	if _, err := ClientAuthorities(rotBundle, now); err != nil {
		t.Fatalf("rotation bundle must succeed: %v", err)
	}
	if _, err := ServerAuthorities(rotBundle, now); err != nil {
		t.Fatalf("server rotation bundle must succeed: %v", err)
	}

	// Bad bundles refused.
	for name, b := range map[string][]byte{
		"empty":        nil,
		"non-cert pem": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("abc")}),
		"corrupt der":  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not-der")}),
		"leaf cert":    pemCert(leafDER),
		"all expired":  pemCert(expDER),
		"no cert sign": pemCert(noSignDER),
		"crit ext":     pemCert(critCADER),
	} {
		if _, err := ClientAuthorities(b, now); !errors.Is(err, ErrIdentity) {
			t.Errorf("ClientAuthorities(%s) expected ErrIdentity, got %v", name, err)
		}
		if _, err := ServerAuthorities(b, now); !errors.Is(err, ErrIdentity) {
			t.Errorf("ServerAuthorities(%s) expected ErrIdentity, got %v", name, err)
		}
	}

	// Dynamic clock sources: succeed before expiry, reject cleanly after expiry.
	var clockUnix atomic.Int64
	clockUnix.Store(now.Unix())
	clockFn := func() time.Time { return time.Unix(clockUnix.Load(), 0).UTC() }

	cliAuthPool, cliAuthCheck, err := ClientAuthoritySource(rotBundle, clockFn)
	if err != nil || cliAuthPool == nil {
		t.Fatalf("ClientAuthoritySource: %v", err)
	}
	srvAuthPool, srvAuthCheck, err := ServerAuthoritySource(rotBundle, clockFn)
	if err != nil || srvAuthPool == nil {
		t.Fatalf("ServerAuthoritySource: %v", err)
	}
	idCert := tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
	cliIDFn, err := ClientIdentitySource(idCert, clockFn)
	if err != nil {
		t.Fatalf("ClientIdentitySource: %v", err)
	}
	srvIDFn, err := ServerIdentitySource(idCert, clockFn)
	if err != nil {
		t.Fatalf("ServerIdentitySource: %v", err)
	}

	// Concurrent handshake re-checks under -race while live.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := cliAuthCheck(); err != nil {
				t.Errorf("cliAuthCheck live: %v", err)
			}
			if err := srvAuthCheck(); err != nil {
				t.Errorf("srvAuthCheck live: %v", err)
			}
			if _, err := cliIDFn(nil); err != nil {
				t.Errorf("cliIDFn live: %v", err)
			}
			if _, err := srvIDFn(nil); err != nil {
				t.Errorf("srvIDFn live: %v", err)
			}
		}()
	}
	wg.Wait()

	// Advance clock past NotAfter -> all four live sources must now refuse with ErrIdentity.
	clockUnix.Store(now.Add(3 * time.Hour).Unix())
	if err := cliAuthCheck(); !errors.Is(err, ErrIdentity) {
		t.Fatalf("expired cliAuthCheck expected ErrIdentity, got %v", err)
	}
	if err := srvAuthCheck(); !errors.Is(err, ErrIdentity) {
		t.Fatalf("expired srvAuthCheck expected ErrIdentity, got %v", err)
	}
	if _, err := cliIDFn(nil); !errors.Is(err, ErrIdentity) {
		t.Fatalf("expired cliIDFn expected ErrIdentity, got %v", err)
	}
	if _, err := srvIDFn(nil); !errors.Is(err, ErrIdentity) {
		t.Fatalf("expired srvIDFn expected ErrIdentity, got %v", err)
	}
}

func FuzzParseAuthorities(f *testing.F) {
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))
	f.Add([]byte(""))
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(_ *testing.T, bundle []byte) {
		_, _ = ClientAuthorities(bundle, now)
		_, _ = ServerAuthorities(bundle, now)
	})
}
