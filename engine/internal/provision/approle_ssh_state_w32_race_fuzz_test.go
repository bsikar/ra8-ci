// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
)

func w32NewTLSServerWithCA(t *testing.T, handler http.Handler) (*httptest.Server, string, tls.Certificate) {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ra8-w32-bao-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:    []string{"localhost"},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("srv cert: %v", err)
	}
	srvCert := tls.Certificate{Certificate: [][]byte{srvDER, caDER}, PrivateKey: srvKey}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	return srv, caFile, srvCert
}

func TestProvisionAppRoleLookupAndLoginW32(t *testing.T) {
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "vault.tok")
	secFile := filepath.Join(dir, "secret.id")
	accFile := filepath.Join(dir, "accessor.id")
	roleFile := filepath.Join(dir, "role.id")
	validTok := "hvs.CAESIFakeValidTokenForTesting123456"
	validSec := "01234567-89ab-cdef-0123-456789abcdef"
	validAcc := "abcdef01-2345-6789-abcd-ef0123456789"
	validRole := "11111111-2222-3333-4444-555555555555"
	_ = os.WriteFile(tokFile, []byte(validTok+"\n"), 0o600)
	_ = os.WriteFile(secFile, []byte(validSec+"\n"), 0o600)
	_ = os.WriteFile(accFile, []byte(validAcc+"\n"), 0o600)
	_ = os.WriteFile(roleFile, []byte(validRole+"\n"), 0o600)

	// resolveLookupToken branches.
	if _, err := resolveLookupToken(AppRoleSecretIDTTLConfig{Token: &AppRoleToken{value: []byte("short")}}); err == nil {
		t.Fatal("short token must fail")
	}
	if got, err := resolveLookupToken(AppRoleSecretIDTTLConfig{Token: &AppRoleToken{value: []byte(validTok)}}); err != nil || string(got) != validTok {
		t.Fatalf("resolveLookupToken in-mem = (%q, %v)", string(got), err)
	}
	if _, err := resolveLookupToken(AppRoleSecretIDTTLConfig{}); err == nil {
		t.Fatal("missing Token and TokenFile must fail")
	}
	badTokFile := filepath.Join(dir, "bad.tok")
	_ = os.WriteFile(badTokFile, []byte("bad token with spaces!"), 0o600)
	if _, err := resolveLookupToken(AppRoleSecretIDTTLConfig{TokenFile: badTokFile}); err == nil {
		t.Fatal("bad token file contents must fail")
	}
	if got, err := resolveLookupToken(AppRoleSecretIDTTLConfig{TokenFile: tokFile}); err != nil || string(got) != validTok {
		t.Fatalf("resolveLookupToken file = (%q, %v)", string(got), err)
	}

	// Live TLS server driving LookupAppRoleSecretIDStatus & LoginAppRole.
	var mode atomic.Int32
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	srv, caFile, srvCert := w32NewTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			switch mode.Load() {
			case 0:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"auth": map[string]any{"client_token": validTok, "lease_duration": 3600},
				})
			case 1:
				w.WriteHeader(http.StatusForbidden)
			case 2:
				_, _ = w.Write([]byte("{bad"))
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"auth": map[string]any{"client_token": "", "lease_duration": 60},
				})
			}
			return
		}
		switch mode.Load() {
		case 0:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"secret_id_accessor": validAcc,
					"secret_id_ttl":      864000,
					"secret_id_num_uses": 0,
					"expiration_time":    now.Add(14 * 24 * time.Hour).Format(time.RFC3339),
				},
			})
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"secret_id_accessor": validAcc,
					"expiration_time":    now.Add(2 * 24 * time.Hour).Format(time.RFC3339),
				},
			})
		case 2:
			w.WriteHeader(http.StatusNotFound)
		case 3:
			w.WriteHeader(http.StatusForbidden)
		default:
			_, _ = w.Write([]byte(`{"data":{"expiration_time":"not-a-time"}}`))
		}
	}))

	// Invalid LookupAppRoleSecretIDStatus configs.
	if _, err := LookupAppRoleSecretIDStatus(nil, AppRoleSecretIDTTLConfig{}); err == nil {
		t.Fatal("nil ctx lookup must fail")
	}
	if _, err := LookupAppRoleSecretIDStatus(context.Background(), AppRoleSecretIDTTLConfig{
		Address: "https://bao.ts.net:8200", AuthMount: "auth/approle", RoleName: "runner",
		CAFile: caFile, SecretIDFile: secFile, TokenFile: tokFile,
	}); err == nil {
		t.Fatal("ts.net endpoint must fail")
	}
	if _, err := LookupAppRoleSecretIDStatus(context.Background(), AppRoleSecretIDTTLConfig{
		Address: srv.URL, AuthMount: "auth/approle", RoleName: "runner",
		CAFile: caFile, SecretIDFile: secFile, TokenFile: tokFile, Timeout: time.Minute,
	}); err == nil {
		t.Fatal("excessive timeout must fail")
	}
	if _, err := LookupAppRoleSecretIDStatus(context.Background(), AppRoleSecretIDTTLConfig{
		Address: srv.URL, AuthMount: "auth/approle", RoleName: "runner",
		CAFile: caFile, SecretIDFile: secFile, TokenFile: tokFile, WarnThreshold: -time.Second,
	}); err == nil {
		t.Fatal("negative threshold must fail")
	}

	baseCfg := AppRoleSecretIDTTLConfig{
		Address: srv.URL, AuthMount: "auth/approle", RoleName: "runner",
		CAFile: caFile, SecretIDFile: secFile, TokenFile: tokFile,
		Now: func() time.Time { return now },
	}
	// 0: healthy via SecretIDFile.
	st, err := LookupAppRoleSecretIDStatus(context.Background(), baseCfg)
	if err != nil || st.State != AppRoleSecretIDFresh {
		t.Fatalf("healthy lookup = (%+v, %v)", st, err)
	}
	// 1: warning via SecretIDAccessorFile.
	mode.Store(1)
	accCfg := baseCfg
	accCfg.SecretIDFile = ""
	accCfg.SecretIDAccessorFile = accFile
	st, err = LookupAppRoleSecretIDStatus(context.Background(), accCfg)
	if err != nil || st.State != AppRoleSecretIDExpiring {
		t.Fatalf("warn lookup = (%+v, %v)", st, err)
	}
	// 2: 404 -> expired with nil error.
	mode.Store(2)
	st, err = LookupAppRoleSecretIDStatus(context.Background(), baseCfg)
	if err != nil || st.State != AppRoleSecretIDExpired || st.HTTPStatus != http.StatusNotFound {
		t.Fatalf("404 lookup = (%+v, %v)", st, err)
	}
	// 3: 403 -> error.
	mode.Store(3)
	if _, err := LookupAppRoleSecretIDStatus(context.Background(), baseCfg); err == nil {
		t.Fatal("403 lookup must fail")
	}
	// 4: bad timestamp -> decode error.
	mode.Store(4)
	if _, err := LookupAppRoleSecretIDStatus(context.Background(), baseCfg); err == nil {
		t.Fatal("bad timestamp lookup must fail")
	}
	// Trailing JSON / missing data in decodeAppRoleSecretIDStatus.
	if _, err := decodeAppRoleSecretIDStatus([]byte(`{"data":{}} {"extra":1}`), "r", time.Hour, now, 200); err == nil {
		t.Fatal("trailing JSON must fail")
	}
	if _, err := decodeAppRoleSecretIDStatus([]byte(`{}`), "r", time.Hour, now, 200); err == nil {
		t.Fatal("missing data must fail")
	}

	// LoginAppRole happy + 403 + malformed + empty token.
	loginCfg := AppRoleConfig{
		Address: srv.URL, AuthMount: "auth/approle", RoleIDFile: roleFile, SecretIDFile: secFile, CAFile: caFile,
	}
	mode.Store(0)
	tok, err := LoginAppRole(context.Background(), loginCfg)
	if err != nil || tok == nil || tok.lease != time.Hour {
		t.Fatalf("LoginAppRole valid = (%+v, %v)", tok, err)
	}
	tok.Clear()
	for _, m := range []int32{1, 2, 3} {
		mode.Store(m)
		if _, err := LoginAppRole(context.Background(), loginCfg); err == nil {
			t.Fatalf("LoginAppRole mode %d must fail", m)
		}
	}

	// checkClientIdentityCoversOperation invariants.
	if err := checkClientIdentityCoversOperation(tls.Certificate{}, 0, now); err != nil {
		t.Fatalf("zero timeout should pass: %v", err)
	}
	if err := checkClientIdentityCoversOperation(tls.Certificate{}, time.Minute, now); err == nil {
		t.Fatal("empty cert chain must fail")
	}
	if err := checkClientIdentityCoversOperation(tls.Certificate{Certificate: [][]byte{[]byte("bad-der")}}, time.Minute, now); err == nil {
		t.Fatal("bad DER cert must fail")
	}
	if err := checkClientIdentityCoversOperation(srvCert, time.Minute, time.Now().UTC()); err != nil {
		t.Fatalf("valid cert should cover 1m: %v", err)
	}
	if err := checkClientIdentityCoversOperation(srvCert, 48*time.Hour, time.Now().UTC()); err == nil {
		t.Fatal("cert expiring in 24h must fail 48h timeout")
	}
}

func TestProvisionSSHStoreBackendFilesAndRunnerStateW32(t *testing.T) {
	dir := t.TempDir()
	resID, _ := store.NewID()
	opID, _ := store.NewID()

	// SSHAccessStore full edge matrix.
	var nilKeys *SSHAccessStore
	if _, err := nilKeys.Ensure(resID); err == nil {
		t.Fatal("nil Ensure must fail")
	}
	if _, err := nilKeys.Load(resID); err == nil {
		t.Fatal("nil Load must fail")
	}
	if err := nilKeys.Remove(resID); err == nil {
		t.Fatal("nil Remove must fail")
	}
	if err := nilKeys.WriteOpenSSHIdentity(resID, filepath.Join(dir, "out")); err == nil {
		t.Fatal("nil WriteOpenSSHIdentity must fail")
	}
	keys, err := NewSSHAccessStore(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatalf("NewSSHAccessStore: %v", err)
	}
	k1, err := keys.Ensure(resID)
	if err != nil {
		t.Fatalf("Ensure create: %v", err)
	}
	k2, err := keys.Ensure(resID)
	if err != nil || k2.PublicKey != k1.PublicKey {
		t.Fatalf("Ensure idempotent = (%+v, %v)", k2, err)
	}
	k3, err := keys.Load(resID)
	if err != nil || k3.PublicKey != k1.PublicKey {
		t.Fatalf("Load = (%+v, %v)", k3, err)
	}
	idOut := filepath.Join(dir, "id_ed25519")
	if err := keys.WriteOpenSSHIdentity(resID, idOut); err != nil {
		t.Fatalf("WriteOpenSSHIdentity: %v", err)
	}
	// O_EXCL refuses overwrite.
	if err := keys.WriteOpenSSHIdentity(resID, idOut); err == nil {
		t.Fatal("WriteOpenSSHIdentity overwrite must fail")
	}
	// Unsafe 0644 permission breaks Load and Remove.
	_ = os.Chmod(k1.PrivateKeyFile, 0o644)
	if _, err := keys.Load(resID); err == nil {
		t.Fatal("Load on 0644 key must fail")
	}
	if err := keys.Remove(resID); err == nil {
		t.Fatal("Remove on 0644 key must fail")
	}
	_ = os.Chmod(k1.PrivateKeyFile, 0o600)
	if err := keys.Remove(resID); err != nil {
		t.Fatalf("Remove valid: %v", err)
	}
	// Idempotent Remove when absent.
	if err := keys.Remove(resID); err != nil {
		t.Fatalf("Remove absent: %v", err)
	}

	// readRegularFile & personalNetworkHost edge branches.
	if _, err := readRegularFile(filepath.Join(dir, "missing"), 1024, false); err == nil {
		t.Fatal("readRegularFile missing must fail")
	}
	if _, err := readRegularFile(dir, 1024, false); err == nil {
		t.Fatal("readRegularFile dir must fail")
	}
	emptyFile := filepath.Join(dir, "empty")
	_ = os.WriteFile(emptyFile, nil, 0o600)
	if _, err := readRegularFile(emptyFile, 1024, false); err == nil {
		t.Fatal("readRegularFile empty must fail")
	}
	pubFile := filepath.Join(dir, "pub.key")
	_ = os.WriteFile(pubFile, []byte("secret"), 0o644)
	if _, err := readRegularFile(pubFile, 1024, true); err == nil {
		t.Fatal("readRegularFile private 0644 must fail")
	}
	cgnat := netip.AddrFrom4([4]byte{100, 64, 1, 2}).String()
	if !personalNetworkHost("box.example.ts.net") || !personalNetworkHost(cgnat) || personalNetworkHost("ci.example.test") {
		t.Fatal("personalNetworkHost mismatch")
	}

	// writeTerraformVariables, terraformModuleDigest, digestTerraformTree, validateTerraformStateHeader.
	ws := filepath.Join(dir, "ws")
	_ = os.MkdirAll(ws, 0o700)
	if _, err := writeTerraformVariables(ws, "bad-op", []byte("{}")); err == nil {
		t.Fatal("writeTerraformVariables bad op must fail")
	}
	vf, err := writeTerraformVariables(ws, opID, []byte(`{"a":1}`))
	if err != nil || vf == "" {
		t.Fatalf("writeTerraformVariables: %v", err)
	}
	if _, err := writeTerraformVariables(ws, opID, []byte(`{"a":1}`)); err == nil {
		t.Fatal("duplicate writeTerraformVariables must fail")
	}
	envDir := filepath.Join(dir, "env")
	modDir := filepath.Join(dir, "mod")
	_ = os.MkdirAll(filepath.Join(envDir, ".terraform"), 0o700)
	_ = os.MkdirAll(modDir, 0o700)
	_ = os.WriteFile(filepath.Join(envDir, "main.tf"), []byte("# env"), 0o600)
	_ = os.WriteFile(filepath.Join(envDir, ".terraform", "ignored.tf"), []byte("# skip"), 0o600)
	_ = os.WriteFile(filepath.Join(modDir, "mod.tf"), []byte("# mod"), 0o600)
	if d, err := terraformModuleDigest(envDir, modDir); err != nil || len(d) != 64 {
		t.Fatalf("terraformModuleDigest = (%q, %v)", d, err)
	}
	// Symlink inside module tree is rejected.
	_ = os.Symlink(filepath.Join(envDir, "main.tf"), filepath.Join(modDir, "link.tf"))
	if _, err := terraformModuleDigest(envDir, modDir); err == nil {
		t.Fatal("symlink in module tree must fail")
	}
	if _, err := digestTerraformTree(filepath.Join(dir, "empty-tree")); err == nil {
		t.Fatal("missing tree must fail")
	}

	// validateTerraformStateHeader & terraformStateHasRunner child_modules / error branches.
	badHeaders := []string{
		`{"encrypted_data":"abc"}`,
		`{"version":3,"serial":1,"lineage":"01234567-89ab-cdef-0123-456789abcdef","terraform_version":"1.9.0"}`,
		`{"version":4,"serial":-1,"lineage":"01234567-89ab-cdef-0123-456789abcdef","terraform_version":"1.9.0"}`,
		`{"version":4,"serial":1,"lineage":"BAD","terraform_version":"1.9.0"}`,
		`{"version":4,"serial":1,"lineage":"01234567-89ab-cdef-0123-456789abcdef","terraform_version":"bad"}`,
	}
	for i, bh := range badHeaders {
		var m map[string]json.RawMessage
		_ = json.Unmarshal([]byte(bh), &m)
		if err := validateTerraformStateHeader(m); err == nil {
			t.Fatalf("badHeaders[%d] must fail", i)
		}
	}
	nestedState := []byte(`{"version":4,"serial":2,"lineage":"01234567-89ab-cdef-0123-456789abcdef","terraform_version":"1.9.0","resources":[],"child_modules":[{"resources":[{"mode":"managed","type":"mock_vm","name":"runner","instances":[{"attributes":{"id":"vm-1"}}]}]}]}`)
	has, err := terraformStateHasRunner(nestedState, store.RunnerVM{ID: resID}, "mock_vm", "runner", func(_ map[string]json.RawMessage, _ labsupply.TerraformStateVerifyInput) error {
		return errors.New("verify reject")
	})
	if err == nil || has {
		t.Fatalf("expected verify reject error, got (%v, %v)", has, err)
	}

	// saveTerraformDiagnostics, writePrivateInitMarker, terraformWorkspaceInitialized, fileSHA256, boundedStderrBuffer.
	diagDir := filepath.Join(dir, "diag")
	_ = os.MkdirAll(diagDir, 0o700)
	var nilBuf *boundedStderrBuffer
	if nilBuf.Bytes() != nil {
		t.Fatal("nil boundedStderrBuffer.Bytes must be nil")
	}
	b := &boundedStderrBuffer{limit: 6}
	_, _ = b.Write([]byte("line-one\n"))
	if string(b.Bytes()) != "line-o" {
		t.Fatalf("boundedStderrBuffer.Bytes = %q", string(b.Bytes()))
	}
	b.Clear()
	if suffix := saveTerraformDiagnostics(diagDir, "plan", []byte("stderr")); !strings.Contains(suffix, "stderr saved to") {
		t.Fatalf("saveTerraformDiagnostics = %q", suffix)
	}
	if suffix := saveTerraformDiagnostics("", "plan", []byte("stderr")); suffix != "" {
		t.Fatalf("empty diag dir suffix = %q", suffix)
	}
	initDataDir := filepath.Join(dir, "tfdata")
	_ = os.MkdirAll(filepath.Join(initDataDir, "providers"), 0o700)
	_ = os.WriteFile(filepath.Join(initDataDir, "providers", "p"), []byte("1"), 0o600)
	_ = os.WriteFile(filepath.Join(initDataDir, "terraform.tfstate"), []byte("{}"), 0o600)
	markerPath := filepath.Join(dir, "init.marker")
	if terraformWorkspaceInitialized(initDataDir, markerPath, "fp-1") {
		t.Fatal("fresh workspace must not be initialized")
	}
	if err := writePrivateInitMarker(markerPath, "fp-1"); err != nil {
		t.Fatalf("writePrivateInitMarker: %v", err)
	}
	if !terraformWorkspaceInitialized(initDataDir, markerPath, "fp-1") || terraformWorkspaceInitialized(initDataDir, markerPath, "fp-2") {
		t.Fatal("terraformWorkspaceInitialized fingerprint mismatch")
	}
	if _, err := fileSHA256(filepath.Join(dir, "no-file"), 1024); err == nil {
		t.Fatal("fileSHA256 missing must fail")
	}
}

func TestProvisionSSHStoreAndStateHelpersRaceW32(t *testing.T) {
	keys, err := NewSSHAccessStore(filepath.Join(t.TempDir(), "racekeys"))
	if err != nil {
		t.Fatalf("NewSSHAccessStore: %v", err)
	}
	resID, _ := store.NewID()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = keys.Ensure(resID)
			_, _ = keys.Load(resID)
			_ = personalNetworkHost("host.example.test")
		}()
	}
	wg.Wait()
}

func FuzzProvisionAppRoleDecodeAndStateHeaderW32(f *testing.F) {
	f.Add(`{"data":{"expiration_time":"2027-01-01T00:00:00Z","secret_id_ttl":3600}}`, `{"version":4,"serial":1,"lineage":"01234567-89ab-cdef-0123-456789abcdef","terraform_version":"1.9.0"}`)
	f.Add(`{"data":null}`, `{"encrypted_data":"cipher"}`)
	f.Add(`not-json`, `{}`)
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(_ *testing.T, ttlBody, stateBody string) {
		if len(ttlBody) > 4096 || len(stateBody) > 4096 {
			return
		}
		_, _ = decodeAppRoleSecretIDStatus([]byte(ttlBody), "runner", 24*time.Hour, now, http.StatusOK)
		var raw map[string]json.RawMessage
		if json.Unmarshal([]byte(stateBody), &raw) == nil {
			_ = validateTerraformStateHeader(raw)
		}
	})
}

func TestProvisionWithSessionAppRoleAndFailurePathsW32(t *testing.T) {
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	envDir := filepath.Join(dir, "ra8ci-runner")
	stateDir := filepath.Join(dir, "state")
	cacheDir := filepath.Join(dir, "cache")
	diagDir := filepath.Join(dir, "diag")
	for _, d := range []string{binDir, envDir, stateDir, cacheDir, diagDir} {
		_ = os.MkdirAll(d, 0o700)
	}
	_ = os.WriteFile(filepath.Join(envDir, "main.tf"), []byte("# tf"), 0o600)
	_ = os.WriteFile(filepath.Join(envDir, ".terraform.lock.hcl"), []byte("# lock"), 0o600)

	// Fake tofu binary that fails when failFlag file contents match $1 (env is scrubbed).
	failFlag := filepath.Join(dir, "fail-cmd")
	tofuPath := filepath.Join(binDir, "tofu")
	script := "#!/bin/sh\n" +
		"if [ -f '" + failFlag + "' ] && [ \"$(cat '" + failFlag + "')\" = \"$1\" ]; then echo 'forced stderr' >&2; exit 1; fi\n" +
		"case \"$1\" in\n" +
		"  version) echo '{\"terraform_version\":\"1.9.0\"}'; exit 0 ;;\n" +
		"  init) mkdir -p \"$TF_DATA_DIR/providers\"; echo '{}' > \"$TF_DATA_DIR/terraform.tfstate\"; exit 0 ;;\n" +
		"  plan) for a in \"$@\"; do case \"$a\" in -out=*) printf 'p' > \"${a#-out=}\" ;; esac; done; exit 0 ;;\n" +
		"  apply) exit 0 ;;\n" +
		"  state) echo '{\"version\":4,\"terraform_version\":\"1.9.0\",\"serial\":1,\"lineage\":\"01234567-89ab-cdef-0123-456789abcdef\",\"resources\":[]}'; exit 0 ;;\n" +
		"esac\nexit 1\n"
	_ = os.WriteFile(tofuPath, []byte(script), 0o700)
	tofuDigest, err := fileSHA256(tofuPath, maxTerraformBinaryBytes)
	if err != nil {
		t.Fatalf("fileSHA256 tofu: %v", err)
	}

	// Ephemeral CA + client cert for HTTPBackendConfig + Vault TLS server.
	var loginMode atomic.Int32
	var revokes atomic.Int32
	srv, caFile, _ := w32NewTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/revoke-self"):
			revokes.Add(1)
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(r.URL.Path, "/login"):
			switch loginMode.Load() {
			case 0:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"auth": map[string]any{"client_token": "hvs.CAESIFakeSessionTokenW32123456", "lease_duration": 3600},
				})
			case 1:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"auth": map[string]any{"client_token": "hvs.CAESIFakeShortLeaseToken123456", "lease_duration": 1},
				})
			default:
				w.WriteHeader(http.StatusForbidden)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	// Write a valid client keypair signed by a fresh CA for HTTPBackendConfig.
	now := time.Now().UTC()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "ra8-w32-be-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	cliKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: "ra8-w32-be-cli"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, _ := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	cliKeyDER, _ := x509.MarshalECPrivateKey(cliKey)
	beCA := filepath.Join(dir, "be-ca.pem")
	beCert := filepath.Join(dir, "be-cli.pem")
	beKey := filepath.Join(dir, "be-cli.key")
	_ = os.WriteFile(beCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)
	_ = os.WriteFile(beCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER}), 0o600)
	_ = os.WriteFile(beKey, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER}), 0o600)

	roleFile := filepath.Join(dir, "role.id")
	secFile := filepath.Join(dir, "secret.id")
	_ = os.WriteFile(roleFile, []byte("11111111-2222-3333-4444-555555555555\n"), 0o600)
	_ = os.WriteFile(secFile, []byte("01234567-89ab-cdef-0123-456789abcdef\n"), 0o600)

	cfg := TerraformConfig{
		BinaryPath:           tofuPath,
		BinarySHA256:         tofuDigest,
		Version:              "1.9.0",
		EnvironmentDirectory: envDir,
		StateDirectory:       stateDir,
		PluginCacheDirectory: cacheDir,
		DiagnosticDirectory:  diagDir,
		OperationTimeout:     30 * time.Second,
		AppRole: AppRoleConfig{
			Address: srv.URL, AuthMount: "auth/approle",
			RoleIDFile: roleFile, SecretIDFile: secFile, CAFile: caFile,
		},
		Backend: HTTPBackendConfig{
			ServerURL:             "https://ci.example.test:8443",
			ClientCertificateFile: beCert,
			ClientPrivateKeyFile:  beKey,
			ServerCABundleFile:    beCA,
		},
	}

	// openTerraformRuntime rejection branches.
	badCfg := cfg
	badCfg.BinarySHA256 = strings.Repeat("0", 64)
	if _, err := openTerraformRuntime(context.Background(), badCfg); err == nil {
		t.Fatal("mismatched BinarySHA256 must fail")
	}
	badCfg2 := cfg
	badCfg2.Version = "9.9.9"
	if _, err := openTerraformRuntime(context.Background(), badCfg2); err == nil {
		t.Fatal("mismatched Version must fail")
	}

	// Valid non-wrapper runtime -> WithSession exercises AppRole login, lease check, env, Init/Plan/StatePull, and Revoke!
	rt, err := openTerraformRuntime(context.Background(), cfg)
	if err != nil {
		t.Fatalf("openTerraformRuntime non-wrapper: %v", err)
	}
	resID, _ := store.NewID()
	opID, _ := store.NewID()
	if err := rt.WithSession(context.Background(), resID, func(s *TerraformSession) error {
		if err := s.Init(context.Background()); err != nil {
			return err
		}
		// Repeat Init hits already-initialized fast path!
		if err := s.Init(context.Background()); err != nil {
			return err
		}
		vf, err := writeTerraformVariables(s.workspace, opID, []byte(`{"ok":true}`))
		if err != nil {
			return err
		}
		pf, dg, err := s.Plan(context.Background(), opID, vf, false)
		if err != nil {
			return err
		}
		if err := s.Apply(context.Background(), pf, dg); err != nil {
			return err
		}
		if _, err := s.StatePull(context.Background()); err != nil {
			return err
		}
		// Trigger non-zero exit from tofu to exercise saveTerraformDiagnostics + error wrapping.
		_ = os.WriteFile(failFlag, []byte("state"), 0o600)
		if _, err := s.StatePull(context.Background()); err == nil {
			return errors.New("expected failing state pull")
		}
		_ = os.WriteFile(failFlag, []byte("plan"), 0o600)
		opFail, _ := store.NewID()
		if _, _, err := s.Plan(context.Background(), opFail, vf, false); err == nil {
			return errors.New("expected failing plan")
		}
		_ = os.Remove(failFlag)
		return nil
	}); err != nil {
		t.Fatalf("WithSession non-wrapper happy: %v", err)
	}
	if revokes.Load() == 0 {
		t.Fatal("expected AppRole token Revoke on WithSession exit")
	}

	// Mode 1: short lease fails checkTokenLeaseCoversOperation & still revokes token.
	loginMode.Store(1)
	if err := rt.WithSession(context.Background(), resID, func(*TerraformSession) error { return nil }); err == nil {
		t.Fatal("short lease must fail WithSession")
	}
	// Mode 2: 403 login fails with TerraformErrorAuth.
	loginMode.Store(2)
	if err := rt.WithSession(context.Background(), resID, func(*TerraformSession) error { return nil }); !errors.Is(err, &TerraformError{Kind: TerraformErrorAuth}) {
		t.Fatalf("403 login = %v, want TerraformErrorAuth", err)
	}

	// NewTerraformRunnerProvisioner validation error branches.
	keys, _ := NewSSHAccessStore(filepath.Join(dir, "k"))
	if _, err := NewTerraformRunnerProvisioner(rt, nil, nil, keys, TerraformRunnerConfig{}); err == nil {
		t.Fatal("nil ledger/obs must fail NewTerraformRunnerProvisioner")
	}
}
