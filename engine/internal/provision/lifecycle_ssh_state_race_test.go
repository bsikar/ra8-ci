// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func startTestVaultTLSServer(t *testing.T, handler http.Handler) (serverURL, caPath string, cleanup func()) {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "test-vault-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caPath = filepath.Join(dir, "vault-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644); err != nil {
		t.Fatal(err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen srv key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caTmpl, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create srv cert: %v", err)
	}
	srvCert := tls.Certificate{
		Certificate: [][]byte{srvDER, caDER},
		PrivateKey:  srvKey,
	}

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{srvCert},
	}
	srv.StartTLS()
	return srv.URL, caPath, srv.Close
}

func TestProvisionSSHAccessStoreLifecycleAndConcurrency(t *testing.T) {
	if _, err := NewSSHAccessStore("relative/path"); err == nil {
		t.Fatal("expected error for relative SSHAccessStore root")
	}

	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "link")
	if err := os.Symlink(realDir, linkDir); err == nil {
		if _, err := NewSSHAccessStore(linkDir); err == nil {
			t.Fatal("expected symlink SSHAccessStore root to be rejected")
		}
	}

	root := filepath.Join(base, "ssh-keys")
	keys, err := NewSSHAccessStore(root)
	if err != nil {
		t.Fatalf("NewSSHAccessStore: %v", err)
	}

	var nilStore *SSHAccessStore
	if _, err := nilStore.Ensure("0195f000-0000-7000-8000-000000000001"); err == nil {
		t.Fatal("nil Ensure should fail")
	}
	if _, err := nilStore.Load("0195f000-0000-7000-8000-000000000001"); err == nil {
		t.Fatal("nil Load should fail")
	}
	if err := nilStore.Remove("0195f000-0000-7000-8000-000000000001"); err == nil {
		t.Fatal("nil Remove should fail")
	}
	if err := nilStore.WriteOpenSSHIdentity("0195f000-0000-7000-8000-000000000001", filepath.Join(base, "id")); err == nil {
		t.Fatal("nil WriteOpenSSHIdentity should fail")
	}
	if _, err := keys.Ensure("../escape"); err == nil {
		t.Fatal("invalid reservation ID should fail")
	}
	if _, err := keys.Load("0195f000-0000-7000-8000-000000000002"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist for missing key, got %v", err)
	}

	// Concurrent Ensure for the same reservation ID exercises atomic os.Link contention.
	const workers = 12
	results := make([]SSHAccessKey, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = keys.Ensure("0195f000-0000-7000-8000-000000000003")
		}(i)
	}
	wg.Wait()

	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("Ensure[%d] failed: %v", i, errs[i])
		}
		if results[i].PublicKey != results[0].PublicKey || results[i].PrivateKeyFile != results[0].PrivateKeyFile {
			t.Fatalf("Ensure[%d] diverged from [0]: %+v vs %+v", i, results[i], results[0])
		}
	}
	if !strings.HasPrefix(results[0].PublicKey, "ssh-ed25519 ") || !strings.HasSuffix(results[0].PublicKey, " ra8ci-0195f000-0000-7000-8000-000000000003") {
		t.Fatalf("unexpected public key format: %q", results[0].PublicKey)
	}

	loaded, err := keys.Load("0195f000-0000-7000-8000-000000000003")
	if err != nil || loaded != results[0] {
		t.Fatalf("Load mismatch: %+v, %v", loaded, err)
	}

	outID := filepath.Join(base, "openssh-id")
	if err := keys.WriteOpenSSHIdentity("0195f000-0000-7000-8000-000000000003", outID); err != nil {
		t.Fatalf("WriteOpenSSHIdentity: %v", err)
	}
	if err := keys.WriteOpenSSHIdentity("0195f000-0000-7000-8000-000000000003", outID); err == nil {
		t.Fatal("expected O_EXCL failure on existing destination")
	}
	rawID, err := os.ReadFile(outID)
	if err != nil || !strings.Contains(string(rawID), "OPENSSH PRIVATE KEY") {
		t.Fatalf("unexpected OpenSSH identity content: %v", err)
	}

	// Malformed PEM and loose permissions must be rejected by Load/Remove.
	badKey := filepath.Join(root, "0195f000-0000-7000-8000-000000000004.key")
	if err := os.WriteFile(badKey, []byte("not-a-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Load("0195f000-0000-7000-8000-000000000004"); err == nil {
		t.Fatal("expected malformed PEM to fail Load")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(badKey, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := keys.Remove("0195f000-0000-7000-8000-000000000004"); err == nil {
			t.Fatal("expected world-readable key file to fail Remove")
		}
		_ = os.Chmod(badKey, 0o600)
	}
	if err := keys.Remove("0195f000-0000-7000-8000-000000000004"); err != nil {
		t.Fatalf("Remove bad key: %v", err)
	}
	if err := keys.Remove("0195f000-0000-7000-8000-000000000003"); err != nil {
		t.Fatalf("Remove valid key: %v", err)
	}
	if err := keys.Remove("0195f000-0000-7000-8000-000000000003"); err != nil {
		t.Fatalf("idempotent Remove missing key: %v", err)
	}
}

func TestProvisionAppRoleLoginRevokeAndRedaction(t *testing.T) {
	var mode atomic.Int32
	var revokeStatus atomic.Int32
	revokeStatus.Store(http.StatusNoContent)

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/approle/login", func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"auth":{"client_token":"hvs.test-token-1234567890","lease_duration":300,"renewable":false}}`))
		case 1:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
		case 2:
			_, _ = w.Write([]byte(`{"auth":{"client_token":"hvs.test-token-1234567890","lease_duration":300}}{"extra":1}`))
		case 3:
			_, _ = w.Write([]byte(`{"auth":{"client_token":"hvs.test-token-1234567890","lease_duration":9999}}`))
		default:
			_, _ = w.Write([]byte(`not-json`))
		}
	})
	mux.HandleFunc("/v1/auth/token/revoke-self", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "hvs.test-token-1234567890" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(int(revokeStatus.Load()))
	})

	srvURL, caPath, cleanup := startTestVaultTLSServer(t, mux)
	defer cleanup()

	dir := t.TempDir()
	roleFile := filepath.Join(dir, "role_id")
	secretFile := filepath.Join(dir, "secret_id")
	if err := os.WriteFile(roleFile, []byte("role-provisioner-01\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, []byte("secret-value-0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cgnatHost := "https://" + "100." + "64.0.1:8200"
	badConfigs := []AppRoleConfig{
		{Address: srvURL, AuthMount: "bad/mount", RoleIDFile: roleFile, SecretIDFile: secretFile, CAFile: caPath},
		{Address: "http://127.0.0.1:8200", AuthMount: "auth/approle", RoleIDFile: roleFile, SecretIDFile: secretFile, CAFile: caPath},
		{Address: "https://vault.example.ts.net:8200", AuthMount: "auth/approle", RoleIDFile: roleFile, SecretIDFile: secretFile, CAFile: caPath},
		{Address: cgnatHost, AuthMount: "auth/approle", RoleIDFile: roleFile, SecretIDFile: secretFile, CAFile: caPath},
		{Address: srvURL, AuthMount: "auth/approle", RoleIDFile: roleFile, SecretIDFile: secretFile, CAFile: caPath, Timeout: 31 * time.Second},
	}
	for i, cfg := range badConfigs {
		if _, err := LoginAppRole(context.Background(), cfg); err == nil {
			t.Fatalf("badConfigs[%d] unexpectedly succeeded", i)
		}
	}
	if _, err := LoginAppRole(nil, AppRoleConfig{Address: srvURL, AuthMount: "auth/approle", RoleIDFile: roleFile, SecretIDFile: secretFile, CAFile: caPath}); err == nil {
		t.Fatal("nil context should fail LoginAppRole")
	}

	validCfg := AppRoleConfig{
		Address:      srvURL,
		AuthMount:    "auth/approle",
		RoleIDFile:   roleFile,
		SecretIDFile: secretFile,
		CAFile:       caPath,
		Timeout:      5 * time.Second,
	}

	token, err := LoginAppRole(context.Background(), validCfg)
	if err != nil {
		t.Fatalf("LoginAppRole valid: %v", err)
	}
	if got := token.String(); got != "AppRoleToken{value:[REDACTED]}" {
		t.Fatalf("token.String() = %q", got)
	}
	var nilToken *AppRoleToken
	if got := nilToken.String(); got != "AppRoleToken{nil}" {
		t.Fatalf("nilToken.String() = %q", got)
	}
	env, err := token.TerraformEnvironment()
	if err != nil || len(env) != 1 || env[0] != "VAULT_TOKEN=hvs.test-token-1234567890" {
		t.Fatalf("TerraformEnvironment = %v, %v", env, err)
	}
	if err := checkTokenLeaseCoversOperation(token, 2*time.Minute, time.Now()); err != nil {
		t.Fatalf("checkTokenLeaseCoversOperation should pass: %v", err)
	}
	if err := checkTokenLeaseCoversOperation(token, 10*time.Minute, time.Now()); err == nil {
		t.Fatal("checkTokenLeaseCoversOperation should reject lease shorter than timeout")
	}
	if err := checkTokenLeaseCoversOperation(nil, time.Minute, time.Now()); err == nil {
		t.Fatal("checkTokenLeaseCoversOperation should reject nil token")
	}
	if err := checkTokenLeaseCoversOperation(token, 0, time.Now()); err == nil {
		t.Fatal("checkTokenLeaseCoversOperation should reject zero timeout")
	}

	// Revoke error (500), then revoke success (204), then Clear.
	revokeStatus.Store(http.StatusInternalServerError)
	if err := token.Revoke(context.Background()); err == nil {
		t.Fatal("expected HTTP 500 revoke error")
	}
	revokeStatus.Store(http.StatusNoContent)
	if err := token.Revoke(context.Background()); err != nil {
		t.Fatalf("Revoke 204 failed: %v", err)
	}
	token.Clear()
	if _, err := token.TerraformEnvironment(); err == nil {
		t.Fatal("cleared token should not produce TerraformEnvironment")
	}
	if err := token.Revoke(context.Background()); err == nil {
		t.Fatal("cleared token should not Revoke")
	}

	for _, badMode := range []int32{1, 2, 3, 4} {
		mode.Store(badMode)
		if _, err := LoginAppRole(context.Background(), validCfg); err == nil {
			t.Fatalf("mode %d should fail LoginAppRole", badMode)
		}
	}
}

func TestProvisionInvariantsPlanIntentToolchainAndCLIHelpers(t *testing.T) {
	now := time.Now().UTC()
	if _, err := leaseStartsWhenVaultWasAsked(time.Time{}, now); err == nil {
		t.Fatal("zero askedAt should fail")
	}
	if _, err := leaseStartsWhenVaultWasAsked(now, time.Time{}); err == nil {
		t.Fatal("zero answeredAt should fail")
	}
	if _, err := leaseStartsWhenVaultWasAsked(now, now.Add(-time.Second)); err == nil {
		t.Fatal("inverted timestamps should fail")
	}
	if got, err := leaseStartsWhenVaultWasAsked(now, now.Add(time.Second)); err != nil || !got.Equal(now) {
		t.Fatalf("leaseStartsWhenVaultWasAsked = %v, %v", got, err)
	}

	// checkCloneTargetIsFree
	target := scaleset.Identity{ReservationID: "res-clone-01", InstanceID: "vm-101"}
	if err := checkCloneTargetIsFree(context.Background(), nil, target); err == nil {
		t.Fatal("nil observer should fail")
	}
	if err := checkCloneTargetIsFree(context.Background(), func(context.Context, scaleset.Identity) (scaleset.VM, error) {
		return scaleset.VM{}, scaleset.ErrNotFound
	}, target); err != nil {
		t.Fatalf("ErrNotFound should pass: %v", err)
	}
	if err := checkCloneTargetIsFree(context.Background(), func(context.Context, scaleset.Identity) (scaleset.VM, error) {
		return scaleset.VM{Identity: target}, nil
	}, target); err != nil {
		t.Fatalf("existing same-reservation VM should pass: %v", err)
	}
	if err := checkCloneTargetIsFree(context.Background(), func(context.Context, scaleset.Identity) (scaleset.VM, error) {
		return scaleset.VM{}, scaleset.ErrConflict
	}, target); err == nil {
		t.Fatal("ErrConflict should fail checkCloneTargetIsFree")
	}

	// OpenTofu pins
	for _, pair := range [][2]string{{"darwin", "arm64"}, {"linux", "amd64"}, {"windows", "amd64"}} {
		digest, ok := PinnedOpenTofuBinarySHA256(pair[0], pair[1])
		if !ok || len(digest) != 64 {
			t.Fatalf("PinnedOpenTofuBinarySHA256(%s,%s) = %q, %v", pair[0], pair[1], digest, ok)
		}
	}
	if _, ok := PinnedOpenTofuBinarySHA256("plan9", "386"); ok {
		t.Fatal("unexpected pin for unsupported platform")
	}
	if _, err := OpenPinnedTerraformRuntime(context.Background(), TerraformConfig{Version: "0.0.1"}); err == nil {
		t.Fatal("wrong OpenTofu version should fail")
	}
	if _, err := OpenPinnedTerraformRuntime(context.Background(), TerraformConfig{Version: pinnedOpenTofuVersion, BinarySHA256: strings.Repeat("0", 64)}); err == nil {
		t.Fatal("wrong OpenTofu digest should fail")
	}

	// Provider trust & CA file checks
	certPath, keyPath, caPath := writeTestMTLSBundle(t, now.Add(2*time.Hour))
	if err := checkProviderCAFile("relative.pem", now); err == nil {
		t.Fatal("relative CA path should fail")
	}
	if err := checkProviderCAFile(caPath, now); err != nil {
		t.Fatalf("checkProviderCAFile valid: %v", err)
	}
	if err := checkProviderCAFile(caPath, now.Add(4*time.Hour)); err == nil {
		t.Fatal("expired CA should fail checkProviderCAFile")
	}

	caBytes, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkServerTrustCoversOperation(caBytes, 0, now); err != nil {
		t.Fatalf("zero timeout should pass: %v", err)
	}
	if err := checkServerTrustCoversOperation(caBytes, time.Hour, now); err != nil {
		t.Fatalf("valid trust covering timeout should pass: %v", err)
	}
	if err := checkServerTrustCoversOperation(caBytes, 3*time.Hour, now); err == nil {
		t.Fatal("CA expiring before timeout should fail")
	}

	if err := checkTerraformStateClientIdentity(tls.Certificate{}, now); err == nil {
		t.Fatal("empty clientPair should fail")
	}
	certPEM, _ := os.ReadFile(certPath)
	keyPEM, _ := os.ReadFile(keyPath)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkTerraformStateClientIdentity(pair, now); err != nil {
		t.Fatalf("valid clientPair failed: %v", err)
	}
	if err := checkTerraformStateClientIdentity(pair, now.Add(4*time.Hour)); err == nil {
		t.Fatal("expired clientPair should fail")
	}

	tfCfg := TerraformConfig{
		BinaryPath:           "/opt/tofu/bin/tofu",
		EnvironmentDirectory: "/srv/infra/proxmox",
		ProviderCAFile:       caPath,
		AppRole:              AppRoleConfig{CAFile: caPath},
	}
	if got := providerTrustEnvironment(tfCfg, "windows", []string{"plan"}); got != nil {
		t.Fatalf("windows providerTrustEnvironment = %v", got)
	}
	if got := providerTrustEnvironment(tfCfg, "linux", []string{"init"}); got != nil {
		t.Fatalf("init providerTrustEnvironment = %v", got)
	}
	if got := providerTrustEnvironment(tfCfg, "linux", []string{"plan"}); len(got) != 2 {
		t.Fatalf("direct AppRole providerTrustEnvironment = %v", got)
	}
	tfCfg.CommandWrapper = "/usr/local/bin/tofu-wrapper"
	tfCfg.WrapperHome = "/var/lib/ra8ci"
	if got := providerTrustEnvironment(tfCfg, "linux", []string{"apply"}); len(got) != 1 || !strings.HasPrefix(got[0], "SSL_CERT_FILE=") {
		t.Fatalf("wrapper providerTrustEnvironment = %v", got)
	}
	if got := terraformCommandPath(tfCfg); got != tfCfg.CommandWrapper {
		t.Fatalf("terraformCommandPath wrapper = %q", got)
	}
	tfCfg.CommandWrapper = ""
	if got := terraformCommandPath(tfCfg); got != tfCfg.BinaryPath {
		t.Fatalf("terraformCommandPath direct = %q", got)
	}
	baseEnv := terraformBaseEnvironment("/tmp/ws")
	if len(baseEnv) != 4 {
		t.Fatalf("terraformBaseEnvironment = %v", baseEnv)
	}
	wrappedEnv := wrapperEnvironment(tfCfg, baseEnv)
	if len(wrappedEnv) < 4 {
		t.Fatalf("wrapperEnvironment = %v", wrappedEnv)
	}

	// requireApprovedPlan, requirePrivateFileInside, validTerraformDiagnosticDirectory, boundedTerraformBuffer
	ws := t.TempDir()
	planPath := filepath.Join(ws, "op-01.tfplan")
	planData := []byte("saved-plan-bytes-v1")
	if err := os.WriteFile(planPath, planData, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(planData)
	goodDigest := hex.EncodeToString(sum[:])
	if err := requireApprovedPlan(planPath, "not-a-digest"); err == nil {
		t.Fatal("bad digest should fail requireApprovedPlan")
	}
	if err := requireApprovedPlan(planPath, strings.Repeat("a", 64)); err == nil {
		t.Fatal("mismatched digest should fail requireApprovedPlan")
	}
	if err := requireApprovedPlan(planPath, goodDigest); err != nil {
		t.Fatalf("matching digest failed requireApprovedPlan: %v", err)
	}
	if err := requirePrivateFileInside(ws, planPath, 1024); err != nil {
		t.Fatalf("requirePrivateFileInside valid: %v", err)
	}
	if err := requirePrivateFileInside(ws, filepath.Join(ws, "..", "outside"), 1024); err == nil {
		t.Fatal("outside path should fail requirePrivateFileInside")
	}
	if !pathInside(ws, planPath) || pathInside(ws, ws) || pathInside(ws, filepath.Join(ws, "..", "other")) {
		t.Fatal("pathInside contract failed")
	}

	diagDir := filepath.Join(t.TempDir(), "diag")
	if err := secureDirectory(diagDir); err != nil {
		t.Fatalf("secureDirectory: %v", err)
	}
	envDir := filepath.Join(t.TempDir(), "env")
	if err := os.MkdirAll(envDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := validTerraformDiagnosticDirectory(TerraformConfig{EnvironmentDirectory: envDir}); err != nil {
		t.Fatalf("empty diag dir should pass: %v", err)
	}
	if err := validTerraformDiagnosticDirectory(TerraformConfig{EnvironmentDirectory: envDir, DiagnosticDirectory: diagDir}); err != nil {
		t.Fatalf("valid diag dir failed: %v", err)
	}
	if err := validTerraformDiagnosticDirectory(TerraformConfig{EnvironmentDirectory: envDir, DiagnosticDirectory: envDir}); err == nil {
		t.Fatal("diag dir equal to env dir should fail")
	}

	buf := &boundedTerraformBuffer{limit: 8}
	if n, err := buf.Write([]byte("12345")); err != nil || n != 5 {
		t.Fatalf("boundedTerraformBuffer write 1: %d, %v", n, err)
	}
	if _, err := buf.Write([]byte("6789")); err == nil {
		t.Fatal("expected boundedTerraformBuffer overflow error")
	}
}

func TestProvisionTerraformRunnerStateAndModuleDigest(t *testing.T) {
	// terraformLifecycleOutcome matrix
	cases := []struct {
		kind     string
		hasState bool
		absent   bool
		status   string
		want     string
		wantErr  bool
	}{
		{"clone", true, false, "stopped", "succeeded", false},
		{"clone", false, true, "", "failed", false},
		{"clone", true, true, "", "", true},
		{"start", true, false, "running", "succeeded", false},
		{"start", true, false, "stopped", "failed", false},
		{"start", false, true, "", "", true},
		{"stop", true, false, "stopped", "succeeded", false},
		{"stop", true, false, "running", "failed", false},
		{"stop", true, true, "", "", true},
		{"destroy", false, true, "", "succeeded", false},
		{"destroy", true, false, "stopped", "failed", false},
		{"destroy", true, false, "running", "", true},
		{"unknown", true, false, "stopped", "", true},
	}
	for _, tc := range cases {
		got, err := terraformLifecycleOutcome(tc.kind, tc.hasState, tc.absent, tc.status)
		if tc.wantErr {
			var tfErr *TerraformError
			if err == nil || !errors.As(err, &tfErr) || tfErr.Kind != TerraformErrorStateDrift {
				t.Fatalf("case %+v: expected state drift error, got %q, %v", tc, got, err)
			}
		} else if err != nil || got != tc.want {
			t.Fatalf("case %+v: got %q, %v; want %q", tc, got, err, tc.want)
		}
	}

	// writeTerraformVariables
	ws := t.TempDir()
	if _, err := writeTerraformVariables(ws, "../bad", []byte(`{}`)); err == nil {
		t.Fatal("invalid opID should fail writeTerraformVariables")
	}
	varsFile, err := writeTerraformVariables(ws, "0195f000-0000-7000-8000-000000000005", []byte(`{"vm_name":"r1"}`))
	if err != nil {
		t.Fatalf("writeTerraformVariables: %v", err)
	}
	if _, err := writeTerraformVariables(ws, "0195f000-0000-7000-8000-000000000005", []byte(`{"vm_name":"r1"}`)); err == nil {
		t.Fatal("duplicate writeTerraformVariables should fail O_EXCL")
	}
	if raw, err := os.ReadFile(varsFile); err != nil || string(raw) != `{"vm_name":"r1"}` {
		t.Fatalf("unexpected vars file content: %q, %v", string(raw), err)
	}

	// terraformModuleDigest & walkTerraformSourceFiles
	envDir := filepath.Join(t.TempDir(), "env")
	modDir := filepath.Join(t.TempDir(), "mod")
	if err := os.MkdirAll(filepath.Join(envDir, ".terraform"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(modDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(envDir, "main.tf"), []byte("terraform {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(envDir, ".terraform", "ignored.txt"), []byte("ignore-me"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "runner.tf"), []byte("resource \"x\" \"y\" {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d1, err := terraformModuleDigest(envDir, modDir)
	if err != nil || len(d1) != 64 {
		t.Fatalf("terraformModuleDigest 1: %q, %v", d1, err)
	}
	// Mutating inside .terraform must not change the digest.
	if err := os.WriteFile(filepath.Join(envDir, ".terraform", "ignored.txt"), []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	d2, err := terraformModuleDigest(envDir, modDir)
	if err != nil || d1 != d2 {
		t.Fatalf("digest changed on .terraform edit: %q vs %q (%v)", d1, d2, err)
	}
	// Empty dir fails.
	if _, err := digestTerraformTree(t.TempDir()); err == nil {
		t.Fatal("empty tree should fail digestTerraformTree")
	}
	// Symlink inside source tree fails.
	if err := os.Symlink(filepath.Join(modDir, "runner.tf"), filepath.Join(modDir, "link.tf")); err == nil {
		if _, err := digestTerraformTree(modDir); err == nil {
			t.Fatal("symlink in source tree should fail digestTerraformTree")
		}
	}

	// terraformStateHasRunner + validateTerraformStateHeader + child_modules
	vm := store.RunnerVM{
		ID:                  "0195f000-0000-7000-8000-000000000006",
		CreationOperationID: "0195f000-0000-7000-8000-000000000007",
		InstanceID:          "vm-900",
		Name:                "ra8-runner-01",
	}
	verifyOK := func(attrs map[string]json.RawMessage, in labsupply.TerraformStateVerifyInput) error {
		if in.ReservationID != vm.ID || in.InstanceID != vm.InstanceID {
			return errors.New("input mismatch")
		}
		var id string
		if err := json.Unmarshal(attrs["id"], &id); err != nil || id != "vm-900" {
			return errors.New("attr mismatch")
		}
		return nil
	}

	rootState := []byte(`{
		"version": 4,
		"serial": 3,
		"lineage": "01234567-89ab-cdef-0123-456789abcdef",
		"terraform_version": "1.13.0",
		"resources": [
			{"type": "other", "name": "ignored", "instances": []},
			{"type": "proxmox_virtual_environment_vm", "name": "runner", "instances": [{"attributes": {"id": "vm-900"}}]}
		]
	}`)
	has, err := terraformStateHasRunner(rootState, vm, "proxmox_virtual_environment_vm", "runner", verifyOK)
	if err != nil || !has {
		t.Fatalf("rootState: has=%v, err=%v", has, err)
	}
	if _, err := terraformStateHasRunner(rootState, vm, "proxmox_virtual_environment_vm", "runner", nil); err == nil {
		t.Fatal("nil verifyFn should fail")
	}

	childState := []byte(`{
		"version": 4,
		"serial": 4,
		"lineage": "01234567-89ab-cdef-0123-456789abcdef",
		"terraform_version": "1.13.0",
		"child_modules": [
			{"resources": [{"type": "proxmox_virtual_environment_vm", "name": "runner", "instances": [{"attributes": {"id": "vm-900"}}]}]}
		]
	}`)
	has, err = terraformStateHasRunner(childState, vm, "proxmox_virtual_environment_vm", "runner", verifyOK)
	if err != nil || !has {
		t.Fatalf("childState: has=%v, err=%v", has, err)
	}

	dupState := []byte(`{
		"version": 4,
		"serial": 5,
		"lineage": "01234567-89ab-cdef-0123-456789abcdef",
		"terraform_version": "1.13.0",
		"resources": [
			{"type": "proxmox_virtual_environment_vm", "name": "runner", "instances": [{"attributes": {"id": "vm-900"}}]},
			{"type": "proxmox_virtual_environment_vm", "name": "runner", "instances": [{"attributes": {"id": "vm-900"}}]}
		]
	}`)
	if _, err := terraformStateHasRunner(dupState, vm, "proxmox_virtual_environment_vm", "runner", verifyOK); err == nil {
		t.Fatal("duplicate runner resources should fail")
	}

	badStates := [][]byte{
		nil,
		[]byte(`{bad`),
		[]byte(`{"encrypted_data":"abc"}`),
		[]byte(`{"version":3,"serial":1,"lineage":"01234567-89ab-cdef-0123-456789abcdef","terraform_version":"1.13.0"}`),
		[]byte(`{"version":4,"serial":-1,"lineage":"01234567-89ab-cdef-0123-456789abcdef","terraform_version":"1.13.0"}`),
		[]byte(`{"version":4,"serial":1,"lineage":"BAD","terraform_version":"1.13.0"}`),
		[]byte(`{"version":4,"serial":1,"lineage":"01234567-89ab-cdef-0123-456789abcdef","terraform_version":"bad"}`),
	}
	for i, body := range badStates {
		if _, err := terraformStateHasRunner(body, vm, "proxmox_virtual_environment_vm", "runner", verifyOK); err == nil {
			t.Fatalf("badStates[%d] unexpectedly succeeded", i)
		}
	}
}

func FuzzTerraformStateAndLifecycleOutcome(f *testing.F) {
	f.Add([]byte(`{"version":4,"serial":1,"lineage":"01234567-89ab-cdef-0123-456789abcdef","terraform_version":"1.13.0","resources":[]}`), "clone", true, false, "stopped", "/tmp/root/a/b")
	f.Add([]byte(`{"encrypted_data":"cipher"}`), "destroy", false, true, "", "/tmp/root/../escape")
	f.Add([]byte(`{`), "start", true, false, "running", "/tmp/root")

	vm := store.RunnerVM{ID: "res-fuzz-01", CreationOperationID: "op-1", InstanceID: "vm-1", Name: "r1"}
	verifyNoop := func(map[string]json.RawMessage, labsupply.TerraformStateVerifyInput) error { return nil }

	f.Fuzz(func(t *testing.T, stateBody []byte, kind string, hasState, absent bool, status, candidate string) {
		_, _ = terraformStateHasRunner(stateBody, vm, "proxmox_virtual_environment_vm", "runner", verifyNoop)
		outcome, err := terraformLifecycleOutcome(kind, hasState, absent, status)
		if err == nil && outcome != "succeeded" && outcome != "failed" {
			t.Fatalf("unexpected lifecycle outcome %q", outcome)
		}
		_ = pathInside("/tmp/root", candidate)
	})
}
