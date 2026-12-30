// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorSkipsRFC0002OnNonRA8RepoAndEnforcesWithStrictRA8(t *testing.T) {
	root := t.TempDir()
	if out, err := exec.Command("git", "init", "--quiet", root).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	if out, err := exec.Command("git", "-C", root, "remote", "add", "origin", "https://github.com/acme/widget.git").CombinedOutput(); err != nil {
		t.Fatalf("git remote add: %v: %s", err, out)
	}
	for _, k := range []string{
		"RA8_CI_CATALOG_FILE", "RA8_CI_CATALOG_SHA256",
		"RA8_CI_CHECKOUT", "RA8_CI_FIRMWARE_ROOT",
		"RA8_CI_REPOSITORY", "GITHUB_REPOSITORY",
		"RA8_CI_OPENBAO_ADDR", "RA8_CI_OPENBAO_ROLE", "RA8_CI_OPENBAO_CA_FILE",
		"RA8_CI_MCP_HEALTH_URL", "RA8_CI_DASHBOARD_MCP_URL",
	} {
		if prev, had := os.LookupEnv(k); had {
			t.Cleanup(func() { _ = os.Setenv(k, prev) })
			_ = os.Unsetenv(k)
		} else {
			t.Cleanup(func() { _ = os.Unsetenv(k) })
		}
	}
	t.Chdir(root)

	var out, errBuf bytes.Buffer
	if rc := initCommand(context.Background(), nil, &out, &errBuf); rc != 0 {
		t.Fatalf("initCommand rc = %d, err=%s", rc, errBuf.String())
	}

	// Default doctor on a fresh non-RA8 repo must NOT warn on catalog_rfc0002_tasks.
	out.Reset()
	errBuf.Reset()
	if rc := doctorCommand(context.Background(), []string{"--json"}, &out, &errBuf); rc != 0 {
		t.Fatalf("doctor --json rc = %d, out=%s err=%s", rc, out.String(), errBuf.String())
	}
	var rep doctorReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v", err)
	}
	if !rep.OK {
		t.Fatalf("doctor report not OK: %+v", rep)
	}
	var rfcChk *doctorCheck
	for i := range rep.Checks {
		if rep.Checks[i].Name == "catalog_rfc0002_tasks" {
			rfcChk = &rep.Checks[i]
		}
	}
	if rfcChk == nil || rfcChk.Status != "SKIP" {
		t.Fatalf("expected catalog_rfc0002_tasks SKIP on non-RA8 repo, got %+v", rfcChk)
	}

	// With --strict-ra8, missing RFC 0002 tasks warn.
	out.Reset()
	errBuf.Reset()
	if rc := doctorCommand(context.Background(), []string{"--json", "--strict-ra8"}, &out, &errBuf); rc != 0 {
		t.Fatalf("doctor --strict-ra8 rc = %d", rc)
	}
	var strictRep doctorReport
	if err := json.Unmarshal(out.Bytes(), &strictRep); err != nil {
		t.Fatal(err)
	}
	rfcChk = nil
	for i := range strictRep.Checks {
		if strictRep.Checks[i].Name == "catalog_rfc0002_tasks" {
			rfcChk = &strictRep.Checks[i]
		}
	}
	if rfcChk == nil || rfcChk.Status != "WARN" {
		t.Fatalf("expected catalog_rfc0002_tasks WARN with --strict-ra8, got %+v", rfcChk)
	}

	// Verify doctor --help exits 0 and documents --mcp-url and --strict-ra8.
	out.Reset()
	errBuf.Reset()
	if rc := doctorCommand(context.Background(), []string{"--help"}, &out, &errBuf); rc != 0 {
		t.Fatalf("doctor --help rc = %d, want 0", rc)
	}
	if !strings.Contains(errBuf.String(), "-mcp-url") || !strings.Contains(errBuf.String(), "-strict-ra8") {
		t.Fatalf("doctor --help stderr = %q", errBuf.String())
	}
}

func TestDoctorFailsExit1WhenOpenBaoSecretIDExpired404(t *testing.T) {
	root := t.TempDir()
	if out, err := exec.Command("git", "init", "--quiet", root).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	t.Chdir(root)
	var out, errBuf bytes.Buffer
	if rc := initCommand(context.Background(), nil, &out, &errBuf); rc != 0 {
		t.Fatalf("initCommand rc = %d", rc)
	}

	// Stand up a local HTTPS OpenBao mock that returns 404 for secret-id/lookup.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	caPath := filepath.Join(root, "bao-ca.pem")
	// Encode the test server certificate as PEM.
	cert := srv.Certificate()
	pemBytes := encodeCertPEMForTest(cert.Raw)
	if err := os.WriteFile(caPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(root, "secret_id")
	if err := os.WriteFile(secretPath, []byte("expired-secret-id\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tokPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokPath, []byte("hvs.0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("RA8_CI_OPENBAO_ADDR", srv.URL)
	t.Setenv("RA8_CI_OPENBAO_ROLE", "ra8-ci-controller")
	t.Setenv("RA8_CI_OPENBAO_CA_FILE", caPath)
	t.Setenv("RA8_CI_OPENBAO_SECRET_ID_FILE", secretPath)
	t.Setenv("RA8_CI_OPENBAO_TOKEN_FILE", tokPath)

	out.Reset()
	errBuf.Reset()
	rc := doctorCommand(context.Background(), []string{"--json"}, &out, &errBuf)
	if rc != 1 {
		t.Fatalf("doctor with expired OpenBao secret_id (HTTP 404) rc = %d, want 1 (out=%s)", rc, out.String())
	}
	var rep doctorReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v", err)
	}
	if rep.OK {
		t.Fatalf("expected report.OK=false on expired OpenBao secret_id: %+v", rep)
	}
	foundFail := false
	for _, chk := range rep.Checks {
		if chk.Name == "openbao_secret_id_ttl" && chk.Status == "FAIL" {
			foundFail = true
		}
	}
	if !foundFail {
		t.Fatalf("expected openbao_secret_id_ttl FAIL check, got %+v", rep.Checks)
	}
}

func encodeCertPEMForTest(der []byte) []byte {
	var b bytes.Buffer
	b.WriteString("-----BEGIN CERTIFICATE-----\n")
	const b64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for i := 0; i < len(der); i += 3 {
		var chunk [4]byte
		rem := len(der) - i
		var n uint32
		n |= uint32(der[i]) << 16
		if rem > 1 {
			n |= uint32(der[i+1]) << 8
		}
		if rem > 2 {
			n |= uint32(der[i+2])
		}
		chunk[0] = b64Alphabet[(n>>18)&0x3f]
		chunk[1] = b64Alphabet[(n>>12)&0x3f]
		if rem > 1 {
			chunk[2] = b64Alphabet[(n>>6)&0x3f]
		} else {
			chunk[2] = '='
		}
		if rem > 2 {
			chunk[3] = b64Alphabet[n&0x3f]
		} else {
			chunk[3] = '='
		}
		b.Write(chunk[:])
	}
	b.WriteString("\n-----END CERTIFICATE-----\n")
	return b.Bytes()
}
