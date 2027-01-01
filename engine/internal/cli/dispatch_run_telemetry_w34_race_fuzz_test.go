// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"github.com/bsikar/ra8-ci/engine/internal/bisect"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/runclient"
	"github.com/bsikar/ra8-ci/engine/internal/spool"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type w34MTLSBundle struct {
	Dir            string
	CAFile         string
	ClientCertFile string
	ClientKeyFile  string
	ServerCertFile string
	ServerKeyFile  string
	ServerTLS      *tls.Config
}

func w34NewMTLSBundle(t *testing.T) *w34MTLSBundle {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "w34-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	makeLeaf := func(name string, serial int64, isServer bool) (string, string, tls.Certificate) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate %s key: %v", name, err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: name},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
		}
		if isServer {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.DNSNames = []string{"localhost"}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create %s cert: %v", name, err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatalf("marshal %s key: %v", name, err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		certFile := filepath.Join(dir, name+".crt")
		keyFile := filepath.Join(dir, name+".key")
		if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
			t.Fatalf("write %s cert: %v", name, err)
		}
		if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
			t.Fatalf("write %s key: %v", name, err)
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatalf("load %s keypair: %v", name, err)
		}
		return certFile, keyFile, pair
	}
	srvCert, srvKey, srvPair := makeLeaf("w34-server", 2, true)
	cliCert, cliKey, _ := makeLeaf("w34-client", 3, false)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return &w34MTLSBundle{
		Dir:            dir,
		CAFile:         caFile,
		ClientCertFile: cliCert,
		ClientKeyFile:  cliKey,
		ServerCertFile: srvCert,
		ServerKeyFile:  srvKey,
		ServerTLS: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{srvPair},
			ClientCAs:    pool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		},
	}
}

func w34StartMTLSServer(t *testing.T, bundle *w34MTLSBundle, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = bundle.ServerTLS.Clone()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func w34SetOperatorEnv(t *testing.T, bundle *w34MTLSBundle, serverURL string) {
	t.Helper()
	t.Setenv(envServerURL, serverURL)
	t.Setenv(envServerCA, bundle.CAFile)
	t.Setenv(envClientCert, bundle.ClientCertFile)
	t.Setenv(envClientKey, bundle.ClientKeyFile)
}

func w34NewRSAKeyFile(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	block := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	path := filepath.Join(t.TempDir(), "app-key.pem")
	if err := os.WriteFile(path, block, 0o600); err != nil {
		t.Fatalf("write rsa key: %v", err)
	}
	return path
}

func w34InitGitRepo(t *testing.T) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=w34",
			"GIT_AUTHOR_EMAIL=w34@example.com",
			"GIT_COMMITTER_NAME=w34",
			"GIT_COMMITTER_EMAIL=w34@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v: %s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-b", "main")
	runGit("remote", "add", "origin", "https://github.com/bsikar/ra8-ci.git")
	var shas []string
	for _, name := range []string{"a.txt", "b.txt", "c.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name+"\n"), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		runGit("add", name)
		runGit("commit", "-m", "add "+name)
		shas = append(shas, runGit("rev-parse", "HEAD"))
	}
	return dir, shas
}

type w34FailWriter struct{}

func (w34FailWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}

func w34SetCatalogEnv(t *testing.T) {
	t.Helper()
	abs, err := filepath.Abs(filepath.Join("..", "..", "..", "catalog", "tasks.json"))
	if err != nil {
		t.Fatalf("abs catalog: %v", err)
	}
	raw, err := os.ReadFile(abs)
	if err != nil {
		t.Fatalf("read catalog %s: %v", abs, err)
	}
	canonical, err := catalog.CanonicalJSON(raw)
	if err != nil {
		t.Fatalf("canonical catalog: %v", err)
	}
	sum := sha256.Sum256(canonical)
	t.Setenv("RA8_CI_CATALOG_FILE", abs)
	t.Setenv("RA8_CI_CATALOG_SHA256", hex.EncodeToString(sum[:]))
}

func TestW34TaskCatalogCommandAndReport(t *testing.T) {
	w34SetCatalogEnv(t)
	cat, err := catalog.Load()
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	var buf bytes.Buffer
	if err := tasksCommand(&buf, cat, nil); err != nil {
		t.Fatalf("tasksCommand default: %v", err)
	}
	if buf.Len() == 0 {
		t.Fatal("expected non-empty task names")
	}
	buf.Reset()
	if err := tasksCommand(&buf, cat, []string{"--digest"}); err != nil {
		t.Fatalf("tasksCommand --digest: %v", err)
	}
	if strings.TrimSpace(buf.String()) != cat.Digest() {
		t.Fatalf("digest mismatch: got %q want %q", strings.TrimSpace(buf.String()), cat.Digest())
	}
	buf.Reset()
	if err := tasksCommand(&buf, cat, []string{"--json"}); err != nil {
		t.Fatalf("tasksCommand --json: %v", err)
	}
	var rep catalogReport
	if err := json.Unmarshal(buf.Bytes(), &rep); err != nil {
		t.Fatalf("decode catalogReport: %v", err)
	}
	if rep.Digest != cat.Digest() || len(rep.Tasks) == 0 {
		t.Fatalf("unexpected catalogReport: %+v", rep)
	}
	if err := tasksCommand(&buf, cat, []string{"--a", "--b"}); !errors.Is(err, errTasksUsage) {
		t.Fatalf("expected errTasksUsage for too many args, got %v", err)
	}
	if err := tasksCommand(&buf, cat, []string{"--bogus"}); !errors.Is(err, errTasksUsage) {
		t.Fatalf("expected errTasksUsage for unknown option, got %v", err)
	}
	if err := tasksCommand(&buf, nil, nil); err == nil {
		t.Fatal("expected error for nil catalog")
	}
	if err := tasksCommand(w34FailWriter{}, cat, nil); err == nil {
		t.Fatal("expected write error")
	}
	if err := writeCatalogReport(w34FailWriter{}, cat); err == nil {
		t.Fatal("expected JSON encode write error")
	}
}

func TestW34ReportSlowClientAndCLI(t *testing.T) {
	bundle := w34NewMTLSBundle(t)
	var mode string
	srv := w34StartMTLSServer(t, bundle, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/reports/slow" {
			http.NotFound(w, r)
			return
		}
		switch mode {
		case "500":
			http.Error(w, "boom", http.StatusInternalServerError)
		case "badjson":
			_, _ = w.Write([]byte("{not-json"))
		case "unknown":
			_, _ = w.Write([]byte(`{"repository":"bsikar/ra8-ci","window_seconds":3600,"tasks":[],"extra":1}`))
		case "mismatch":
			_, _ = w.Write([]byte(`{"repository":"other/repo","window_seconds":3600,"tasks":[]}`))
		case "trailing":
			_, _ = w.Write([]byte(`{"repository":"bsikar/ra8-ci","window_seconds":3600,"tasks":[]} {}`))
		case "oversize":
			_, _ = w.Write(bytes.Repeat([]byte(" "), (1<<20)+10))
		default:
			_ = json.NewEncoder(w).Encode(slowReportPayload{
				Repository:    "bsikar/ra8-ci",
				WindowSeconds: 3600,
				Tasks:         []store.SlowTask{{Name: "fmt", Samples: 2}},
			})
		}
	}))
	w34SetOperatorEnv(t, bundle, srv.URL)
	w34SetCatalogEnv(t)
	t.Setenv("RA8_CI_REPOSITORY", "bsikar/ra8-ci")
	got, err := fetchSlowReport(context.Background(), "bsikar/ra8-ci", time.Hour, 10)
	if err != nil || got.Repository != "bsikar/ra8-ci" || len(got.Tasks) != 1 {
		t.Fatalf("fetchSlowReport ok = (%+v, %v)", got, err)
	}
	if err := report(context.Background(), []string{"slow", "--window", "1h", "--limit", "5"}); err != nil {
		t.Fatalf("report slow: %v", err)
	}
	for _, badMode := range []string{"500", "badjson", "unknown", "mismatch", "trailing", "oversize"} {
		mode = badMode
		if _, err := fetchSlowReport(context.Background(), "bsikar/ra8-ci", time.Hour, 10); err == nil {
			t.Fatalf("expected error for mode %q", badMode)
		}
	}
	mode = ""

	// Non-HTTPS URL and bad CA/cert paths
	t.Setenv(envServerURL, "http://127.0.0.1:8080")
	if _, err := fetchSlowReport(context.Background(), "bsikar/ra8-ci", time.Hour, 10); err == nil {
		t.Fatal("expected non-HTTPS error")
	}
	t.Setenv(envServerURL, srv.URL)
	t.Setenv(envServerCA, filepath.Join(t.TempDir(), "missing.pem"))
	if _, err := fetchSlowReport(context.Background(), "bsikar/ra8-ci", time.Hour, 10); err == nil {
		t.Fatal("expected missing CA error")
	}
	badCA := filepath.Join(t.TempDir(), "bad.pem")
	_ = os.WriteFile(badCA, []byte("not-pem"), 0o600)
	t.Setenv(envServerCA, badCA)
	if _, err := fetchSlowReport(context.Background(), "bsikar/ra8-ci", time.Hour, 10); err == nil {
		t.Fatal("expected invalid CA error")
	}
	t.Setenv(envServerCA, bundle.CAFile)
	t.Setenv(envClientKey, filepath.Join(t.TempDir(), "missing.key"))
	if _, err := fetchSlowReport(context.Background(), "bsikar/ra8-ci", time.Hour, 10); err == nil {
		t.Fatal("expected missing client key error")
	}

	// Report flag validation
	for _, badArgs := range [][]string{
		nil,
		{"fast"},
		{"slow", "--bogus"},
		{"slow", "extra"},
		{"slow", "--window", "0s"},
		{"slow", "--window", "9000h"},
		{"slow", "--limit", "0"},
		{"slow", "--limit", "501"},
	} {
		if err := report(context.Background(), badArgs); err == nil {
			t.Fatalf("report(%v) expected error", badArgs)
		}
	}
	t.Setenv("RA8_CI_REPOSITORY", "")
	t.Setenv("GITHUB_REPOSITORY", "")
	if err := report(context.Background(), []string{"slow"}); err == nil {
		t.Fatal("expected missing repo error")
	}
}

func TestW34SyncLocalRunsMTLS(t *testing.T) {
	bundle := w34NewMTLSBundle(t)
	srv := w34StartMTLSServer(t, bundle, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))

	stateDir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("HOME", stateDir)
	w34SetOperatorEnv(t, bundle, srv.URL)

	if err := syncLocalRuns(context.Background()); err != nil {
		t.Fatalf("syncLocalRuns empty spool: %v", err)
	}

	// Error paths: bad CA, bad client cert, missing env
	badCA := filepath.Join(t.TempDir(), "bad.pem")
	_ = os.WriteFile(badCA, []byte("nope"), 0o600)
	t.Setenv(envServerCA, badCA)
	if err := syncLocalRuns(context.Background()); err == nil {
		t.Fatal("expected bad CA error")
	}
	t.Setenv(envServerCA, filepath.Join(t.TempDir(), "missing.pem"))
	if err := syncLocalRuns(context.Background()); err == nil {
		t.Fatal("expected missing CA error")
	}
	t.Setenv(envServerCA, bundle.CAFile)
	t.Setenv(envClientCert, filepath.Join(t.TempDir(), "missing.crt"))
	if err := syncLocalRuns(context.Background()); err == nil {
		t.Fatal("expected missing cert error")
	}
	t.Setenv(envServerURL, "")
	if err := syncLocalRuns(context.Background()); err == nil {
		t.Fatal("expected missing env error")
	}
}

func TestW34RunSubcommandsMTLS(t *testing.T) {
	bundle := w34NewMTLSBundle(t)
	runID := "01955555-5555-7555-8555-555555555555"
	attID := "01955555-5555-7555-8555-555555555556"
	var stallCursor bool

	shaHex := func(data []byte) string {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}

	srv := w34StartMTLSServer(t, bundle, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/runs":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(runclient.Receipt{ID: runID, State: "queued"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/runs/"+runID:
			_ = json.NewEncoder(w).Encode(store.Run{ID: runID, State: "terminal", ExecutionResult: "passed"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/runs/"+runID+"/cancel":
			_ = json.NewEncoder(w).Encode(store.Run{ID: runID, State: "terminal", ExecutionResult: "cancelled"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/runs/"+runID+"/logs":
			after := r.URL.Query().Get("after")
			if stallCursor {
				_ = json.NewEncoder(w).Encode(store.LogPage{AttemptID: attID, HasMore: true, NextAfter: 0})
				return
			}
			if after == "0" || after == "" {
				c1 := []byte("ok\n")
				c2 := []byte("warn\n")
				_ = json.NewEncoder(w).Encode(store.LogPage{
					AttemptID: attID,
					Chunks: []store.LogRecord{
						{Sequence: 1, Stream: "stdout", DataBase64: base64.StdEncoding.EncodeToString(c1), SHA256: shaHex(c1)},
						{Sequence: 2, Stream: "stderr", DataBase64: base64.StdEncoding.EncodeToString(c2), SHA256: shaHex(c2)},
					},
					HasMore:   false,
					NextAfter: 2,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(store.LogPage{AttemptID: attID, HasMore: false, NextAfter: 2})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/runs/"+runID+"/events":
			after := r.URL.Query().Get("after")
			if stallCursor {
				_ = json.NewEncoder(w).Encode(store.RunEventPage{RunID: runID, HasMore: true, NextAfter: 0})
				return
			}
			if after == "0" || after == "" {
				_ = json.NewEncoder(w).Encode(store.RunEventPage{
					RunID: runID,
					Events: []store.RunEvent{{
						Sequence:   1,
						ID:         "01955555-5555-7555-8555-555555555557",
						Kind:       "queued",
						HappenedAt: time.Now().UTC(),
						Data:       json.RawMessage(`{}`),
					}},
					HasMore:   false,
					NextAfter: 1,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(store.RunEventPage{RunID: runID, HasMore: false, NextAfter: 1})
		default:
			http.NotFound(w, r)
		}
	}))
	w34SetOperatorEnv(t, bundle, srv.URL)

	// Usage & dispatch errors
	if err := runCommand(context.Background(), nil); err == nil {
		t.Fatal("expected usage error for empty run args")
	}
	if err := runCommand(context.Background(), []string{"unknown"}); err == nil {
		t.Fatal("expected usage error for unknown run subcommand")
	}
	if err := runCommand(context.Background(), []string{"status"}); err == nil {
		t.Fatal("expected usage error for run status")
	}
	if err := runCommand(context.Background(), []string{"cancel", "not-a-uuid"}); err == nil {
		t.Fatal("expected usage error for run cancel")
	}
	if err := runCommand(context.Background(), []string{"logs", "only-one"}); err == nil {
		t.Fatal("expected usage error for run logs")
	}
	if err := runCommand(context.Background(), []string{"events", "bad-id"}); err == nil {
		t.Fatal("expected usage error for run events")
	}
	if err := runCommand(context.Background(), []string{"submit", "--idempotency-key", ""}); err == nil {
		t.Fatal("expected usage error for run submit")
	}
	if err := runCommand(context.Background(), []string{"submit", "--idempotency-key", "k1", "--reservation", "bad", "fmt"}); err == nil {
		t.Fatal("expected reservation validation error")
	}

	// Happy paths via mTLS server
	if err := runCommand(context.Background(), []string{"status", runID}); err != nil {
		t.Fatalf("run status: %v", err)
	}
	if err := runCommand(context.Background(), []string{"cancel", runID}); err != nil {
		t.Fatalf("run cancel: %v", err)
	}
	if err := runCommand(context.Background(), []string{"logs", runID, attID}); err != nil {
		t.Fatalf("run logs: %v", err)
	}
	if err := runCommand(context.Background(), []string{"events", runID}); err != nil {
		t.Fatalf("run events: %v", err)
	}

	stallCursor = true
	if err := runCommand(context.Background(), []string{"logs", runID, attID}); err == nil {
		t.Fatal("expected stalled log cursor error")
	}
	if err := runCommand(context.Background(), []string{"events", runID}); err == nil {
		t.Fatal("expected stalled event cursor error")
	}
	stallCursor = false

	// submitRun inside temp git repo
	w34SetCatalogEnv(t)
	repoDir, _ := w34InitGitRepo(t)
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(repoDir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	t.Setenv("RA8_CI_REPOSITORY", "bsikar/ra8-ci")
	cat, err := catalog.Load()
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	var dispatchable string
	for _, name := range cat.Names() {
		def, ok := cat.Task(name)
		if ok && def.WorkerScopeAllowed(false) && len(def.ArgsSchema.Positional) == 0 {
			dispatchable = name
			break
		}
	}
	if dispatchable != "" {
		if err := submitRun(context.Background(), []string{"--idempotency-key", "w34-key-1", dispatchable}); err != nil {
			t.Fatalf("submitRun(%s): %v", dispatchable, err)
		}
		if err := submitRun(context.Background(), []string{"--idempotency-key", "w34-key-2", dispatchable, dispatchable}); err == nil {
			t.Fatal("expected duplicate task submission error")
		}
	}
	if err := submitRun(context.Background(), []string{"--idempotency-key", "w34-key-3", "nonexistent-task-w34"}); err == nil {
		t.Fatal("expected unknown task error")
	}
	if err := writeJSON(w34FailWriter{}, map[string]string{"a": "b"}); err == nil {
		t.Fatal("expected writeJSON error")
	}
}

func TestW34TelemetryCommandIngestAndDeltaMTLS(t *testing.T) {
	bundle := w34NewMTLSBundle(t)
	var failStatus bool
	var badBody bool
	srv := w34StartMTLSServer(t, bundle, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failStatus {
			http.Error(w, "denied", http.StatusBadRequest)
			return
		}
		if badBody {
			_, _ = w.Write([]byte("{bad-json"))
			return
		}
		switch r.URL.Path {
		case "/v1/telemetry/ingest":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"ingested":1}`))
		case "/v1/telemetry/delta":
			_ = json.NewEncoder(w).Encode(telemetry.DeltaReport{
				Repository: "bsikar/ra8-ci",
				BaseBranch: "dev",
				HeadBranch: "feat/w34",
				PRNumber:   42,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	w34SetOperatorEnv(t, bundle, srv.URL)

	// Command dispatch errors
	if code := telemetryCommand(context.Background(), nil); code != 2 {
		t.Fatalf("telemetryCommand(nil) = %d, want 2", code)
	}
	if code := telemetryCommand(context.Background(), []string{"bogus"}); code != 2 {
		t.Fatalf("telemetryCommand(bogus) = %d, want 2", code)
	}
	_ = telemetryCommand(context.Background(), []string{"emit", "--help"})

	validReq := telemetry.IngestRequest{
		SchemaVersion: 1,
		Repository:    "bsikar/ra8-ci",
		Branch:        "dev",
		CommitSHA:     strings.Repeat("a", 40),
		Samples: []telemetry.Sample{{
			Source:         telemetry.SourceFirmware,
			Target:         "ra8d2",
			TestDurationMS: 120,
		}},
	}
	raw, err := json.Marshal(validReq)
	if err != nil {
		t.Fatalf("marshal telemetry: %v", err)
	}
	sampleFile := filepath.Join(t.TempDir(), "sample.json")
	if err := os.WriteFile(sampleFile, raw, 0o600); err != nil {
		t.Fatalf("write sample: %v", err)
	}

	var out bytes.Buffer
	if err := runTelemetryIngest(context.Background(), []string{"--file", sampleFile}, nil, &out); err != nil {
		t.Fatalf("runTelemetryIngest file: %v", err)
	}
	out.Reset()
	if err := runTelemetryIngest(context.Background(), nil, bytes.NewReader(raw), &out); err != nil {
		t.Fatalf("runTelemetryIngest stdin: %v", err)
	}
	if err := runTelemetryIngest(context.Background(), []string{"--bad-flag"}, nil, &out); err == nil {
		t.Fatal("expected flag error")
	}
	if err := runTelemetryIngest(context.Background(), nil, bytes.NewReader([]byte("{bad")), &out); err == nil {
		t.Fatal("expected bad JSON error")
	}

	failStatus = true
	if err := runTelemetryIngest(context.Background(), []string{"--file", sampleFile}, nil, &out); err == nil {
		t.Fatal("expected HTTP 400 error on ingest")
	}
	if _, err := fetchDeltaFromServer(context.Background(), "bsikar/ra8-ci", "dev", "feat/w34", strings.Repeat("b", 40), 42); err == nil {
		t.Fatal("expected HTTP 400 error on delta")
	}
	failStatus = false

	badBody = true
	if _, err := fetchDeltaFromServer(context.Background(), "bsikar/ra8-ci", "dev", "feat/w34", strings.Repeat("b", 40), 42); err == nil {
		t.Fatal("expected decode error on delta")
	}
	badBody = false

	out.Reset()
	if err := runTelemetryDelta(context.Background(), []string{"--repo", "bsikar/ra8-ci", "--pr", "42", "--head-branch", "feat/w34", "--head-commit", strings.Repeat("b", 40), "--format", "json"}, &out); err != nil {
		t.Fatalf("runTelemetryDelta server mode: %v", err)
	}
	outPath := filepath.Join(t.TempDir(), "delta.md")
	if err := runTelemetryDelta(context.Background(), []string{"--repo", "bsikar/ra8-ci", "--pr", "42", "--format", "md", "--out", outPath}, &out); err != nil {
		t.Fatalf("runTelemetryDelta md out: %v", err)
	}
	if err := runTelemetryDelta(context.Background(), []string{"--repo", "bsikar/ra8-ci", "--pr", "42", "--format", "xml"}, &out); err == nil {
		t.Fatal("expected unsupported format error")
	}
	if err := runTelemetryDelta(context.Background(), []string{"--base", sampleFile}, &out); err == nil {
		t.Fatal("expected missing --head error")
	}
	if err := runTelemetryDelta(context.Background(), nil, &out); err == nil {
		t.Fatal("expected missing flags error")
	}

	t.Setenv(envServerURL, "http://127.0.0.1:9999")
	if _, _, err := buildTelemetryMTLSClient("w34"); err == nil {
		t.Fatal("expected non-HTTPS error")
	}
}

func TestW34BisectCommandDryRunAndProbeMTLS(t *testing.T) {
	repoDir, shas := w34InitGitRepo(t)
	var out bytes.Buffer

	if err := bisectCommand(context.Background(), []string{"--repo", "bsikar/ra8-ci", "--good", shas[0], "--bad", shas[2], "--task", "fmt", "--repo-dir", repoDir, "--dry-run"}, &out); err != nil {
		t.Fatalf("bisectCommand dry-run text: %v", err)
	}
	if !strings.Contains(out.String(), "dry-run bisect") {
		t.Fatalf("unexpected dry-run output: %q", out.String())
	}

	out.Reset()
	if err := bisectCommand(context.Background(), []string{"--repo", "bsikar/ra8-ci", "--good", shas[0], "--bad", shas[2], "--task", "fmt", "--repo-dir", repoDir, "--dry-run", "--json"}, &out); err != nil {
		t.Fatalf("bisectCommand dry-run json: %v", err)
	}
	if err := bisectCommand(context.Background(), []string{"--repo", "bsikar/ra8-ci", "--good", shas[0], "--bad", shas[2], "--task", "fmt", "--repo-dir", repoDir, "--target", "hil", "--dry-run"}, &out); err == nil {
		t.Fatal("expected missing --board-id error for hil target")
	}
	if err := bisectCommand(context.Background(), []string{"--repo", "bsikar/ra8-ci", "--good", shas[0], "--bad", shas[2], "--task", "fmt", "--repo-dir", repoDir, "--target", "bad", "--dry-run"}, &out); err == nil {
		t.Fatal("expected unsupported target error")
	}
	if err := bisectCommand(context.Background(), []string{"--bogus"}, &out); err == nil {
		t.Fatal("expected flag parse error")
	}
	if err := bisectCommand(context.Background(), nil, &out); err == nil {
		t.Fatal("expected missing required flags error")
	}

	// Probe against mTLS server polling queued -> terminal
	bundle := w34NewMTLSBundle(t)
	runID := "01955555-5555-7555-8555-555555555557"
	var mu sync.Mutex
	polls := 0
	srv := w34StartMTLSServer(t, bundle, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/runs":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(runclient.Receipt{ID: runID, State: "queued"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/runs/"+runID:
			mu.Lock()
			polls++
			p := polls
			mu.Unlock()
			if p == 1 {
				_ = json.NewEncoder(w).Encode(store.Run{ID: runID, State: "running"})
				return
			}
			_ = json.NewEncoder(w).Encode(store.Run{ID: runID, State: "terminal", ExecutionResult: "passed"})
		default:
			http.NotFound(w, r)
		}
	}))
	w34SetOperatorEnv(t, bundle, srv.URL)
	client, err := newRunClient()
	if err != nil {
		t.Fatalf("newRunClient: %v", err)
	}
	defer client.Close()
	w34SetCatalogEnv(t)
	cat, err := catalog.Load()
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	firstTask, _ := cat.Task(cat.Names()[0])
	probeRunner := &serverBisectProbeRunner{
		client:       client,
		catalog:      cat,
		taskDef:      firstTask,
		pollInterval: 10 * time.Millisecond,
	}
	outcome, err := probeRunner.Probe(context.Background(), bisect.ProbeRequest{
		SessionID:  "s1",
		Repository: "bsikar/ra8-ci",
		CommitSHA:  shas[1],
		Step:       1,
	})
	if err != nil || outcome.Verdict != bisect.VerdictGood {
		t.Fatalf("Probe = (%+v, %v), want VerdictGood", outcome, err)
	}

	// writeBisectResult branches
	out.Reset()
	_ = writeBisectResult(&out, bisect.Result{Culprit: &bisect.CommitInfo{SHA: shas[1], Subject: "bad"}}, false)
	_ = writeBisectResult(&out, bisect.Result{AmbiguousSkipped: true, RemainingCandidates: []bisect.CommitInfo{{SHA: shas[1]}}}, false)
	_ = writeBisectResult(&out, bisect.Result{}, false)
	_ = writeBisectResult(&out, bisect.Result{}, true)
}

func TestW34AgentAndBoardAgentCLI(t *testing.T) {
	w34SetCatalogEnv(t)
	bundle := w34NewMTLSBundle(t)
	srv := w34StartMTLSServer(t, bundle, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "none", http.StatusNotFound)
	}))

	rootDir := t.TempDir()
	envMap := map[string]string{
		envServerURL:             srv.URL,
		envServerCA:              bundle.CAFile,
		envAgentCert:             bundle.ClientCertFile,
		envAgentKey:              bundle.ClientKeyFile,
		envAgentRoot:             rootDir,
		"RA8_CI_AGENT_POLL_WAIT": "1s",
	}
	lookup := func(k string) string { return envMap[k] }
	if _, err := newConfiguredAgent(lookup, false); err != nil {
		t.Fatalf("newConfiguredAgent valid: %v", err)
	}
	if _, err := newConfiguredAgent(lookup, true); err != nil && !strings.Contains(err.Error(), "Linux sandbox startup failed") {
		t.Fatalf("newConfiguredAgent isolated: %v", err)
	}
	envMap["RA8_CI_AGENT_POLL_WAIT"] = "99s"
	if _, err := newConfiguredAgent(lookup, false); err == nil {
		t.Fatal("expected bad poll wait error")
	}
	envMap["RA8_CI_AGENT_POLL_WAIT"] = "1s"
	delete(envMap, envAgentRoot)
	if _, err := newConfiguredAgent(lookup, false); err == nil {
		t.Fatal("expected missing agent root error")
	}

	// agentCommand & runReservationAgent
	if code := agentCommand(context.Background(), []string{"--reservation", "bad"}); code != 2 {
		t.Fatalf("agentCommand bad reservation = %d, want 2", code)
	}
	t.Setenv("RA8_CI_AGENT_ISOLATE_RESERVATION", "2")
	if code := runReservationAgent(context.Background(), "01955555-5555-7555-8555-555555555555"); code != exitAgentClaimRefused {
		t.Fatalf("runReservationAgent bad isolate = %d, want %d", code, exitAgentClaimRefused)
	}
	t.Setenv("RA8_CI_AGENT_ISOLATE_RESERVATION", "")
	t.Setenv(envServerURL, "")
	if code := runReservationAgent(context.Background(), "01955555-5555-7555-8555-555555555555"); code != exitAgentClaimRefused {
		t.Fatalf("runReservationAgent missing env = %d, want %d", code, exitAgentClaimRefused)
	}

	// runAgent cancelled context
	t.Setenv(envServerURL, srv.URL)
	t.Setenv(envServerCA, bundle.CAFile)
	t.Setenv(envAgentCert, bundle.ClientCertFile)
	t.Setenv(envAgentKey, bundle.ClientKeyFile)
	t.Setenv(envAgentRoot, rootDir)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := runAgent(cancelled); err != nil {
		t.Fatalf("runAgent cancelled = %v, want nil", err)
	}

	// runBoardAgent validation & cancelled run
	t.Setenv(envBoardAgentCert, bundle.ClientCertFile)
	t.Setenv(envBoardAgentKey, bundle.ClientKeyFile)
	t.Setenv(envBoardID, "ek-ra8d2-01")
	t.Setenv(envBoardStateFile, filepath.Join(t.TempDir(), "board-state.json"))
	t.Setenv("RA8_CI_BOARD_AGENT_POLL_INTERVAL", "50ms")
	if err := runBoardAgent(cancelled); err == nil {
		t.Fatal("expected bad board-agent poll interval error")
	}
	t.Setenv("RA8_CI_BOARD_AGENT_POLL_INTERVAL", "500ms")
	_ = runBoardAgent(cancelled)
}

func TestW34CLIDispatchLocalTaskDBPruneAndMigrate(t *testing.T) {
	if code := run(context.Background(), nil); code != 2 {
		t.Fatalf("run(nil) = %d, want 2", code)
	}
	if code := run(context.Background(), []string{"server", "extra"}); code != 2 {
		t.Fatalf("run(server extra) = %d, want 2", code)
	}
	if code := run(context.Background(), []string{"board-agent", "extra"}); code != 2 {
		t.Fatalf("run(board-agent extra) = %d, want 2", code)
	}
	if code := run(context.Background(), []string{"sync", "extra"}); code != 2 {
		t.Fatalf("run(sync extra) = %d, want 2", code)
	}
	if code := run(context.Background(), []string{"db"}); code != 2 {
		t.Fatalf("run(db) = %d, want 2", code)
	}
	if code := run(context.Background(), []string{"tasks", "--digest"}); code != 0 {
		t.Fatalf("run(tasks --digest) = %d, want 0", code)
	}
	if code := run(context.Background(), []string{"tasks", "--bad"}); code != 2 {
		t.Fatalf("run(tasks --bad) = %d, want 2", code)
	}
	if code := run(context.Background(), []string{"definitely-unknown-task-w34"}); code != 2 {
		t.Fatalf("run(unknown) = %d, want 2", code)
	}

	// db prune & migrate error paths + printPruneOutput
	var buf bytes.Buffer
	if err := runDBPrune(context.Background(), []string{"--bad"}, &buf); err == nil {
		t.Fatal("expected db prune usage error")
	}
	if err := runDBPrune(context.Background(), []string{"a", "b"}, &buf); err == nil {
		t.Fatal("expected db prune too many args error")
	}
	t.Setenv("RA8_CI_MIGRATION_DATABASE_URL", "")
	if err := runDBPrune(context.Background(), []string{"--dry-run"}, &buf); err == nil {
		t.Fatal("expected missing migration DSN error")
	}
	if err := migrate(context.Background()); err == nil {
		t.Fatal("expected migrate missing DSN error")
	}
	if err := printPruneOutput(&buf, []store.PruneCount{{Table: "runs", Deleted: 3}}, true); err != nil {
		t.Fatalf("printPruneOutput dry-run: %v", err)
	}
	if !strings.Contains(buf.String(), "dry run") || !strings.Contains(buf.String(), "total\t3") {
		t.Fatalf("unexpected prune output: %q", buf.String())
	}
	if err := printPruneOutput(w34FailWriter{}, []store.PruneCount{{Table: "runs", Deleted: 1}}, true); err == nil {
		t.Fatal("expected write failure")
	}

	// parseGitRepositorySlug + configuredRepositoryForRoot + localSourceIdentity
	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"https://github.com/bsikar/ra8-ci.git", "bsikar/ra8-ci", true},
		{"git@github.com:bsikar/ra8-firmware.git", "bsikar/ra8-firmware", true},
		{"ssh://git@github.com/bsikar/ra8-emulator/", "bsikar/ra8-emulator", true},
		{"", "", false},
		{"no-scheme-or-colon", "", false},
		{"https://github.com/onlyone", "", false},
		{"https://github.com/../evil", "", false},
	} {
		got, ok := parseGitRepositorySlug(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("parseGitRepositorySlug(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}

	repoDir, _ := w34InitGitRepo(t)
	t.Setenv("RA8_CI_REPOSITORY", "")
	t.Setenv("GITHUB_REPOSITORY", "")
	slug, err := configuredRepositoryForRoot(context.Background(), repoDir)
	if err != nil || slug != "bsikar/ra8-ci" {
		t.Fatalf("configuredRepositoryForRoot = (%q, %v)", slug, err)
	}
	id, err := localSourceIdentity(context.Background(), repoDir)
	if err != nil || id.Repository != "bsikar/ra8-ci" || id.CommitSHA == "" {
		t.Fatalf("localSourceIdentity = (%+v, %v)", id, err)
	}

	// Spool + external local task execution
	w34SetCatalogEnv(t)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	origWD, _ := os.Getwd()
	if err := os.Chdir(repoDir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	_ = spool.Metadata{}
	if err := os.MkdirAll(filepath.Join(repoDir, "examples", "integration"), 0o755); err != nil {
		t.Fatalf("mkdir examples/integration: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "examples", "integration", "deployment.yml"), []byte("ok: true\n"), 0o644); err != nil {
		t.Fatalf("write deployment.yml: %v", err)
	}
	if code := runLocalTask(context.Background(), []string{"worker-smoke"}); code != 0 {
		t.Fatalf("runLocalTask(worker-smoke) = %d, want 0", code)
	}
	if code := runCheckoutGate(context.Background(), "tests-readme", []string{"--selftest"}, func(_ context.Context, _ string, _ []string, _, _ io.Writer) int {
		return 0
	}); code != 0 {
		t.Fatalf("runCheckoutGate = %d, want 0", code)
	}
}

func TestW34ConcurrentParseAndCatalogRace(t *testing.T) {
	w34SetCatalogEnv(t)
	cat, err := catalog.Load()
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				var b bytes.Buffer
				if err := tasksCommand(&b, cat, []string{"--json"}); err != nil {
					t.Errorf("tasksCommand: %v", err)
				}
				_, _ = parseGitRepositorySlug("https://github.com/bsikar/ra8-ci.git")
				_ = usageLine()
				_ = validBoardIDArgument("ek-ra8d2-01")
				_ = validHILLabel("ek_ra8d2.rev1")
				_ = classifyRunExecutionResult("passed")
			}
		}()
	}
	wg.Wait()
}

func FuzzW34ParseGitRepositorySlug(f *testing.F) {
	f.Add("https://github.com/bsikar/ra8-ci.git")
	f.Add("git@github.com:bsikar/ra8-firmware.git")
	f.Add("ssh://git@example.com/a/b/")
	f.Add("")
	f.Add("https://github.com/../etc")
	f.Fuzz(func(t *testing.T, raw string) {
		slug, ok := parseGitRepositorySlug(raw)
		if ok {
			parts := strings.Split(slug, "/")
			if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
				t.Fatalf("malformed accepted slug %q from %q", slug, raw)
			}
		}
	})
}
