//go:build darwin || linux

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
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/privatefile"
	"github.com/bsikar/ra8ci/internal/proxmox"
	"github.com/bsikar/ra8ci/internal/store"
)

// liveRunnerConfig contains only endpoints and protected-file paths. The
// wrapper reads OpenBao and state-encryption secrets from the controller's
// protected store; this file never contains credential values.
type liveRunnerConfig struct {
	Terraform TerraformConfig
	Proxmox   struct {
		Endpoint  string
		CAFile    string
		TokenFile string
	}
	Runner struct {
		Actor             string
		OpenBaoAddress    string
		OpenBaoKVMount    string
		OpenBaoSecretPath string
		ModuleDirectory   string
	}
}

type liveRunnerLedger struct {
	vm      store.RunnerVM
	ops     map[string]store.RunnerVMOperation
	state   []byte
	opIndex int
}

func (l *liveRunnerLedger) GetRunnerVM(_ context.Context, id string) (store.RunnerVM, error) {
	if l.vm.ID == "" || l.vm.ID != id {
		return store.RunnerVM{}, store.ErrNotFound
	}
	return l.vm, nil
}

func (l *liveRunnerLedger) GetRunnerVMByJob(_ context.Context, scaleSetID int64, jobID string) (store.RunnerVM, error) {
	if l.vm.ID == "" || l.vm.ScaleSetID != scaleSetID || l.vm.JobID != jobID {
		return store.RunnerVM{}, store.ErrNotFound
	}
	return l.vm, nil
}

func (l *liveRunnerLedger) ReserveRunnerVM(_ context.Context, _ string, input store.RunnerVMInput,
	deadline time.Time) (store.RunnerVM, bool, error) {
	if l.vm.ID != "" || !deadline.After(time.Now()) {
		return store.RunnerVM{}, false, store.ErrConflict
	}
	l.vm = store.RunnerVM{ID: "0192f3a4-b5c6-7d8e-9f01-1234567890ab",
		RunnerVMInput: input, CreationOperationID: "0192f3a4-b5c6-7d8e-9f01-1234567890ac",
		State: "reserved", Generation: 1}
	return l.vm, true, nil
}

func (l *liveRunnerLedger) ListActiveRunnerVMIDs(context.Context, string) ([]int, error) {
	if l.vm.ID != "" && l.vm.State != "released" {
		return []int{l.vm.VMID}, nil
	}
	return nil, nil
}

func (l *liveRunnerLedger) GetRunnerVMOperation(_ context.Context, id string) (store.RunnerVMOperation, error) {
	op, ok := l.ops[id]
	if !ok {
		return store.RunnerVMOperation{}, store.ErrNotFound
	}
	return op, nil
}

func (l *liveRunnerLedger) RecordRunnerVMTerraformPlan(_ context.Context, _, _ string, _ int64,
	id string, evidence store.RunnerVMTerraformPlanEvidence) error {
	op, ok := l.ops[id]
	if !ok || op.Status != "unresolved" {
		return store.ErrConflict
	}
	op.ProviderKind = "terraform"
	op.TerraformVersion = evidence.TerraformVersion
	op.PlanSHA256 = evidence.PlanSHA256
	op.ModuleSHA256 = evidence.ModuleSHA256
	op.InputSHA256 = evidence.InputSHA256
	op.ProviderLockSHA256 = evidence.ProviderLockSHA256
	op.StateIdentitySHA256 = evidence.StateIdentitySHA256
	l.ops[id] = op
	return nil
}

func (l *liveRunnerLedger) BeginRunnerVMTerraformApply(_ context.Context, _, _ string, _ int64,
	id, digest string) (bool, error) {
	op, ok := l.ops[id]
	if !ok || op.ProviderKind != "terraform" || op.PlanSHA256 != digest || op.TerraformApplyStartedAt != nil {
		return false, store.ErrConflict
	}
	now := time.Now().UTC()
	op.TerraformApplyStartedAt = &now
	l.ops[id] = op
	l.vm.CurrentOperationID = id
	l.vm.UnknownOutcome = true
	return true, nil
}

func (l *liveRunnerLedger) ReadRunnerVMTerraformState(context.Context, string) ([]byte, bool, error) {
	return append([]byte(nil), l.state...), len(l.state) != 0, nil
}

func (*liveRunnerLedger) RunnerVMTerraformStateLocked(context.Context, string) (bool, error) {
	return false, nil
}

func (l *liveRunnerLedger) begin(kind string) proxmox.Action {
	id := fmt.Sprintf("0192f3a4-b5c6-7d8e-9f01-%012x", 0x1000+l.opIndex)
	l.opIndex++
	return l.beginAs(id, kind)
}

// beginClone opens the clone under the reservation's creation operation, as
// the production ledger does: the provisioner refuses any other clone action.
func (l *liveRunnerLedger) beginClone() proxmox.Action {
	return l.beginAs(l.vm.CreationOperationID, "clone")
}

func (l *liveRunnerLedger) beginAs(id, kind string) proxmox.Action {
	l.ops[id] = store.RunnerVMOperation{ID: id, RunnerVMID: l.vm.ID,
		Kind: kind, FromState: l.vm.State, PendingState: l.vm.State,
		Status: "unresolved", Generation: l.vm.Generation + 1, ProviderKind: "proxmox"}
	l.vm.CurrentOperationID = id
	l.vm.UnknownOutcome = true
	return proxmox.Action{ID: id}
}

func (l *liveRunnerLedger) settle(action proxmox.Action, result proxmox.Result) error {
	op, ok := l.ops[action.ID]
	if !ok || result.TerraformEvidence == nil ||
		(result.TerraformEvidence.Outcome != "succeeded" && result.TerraformEvidence.Outcome != "failed") {
		return errors.New("lifecycle operation did not reconcile to success")
	}
	op.Status = result.TerraformEvidence.Outcome
	op.ReconciliationSHA256 = result.TerraformEvidence.ReconciliationSHA256
	l.ops[action.ID] = op
	l.vm.CurrentOperationID = ""
	l.vm.UnknownOutcome = false
	l.vm.Generation++
	if result.TerraformEvidence.Outcome == "failed" {
		l.vm.State = op.FromState
		return nil
	}
	switch op.Kind {
	case "clone", "stop":
		l.vm.State = "stopped"
	case "start":
		l.vm.State = "running"
	case "destroy":
		l.vm.State = "released"
	default:
		return errors.New("unknown lifecycle operation")
	}
	return nil
}

func (l *liveRunnerLedger) settleNoEffect(action proxmox.Action) error {
	op, ok := l.ops[action.ID]
	if !ok || op.Status != "unresolved" || op.TerraformApplyStartedAt != nil {
		return store.ErrConflict
	}
	op.Status = "failed"
	l.ops[action.ID] = op
	l.vm.State = op.FromState
	l.vm.CurrentOperationID = ""
	l.vm.UnknownOutcome = false
	l.vm.Generation++
	return nil
}

type liveRunnerRuntime struct {
	inner  *TerraformRuntime
	ledger *liveRunnerLedger
}

func (r *liveRunnerRuntime) runnerConfig() TerraformConfig { return r.inner.runnerConfig() }

func (r *liveRunnerRuntime) WithSession(ctx context.Context, reservationID string,
	callback func(*TerraformSession) error) error {
	return r.inner.WithSession(ctx, reservationID, func(session *TerraformSession) error {
		callbackErr := callback(session)
		state, err := session.StatePull(ctx)
		if err == nil {
			r.ledger.state = append(r.ledger.state[:0], state...)
		}
		clear(state)
		if callbackErr != nil {
			return callbackErr
		}
		return err
	})
}

type liveHTTPState struct {
	mu    sync.Mutex
	state []byte
	lock  string
}

func (state *liveHTTPState) handleLock(writer http.ResponseWriter, request *http.Request) {
	body, err := io.ReadAll(io.LimitReader(request.Body, 64<<10))
	var lock struct{ ID string }
	if err != nil || len(body) == 0 || json.Unmarshal(body, &lock) != nil || lock.ID == "" {
		clear(body)
		http.Error(writer, "invalid lock identity", http.StatusBadRequest)
		return
	}
	if request.Method == "LOCK" {
		if state.lock != "" {
			clear(body)
			http.Error(writer, "state is already locked", http.StatusLocked)
			return
		}
		state.lock = lock.ID
	} else {
		if state.lock == "" || state.lock != lock.ID {
			clear(body)
			http.Error(writer, "state lock does not match", http.StatusConflict)
			return
		}
		state.lock = ""
	}
	_, _ = writer.Write(body)
	clear(body)
}

func (state *liveHTTPState) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	state.mu.Lock()
	defer state.mu.Unlock()
	writer.Header().Set("Content-Type", "application/json")
	switch request.Method {
	case http.MethodGet:
		if len(state.state) == 0 {
			http.NotFound(writer, request)
			return
		}
		_, _ = writer.Write(state.state)
	case http.MethodPost:
		body, err := io.ReadAll(io.LimitReader(request.Body, maxTerraformStateBytes+1))
		if err != nil || len(body) == 0 || len(body) > maxTerraformStateBytes {
			http.Error(writer, "invalid state body", http.StatusRequestEntityTooLarge)
			return
		}
		clear(state.state)
		state.state = append([]byte(nil), body...)
		clear(body)
		writer.WriteHeader(http.StatusOK)
	case "LOCK", "UNLOCK":
		state.handleLock(writer, request)
	default:
		http.Error(writer, "unsupported state method", http.StatusMethodNotAllowed)
	}
}

func writeLivePrivateFile(t *testing.T, path string, body []byte) {
	t.Helper()
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal("write private live-test file")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal("set private live-test file mode")
	}
}

func issueLiveTestLeaf(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey,
	now time.Time, serial int64, commonName string, usage x509.ExtKeyUsage,
	dnsNames []string, ipAddresses []net.IP) (tls.Certificate, []byte, []byte) {
	t.Helper()
	key, keyErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if keyErr != nil {
		t.Fatal("generate test state leaf key")
	}
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(serial),
		Subject:     pkix.Name{CommonName: commonName},
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{usage}, DNSNames: dnsNames, IPAddresses: ipAddresses}
	leafDER, leafErr := x509.CreateCertificate(rand.Reader, leafTemplate, caCert,
		&key.PublicKey, caKey)
	if leafErr != nil {
		t.Fatal("create test state leaf")
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyDER, keyErr := x509.MarshalPKCS8PrivateKey(key)
	if keyErr != nil {
		t.Fatal("marshal test state leaf key")
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, pairErr := tls.X509KeyPair(certificatePEM, keyPEM)
	if pairErr != nil {
		t.Fatal("load test state leaf")
	}
	return pair, certificatePEM, keyPEM
}

func liveStateBackend(t *testing.T, directory string) HTTPBackendConfig {
	t.Helper()
	now := time.Now().Truncate(time.Second)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("generate test state CA key")
	}
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ra8ci live-test state CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate,
		&caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal("create test state CA")
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal("parse test state CA")
	}
	caFile := filepath.Join(directory, "state-ca.pem")
	writeLivePrivateFile(t, caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	_, clientCertificate, clientKey := issueLiveTestLeaf(t, caCert, caKey, now, 2,
		"ra8ci-terraform-state", x509.ExtKeyUsageClientAuth, nil, nil)
	serverPair, _, _ := issueLiveTestLeaf(t, caCert, caKey, now, 3, "localhost",
		x509.ExtKeyUsageServerAuth, []string{"localhost"},
		[]net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")})
	clientCertFile := filepath.Join(directory, "state-client.pem")
	clientKeyFile := filepath.Join(directory, "state-client-key.pem")
	writeLivePrivateFile(t, clientCertFile, clientCertificate)
	writeLivePrivateFile(t, clientKeyFile, clientKey)
	clientAuthorities := x509.NewCertPool()
	clientAuthorities.AddCert(caCert)
	server := httptest.NewUnstartedServer(&liveHTTPState{})
	server.TLS = &tls.Config{Certificates: []tls.Certificate{serverPair},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientAuthorities,
		MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)
	config := HTTPBackendConfig{ServerURL: server.URL, ReservationID: mustProvisionID(t),
		ClientCertificateFile: clientCertFile, ClientPrivateKeyFile: clientKeyFile,
		ServerCABundleFile: caFile}
	if _, err := HTTPBackendEnvironment(config); err != nil {
		t.Fatalf("generated state backend identity is invalid: %v", err)
	}
	return config
}

func liveOpenBaoAddress(t *testing.T, home string) string {
	t.Helper()
	// The wrapper takes the OpenBao address from the same per-OS source it
	// reads its credentials from: the HIL env file on macOS, the owner-only
	// ra8ci credentials file on Linux.
	path := filepath.Join(home, ".config", "hil", "openbao.env")
	if goruntime.GOOS == "linux" {
		path = filepath.Join(home, ".config", "ra8ci", "openbao-terraform.env")
		if override := os.Getenv("RA8_TERRAFORM_CREDENTIALS"); override != "" {
			path = override
		}
	}
	addressBytes, err := exec.Command("awk", "-F=", "$1 == \"BAO_ADDR\" {sub(/^[^=]*=/, \"\"); print; exit}", path).Output()
	address := ""
	if err == nil {
		address = strings.TrimSpace(string(addressBytes))
	}
	if address == "" {
		address = strings.TrimSpace(os.Getenv("BAO_ADDR"))
	}
	clear(addressBytes)
	if !strings.HasPrefix(address, "http://") && !strings.HasPrefix(address, "https://") {
		t.Fatal("OpenBao address has a scheme unsupported by the runtime wrapper")
	}
	return address
}

func readLiveProxmoxCert(ctx context.Context, t *testing.T, path string) *x509.Certificate {
	t.Helper()
	encoded, readErr := exec.CommandContext(ctx, "ssh", "-T", "-o", "BatchMode=yes", "pve",
		"sudo", "-n", "cat", path).Output()
	if readErr != nil {
		t.Fatalf("read %s over the controller SSH path", path)
	}
	block, _ := pem.Decode(encoded)
	clear(encoded)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("%s is not a PEM certificate", path)
	}
	parsed, parseErr := x509.ParseCertificate(block.Bytes)
	if parseErr != nil {
		t.Fatalf("parse %s: %v", path, parseErr)
	}
	return parsed
}

func verifyLiveProxyTLS(ctx context.Context, t *testing.T, port int, roots *x509.CertPool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	target := fmt.Sprintf("127.0.0.1:%d", port)
	for time.Now().Before(deadline) {
		connection, dialErr := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", target)
		if dialErr == nil {
			tlsConnection := tls.Client(connection, &tls.Config{RootCAs: roots,
				ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
			_ = tlsConnection.SetDeadline(time.Now().Add(2 * time.Second))
			handshakeErr := tlsConnection.Handshake()
			_ = tlsConnection.Close()
			if handshakeErr == nil {
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("Proxmox loopback API proxy did not pass TLS verification")
}

func startLiveProxmoxProxy(t *testing.T, repositoryRoot, directory string) (string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// The Proxmox client trusts only certificate authorities, so pin the
	// cluster root CA and prove the node certificate chains to it and covers
	// the loopback endpoint the proxy exposes.
	rootCA := readLiveProxmoxCert(ctx, t, "/etc/pve/pve-root-ca.pem")
	if !rootCA.IsCA || !rootCA.BasicConstraintsValid {
		t.Fatal("Proxmox cluster root certificate is not a certificate authority")
	}
	nodeCertificate := readLiveProxmoxCert(ctx, t, "/etc/pve/local/pve-ssl.pem")
	roots := x509.NewCertPool()
	roots.AddCert(rootCA)
	if _, verifyErr := nodeCertificate.Verify(x509.VerifyOptions{Roots: roots,
		DNSName: "127.0.0.1", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); verifyErr != nil {
		t.Fatalf("Proxmox node certificate does not chain to the cluster root for the loopback endpoint: %v", verifyErr)
	}
	caFile := filepath.Join(directory, "proxmox-api-ca.pem")
	writeLivePrivateFile(t, caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootCA.Raw}))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("reserve a local Proxmox API proxy port")
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	proxyPath := filepath.Join(repositoryRoot, "scripts", "dev", "ssh_loopback_proxy.py")
	command := exec.Command("python3", proxyPath, "--port", strconv.Itoa(port), "--target", "api")
	command.Stdout = io.Discard
	command.Stderr = io.Discard
	if err := command.Start(); err != nil {
		t.Fatal("start the fixed Proxmox loopback proxy")
	}
	t.Cleanup(func() {
		if command.Process != nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	})
	verifyLiveProxyTLS(ctx, t, port, roots)
	return fmt.Sprintf("https://127.0.0.1:%d", port), caFile
}

func writeLiveProxmoxToken(t *testing.T, wrapperPath string, terraform TerraformConfig, directory string) string {
	t.Helper()
	proxmoxTokenPath := filepath.Join(directory, "proxmox-api-token")
	t.Cleanup(func() { _ = os.Remove(proxmoxTokenPath) })
	tokenCommand := exec.Command(wrapperPath, "--write-proxmox-token", proxmoxTokenPath)
	tokenCommand.Env = wrapperEnvironment(terraform, nil)
	tokenCommand.Stdout = io.Discard
	var tokenStderr strings.Builder
	tokenCommand.Stderr = &tokenStderr
	if err := tokenCommand.Run(); err != nil {
		t.Fatalf("protected wrapper exited: %v; stderr: %s", err, strings.TrimSpace(tokenStderr.String()))
	}
	if err := privatefile.Check(proxmoxTokenPath); err != nil {
		t.Fatalf("protected wrapper token file failed private-file check: %v", err)
	}
	return proxmoxTokenPath
}

func roundTripLiveConfig(t *testing.T, directory string, config liveRunnerConfig) liveRunnerConfig {
	t.Helper()
	configPath := filepath.Join(directory, "runtime-config.json")
	body, err := json.Marshal(config)
	if err != nil {
		t.Fatal("encode generated live-test runtime config")
	}
	writeLivePrivateFile(t, configPath, body)
	clear(body)
	if privatefile.Check(configPath) != nil {
		t.Fatal("generated live-test runtime config is not owner-only")
	}
	encoded, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal("read generated live-test runtime config")
	}
	defer clear(encoded)
	var decoded liveRunnerConfig
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal("decode generated live-test runtime config")
	}
	return decoded
}

func createLiveRunnerConfig(t *testing.T, repositoryRoot string) liveRunnerConfig {
	t.Helper()
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal("resolve live-test directory")
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal("make live-test directory owner-only")
	}
	info, err := os.Stat(directory)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatal("live-test directory is not owner-only")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal("find controller home")
	}
	backend := liveStateBackend(t, directory)
	apiEndpoint, apiCA := startLiveProxmoxProxy(t, repositoryRoot, directory)
	wrapperPath := filepath.Join(repositoryRoot, "infra", "terraform", "run-with-openbao.sh")
	terraform := TerraformConfig{
		BinaryPath:           filepath.Join(home, "ra8ci-work", "toolchain", "tofu-1.13.0", "tofu"),
		Version:              pinnedOpenTofuVersion,
		CommandWrapper:       wrapperPath,
		WrapperHome:          home,
		EnvironmentDirectory: filepath.Join(repositoryRoot, "infra", "terraform", "environments", "ra8ci-runner"),
		StateDirectory:       filepath.Join(directory, "terraform-state"),
		PluginCacheDirectory: filepath.Join(directory, "provider-cache"),
		ProxmoxCAFile:        apiCA,
		DiagnosticDirectory:  filepath.Join(directory, "tofu-diagnostics"),
		OperationTimeout:     20 * time.Minute,
		Backend:              backend,
	}
	if err := os.Mkdir(terraform.DiagnosticDirectory, 0o700); err != nil {
		t.Fatalf("create private OpenTofu diagnostic directory: %v", err)
	}
	terraform.BinarySHA256, _ = pinnedOpenTofuBinarySHA256(goruntime.GOOS, goruntime.GOARCH)
	if terraform.BinarySHA256 == "" {
		t.Fatal("controller OpenTofu platform is not pinned")
	}
	config := liveRunnerConfig{Terraform: terraform}
	config.Proxmox.Endpoint = apiEndpoint
	config.Proxmox.CAFile = apiCA
	config.Proxmox.TokenFile = writeLiveProxmoxToken(t, wrapperPath, terraform, directory)
	config.Runner.Actor = "ra8ci-live-lifecycle-test"
	config.Runner.OpenBaoAddress = liveOpenBaoAddress(t, home)
	config.Runner.OpenBaoKVMount = "secret"
	config.Runner.OpenBaoSecretPath = "terraform/proxmox-lab"
	config.Runner.ModuleDirectory = filepath.Join(repositoryRoot, "infra", "terraform", "modules", "ra8ci_ephemeral_runner")
	return roundTripLiveConfig(t, directory, config)
}
