// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/privatefile"
)

func gatherProxmoxRuntime(ctx context.Context, in labsupply.GatherInput, topology labsupply.ResolvedTopology) (labsupply.Runtime, func(), error) {
	pcfg, ok := topology.ProviderParsed.(*ProviderConfig)
	if !ok || pcfg == nil {
		return labsupply.Runtime{}, nil, errors.New("proxmox driver received unparsed topology")
	}
	wrapperPath := filepath.Join(in.RepositoryRoot, "infra", "terraform", "run-with-openbao.sh")
	endpoint, caFile, closeProxy, err := startProxmoxAPIProxy(ctx, pcfg.SSHHost, in.RepositoryRoot, in.RuntimeDirectory)
	if err != nil {
		return labsupply.Runtime{}, nil, err
	}
	tokenDir, tokenFile, err := writeProxmoxTokenFile(ctx, wrapperPath, in.WrapperHome, in.RuntimeDirectory)
	if err != nil {
		closeProxy()
		return labsupply.Runtime{}, nil, err
	}
	cleanup := func() {
		closeProxy()
		_ = os.RemoveAll(tokenDir)
	}
	guestOS, node, bridge := normalizeGuestOS(pcfg.GuestOS), pcfg.Node, pcfg.Bridge
	subnet, gateway := pcfg.IPv4Subnet, pcfg.IPv4Gateway
	state := &proxmoxRuntimeState{}
	return labsupply.Runtime{
		Endpoint: endpoint, CAFile: caFile, TokenFile: tokenFile,
		ProviderRuntime: state,
		AvailableSlots: func(callCtx context.Context) (int, error) {
			c := state.getClient()
			if c == nil {
				return 0, errors.New("proxmox controller client not initialized")
			}
			return c.AvailableSlots(callCtx)
		},
		InstanceAllowed: func(id string) bool {
			_, ok := topology.Profiles[id]
			return ok
		},
		PrepareGuestSSH:              prepareProxmoxGuestSSHWithHostAndNetwork(in.RepositoryRoot, pcfg.SSHHost, subnet, gateway),
		BuildTerraformVariables:      buildProxmoxTerraformVariables,
		VerifyTerraformStateResource: verifyProxmoxTerraformStateResource,
		Network: labsupply.NetworkLifecycle{
			Present: func(ctx context.Context, runID, instanceID string) (bool, error) {
				return checkLabRecipeBridgeWithNetwork(ctx, in.RepositoryRoot, guestOS, bridge, subnet, gateway, runID, instanceID)
			},
			Up: func(ctx context.Context, runID, instanceID string) error {
				return ensureLabNetworkUpWithNetwork(ctx, in.RepositoryRoot, guestOS, node, bridge, subnet, gateway, runID, instanceID)
			},
			Down: func(ctx context.Context, runID, instanceID string) error {
				return ensureLabNetworkDownWithNetwork(ctx, in.RepositoryRoot, guestOS, node, bridge, subnet, gateway, runID, instanceID)
			},
		},
		Terraform: labsupply.TerraformLayout{
			CommandWrapper:       wrapperPath,
			EnvironmentDirectory: filepath.Join(in.RepositoryRoot, "infra", "terraform", "environments", "ra8ci-runner"),
			ModuleDirectory:      filepath.Join(in.RepositoryRoot, "infra", "terraform", "modules", "ra8ci_ephemeral_runner"),
			VMResourceType:       "proxmox_virtual_environment_vm",
			VMResourceName:       "runner",
			EndpointVariableName: "proxmox_endpoint",
		},
	}, cleanup, nil
}

func writePrivateBytes(path string, data []byte) error {
	handle, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := privatefile.RestrictFile(handle); err != nil {
		_ = handle.Close()
		return err
	}
	written, writeErr := handle.Write(data)
	syncErr := handle.Sync()
	closeErr := handle.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil || written != len(data) {
		return errors.New("incomplete write of private file")
	}
	return privatefile.Check(path)
}

func readProxmoxCertificate(ctx context.Context, sshHost, path string) (*x509.Certificate, error) {
	if !partPattern.MatchString(sshHost) || isPersonalNetworkHost(sshHost) {
		return nil, fmt.Errorf("%w: invalid Proxmox ssh_host", ErrInvalid)
	}
	encoded, err := exec.CommandContext(ctx, "ssh", "-T", "-o", "BatchMode=yes", sshHost,
		"sudo", "-n", "cat", path).Output()
	defer clear(encoded)
	if err != nil {
		return nil, fmt.Errorf("read Proxmox certificate %s: %w", path, err)
	}
	block, _ := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s is not a PEM certificate", path)
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse Proxmox certificate %s: %w", path, err)
	}
	return parsed, nil
}

func startProxmoxAPIProxy(ctx context.Context, sshHost, repositoryRoot, runtimeDir string) (string, string, func(), error) {
	readCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	rootCA, err := readProxmoxCertificate(readCtx, sshHost, "/etc/pve/pve-root-ca.pem")
	if err != nil {
		return "", "", nil, err
	}
	if !rootCA.IsCA || !rootCA.BasicConstraintsValid {
		return "", "", nil, errors.New("Proxmox root certificate is not a CA")
	}
	nodeCert, err := readProxmoxCertificate(readCtx, sshHost, "/etc/pve/local/pve-ssl.pem")
	if err != nil {
		return "", "", nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(rootCA)
	if _, err := nodeCert.Verify(x509.VerifyOptions{
		Roots:     roots,
		DNSName:   "127.0.0.1",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return "", "", nil, fmt.Errorf("verify Proxmox node certificate against cluster root: %w", err)
	}
	caFile := filepath.Join(runtimeDir, "proxmox-api-ca.pem")
	if err := writePrivateBytes(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootCA.Raw})); err != nil {
		return "", "", nil, fmt.Errorf("write Proxmox API CA bundle: %w", err)
	}
	port, err := reserveLoopbackPort()
	if err != nil {
		return "", "", nil, err
	}
	proxyPath := filepath.Join(repositoryRoot, "scripts", "dev", "ssh_loopback_proxy.py")
	cmd := exec.Command("python3", proxyPath, "--port", strconv.Itoa(port), "--target", "api")
	if trimmedHost := strings.TrimSpace(sshHost); trimmedHost != "" {
		cmd.Env = mergeEnvOverrides(os.Environ(), []string{"RA8_PROXMOX_SSH_ALIAS=" + trimmedHost})
	}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return "", "", nil, fmt.Errorf("start Proxmox API loopback proxy: %w", err)
	}
	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		})
	}
	if err := verifyLoopbackProxyTLS(readCtx, port, roots); err != nil {
		cleanup()
		return "", "", nil, err
	}
	return fmt.Sprintf("https://127.0.0.1:%d", port), caFile, cleanup, nil
}

func reserveLoopbackPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("reserve loopback port: %w", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	return port, nil
}

func verifyLoopbackProxyTLS(ctx context.Context, port int, roots *x509.CertPool) error {
	deadline := time.Now().Add(20 * time.Second)
	target := fmt.Sprintf("127.0.0.1:%d", port)
	for time.Now().Before(deadline) {
		conn, dialErr := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", target)
		if dialErr == nil {
			tlsConn := tls.Client(conn, &tls.Config{
				RootCAs:    roots,
				ServerName: "127.0.0.1",
				MinVersion: tls.VersionTLS12,
			})
			_ = tlsConn.SetDeadline(time.Now().Add(2 * time.Second))
			handshakeErr := tlsConn.Handshake()
			_ = tlsConn.Close()
			if handshakeErr == nil {
				return nil
			}
		}
		timer := time.NewTimer(200 * time.Millisecond)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
	return errors.New("Proxmox loopback API proxy did not pass TLS verification")
}

func writeProxmoxTokenFile(ctx context.Context, wrapperPath, wrapperHome, runtimeDir string) (string, string, error) {
	tokDir, err := os.MkdirTemp(runtimeDir, "pve-tok-*")
	if err != nil {
		return "", "", fmt.Errorf("create private token directory: %w", err)
	}
	if err := os.Chmod(tokDir, 0o700); err != nil {
		_ = os.RemoveAll(tokDir)
		return "", "", err
	}
	tokenFile := filepath.Join(tokDir, "proxmox-api-token")
	cmd := exec.CommandContext(ctx, wrapperPath, "--write-proxmox-token", tokenFile)
	cmd.Env = []string{
		"HOME=" + wrapperHome,
		"RA8_TOFU_ENV=ra8ci-runner",
		"PATH=/usr/local/bin:/usr/bin:/bin",
	}
	cmd.Stdout = io.Discard
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		_ = os.RemoveAll(tokDir)
		return "", "", fmt.Errorf("write ephemeral Proxmox token: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if err := privatefile.Check(tokenFile); err != nil {
		_ = os.RemoveAll(tokDir)
		return "", "", err
	}
	return tokDir, tokenFile, nil
}
