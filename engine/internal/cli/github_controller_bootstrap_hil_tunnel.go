// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/hilstore"
	"github.com/bsikar/ra8-ci/engine/internal/provision"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func linuxHILScrubCommand() string {
	return "sudo -n /bin/rm -rf /run/ra8-ci-hil /etc/ra8-ci/hil-upload-ca.crt"
}

func linuxHILCredentialsEnv(serverURL, repo string) string {
	return "RA8_CI_HIL_ARTIFACTS_URL=" + strings.TrimRight(serverURL, "/") + "\n" +
		"RA8_CI_HIL_ARTIFACTS_CA_FILE=/etc/ra8-ci/hil-upload-ca.crt\n" +
		"RA8_CI_HIL_ARTIFACTS_TOKEN_FILE=/run/ra8-ci-hil/upload.token\n" +
		"RA8_CI_HIL_ARTIFACTS_REPO=" + repo + "\n"
}

func buildHILUploadSpecForVM(cfg *controllerHILArtifactUploadCfg, vm store.RunnerVM, now time.Time) (string, []byte, bool, error) {
	if cfg == nil || len(cfg.uploadKey) < hilstore.MinKeyBytes || strings.TrimSpace(vm.WorkflowRef) == "" ||
		!slices.Contains(cfg.AllowedWorkflowRefs, vm.WorkflowRef) {
		return "", nil, false, nil
	}
	if strings.TrimSpace(vm.Repository) == "" || !strings.HasPrefix(vm.WorkflowRef, vm.Repository+"/") {
		return "", nil, false, errors.New("runner reservation repository does not match HIL-authorized workflow_ref")
	}
	if vm.WorkflowRunID <= 0 || !digestHexPattern.MatchString(strings.ToLower(vm.CommitSHA)) || strings.TrimSpace(vm.Repository) == "" {
		return "", nil, false, errors.New("runner reservation lacks run or commit metadata required for HIL upload")
	}
	token, err := hilstore.SignUploadToken(cfg.uploadKey, hilstore.UploadTokenClaims{
		Version:       1,
		ReservationID: vm.ID,
		Repository:    vm.Repository,
		WorkflowRunID: vm.WorkflowRunID,
		CommitSHA:     strings.ToLower(vm.CommitSHA),
		ExpiresAt:     now.Add(2 * time.Hour).Unix(),
	})
	if err != nil {
		return "", nil, false, err
	}
	caPEM, err := os.ReadFile(cfg.ServerCABundleFile)
	if err != nil {
		return "", nil, false, fmt.Errorf("read HIL upload CA bundle: %w", err)
	}
	return token, caPEM, true, nil
}

func (b *sshGuestBootstrapper) configureLinuxHILUpload(ctx context.Context, vm store.RunnerVM,
	serviceUser, userHost string, port int, identityFile, knownHosts string,
	hilUploadEnabled bool, hilUploadToken string, hilCACert []byte) (string, error) {
	if b == nil {
		return "", errors.New("HIL upload configuration requires a non-nil guest bootstrapper")
	}
	prov := strings.ToLower(strings.TrimSpace(b.cfg.Provider))
	if !hilUploadEnabled {
		if hilUploadNeedsTunnel(prov) {
			cleanupStaleHILTunnels(b.cfg.RuntimeDirectory, vm.InstanceID, "")
		}
		if out, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, nil, "sudo -n /bin/rm -rf /run/ra8-ci-hil"); err != nil {
			return "", fmt.Errorf("scrub HIL upload directory on instance %s: %w: %s", vm.InstanceID, err, out)
		}
		return "", nil
	}
	if isRemoteCloudProvider(prov) {
		return "", fmt.Errorf("HIL artifact upload is forbidden on remote cloud provider %q (use on-prem hardware tiers only)", prov)
	}
	if b.cfg.HILArtifactUpload == nil || strings.TrimSpace(b.cfg.HILArtifactUpload.ServerURL) == "" {
		return "", errors.New("HIL artifact upload is enabled without a configured server_url")
	}
	if hilUploadNeedsTunnel(prov) {
		if err := b.ensureHILReverseTunnel(ctx, vm, userHost, port, identityFile, knownHosts); err != nil {
			return "", err
		}
	}
	if out, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, bytes.NewReader(hilCACert),
		"sudo -n /bin/sh -c 'install -d -m 0755 /etc/ra8-ci && install -m 0644 /dev/stdin /etc/ra8-ci/hil-upload-ca.crt'"); err != nil {
		return "", fmt.Errorf("install HIL upload CA on instance %s: %w: %s", vm.InstanceID, err, out)
	}
	tokCmd := fmt.Sprintf("sudo -n /bin/bash -c 'umask 077 && install -d -m 0700 -o %s -g %s /run/ra8-ci-hil && cat > /run/ra8-ci-hil/upload.token && chown %s:%s /run/ra8-ci-hil/upload.token && chmod 0600 /run/ra8-ci-hil/upload.token'",
		serviceUser, serviceUser, serviceUser, serviceUser)
	if out, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, strings.NewReader(hilUploadToken+"\n"), tokCmd); err != nil {
		return "", fmt.Errorf("deliver HIL upload token to instance %s: %w: %s", vm.InstanceID, err, out)
	}
	return linuxHILCredentialsEnv(b.cfg.HILArtifactUpload.ServerURL, vm.Repository), nil
}

func hilUploadNeedsTunnel(provider string) bool {
	prov := strings.ToLower(strings.TrimSpace(provider))
	if prov == "" || prov == "proxmox" || prov == "container" || isRemoteCloudProvider(prov) {
		return false
	}
	return true
}

func cacheNeedsReverseTunnel(provider string) bool {
	prov := strings.ToLower(strings.TrimSpace(provider))
	return prov != "" && prov != "proxmox" && prov != "container"
}

func parseHILServerHostPort(rawURL string) (string, string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return "", "", fmt.Errorf("invalid HIL upload server URL %q", rawURL)
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return "", "", fmt.Errorf("invalid HIL upload server port in %q", rawURL)
	}
	return u.Hostname(), port, nil
}

func linuxHILTunnelGuestCmd(host string) string {
	var addrCmd string
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil && !ip.IsLoopback() {
		addrCmd = fmt.Sprintf(`if ! ip -4 -o addr show dev lo | grep -qF " %s/"; then ip addr add %s/32 dev lo; fi && `, host, host)
	}
	return `sudo -n /bin/sh -c '` + addrCmd +
		`install -d -m 0755 /etc/ssh/sshd_config.d && printf "GatewayPorts clientspecified\n" > /etc/ssh/sshd_config.d/60-ra8-hil-tunnel.conf && /usr/sbin/sshd -t && (systemctl reload ssh || systemctl reload sshd)'`
}

func buildHILTunnelSSHArgs(userHost string, port int, identityFile, knownHosts, hilHost, hilPort string) []string {
	fwd := net.JoinHostPort(hilHost, hilPort)
	return append(append([]string{"-N"}, sshBaseArgs("-p", identityFile, port, 10, knownHosts)...),
		"-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=30",
		"-o", "ServerAliveCountMax=3", "-R", fwd+":"+fwd, userHost)
}

func (b *sshGuestBootstrapper) ensureHILReverseTunnel(ctx context.Context, vm store.RunnerVM, userHost string, port int, identityFile, knownHosts string) error {
	if b == nil || b.cfg.HILArtifactUpload == nil {
		return errors.New("HIL reverse tunnel requires a configured hil_artifact_upload block")
	}
	hilHost, hilPort, err := parseHILServerHostPort(b.cfg.HILArtifactUpload.ServerURL)
	if err != nil {
		return err
	}
	runGuest := func(c context.Context, cmd string) (string, error) {
		return guestSSHRun(c, userHost, port, identityFile, knownHosts, nil, cmd)
	}
	if out, err := runGuest(ctx, linuxHILTunnelGuestCmd(hilHost)); err != nil {
		return fmt.Errorf("configure guest HIL tunnel network on %s: %w: %s", vm.InstanceID, err, strings.TrimSpace(out))
	}
	return setupHILTunnel(ctx, b.cfg.RuntimeDirectory, b.keys, vm, userHost, port, knownHosts, hilHost, hilPort, "ssh", runGuest)
}

func setupHILTunnel(ctx context.Context, runtimeDir string, keys *provision.SSHAccessStore, vm store.RunnerVM,
	userHost string, port int, knownHosts, hilHost, hilPort, sshBin string,
	runGuest func(context.Context, string) (string, error)) error {
	if strings.TrimSpace(runtimeDir) == "" || keys == nil {
		return errors.New("HIL reverse tunnel requires runtime directory and SSH key store")
	}
	cleanupStaleHILTunnels(runtimeDir, vm.InstanceID, vm.ID)
	tunnelDir := filepath.Join(runtimeDir, "tunnels", vm.ID)
	if err := os.MkdirAll(tunnelDir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(filepath.Dir(tunnelDir), 0o700)
	_ = os.Chmod(tunnelDir, 0o700)
	keyPath := filepath.Join(tunnelDir, "id_ed25519")
	khPath := filepath.Join(tunnelDir, "known_hosts")
	khBytes, khErr := os.ReadFile(knownHosts)
	if khErr != nil && !errors.Is(khErr, os.ErrNotExist) {
		_ = os.RemoveAll(tunnelDir)
		return khErr
	}
	if err := keys.WriteOpenSSHIdentity(vm.ID, keyPath); err != nil {
		_ = os.RemoveAll(tunnelDir)
		return err
	}
	if err := os.WriteFile(khPath, khBytes, 0o600); err != nil {
		_ = os.RemoveAll(tunnelDir)
		return err
	}
	if err := os.WriteFile(filepath.Join(tunnelDir, "instance_id"), []byte(vm.InstanceID+"\n"), 0o600); err != nil {
		_ = os.RemoveAll(tunnelDir)
		return err
	}
	done, started, err := startHILTunnelProcess(tunnelDir, sshBin, buildHILTunnelSSHArgs(userHost, port, keyPath, khPath, hilHost, hilPort))
	if err != nil {
		_ = os.RemoveAll(tunnelDir)
		return fmt.Errorf("start HIL reverse tunnel for %s: %w", vm.InstanceID, err)
	}
	defer close(started)
	probeCtx, cancelProbe := context.WithTimeout(ctx, 10*time.Second)
	defer cancelProbe()
	probeDone := make(chan error, 1)
	go func() {
		filter := "grep -q ."
		if net.ParseIP(hilHost) != nil {
			filter = fmt.Sprintf(`grep -qF "%s"`, net.JoinHostPort(hilHost, hilPort))
		}
		cmd := fmt.Sprintf(`for i in $(seq 1 20); do ss -Htnl "sport = :%s" 2>/dev/null | %s && exit 0; sleep 0.25; done; exit 1`, hilPort, filter)
		_, err := runGuest(probeCtx, cmd)
		probeDone <- err
	}()
	select {
	case waitErr := <-done:
		cancelProbe()
		logOut, _ := os.ReadFile(filepath.Join(tunnelDir, "tunnel.log"))
		_ = os.RemoveAll(tunnelDir)
		return fmt.Errorf("HIL reverse tunnel exited for %s: %w: %s", vm.InstanceID, waitErr, strings.TrimSpace(string(logOut)))
	case probeErr := <-probeDone:
		if probeErr != nil {
			stopHILTunnelDir(tunnelDir)
			return fmt.Errorf("HIL reverse tunnel did not bind %s:%s on %s: %w", hilHost, hilPort, vm.InstanceID, probeErr)
		}
		return nil
	}
}

func startHILTunnelProcess(tunnelDir, sshBin string, args []string) (<-chan error, chan struct{}, error) {
	logFile, err := os.OpenFile(filepath.Join(tunnelDir, "tunnel.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.Command(sshBin, args...)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	setHILTunnelProcAttr(cmd)
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return nil, nil, err
	}
	pid := cmd.Process.Pid
	if err := os.WriteFile(filepath.Join(tunnelDir, "tunnel.pid"), []byte(strconv.Itoa(pid)+"\n"), 0o600); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = logFile.Close()
		return nil, nil, err
	}
	done, started := make(chan error, 1), make(chan struct{})
	go func() {
		err := cmd.Wait()
		done <- err
		_ = logFile.Close()
		<-started
		if raw, rErr := os.ReadFile(filepath.Join(tunnelDir, "tunnel.pid")); rErr == nil && strings.TrimSpace(string(raw)) == strconv.Itoa(pid) {
			_ = os.RemoveAll(tunnelDir)
		}
	}()
	return done, started, nil
}

func cleanupStaleHILTunnels(runtimeDir, instanceID, currentResID string) {
	cleanupStaleTunnelsIn(runtimeDir, "tunnels", instanceID, currentResID)
}

func cleanupStaleCacheTunnels(runtimeDir, instanceID, currentResID string) {
	cleanupStaleTunnelsIn(runtimeDir, "cache-tunnels", instanceID, currentResID)
}

func cleanupStaleTunnelsIn(runtimeDir, subdir, instanceID, currentResID string) {
	if strings.TrimSpace(runtimeDir) == "" {
		return
	}
	entries, err := os.ReadDir(filepath.Join(runtimeDir, subdir))
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(runtimeDir, subdir, e.Name())
		inst, _ := os.ReadFile(filepath.Join(dir, "instance_id"))
		if e.Name() == currentResID || (instanceID != "" && strings.TrimSpace(string(inst)) == instanceID) || !hilTunnelPIDAlive(dir) {
			stopHILTunnelDir(dir)
		}
	}
}

func hilTunnelPIDAlive(dir string) bool {
	_, ok := hilTunnelPID(dir)
	return ok
}

func hilTunnelPID(dir string) (int, bool) {
	raw, err := os.ReadFile(filepath.Join(dir, "tunnel.pid"))
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 1 {
		return 0, false
	}
	procCmdline := fmt.Sprintf("/proc/%d/cmdline", pid)
	procStat := fmt.Sprintf("/proc/%d/stat", pid)
	var cmdline []byte
	for attempt := 0; ; attempt++ {
		cmdline, err = os.ReadFile(procCmdline)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && hilTunnelProcessAlive(pid) {
				return pid, true
			}
			return 0, false
		}
		if stat, sErr := os.ReadFile(procStat); sErr == nil && bytes.Contains(stat, []byte(") Z ")) {
			return 0, false
		}
		if len(cmdline) > 0 {
			break
		}
		// On Linux, exec.Cmd.Start returns when O_CLOEXEC closes in
		// begin_new_exec(), briefly before create_elf_tables() populates
		// /proc/<pid>/cmdline. Retry while the process is live and non-zombie.
		if attempt >= 100 {
			return 0, false
		}
		time.Sleep(2 * time.Millisecond)
	}
	if !bytes.Contains(cmdline, []byte(dir)) {
		return 0, false
	}
	return pid, true
}

func stopHILTunnelDir(dir string) {
	if pid, ok := hilTunnelPID(dir); ok {
		terminateHILTunnelProcess(pid)
		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) && hilTunnelPIDAlive(dir) {
			time.Sleep(25 * time.Millisecond)
		}
		if hilTunnelPIDAlive(dir) {
			killHILTunnelProcess(pid)
		}
	}
	_ = os.RemoveAll(dir)
}
