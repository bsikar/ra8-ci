// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"benchci/internal/github"
	"benchci/internal/provision"
	"benchci/internal/scaler"
	"benchci/internal/store"
	"benchci/labsupply"
	"benchci/scaleset"
)

type sshGuestBootstrapper struct {
	cfg             controllerConfig
	keys            *provision.SSHAccessStore
	store           *store.Store
	session         *github.Session
	prepareGuestSSH func(context.Context, string, labsupply.RunnerProfile) (labsupply.GuestSSHTarget, error)
	catalogManifest []byte
	catalogDigest   string
}

var _ scaler.Bootstrapper = (*sshGuestBootstrapper)(nil)

func (b *sshGuestBootstrapper) Prepare(ctx context.Context, vm store.RunnerVM) (scaler.BootstrapReceipt, error) {
	if b == nil || b.keys == nil || b.store == nil || b.session == nil || b.prepareGuestSSH == nil || ctx == nil {
		return scaler.BootstrapReceipt{}, errors.New("guest bootstrapper requires SSH keys, reservation store, GitHub session, and driver SSH setup")
	}
	profile, ok := b.cfg.topology.Profiles[vm.InstanceID]
	if !ok {
		return scaler.BootstrapReceipt{}, fmt.Errorf("instance %q lacks an approved profile", vm.InstanceID)
	}
	runnerName := b.cfg.runnerNames[vm.InstanceID]
	if !scaleset.ValidVMName(runnerName) {
		return scaler.BootstrapReceipt{}, fmt.Errorf("instance %q lacks a valid runner name", vm.InstanceID)
	}
	archiveSHA, err := sha256FileHex(b.cfg.RunnerPackage.ArchivePath, maxRunnerBinaryFileBytes)
	if err != nil {
		return scaler.BootstrapReceipt{}, err
	}
	if archiveSHA != b.cfg.RunnerPackage.ArchiveSHA256 {
		return scaler.BootstrapReceipt{}, errors.New("actions-runner archive SHA-256 differs from controller configuration")
	}
	agentSHA, err := sha256FileHex(b.cfg.RunnerPackage.AgentBinaryPath, maxRunnerBinaryFileBytes)
	if err != nil {
		return scaler.BootstrapReceipt{}, err
	}
	if agentSHA != b.cfg.RunnerPackage.AgentBinarySHA {
		return scaler.BootstrapReceipt{}, errors.New("local ra8ci binary SHA-256 differs from controller configuration")
	}
	manifest, catalogDigest := b.catalogManifest, b.catalogDigest

	target, err := b.prepareGuestSSH(ctx, vm.InstanceID, profile)
	if err != nil {
		return scaler.BootstrapReceipt{}, fmt.Errorf("prepare guest SSH endpoint for %s: %w", vm.InstanceID, err)
	}
	if target.Close != nil {
		defer target.Close()
	}
	if strings.TrimSpace(target.Host) == "" || target.Port <= 0 || !scaleset.ValidUserName(target.User) {
		return scaler.BootstrapReceipt{}, errors.New("driver returned an invalid guest SSH target")
	}
	userHost := target.User + "@" + target.Host
	port := target.Port

	khDir, err := os.MkdirTemp("", "ra8ci-kh-*")
	if err != nil {
		return scaler.BootstrapReceipt{}, err
	}
	_ = os.Chmod(khDir, 0o700)
	defer func() { _ = os.RemoveAll(khDir) }()
	knownHosts := filepath.Join(khDir, "known_hosts")
	identityFile := filepath.Join(khDir, "guest-identity")
	if err := b.keys.WriteOpenSSHIdentity(vm.ID, identityFile); err != nil {
		return scaler.BootstrapReceipt{}, fmt.Errorf("prepare reservation SSH identity: %w", err)
	}

	if err := waitGuestSSHReady(ctx, userHost, port, identityFile, knownHosts); err != nil {
		return scaler.BootstrapReceipt{}, err
	}

	activeOut, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, nil,
		"sudo -n systemctl is-active ra8ci-jit-runner.service 2>/dev/null || true")
	if err != nil {
		return scaler.BootstrapReceipt{}, fmt.Errorf("check runner service state on instance %s: %w", vm.InstanceID, err)
	}
	jitSHA := ""
	var runner github.RunnerIdentity
	if strings.TrimSpace(activeOut) == "active" {
		shaOut, shaErr := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, nil,
			"sudo -n cat /run/ra8ci-jit/jit.sha256 2>/dev/null || true")
		candidate := strings.TrimSpace(shaOut)
		if shaErr == nil && sha256HexPattern.MatchString(candidate) {
			jitSHA = candidate
		}
	}

	if jitSHA == "" {
		if err := guestUploadFile(ctx, userHost, port, identityFile, knownHosts,
			b.cfg.RunnerPackage.AgentBinaryPath, "/var/tmp/ra8ci.bin"); err != nil {
			return scaler.BootstrapReceipt{}, fmt.Errorf("upload ra8ci binary to instance %s: %w", vm.InstanceID, err)
		}
		if err := guestUploadFile(ctx, userHost, port, identityFile, knownHosts,
			b.cfg.RunnerPackage.ArchivePath, "/var/tmp/actions-runner.tar.gz"); err != nil {
			return scaler.BootstrapReceipt{}, fmt.Errorf("upload actions-runner archive to instance %s: %w", vm.InstanceID, err)
		}
		if manifest != nil {
			if _, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, bytes.NewReader(manifest),
				"sudo -n /bin/sh -c 'install -d -m 0755 /etc/ra8ci && install -m 0644 /dev/stdin /etc/ra8ci/tasks.json'"); err != nil {
				return scaler.BootstrapReceipt{}, fmt.Errorf("install guest task catalog: %w", err)
			}
		}
		setupScript := guestSetupScript(b.cfg.RunnerPackage.ListenerVersion, target.User, catalogDigest)
		if out, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, strings.NewReader(setupScript),
			"sudo -n /bin/bash -s"); err != nil {
			return scaler.BootstrapReceipt{}, fmt.Errorf("provision instance %s guest runner: %w: %s", vm.InstanceID, err, out)
		}
	}

	if err := verifyGuestCatalog(ctx, userHost, port, identityFile, knownHosts, catalogDigest, manifest, jitSHA != ""); err != nil {
		return scaler.BootstrapReceipt{}, err
	}
	if jitSHA == "" {
		if err := b.store.RecordRunnerVMRegistrationIntent(ctx, b.cfg.Actor, vm.ID, vm.Generation, runnerName); err != nil {
			return scaler.BootstrapReceipt{}, fmt.Errorf("record runner registration intent: %w", err)
		}
		mintCtx, cancelMint := context.WithDeadline(ctx, vm.UnclaimedDeadline)
		jit, err := b.session.GenerateJIT(mintCtx, runnerName)
		cancelMint()
		if err != nil {
			return scaler.BootstrapReceipt{}, fmt.Errorf("mint JIT runner config for %s: %w", runnerName, err)
		}
		defer jit.Clear()
		runner = jit.Runner

		jitSum := sha256.Sum256(jit.EncodedConfig)
		jitSHA = hex.EncodeToString(jitSum[:])

		envPayload := make([]byte, 0, len("ACTIONS_RUNNER_INPUT_JITCONFIG=")+len(jit.EncodedConfig)+1)
		envPayload = append(envPayload, "ACTIONS_RUNNER_INPUT_JITCONFIG="...)
		envPayload = append(envPayload, jit.EncodedConfig...)
		envPayload = append(envPayload, '\n')
		defer clear(envPayload)

		if out, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, bytes.NewReader(envPayload),
			"sudo -n /bin/bash -c 'umask 077 && mkdir -p /run/ra8ci-jit && chmod 0700 /run/ra8ci-jit && cat > /run/ra8ci-jit/jit.env && chmod 0600 /run/ra8ci-jit/jit.env'"); err != nil {
			return scaler.BootstrapReceipt{}, fmt.Errorf("deliver JIT config to instance %s: %w: %s", vm.InstanceID, err, out)
		}
		if out, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, strings.NewReader(jitSHA+"\n"),
			"sudo -n /bin/bash -c 'umask 077 && cat > /run/ra8ci-jit/jit.sha256 && chmod 0600 /run/ra8ci-jit/jit.sha256'"); err != nil {
			return scaler.BootstrapReceipt{}, fmt.Errorf("record JIT config digest on instance %s: %w: %s", vm.InstanceID, err, out)
		}
		if out, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, nil,
			"sudo -n systemctl start ra8ci-jit-runner.service && sudo -n systemctl is-active ra8ci-jit-runner.service"); err != nil {
			return scaler.BootstrapReceipt{}, fmt.Errorf("start runner service on instance %s: %w: %s", vm.InstanceID, err, out)
		}
	}

	runnerDigest, guestAgentDigest, readinessDigest, err := readGuestBootstrapDigests(ctx, userHost, port, identityFile, knownHosts)
	if err != nil {
		return scaler.BootstrapReceipt{}, err
	}
	if guestAgentDigest != agentSHA {
		return scaler.BootstrapReceipt{}, errors.New("on-guest ra8ci binary digest does not match controller binary")
	}
	if runner.ID == 0 {
		var exists bool
		runner, exists, err = b.session.RunnerByName(ctx, runnerName)
		if err != nil || !exists {
			return scaler.BootstrapReceipt{}, errors.New("active guest runner registration could not be verified")
		}
	}
	if err := b.store.RecordRunnerVMMintedRegistration(ctx, b.cfg.Actor, vm.ID, vm.Generation, runner.Name, int64(runner.ID)); err != nil {
		return scaler.BootstrapReceipt{}, fmt.Errorf("record minted runner registration: %w", err)
	}
	evidenceID, err := store.NewID()
	if err != nil {
		return scaler.BootstrapReceipt{}, err
	}
	now := time.Now().UTC()
	return scaler.BootstrapReceipt{
		ReservationID:      vm.ID,
		InstanceID:         vm.InstanceID,
		CommitSHA:          vm.CommitSHA,
		GuestOS:            "linux",
		GuestArchitecture:  "amd64",
		ServiceAccount:     target.User,
		RunnerBinarySHA256: runnerDigest,
		AgentBinarySHA256:  guestAgentDigest,
		ReadinessSHA256:    readinessDigest,
		JITConfigSHA256:    jitSHA,
		JITConfigExpiresAt: now.Add(55 * time.Minute),
		EvidenceID:         evidenceID,
		PreparedAt:         now,
	}, nil
}

func waitGuestSSHReady(ctx context.Context, userHost string, port int, keyFile, knownHosts string) error {
	// Cold clones can take longer than two minutes to start SSH.
	readyCtx, cancelReady := context.WithTimeout(ctx, 4*time.Minute)
	defer cancelReady()
	for readyCtx.Err() == nil {
		probeCtx, cancelProbe := context.WithTimeout(readyCtx, 8*time.Second)
		_, err := guestSSHRun(probeCtx, userHost, port, keyFile, knownHosts, nil, "sudo -n /bin/true")
		cancelProbe()
		if err == nil {
			return nil
		}
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-readyCtx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return errors.New("timed out waiting for disposable guest SSH and passwordless sudo readiness")
}

func guestSSHRun(ctx context.Context, userHost string, port int, keyFile, knownHosts string, stdin io.Reader, remoteCmd string) (string, error) {
	args := []string{
		"-i", keyFile,
		"-p", strconv.Itoa(port),
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=10",
		"-o", "UserKnownHostsFile=" + knownHosts,
		"-o", "StrictHostKeyChecking=accept-new",
		userHost,
		remoteCmd,
	}
	cmd := exec.CommandContext(ctx, "ssh", args...)
	cmd.Stdin = stdin
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func guestUploadFile(ctx context.Context, userHost string, port int, keyFile, knownHosts, localPath, remotePath string) error {
	handle, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer handle.Close()
	out, err := guestSSHRun(ctx, userHost, port, keyFile, knownHosts, handle, "cat > "+remotePath)
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	return nil
}

func readGuestBootstrapDigests(ctx context.Context, userHost string, port int, keyFile, knownHosts string) (string, string, string, error) {
	out, err := guestSSHRun(ctx, userHost, port, keyFile, knownHosts, nil,
		"sudo -n sha256sum /opt/ra8ci-runner/bin/Runner.Listener /usr/local/bin/ra8ci /etc/systemd/system/ra8ci-jit-runner.service")
	if err != nil {
		return "", "", "", fmt.Errorf("read on-guest readiness digests: %w: %s", err, strings.TrimSpace(out))
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 {
		return "", "", "", errors.New("unexpected sha256sum line count from guest")
	}
	digests := make([]string, 3)
	for i, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 2 || !sha256HexPattern.MatchString(fields[0]) {
			return "", "", "", errors.New("malformed sha256sum output from guest")
		}
		digests[i] = fields[0]
	}
	return digests[0], digests[1], digests[2], nil
}

func verifyGuestCatalog(ctx context.Context, userHost string, port int, identityFile, knownHosts, digest string, manifest []byte, active bool) error {
	command := "sudo -n systemctl show --property=Environment --value ra8ci-jit-runner.service"
	if active {
		// The saved unit may have been reloaded since the runner process started.
		// Emit only the catalog settings. The process environment contains JIT material.
		command = `sudo -n /bin/sh -c '
set -eu
pid=$(systemctl show --property=MainPID --value ra8ci-jit-runner.service)
case "$pid" in ""|0|*[!0-9]*) exit 1;; esac
envfile="/proc/$pid/environ"
test -r "$envfile"
awk -v RS="\0" '"'"'/^RA8CI_CATALOG_(FILE|SHA256)=/ {printf "%s ", $0} END {print ""}'"'"' "$envfile"
'`
	}
	if manifest != nil {
		command += " && sudo -n sha256sum /etc/ra8ci/tasks.json"
	}
	out, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, nil, command)
	if err != nil {
		return fmt.Errorf("verify persisted guest task catalog: %w", err)
	}
	return checkGuestCatalog(out, digest, manifest)
}

func checkGuestCatalog(out, digest string, manifest []byte) error {
	var fileSetting, digestSetting string
	environment, checksum, _ := strings.Cut(out, "\n")
	for _, field := range strings.Fields(environment) {
		switch {
		case strings.HasPrefix(field, "RA8CI_CATALOG_FILE="):
			if fileSetting != "" {
				return errors.New("duplicate on-guest task catalog path")
			}
			fileSetting = field
		case strings.HasPrefix(field, "RA8CI_CATALOG_SHA256="):
			if digestSetting != "" {
				return errors.New("duplicate on-guest task catalog digest")
			}
			digestSetting = field
		}
	}
	if (manifest == nil && (fileSetting != "" || digestSetting != "")) ||
		(manifest != nil && (fileSetting != "RA8CI_CATALOG_FILE=/etc/ra8ci/tasks.json" ||
			digestSetting != "RA8CI_CATALOG_SHA256="+digest ||
			strings.TrimSpace(checksum) != fmt.Sprintf("%x  /etc/ra8ci/tasks.json", sha256.Sum256(manifest)))) {
		return errors.New("on-guest task catalog does not match controller configuration")
	}
	return nil
}

func guestSetupScript(expectedVersion, serviceUser, catalogDigest string) string {
	var catalogEnvironment string
	if catalogDigest != "" {
		catalogEnvironment = "Environment=RA8CI_CATALOG_FILE=/etc/ra8ci/tasks.json\n" +
			"Environment=RA8CI_CATALOG_SHA256=" + catalogDigest + "\n"
	}
	return `set -euo pipefail
mkdir -p /etc/systemd/resolved.conf.d
cat > /etc/systemd/resolved.conf.d/lab-dns.conf <<'DNSCONF'
[Resolve]
DNS=1.1.1.1 1.0.0.1
DNSCONF
chmod 0644 /etc/systemd/resolved.conf.d/lab-dns.conf
systemctl restart systemd-resolved
if ! dpkg -s libicu72 ca-certificates git curl jq >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libicu72 ca-certificates git curl jq
fi
install -o root -g root -m 0755 /var/tmp/ra8ci.bin /usr/local/bin/ra8ci
rm -f /var/tmp/ra8ci.bin
rm -rf /opt/ra8ci-runner
mkdir -p /opt/ra8ci-runner
tar -xzf /var/tmp/actions-runner.tar.gz -C /opt/ra8ci-runner
rm -f /var/tmp/actions-runner.tar.gz
chown -R ` + serviceUser + `:` + serviceUser + ` /opt/ra8ci-runner
chmod 0700 /opt/ra8ci-runner
ver="$(sudo -n -u ` + serviceUser + ` /opt/ra8ci-runner/bin/Runner.Listener --version | head -n1 | tr -d '\r')"
[ "$ver" = '` + expectedVersion + `' ]
cat > /etc/systemd/system/ra8ci-jit-runner.service <<'UNIT'
[Unit]
Description=RA8 ephemeral GitHub Actions JIT runner
After=network-online.target systemd-resolved.service
Wants=network-online.target

[Service]
Type=simple
User=` + serviceUser + `
Group=` + serviceUser + `
WorkingDirectory=/opt/ra8ci-runner
EnvironmentFile=/run/ra8ci-jit/jit.env
Environment=HOME=/home/` + serviceUser + `
Environment=RUNNER_MANUALLY_TRAP_SIG=1
` + catalogEnvironment + `ExecStart=/opt/ra8ci-runner/run.sh
ExecStopPost=+/bin/rm -f /run/ra8ci-jit/jit.env
Restart=no
KillSignal=SIGINT
TimeoutStopSec=5min
UMask=0077
NoNewPrivileges=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 /etc/systemd/system/ra8ci-jit-runner.service
systemctl daemon-reload
`
}
