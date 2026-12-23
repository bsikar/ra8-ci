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
	"sync"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/provision"
	"github.com/bsikar/ra8-ci/engine/internal/scaler"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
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

func (b *sshGuestBootstrapper) verifyPackages() (string, string, error) {
	archiveSHA, err := sha256FileHex(b.cfg.RunnerPackage.ArchivePath, maxRunnerBinaryFileBytes)
	if err != nil {
		return "", "", err
	}
	if archiveSHA != b.cfg.RunnerPackage.ArchiveSHA256 {
		return "", "", errors.New("actions-runner archive SHA-256 differs from controller configuration")
	}
	agentSHA, err := sha256FileHex(b.cfg.RunnerPackage.AgentBinaryPath, maxRunnerBinaryFileBytes)
	if err != nil {
		return "", "", err
	}
	if agentSHA != b.cfg.RunnerPackage.AgentBinarySHA {
		return "", "", errors.New("local ra8-ci binary SHA-256 differs from controller configuration")
	}
	return archiveSHA, agentSHA, nil
}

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
	_, agentSHA, err := b.verifyPackages()
	if err != nil {
		return scaler.BootstrapReceipt{}, err
	}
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
	khDir, knownHosts, identityFile, err := b.prepareSSHKeyFiles(vm.ID)
	if err != nil {
		return scaler.BootstrapReceipt{}, err
	}
	defer func() { _ = os.RemoveAll(khDir) }()

	userHost := target.User + "@" + target.Host
	if profile.GuestOS == "windows" {
		return b.prepareWindowsGuest(ctx, vm, target.User, userHost, target.Port, identityFile, knownHosts, runnerName, agentSHA)
	}
	return b.prepareLinuxGuest(ctx, vm, target.User, userHost, target.Port, identityFile, knownHosts, runnerName, agentSHA)
}

func (b *sshGuestBootstrapper) prepareSSHKeyFiles(reservationID string) (string, string, string, error) {
	khDir, err := os.MkdirTemp("", "ra8ci-kh-*")
	if err != nil {
		return "", "", "", err
	}
	_ = os.Chmod(khDir, 0o700)
	knownHosts := filepath.Join(khDir, "known_hosts")
	identityFile := filepath.Join(khDir, "guest-identity")
	if err := b.keys.WriteOpenSSHIdentity(reservationID, identityFile); err != nil {
		_ = os.RemoveAll(khDir)
		return "", "", "", fmt.Errorf("prepare reservation SSH identity: %w", err)
	}
	return khDir, knownHosts, identityFile, nil
}

func (b *sshGuestBootstrapper) mintAndRecordJIT(ctx context.Context, vm store.RunnerVM, runnerName string) (github.RunnerIdentity, []byte, string, error) {
	if err := b.store.RecordRunnerVMRegistrationIntent(ctx, b.cfg.Actor, vm.ID, vm.Generation, runnerName); err != nil {
		return github.RunnerIdentity{}, nil, "", fmt.Errorf("record runner registration intent: %w", err)
	}
	mintCtx, cancelMint := context.WithDeadline(ctx, vm.UnclaimedDeadline)
	defer cancelMint()
	if existing, exists, lookupErr := b.session.RunnerByName(mintCtx, runnerName); lookupErr == nil && exists {
		if rmErr := b.session.RemoveRunner(mintCtx, existing.ID); rmErr != nil {
			return github.RunnerIdentity{}, nil, "", fmt.Errorf("remove stale GitHub runner %s (%d): %w", runnerName, existing.ID, rmErr)
		}
	}
	jit, err := b.session.GenerateJIT(mintCtx, runnerName)
	if err != nil {
		return github.RunnerIdentity{}, nil, "", fmt.Errorf("mint JIT runner config for %s: %w", runnerName, err)
	}
	jitSum := sha256.Sum256(jit.EncodedConfig)
	jitSHA := hex.EncodeToString(jitSum[:])
	payload := append([]byte(nil), jit.EncodedConfig...)
	runner := jit.Runner
	jit.Clear()
	return runner, payload, jitSHA, nil
}

func (b *sshGuestBootstrapper) buildBootstrapReceipt(ctx context.Context, vm store.RunnerVM, runner github.RunnerIdentity,
	guestOS, arch, serviceUser, runnerName, runnerDigest, agentDigest, readinessDigest, jitSHA string) (scaler.BootstrapReceipt, error) {
	if runner.ID == 0 {
		var exists bool
		var err error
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
		GuestOS:            guestOS,
		GuestArchitecture:  arch,
		ServiceAccount:     serviceUser,
		RunnerBinarySHA256: runnerDigest,
		AgentBinarySHA256:  agentDigest,
		ReadinessSHA256:    readinessDigest,
		JITConfigSHA256:    jitSHA,
		JITConfigExpiresAt: now.Add(55 * time.Minute),
		EvidenceID:         evidenceID,
		PreparedAt:         now,
	}, nil
}

func (b *sshGuestBootstrapper) prepareLinuxGuest(ctx context.Context, vm store.RunnerVM,
	serviceUser, userHost string, port int, identityFile, knownHosts, runnerName, agentSHA string) (scaler.BootstrapReceipt, error) {
	if err := waitGuestSSHReady(ctx, userHost, port, identityFile, knownHosts); err != nil {
		return scaler.BootstrapReceipt{}, err
	}
	activeOut, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, nil,
		"sudo -n systemctl is-active ra8-ci-jit-runner.service 2>/dev/null || true")
	if err != nil {
		return scaler.BootstrapReceipt{}, fmt.Errorf("check runner service state on instance %s: %w", vm.InstanceID, err)
	}
	jitSHA := readLinuxJITSHA(ctx, userHost, port, identityFile, knownHosts, activeOut)
	if jitSHA == "" {
		if err := b.provisionLinuxGuest(ctx, vm.InstanceID, serviceUser, userHost, port, identityFile, knownHosts); err != nil {
			return scaler.BootstrapReceipt{}, err
		}
	}
	if err := verifyGuestCatalog(ctx, userHost, port, identityFile, knownHosts, b.catalogDigest, b.catalogManifest, jitSHA != ""); err != nil {
		return scaler.BootstrapReceipt{}, err
	}
	var runner github.RunnerIdentity
	if jitSHA == "" {
		var err error
		runner, jitSHA, err = b.startLinuxJITRunner(ctx, vm, serviceUser, userHost, port, identityFile, knownHosts, runnerName)
		if err != nil {
			return scaler.BootstrapReceipt{}, err
		}
	}
	runnerDigest, guestAgentDigest, readinessDigest, err := readGuestBootstrapDigests(ctx, userHost, port, identityFile, knownHosts)
	if err != nil {
		return scaler.BootstrapReceipt{}, err
	}
	if guestAgentDigest != agentSHA {
		return scaler.BootstrapReceipt{}, errors.New("on-guest ra8-ci binary digest does not match controller binary")
	}
	return b.buildBootstrapReceipt(ctx, vm, runner, "linux", "amd64", serviceUser, runnerName,
		runnerDigest, guestAgentDigest, readinessDigest, jitSHA)
}

func readLinuxJITSHA(ctx context.Context, userHost string, port int, identityFile, knownHosts, activeOut string) string {
	if strings.TrimSpace(activeOut) != "active" {
		return ""
	}
	shaOut, shaErr := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, nil,
		"sudo -n cat /run/ra8-ci-jit/jit.sha256 2>/dev/null || true")
	candidate := strings.TrimSpace(shaOut)
	if shaErr == nil && sha256HexPattern.MatchString(candidate) {
		return candidate
	}
	return ""
}

func runConcurrentSteps(ctx context.Context, steps ...func(context.Context) error) error {
	stepCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)
	for _, step := range steps {
		if step == nil {
			continue
		}
		wg.Add(1)
		go func(fn func(context.Context) error) {
			defer wg.Done()
			if err := fn(stepCtx); err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
					cancel()
				}
				errMu.Unlock()
			}
		}(step)
	}
	wg.Wait()
	return firstErr
}

func (b *sshGuestBootstrapper) provisionLinuxGuest(ctx context.Context, instanceID, serviceUser, userHost string,
	port int, identityFile, knownHosts string) error {
	uploads := []func(context.Context) error{
		func(uploadCtx context.Context) error {
			if err := guestUploadFile(uploadCtx, userHost, port, identityFile, knownHosts,
				b.cfg.RunnerPackage.AgentBinaryPath, "/var/tmp/ra8-ci.bin"); err != nil {
				return fmt.Errorf("upload ra8-ci binary to instance %s: %w", instanceID, err)
			}
			return nil
		},
		func(uploadCtx context.Context) error {
			if err := guestUploadFile(uploadCtx, userHost, port, identityFile, knownHosts,
				b.cfg.RunnerPackage.ArchivePath, "/var/tmp/actions-runner.tar.gz"); err != nil {
				return fmt.Errorf("upload actions-runner archive to instance %s: %w", instanceID, err)
			}
			return nil
		},
	}
	if b.catalogManifest != nil {
		manifest := b.catalogManifest
		uploads = append(uploads, func(uploadCtx context.Context) error {
			if _, err := guestSSHRun(uploadCtx, userHost, port, identityFile, knownHosts, bytes.NewReader(manifest),
				"sudo -n /bin/sh -c 'install -d -m 0755 /etc/ra8-ci && install -m 0644 /dev/stdin /etc/ra8-ci/tasks.json'"); err != nil {
				return fmt.Errorf("install guest task catalog: %w", err)
			}
			return nil
		})
	}
	if err := runConcurrentSteps(ctx, uploads...); err != nil {
		return err
	}
	setupScript := guestSetupScript(b.cfg.RunnerPackage.ListenerVersion, serviceUser, b.catalogDigest)
	if out, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, strings.NewReader(setupScript),
		"sudo -n /bin/bash -s"); err != nil {
		return fmt.Errorf("provision instance %s guest runner: %w: %s", instanceID, err, out)
	}
	return nil
}

func (b *sshGuestBootstrapper) startLinuxJITRunner(ctx context.Context, vm store.RunnerVM,
	serviceUser, userHost string, port int, identityFile, knownHosts, runnerName string) (github.RunnerIdentity, string, error) {
	hilUploadToken, hilCACert, hilUploadEnabled, err := buildHILUploadSpecForVM(b.cfg.HILArtifactUpload, vm, time.Now().UTC())
	if err != nil {
		return github.RunnerIdentity{}, "", fmt.Errorf("prepare HIL upload authorization for %s: %w", vm.InstanceID, err)
	}
	runner, jitCfg, jitSHA, err := b.mintAndRecordJIT(ctx, vm, runnerName)
	if err != nil {
		return github.RunnerIdentity{}, "", err
	}
	defer clear(jitCfg)
	envPayload := make([]byte, 0, len("ACTIONS_RUNNER_INPUT_JITCONFIG=")+len(jitCfg)+256)
	envPayload = append(envPayload, "ACTIONS_RUNNER_INPUT_JITCONFIG="...)
	envPayload = append(envPayload, jitCfg...)
	envPayload = append(envPayload, '\n')
	defer clear(envPayload)

	hilEnv, err := b.configureLinuxHILUpload(ctx, vm, serviceUser, userHost, port, identityFile, knownHosts, hilUploadEnabled, hilUploadToken, hilCACert)
	if err != nil {
		return github.RunnerIdentity{}, "", err
	}
	envPayload = append(envPayload, hilEnv...)
	if cacheEnv := b.configureLinuxCacheHook(ctx, vm, serviceUser, userHost, port, identityFile, knownHosts); cacheEnv != "" {
		envPayload = append(envPayload, cacheEnv...)
	}

	if out, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, bytes.NewReader(envPayload),
		"sudo -n /bin/bash -c 'umask 077 && mkdir -p /run/ra8-ci-jit && chmod 0700 /run/ra8-ci-jit && cat > /run/ra8-ci-jit/jit.env && chmod 0600 /run/ra8-ci-jit/jit.env'"); err != nil {
		return github.RunnerIdentity{}, "", fmt.Errorf("deliver JIT config to instance %s: %w: %s", vm.InstanceID, err, out)
	}
	if out, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, strings.NewReader(jitSHA+"\n"),
		"sudo -n /bin/bash -c 'umask 077 && cat > /run/ra8-ci-jit/jit.sha256 && chmod 0600 /run/ra8-ci-jit/jit.sha256'"); err != nil {
		return github.RunnerIdentity{}, "", fmt.Errorf("record JIT config digest on instance %s: %w: %s", vm.InstanceID, err, out)
	}
	if out, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, nil,
		"sudo -n systemctl start ra8-ci-jit-runner.service && sudo -n systemctl is-active ra8-ci-jit-runner.service"); err != nil {
		return github.RunnerIdentity{}, "", fmt.Errorf("start runner service on instance %s: %w: %s", vm.InstanceID, err, out)
	}
	return runner, jitSHA, nil
}

func sshBaseArgs(portFlag, keyFile string, port, timeoutSec int, knownHosts string) []string {
	return []string{
		"-i", keyFile, portFlag, strconv.Itoa(port),
		"-o", "BatchMode=yes", "-o", "ConnectTimeout=" + strconv.Itoa(timeoutSec),
		"-o", "UserKnownHostsFile=" + knownHosts, "-o", "StrictHostKeyChecking=accept-new",
	}
}

func waitGuestSSHReady(ctx context.Context, userHost string, port int, keyFile, knownHosts string) error {
	// Cold clones can take longer than two minutes to start SSH.
	readyCtx, cancelReady := context.WithTimeout(ctx, 6*time.Minute)
	defer cancelReady()
	var lastDetail string
	for readyCtx.Err() == nil {
		probeCtx, cancelProbe := context.WithTimeout(readyCtx, 8*time.Second)
		out, err := guestSSHRun(probeCtx, userHost, port, keyFile, knownHosts, nil, "sudo -n /bin/true")
		cancelProbe()
		if err == nil {
			return nil
		}
		detail := strings.TrimSpace(strings.ReplaceAll(strings.TrimSpace(out), "\n", " "))
		if detail != "" {
			lastDetail = fmt.Sprintf("%v: %s", err, detail)
		} else {
			lastDetail = err.Error()
		}
		if len(lastDetail) > 300 {
			lastDetail = lastDetail[:300]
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
	if lastDetail != "" {
		return fmt.Errorf("timed out waiting for disposable guest SSH and passwordless sudo readiness (%s)", lastDetail)
	}
	return errors.New("timed out waiting for disposable guest SSH and passwordless sudo readiness")
}

func guestSSHCommand(ctx context.Context, userHost string, port int, keyFile, knownHosts string, stdin io.Reader, remoteCmd string) *exec.Cmd {
	args := append(sshBaseArgs("-p", keyFile, port, 10, knownHosts), userHost, remoteCmd)
	cmd := exec.CommandContext(ctx, "ssh", args...)
	cmd.Stdin = stdin
	return cmd
}

func guestSSHRun(ctx context.Context, userHost string, port int, keyFile, knownHosts string, stdin io.Reader, remoteCmd string) (string, error) {
	out, err := guestSSHCommand(ctx, userHost, port, keyFile, knownHosts, stdin, remoteCmd).CombinedOutput()
	return string(out), err
}

func guestSSHStdout(ctx context.Context, userHost string, port int, keyFile, knownHosts string, stdin io.Reader, remoteCmd string) (string, error) {
	cmd := guestSSHCommand(ctx, userHost, port, keyFile, knownHosts, stdin, remoteCmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		return stdout.String() + stderr.String(), err
	}
	return stdout.String(), nil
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
		"sudo -n sha256sum /opt/ra8-ci-runner/bin/Runner.Listener /usr/local/bin/ra8-ci /etc/systemd/system/ra8-ci-jit-runner.service")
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
	command := "sudo -n systemctl show --property=Environment --value ra8-ci-jit-runner.service"
	if active {
		// The saved unit may have been reloaded since the runner process started.
		// Emit only the catalog settings. The process environment contains JIT material.
		command = `sudo -n /bin/sh -c '
set -eu
pid=$(systemctl show --property=MainPID --value ra8-ci-jit-runner.service)
case "$pid" in ""|0|*[!0-9]*) exit 1;; esac
envfile="/proc/$pid/environ"
test -r "$envfile"
awk -v RS="\0" '"'"'/^RA8_CI_CATALOG_(FILE|SHA256)=/ {printf "%s ", $0} END {print ""}'"'"' "$envfile"
'`
	}
	if manifest != nil {
		command += " && sudo -n sha256sum /etc/ra8-ci/tasks.json"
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
		case strings.HasPrefix(field, "RA8_CI_CATALOG_FILE="):
			if fileSetting != "" {
				return errors.New("duplicate on-guest task catalog path")
			}
			fileSetting = field
		case strings.HasPrefix(field, "RA8_CI_CATALOG_SHA256="):
			if digestSetting != "" {
				return errors.New("duplicate on-guest task catalog digest")
			}
			digestSetting = field
		}
	}
	if (manifest == nil && (fileSetting != "" || digestSetting != "")) ||
		(manifest != nil && (fileSetting != "RA8_CI_CATALOG_FILE=/etc/ra8-ci/tasks.json" ||
			digestSetting != "RA8_CI_CATALOG_SHA256="+digest ||
			strings.TrimSpace(checksum) != fmt.Sprintf("%x  /etc/ra8-ci/tasks.json", sha256.Sum256(manifest)))) {
		return errors.New("on-guest task catalog does not match controller configuration")
	}
	return nil
}

func guestSetupScript(expectedVersion, serviceUser, catalogDigest string) string {
	var catalogEnvironment string
	if catalogDigest != "" {
		catalogEnvironment = "Environment=RA8_CI_CATALOG_FILE=/etc/ra8-ci/tasks.json\n" +
			"Environment=RA8_CI_CATALOG_SHA256=" + catalogDigest + "\n"
	}
	return `set -euo pipefail
mkdir -p /etc/systemd/resolved.conf.d
cat > /etc/systemd/resolved.conf.d/lab-dns.conf <<'DNSCONF'
[Resolve]
DNS=1.1.1.1 1.0.0.1
DNSCONF
chmod 0644 /etc/systemd/resolved.conf.d/lab-dns.conf
systemctl restart systemd-resolved
if ! (dpkg -s libicu74 >/dev/null 2>&1 || dpkg -s libicu72 >/dev/null 2>&1) || ! dpkg -s ca-certificates git curl jq libfribidi0 libharfbuzz0b >/dev/null 2>&1; then
  if command -v fuser >/dev/null 2>&1; then
    apt_wait=0
    while fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock /var/cache/apt/archives/lock >/dev/null 2>&1; do
      [ "$apt_wait" -ge 120 ] && break
      sleep 2
      apt_wait=$((apt_wait + 2))
    done
  fi
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 update
  icu_pkg="libicu72"
  if apt-cache show libicu74 >/dev/null 2>&1; then
    icu_pkg="libicu74"
  fi
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 install -y --no-install-recommends "${icu_pkg}" ca-certificates git curl jq libfribidi0 libharfbuzz0b
fi
# test-suites fixtures build with the pinned Rust toolchain (see RA8FW docs/TOOLCHAIN.md).
# Install the official rustup distribution matching infra/images/manifest.json, with real
# binaries on PATH so no rustup shim environment is needed at task time.
if ! cargo --version 2>/dev/null | grep -q '^cargo 1\.89\.0 ' || \
   ! /usr/local/rustup/toolchains/1.89.0-x86_64-unknown-linux-gnu/bin/rustdoc --version >/dev/null 2>&1; then
  export RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo
  # The test-suites fixtures run cargo doctests, so rustdoc must be present;
  # the minimal profile omits the rust-docs component, so add it explicitly.
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal --default-toolchain 1.89.0 --component rust-docs --target thumbv8m.main-none-eabihf
  ln -sf /usr/local/rustup/toolchains/1.89.0-x86_64-unknown-linux-gnu/bin/cargo /usr/local/bin/cargo
  ln -sf /usr/local/rustup/toolchains/1.89.0-x86_64-unknown-linux-gnu/bin/rustc /usr/local/bin/rustc
  ln -sf /usr/local/rustup/toolchains/1.89.0-x86_64-unknown-linux-gnu/bin/rustdoc /usr/local/bin/rustdoc
fi
if [ ! -d /usr/local/rustup/toolchains/1.89.0-x86_64-unknown-linux-gnu/lib/rustlib/thumbv8m.main-none-eabihf ]; then
  RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo /usr/local/cargo/bin/rustup target add --toolchain 1.89.0 thumbv8m.main-none-eabihf
  chmod -R a+rX /usr/local/rustup /usr/local/cargo
fi
cargo --version | grep -q '^cargo 1\.89\.0 '
/usr/local/rustup/toolchains/1.89.0-x86_64-unknown-linux-gnu/bin/rustdoc --version >/dev/null
test -d /usr/local/rustup/toolchains/1.89.0-x86_64-unknown-linux-gnu/lib/rustlib/thumbv8m.main-none-eabihf
install -o root -g root -m 0755 /var/tmp/ra8-ci.bin /usr/local/bin/ra8-ci
rm -f /var/tmp/ra8-ci.bin
rm -rf /opt/ra8-ci-runner
mkdir -p /opt/ra8-ci-runner
tar -xzf /var/tmp/actions-runner.tar.gz -C /opt/ra8-ci-runner
rm -f /var/tmp/actions-runner.tar.gz
chown -R ` + serviceUser + `:` + serviceUser + ` /opt/ra8-ci-runner
chmod 0700 /opt/ra8-ci-runner
ver="$(sudo -n -u ` + serviceUser + ` /opt/ra8-ci-runner/bin/Runner.Listener --version | head -n1 | tr -d '\r')"
[ "$ver" = '` + expectedVersion + `' ]
cat > /etc/systemd/system/ra8-ci-jit-runner.service <<'UNIT'
[Unit]
Description=RA8 ephemeral GitHub Actions JIT runner
After=network-online.target systemd-resolved.service
Wants=network-online.target

[Service]
Type=simple
User=` + serviceUser + `
Group=` + serviceUser + `
WorkingDirectory=/opt/ra8-ci-runner
EnvironmentFile=/run/ra8-ci-jit/jit.env
Environment=HOME=/home/` + serviceUser + `
Environment=RUNNER_MANUALLY_TRAP_SIG=1
` + catalogEnvironment + `ExecStart=/opt/ra8-ci-runner/run.sh
ExecStopPost=+/bin/bash -c 'if [ -x /run/ra8-ci-cache/sync-on-exit.sh ]; then /run/ra8-ci-cache/sync-on-exit.sh || true; fi; rm -rf /run/ra8-ci-jit/jit.env /run/ra8-ci-hil /run/ra8-ci-cache'
Restart=no
KillSignal=SIGINT
TimeoutStopSec=5min
UMask=0077
ProtectSystem=full

[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 /etc/systemd/system/ra8-ci-jit-runner.service
systemctl daemon-reload
`
}
