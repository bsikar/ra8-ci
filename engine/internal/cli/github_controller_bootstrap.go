// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie
// FILE-SIZE-OK: Linux and Windows guest SSH bootstrap and HIL reverse-tunnel lifecycle

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/hilstore"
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

func (b *sshGuestBootstrapper) prepareWindowsGuest(ctx context.Context, vm store.RunnerVM,
	serviceUser, userHost string, port int, identityFile, knownHosts, runnerName, agentSHA string) (scaler.BootstrapReceipt, error) {
	if err := waitWindowsSSHReady(ctx, userHost, port, identityFile, knownHosts); err != nil {
		return scaler.BootstrapReceipt{}, err
	}
	if err := syncWindowsGuestClock(ctx, userHost, port, identityFile, knownHosts, time.Now().UTC()); err != nil {
		return scaler.BootstrapReceipt{}, fmt.Errorf("sync Windows guest UTC clock on instance %s: %w", vm.InstanceID, err)
	}
	jitSHA, err := readWindowsJITSHA(ctx, userHost, port, identityFile, knownHosts)
	if err != nil {
		return scaler.BootstrapReceipt{}, fmt.Errorf("check Windows runner state on instance %s: %w", vm.InstanceID, err)
	}
	if jitSHA == "" {
		if err := b.provisionWindowsGuest(ctx, vm.InstanceID, serviceUser, userHost, port, identityFile, knownHosts); err != nil {
			return scaler.BootstrapReceipt{}, err
		}
	}
	if err := verifyWindowsCatalog(ctx, userHost, port, identityFile, knownHosts, b.catalogDigest, b.catalogManifest); err != nil {
		return scaler.BootstrapReceipt{}, err
	}
	var runner github.RunnerIdentity
	if jitSHA == "" {
		runner, jitSHA, err = b.startWindowsJITRunner(ctx, vm, serviceUser, userHost, port, identityFile, knownHosts, runnerName)
		if err != nil {
			return scaler.BootstrapReceipt{}, err
		}
	}
	runnerDigest, guestAgentDigest, readinessDigest, err := readWindowsBootstrapDigests(ctx, userHost, port, identityFile, knownHosts)
	if err != nil {
		return scaler.BootstrapReceipt{}, err
	}
	if guestAgentDigest != agentSHA {
		return scaler.BootstrapReceipt{}, errors.New("on-guest Windows ra8-ci.exe digest does not match controller binary")
	}
	return b.buildBootstrapReceipt(ctx, vm, runner, "windows", "amd64", serviceUser, runnerName,
		runnerDigest, guestAgentDigest, readinessDigest, jitSHA)
}

func readWindowsJITSHA(ctx context.Context, userHost string, port int, identityFile, knownHosts string) (string, error) {
	out, err := guestPowerShellRun(ctx, userHost, port, identityFile, knownHosts, nil,
		`$t = Get-ScheduledTask -TaskName 'RA8CIJITRunner' -ErrorAction SilentlyContinue
if ($null -ne $t -and $t.State -eq 'Running' -and (Test-Path 'C:\ProgramData\ra8-ci-jit\jit.sha256')) {
  (Get-Content -Raw 'C:\ProgramData\ra8-ci-jit\jit.sha256').Trim()
}`)
	if err != nil {
		return "", err
	}
	candidate := strings.TrimSpace(out)
	if sha256HexPattern.MatchString(candidate) {
		return candidate, nil
	}
	return "", nil
}

func (b *sshGuestBootstrapper) provisionWindowsGuest(ctx context.Context, instanceID, serviceUser, userHost string,
	port int, identityFile, knownHosts string) error {
	if _, err := guestPowerShellRun(ctx, userHost, port, identityFile, knownHosts, nil,
		`New-Item -ItemType Directory -Force -Path 'C:\Windows\Temp', 'C:\ProgramData\ra8-ci' | Out-Null`); err != nil {
		return fmt.Errorf("prepare Windows staging directories on %s: %w", instanceID, err)
	}
	if err := guestSCPFile(ctx, userHost, port, identityFile, knownHosts,
		b.cfg.RunnerPackage.AgentBinaryPath, "C:/Windows/Temp/ra8-ci.exe"); err != nil {
		return fmt.Errorf("upload ra8-ci.exe to instance %s: %w", instanceID, err)
	}
	if err := guestSCPFile(ctx, userHost, port, identityFile, knownHosts,
		b.cfg.RunnerPackage.ArchivePath, "C:/Windows/Temp/actions-runner.zip"); err != nil {
		return fmt.Errorf("upload actions-runner archive to instance %s: %w", instanceID, err)
	}
	if b.catalogManifest != nil {
		tmpPath, err := writeTempCatalogFile(b.catalogManifest)
		if err != nil {
			return fmt.Errorf("stage Windows guest task catalog: %w", err)
		}
		defer func() { _ = os.Remove(tmpPath) }()
		if err := guestSCPFile(ctx, userHost, port, identityFile, knownHosts, tmpPath, "C:/ProgramData/ra8-ci/tasks.json"); err != nil {
			return fmt.Errorf("install Windows guest task catalog: %w", err)
		}
	}
	setupPS := windowsSetupScript(b.cfg.RunnerPackage.ListenerVersion, serviceUser, b.catalogDigest)
	if out, err := guestPowerShellRun(ctx, userHost, port, identityFile, knownHosts, nil, setupPS); err != nil {
		return fmt.Errorf("provision Windows instance %s guest runner: %w: %s", instanceID, err, out)
	}
	return nil
}

func writeTempCatalogFile(manifest []byte) (string, error) {
	f, err := os.CreateTemp("", "ra8-ci-tasks-*.json")
	if err != nil {
		return "", err
	}
	path := f.Name()
	if _, err := f.Write(manifest); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func (b *sshGuestBootstrapper) startWindowsJITRunner(ctx context.Context, vm store.RunnerVM,
	serviceUser, userHost string, port int, identityFile, knownHosts, runnerName string) (github.RunnerIdentity, string, error) {
	b.configureWindowsCacheHook(ctx, vm, serviceUser, userHost, port, identityFile, knownHosts)
	runner, jitCfg, jitSHA, err := b.mintAndRecordJIT(ctx, vm, runnerName)
	if err != nil {
		return github.RunnerIdentity{}, "", err
	}
	defer clear(jitCfg)
	b64JIT := base64.StdEncoding.EncodeToString(jitCfg)
	ps := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$jitDir = 'C:\ProgramData\ra8-ci-jit'
New-Item -ItemType Directory -Force -Path $jitDir | Out-Null
icacls $jitDir /inheritance:r /grant:r '%s:(OI)(CI)(F)' 'SYSTEM:(OI)(CI)(F)' | Out-Null
$jit = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s'))
[IO.File]::WriteAllText((Join-Path $jitDir 'jit.config'), $jit, [Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText((Join-Path $jitDir 'jit.sha256'), "%s`+"`n"+`", [Text.UTF8Encoding]::new($false))
icacls (Join-Path $jitDir 'jit.config') /inheritance:r /grant:r '%s:(R)' 'SYSTEM:(F)' | Out-Null
Start-ScheduledTask -TaskName 'RA8CIJITRunner'
`, serviceUser, b64JIT, jitSHA, serviceUser)
	if out, err := guestPowerShellRun(ctx, userHost, port, identityFile, knownHosts, nil, ps); err != nil {
		return github.RunnerIdentity{}, "", fmt.Errorf("start Windows JIT runner on instance %s: %w: %s", vm.InstanceID, err, out)
	}
	return runner, jitSHA, nil
}

func syncWindowsGuestClock(ctx context.Context, userHost string, port int, identityFile, knownHosts string, now time.Time) error {
	_, err := guestPowerShellRun(ctx, userHost, port, identityFile, knownHosts, nil, windowsClockSyncScript(now))
	return err
}

func windowsClockSyncScript(now time.Time) string {
	utc := now.UTC().Format("2006-01-02T15:04:05Z")
	return fmt.Sprintf(`$ErrorActionPreference = 'Stop'
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation' -Name 'RealTimeIsUniversal' -Type DWord -Value 1
& tzutil.exe /s 'UTC'
if ($LASTEXITCODE -ne 0) { throw "tzutil failed with exit code $LASTEXITCODE" }
$targetUtc = [DateTime]::SpecifyKind([DateTime]::ParseExact('%s', 'yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture), [DateTimeKind]::Utc)
Set-Date -Date $targetUtc.ToLocalTime() | Out-Null
`, utc)
}

func waitWindowsSSHReady(ctx context.Context, userHost string, port int, keyFile, knownHosts string) error {
	readyCtx, cancelReady := context.WithTimeout(ctx, 15*time.Minute)
	defer cancelReady()
	for readyCtx.Err() == nil {
		probeCtx, cancelProbe := context.WithTimeout(readyCtx, 10*time.Second)
		_, err := guestPowerShellRun(probeCtx, userHost, port, keyFile, knownHosts, nil, "Write-Output 'ok'")
		cancelProbe()
		if err == nil {
			return nil
		}
		timer := time.NewTimer(1 * time.Second)
		select {
		case <-readyCtx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return errors.New("timed out waiting for Windows disposable guest SSH readiness")
}

func encodePowerShellCommand(script string) string {
	runes := []rune(script)
	units := utf16.Encode(runes)
	buf := make([]byte, len(units)*2)
	for i, u := range units {
		buf[2*i] = byte(u)
		buf[2*i+1] = byte(u >> 8)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func buildPowerShellRemoteCommand(script string) string {
	// Silence PowerShell module-preload CLIXML progress records on stderr.
	return "powershell -NoProfile -NonInteractive -EncodedCommand " + encodePowerShellCommand("$ProgressPreference = 'SilentlyContinue'\n"+script)
}

func guestPowerShellRun(ctx context.Context, userHost string, port int, keyFile, knownHosts string, stdin io.Reader, script string) (string, error) {
	return guestSSHStdout(ctx, userHost, port, keyFile, knownHosts, stdin, buildPowerShellRemoteCommand(script))
}

func sshBaseArgs(portFlag, keyFile string, port, timeoutSec int, knownHosts string) []string {
	return []string{
		"-i", keyFile, portFlag, strconv.Itoa(port),
		"-o", "BatchMode=yes", "-o", "ConnectTimeout=" + strconv.Itoa(timeoutSec),
		"-o", "UserKnownHostsFile=" + knownHosts, "-o", "StrictHostKeyChecking=accept-new",
	}
}

var windowsUploadRetryDelay = time.Second

func runSCPTransfer(ctx context.Context, legacySCP bool, userHost string, port int, keyFile, knownHosts, localPath, remotePath string) error {
	args := sshBaseArgs("-P", keyFile, port, 15, knownHosts)
	if legacySCP {
		args = append(args, "-O")
	}
	args = append(args, localPath, userHost+":"+remotePath)
	out, err := exec.CommandContext(ctx, "scp", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func guestStreamWindowsFile(ctx context.Context, userHost string, port int, keyFile, knownHosts, localPath, remotePath string) error {
	if strings.ContainsAny(remotePath, "'\r\n\x00") {
		return errors.New("invalid Windows remote upload path")
	}
	info, err := os.Stat(localPath)
	if err != nil {
		return err
	}
	handle, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer handle.Close()
	winPath := strings.ReplaceAll(remotePath, "/", "\\")
	tmpPath := winPath + ".part"
	script := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$tmp = '%s'
$dst = '%s'
$dir = Split-Path -Parent $dst
if (-not [string]::IsNullOrWhiteSpace($dir)) {
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
}
$in = [Console]::OpenStandardInput()
$out = [IO.File]::Create($tmp)
try {
  $in.CopyTo($out)
} finally {
  $out.Dispose()
}
$actual = (Get-Item -LiteralPath $tmp).Length
if ($actual -ne %d) {
  Remove-Item -Force -LiteralPath $tmp -ErrorAction SilentlyContinue
  throw "uploaded byte count mismatch: got $actual, expected %d"
}
Move-Item -Force -LiteralPath $tmp -Destination $dst`, tmpPath, winPath, info.Size(), info.Size())
	out, err := guestPowerShellRun(ctx, userHost, port, keyFile, knownHosts, handle, script)
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	return nil
}

func guestSCPFile(ctx context.Context, userHost string, port int, keyFile, knownHosts, localPath, remotePath string) error {
	legacyErr := runSCPTransfer(ctx, true, userHost, port, keyFile, knownHosts, localPath, remotePath)
	if legacyErr == nil {
		return nil
	}
	sftpErr := runSCPTransfer(ctx, false, userHost, port, keyFile, knownHosts, localPath, remotePath)
	if sftpErr == nil {
		return nil
	}
	if windowsUploadRetryDelay > 0 {
		timer := time.NewTimer(windowsUploadRetryDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	streamErr := guestStreamWindowsFile(ctx, userHost, port, keyFile, knownHosts, localPath, remotePath)
	if streamErr == nil {
		return nil
	}
	return fmt.Errorf("scp -O (%v); scp (%v); ssh stream (%w)", legacyErr, sftpErr, streamErr)
}

func readWindowsBootstrapDigests(ctx context.Context, userHost string, port int, keyFile, knownHosts string) (string, string, string, error) {
	out, err := guestPowerShellRun(ctx, userHost, port, keyFile, knownHosts, nil,
		`$ErrorActionPreference = 'Stop'
foreach ($p in @('C:\ra8-ci-runner\bin\Runner.Listener.exe', 'C:\Program Files\ra8-ci\ra8-ci.exe', 'C:\ProgramData\ra8-ci-jit\run-jit.ps1')) {
  (Get-FileHash -Path $p -Algorithm SHA256).Hash.ToLowerInvariant()
}`)
	if err != nil {
		return "", "", "", fmt.Errorf("read on-guest Windows readiness digests: %w: %s", err, strings.TrimSpace(out))
	}
	return parseSHA256Lines(out)
}

func parseSHA256Lines(out string) (string, string, string, error) {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(out, "\r\n", "\n")), "\n")
	if len(lines) != 3 {
		return "", "", "", errors.New("unexpected sha256 line count from guest")
	}
	digests := make([]string, 3)
	for i, line := range lines {
		val := strings.TrimSpace(line)
		if !sha256HexPattern.MatchString(val) {
			return "", "", "", errors.New("malformed sha256 output from guest")
		}
		digests[i] = val
	}
	return digests[0], digests[1], digests[2], nil
}

func verifyWindowsCatalog(ctx context.Context, userHost string, port int, identityFile, knownHosts, digest string, manifest []byte) error {
	out, err := guestPowerShellRun(ctx, userHost, port, identityFile, knownHosts, nil,
		`$ErrorActionPreference = 'Stop'
$launcher = Get-Content -Raw 'C:\ProgramData\ra8-ci-jit\run-jit.ps1'
$hasPath = $launcher.Contains('C:\ProgramData\ra8-ci\tasks.json')
$sha = ''
if (Test-Path 'C:\ProgramData\ra8-ci\tasks.json') {
  $sha = (Get-FileHash -Path 'C:\ProgramData\ra8-ci\tasks.json' -Algorithm SHA256).Hash.ToLowerInvariant()
}
Write-Output ("has_path=" + $hasPath + ";sha=" + $sha + ";has_digest=" + $launcher.Contains('`+digest+`'))`)
	if err != nil {
		return fmt.Errorf("verify persisted Windows guest task catalog: %w", err)
	}
	return checkWindowsCatalog(out, digest, manifest)
}

func checkWindowsCatalog(out, digest string, manifest []byte) error {
	trimmed := strings.TrimSpace(strings.ReplaceAll(out, "\r\n", "\n"))
	if manifest == nil {
		if trimmed != "has_path=False;sha=;has_digest=True" && trimmed != "has_path=False;sha=;has_digest=False" {
			return errors.New("unexpected Windows guest task catalog when none was configured")
		}
		return nil
	}
	wantSum := fmt.Sprintf("%x", sha256.Sum256(manifest))
	want := fmt.Sprintf("has_path=True;sha=%s;has_digest=True", wantSum)
	if digest == "" || trimmed != want {
		return fmt.Errorf("on-guest Windows task catalog does not match controller configuration (got=%q want=%q)", trimmed, want)
	}
	return nil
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

func windowsSetupScript(expectedVersion, serviceUser, catalogDigest string) string {
	catalogEnv := ""
	if catalogDigest != "" {
		catalogEnv = "$env:RA8_CI_CATALOG_FILE = 'C:\\ProgramData\\ra8-ci\\tasks.json'\n" +
			"$env:RA8_CI_CATALOG_SHA256 = '" + catalogDigest + "'\n"
	}
	return `$ErrorActionPreference = 'Stop'
New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Name 'AllowDevelopmentWithoutDevLicense' -Type DWord -Value 1
Remove-Item -Recurse -Force 'C:\ra8-ci-runner' -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path 'C:\Program Files\ra8-ci', 'C:\ProgramData\ra8-ci-jit', 'C:\ra8-ci-runner' | Out-Null
Move-Item -Force 'C:\Windows\Temp\ra8-ci.exe' 'C:\Program Files\ra8-ci\ra8-ci.exe'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::ExtractToDirectory('C:\Windows\Temp\actions-runner.zip', 'C:\ra8-ci-runner')
Remove-Item -Force 'C:\Windows\Temp\actions-runner.zip'
$ver = (& 'C:\ra8-ci-runner\bin\Runner.Listener.exe' --version | Select-Object -First 1).Trim()
if ($ver -ne '` + expectedVersion + `') {
  throw "Unexpected Windows Runner.Listener version: $ver"
}
$mingitRoot = Join-Path $env:ProgramData 'ra8\mingit'
if (-not ((Test-Path (Join-Path $mingitRoot 'cmd\git.exe')) -and (Test-Path (Join-Path $mingitRoot 'bin\bash.exe')))) {
  Remove-Item -Recurse -Force $mingitRoot -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force -Path $mingitRoot | Out-Null
  $gitExe = 'C:\Windows\Temp\portablegit-2.55.0.3.7z.exe'
  Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/git-for-windows/git/releases/download/v2.55.0.windows.3/PortableGit-2.55.0.3-64-bit.7z.exe' -OutFile $gitExe
  $proc = Start-Process -FilePath $gitExe -ArgumentList '-y', "-o$mingitRoot" -Wait -PassThru
  Remove-Item -Force $gitExe -ErrorAction SilentlyContinue
  if ($proc.ExitCode -ne 0) {
    throw "PortableGit extraction failed with exit code $($proc.ExitCode)"
  }
}
if (-not ((Test-Path (Join-Path $mingitRoot 'cmd\git.exe')) -and (Test-Path (Join-Path $mingitRoot 'bin\bash.exe')))) {
  throw 'PortableGit missing git.exe or bash.exe after install'
}
$zigRoot = Join-Path $env:ProgramData 'ra8\zig'
$zigExe = Join-Path $zigRoot 'zig.exe'
$zigOk = $false
if (Test-Path $zigExe) {
  $zigVer = (& $zigExe version 2>$null | Select-Object -First 1)
  if ($zigVer -and $zigVer.Trim() -eq '0.17.0') {
    $zigOk = $true
  }
}
if (-not $zigOk) {
  $zigZip = 'C:\Windows\Temp\zig-0.17.0.zip'
  $zigStage = 'C:\Windows\Temp\zig-0.17.0-stage'
  Remove-Item -Recurse -Force $zigRoot, $zigStage -ErrorAction SilentlyContinue
  Remove-Item -Force $zigZip -ErrorAction SilentlyContinue
  Invoke-WebRequest -UseBasicParsing -Uri 'https://ziglang.org/download/0.17.0/zig-x86_64-windows-0.17.0.zip' -OutFile $zigZip
  $zigHash = (Get-FileHash -Algorithm SHA256 -Path $zigZip).Hash.ToLowerInvariant()
  if ($zigHash -ne 'b5663f69581dcf391293fbf16c06cb80d81d806545ce618b4d0bab7f0eb8c428') {
    Remove-Item -Force $zigZip -ErrorAction SilentlyContinue
    throw "Unexpected Zig SHA256: $zigHash"
  }
  [IO.Compression.ZipFile]::ExtractToDirectory($zigZip, $zigStage)
  $zigDir = Get-ChildItem -Directory $zigStage | Select-Object -First 1
  if (-not $zigDir) {
    throw 'Extracted Zig archive had no top-level directory'
  }
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $zigRoot) | Out-Null
  Move-Item -Force $zigDir.FullName $zigRoot
  Remove-Item -Recurse -Force $zigStage -ErrorAction SilentlyContinue
  Remove-Item -Force $zigZip -ErrorAction SilentlyContinue
}
if (((& $zigExe version | Select-Object -First 1).Trim()) -ne '0.17.0') {
  throw 'Pinned Zig 0.17.0 verification failed'
}
$launcher = @'
$ErrorActionPreference = 'Stop'
$env:RUNNER_MANUALLY_TRAP_SIG = '1'
# git/bash/zig may not be on the runner service's PATH on fresh templates.
$toolDirs = @(
  (Join-Path $env:ProgramData 'ra8\mingit\cmd'),
  (Join-Path $env:ProgramData 'ra8\mingit\bin'),
  (Join-Path $env:ProgramData 'ra8\mingit\usr\bin'),
  (Join-Path $env:ProgramData 'ra8\zig')
)
foreach ($d in $toolDirs) {
  if (Test-Path $d) {
    $env:PATH = "$d;$env:PATH"
  }
}
try {
  Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class SymlinkPriv { [StructLayout(LayoutKind.Sequential)] public struct LUID { public uint LowPart; public int HighPart; } [StructLayout(LayoutKind.Sequential)] public struct LUID_AND_ATTRIBUTES { public LUID Luid; public uint Attributes; } [StructLayout(LayoutKind.Sequential)] public struct TOKEN_PRIVILEGES { public uint PrivilegeCount; public LUID_AND_ATTRIBUTES Privileges; } [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess(); [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h); [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr p, uint a, out IntPtr t); [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool LookupPrivilegeValue(string s, string n, out LUID l); [DllImport("advapi32.dll", SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr t, bool d, ref TOKEN_PRIVILEGES tp, uint bl, IntPtr ps, IntPtr rl); public static void Enable() { IntPtr tok; if (!OpenProcessToken(GetCurrentProcess(), 0x28, out tok)) return; try { LUID luid; if (!LookupPrivilegeValue(null, "SeCreateSymbolicLinkPrivilege", out luid)) return; TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES { PrivilegeCount = 1, Privileges = new LUID_AND_ATTRIBUTES { Luid = luid, Attributes = 2 } }; AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero); } finally { CloseHandle(tok); } } }'
  [SymlinkPriv]::Enable()
} catch {}
` + catalogEnv + `if (Test-Path 'C:\ProgramData\ra8-ci-cache\cache-env.ps1') {
  try {
    . 'C:\ProgramData\ra8-ci-cache\cache-env.ps1'
    $pt = if ($env:RA8_CI_CACHE_PREFETCH_TIMEOUT) { $env:RA8_CI_CACHE_PREFETCH_TIMEOUT } else { '45s' }
    & 'C:\Program Files\ra8-ci\ra8-ci.exe' cache prefetch --cache-dir $env:ZIG_GLOBAL_CACHE_DIR --timeout $pt
  } catch {
    Write-Warning "Zig cache prefetch fail-open: $_"
  }
}
$jit = (Get-Content -Raw 'C:\ProgramData\ra8-ci-jit\jit.config').Trim()
$env:ACTIONS_RUNNER_INPUT_JITCONFIG = $jit
try {
  & 'C:\ra8-ci-runner\run.cmd'
} finally {
  if ($env:RA8_CI_CACHE_SYNC_ON_EXIT -eq '1') {
    try {
      $st = if ($env:RA8_CI_CACHE_SYNC_TIMEOUT) { $env:RA8_CI_CACHE_SYNC_TIMEOUT } else { '60s' }
      & 'C:\Program Files\ra8-ci\ra8-ci.exe' cache sync --cache-dir $env:ZIG_GLOBAL_CACHE_DIR --timeout $st
    } catch {
      Write-Warning "Zig cache sync fail-open: $_"
    }
  }
  Remove-Item -Force 'C:\ProgramData\ra8-ci-jit\jit.config' -ErrorAction SilentlyContinue
  Remove-Item -Recurse -Force 'C:\ProgramData\ra8-ci-cache' -ErrorAction SilentlyContinue
}
'@
[IO.File]::WriteAllText('C:\ProgramData\ra8-ci-jit\run-jit.ps1', $launcher, [Text.UTF8Encoding]::new($false))
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\ProgramData\ra8-ci-jit\run-jit.ps1'
$principal = New-ScheduledTaskPrincipal -UserId '` + serviceUser + `' -RunLevel Highest -LogonType S4U
Register-ScheduledTask -TaskName 'RA8CIJITRunner' -Action $action -Principal $principal -Force | Out-Null
`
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
# Install the official rustup distribution the same way the devcontainer does, with real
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
	if !hilUploadEnabled {
		if hilUploadNeedsTunnel(b.cfg.Provider) {
			cleanupStaleHILTunnels(b.cfg.RuntimeDirectory, vm.InstanceID, "")
		}
		if out, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, nil, "sudo -n /bin/rm -rf /run/ra8-ci-hil"); err != nil {
			return "", fmt.Errorf("scrub HIL upload directory on instance %s: %w: %s", vm.InstanceID, err, out)
		}
		return "", nil
	}
	if hilUploadNeedsTunnel(b.cfg.Provider) {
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
	return "RA8_CI_HIL_ARTIFACTS_URL=" + strings.TrimRight(b.cfg.HILArtifactUpload.ServerURL, "/") + "\n" +
		"RA8_CI_HIL_ARTIFACTS_CACERT=/etc/ra8-ci/hil-upload-ca.crt\n" +
		"RA8_CI_HIL_ARTIFACTS_TOKEN_FILE=/run/ra8-ci-hil/upload.token\n" +
		"RA8_CI_HIL_ARTIFACTS_REPO=" + vm.Repository + "\n", nil
}

func hilUploadNeedsTunnel(provider string) bool {
	return provider != "" && provider != "proxmox" && provider != "container"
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
	if strings.TrimSpace(runtimeDir) == "" {
		return
	}
	entries, err := os.ReadDir(filepath.Join(runtimeDir, "tunnels"))
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(runtimeDir, "tunnels", e.Name())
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
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && hilTunnelProcessAlive(pid) {
			return pid, true
		}
		return 0, false
	}
	if !bytes.Contains(cmdline, []byte(dir)) {
		return 0, false
	}
	if stat, sErr := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); sErr == nil && bytes.Contains(stat, []byte(") Z ")) {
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
