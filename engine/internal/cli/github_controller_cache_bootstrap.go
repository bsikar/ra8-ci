// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/cache"
	"github.com/bsikar/ra8-ci/engine/internal/provision"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/privatefile"
)

type controllerCacheCfg struct {
	ServerURL              string `json:"server_url"`
	ServerCABundleFile     string `json:"server_ca_bundle_file,omitempty"`
	AuthKeyFile            string `json:"auth_key_file,omitempty"`
	TokenFile              string `json:"token_file,omitempty"`
	UseReverseTunnel       bool   `json:"use_reverse_tunnel,omitempty"`
	PrefetchTimeoutSeconds int    `json:"prefetch_timeout_seconds,omitempty"`
	SyncTimeoutSeconds     int    `json:"sync_timeout_seconds,omitempty"`
	SyncOnExit             bool   `json:"sync_on_exit,omitempty"`
	ReadOnlyPRs            bool   `json:"read_only_prs,omitempty"`
	SeedDir                string `json:"seed_dir,omitempty"`
	authKey                []byte
}

func validateControllerCacheCfg(cfg *controllerCacheCfg) error {
	if cfg == nil {
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(cfg.ServerURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return errors.New("controller cache.server_url must be a valid http or https URL")
	}
	if cfg.PrefetchTimeoutSeconds < 0 || cfg.PrefetchTimeoutSeconds > 300 {
		return errors.New("controller cache.prefetch_timeout_seconds must be between 0 and 300")
	}
	if cfg.SyncTimeoutSeconds < 0 || cfg.SyncTimeoutSeconds > 600 {
		return errors.New("controller cache.sync_timeout_seconds must be between 0 and 600")
	}
	if strings.TrimSpace(cfg.ServerCABundleFile) != "" {
		if !filepath.IsAbs(cfg.ServerCABundleFile) {
			return errors.New("controller cache.server_ca_bundle_file must be an absolute path")
		}
		info, statErr := os.Stat(cfg.ServerCABundleFile)
		if statErr != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return errors.New("controller cache.server_ca_bundle_file is missing or empty")
		}
	}
	hasAuthKey := strings.TrimSpace(cfg.AuthKeyFile) != ""
	hasToken := strings.TrimSpace(cfg.TokenFile) != ""
	if !hasAuthKey && !hasToken {
		return errors.New("controller cache requires auth_key_file or token_file")
	}
	if cfg.ReadOnlyPRs && !hasAuthKey {
		return errors.New("controller cache.read_only_prs requires auth_key_file so pull request runners receive scoped read-only tokens")
	}
	if hasAuthKey {
		if !filepath.IsAbs(cfg.AuthKeyFile) {
			return errors.New("controller cache.auth_key_file must be an absolute path")
		}
		key, err := cache.LoadKeyFile(cfg.AuthKeyFile)
		if err != nil {
			return fmt.Errorf("controller cache.auth_key_file: %w", err)
		}
		cfg.authKey = key
	}
	if hasToken {
		if !filepath.IsAbs(cfg.TokenFile) {
			return errors.New("controller cache.token_file must be an absolute path")
		}
		if err := privatefile.Check(cfg.TokenFile); err != nil {
			return fmt.Errorf("controller cache.token_file: %w", err)
		}
	}
	return nil
}

type cacheVMSpec struct {
	serverURL     string
	token         string
	caPEM         []byte
	repository    string
	prefetchSecs  int
	syncSecs      int
	syncOnExit    bool
	reverseTunnel bool
	seedDir       string
}

func isPullRequestVM(vm store.RunnerVM) bool {
	ev := strings.ToLower(strings.TrimSpace(vm.EventName))
	if ev == "pull_request" || ev == "pull_request_target" {
		return true
	}
	return strings.Contains(vm.WorkflowRef, "/pull/")
}

func buildCacheSpecForVM(cfg *controllerCacheCfg, provider string, vm store.RunnerVM, now time.Time) (cacheVMSpec, bool, error) {
	if cfg == nil || strings.TrimSpace(cfg.ServerURL) == "" {
		return cacheVMSpec{}, false, nil
	}
	repo := strings.TrimSpace(vm.Repository)
	if repo == "" {
		return cacheVMSpec{}, false, errors.New("runner reservation lacks repository for cache token scoping")
	}
	scope := cache.ScopeReadWrite
	if cfg.ReadOnlyPRs && isPullRequestVM(vm) {
		scope = cache.ScopeRead
	}
	var token string
	if len(cfg.authKey) >= cache.MinKeyBytes {
		var err error
		token, err = cache.SignToken(cfg.authKey, cache.TokenClaims{
			Version:       1,
			ReservationID: vm.ID,
			Repository:    repo,
			Scope:         scope,
			ExpiresAt:     now.Add(3 * time.Hour).Unix(),
		})
		if err != nil {
			return cacheVMSpec{}, false, err
		}
	} else if cfg.TokenFile != "" {
		if cfg.ReadOnlyPRs && isPullRequestVM(vm) {
			return cacheVMSpec{}, false, errors.New("controller cache.read_only_prs requires auth_key_file; refusing static token_file for pull request VM")
		}
		raw, err := os.ReadFile(cfg.TokenFile)
		if err != nil {
			return cacheVMSpec{}, false, err
		}
		token = strings.TrimSpace(string(raw))
		clear(raw)
		if token == "" {
			return cacheVMSpec{}, false, errors.New("cache token_file is empty")
		}
	}
	var caPEM []byte
	if cfg.ServerCABundleFile != "" {
		var err error
		caPEM, err = os.ReadFile(cfg.ServerCABundleFile)
		if err != nil {
			return cacheVMSpec{}, false, err
		}
	}
	prefetchSecs := cfg.PrefetchTimeoutSeconds
	if prefetchSecs <= 0 {
		prefetchSecs = 45
	}
	syncSecs := cfg.SyncTimeoutSeconds
	if syncSecs <= 0 {
		syncSecs = 60
	}
	needsTunnel := cfg.UseReverseTunnel
	if !needsTunnel && cacheNeedsReverseTunnel(provider) {
		if u, err := url.Parse(cfg.ServerURL); err == nil {
			if ip := net.ParseIP(u.Hostname()); ip != nil && (ip.IsLoopback() || ip.IsPrivate()) {
				needsTunnel = true
			}
		}
	}
	seedDir := strings.TrimSpace(cfg.SeedDir)
	if seedDir == "" {
		seedDir = cache.DefaultZigSeedDir
	}
	return cacheVMSpec{
		serverURL:     strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/"),
		token:         token,
		caPEM:         caPEM,
		repository:    repo,
		prefetchSecs:  prefetchSecs,
		syncSecs:      syncSecs,
		syncOnExit:    cfg.SyncOnExit && scope == cache.ScopeReadWrite,
		reverseTunnel: needsTunnel,
		seedDir:       seedDir,
	}, true, nil
}

func (b *sshGuestBootstrapper) configureLinuxCacheHook(ctx context.Context, vm store.RunnerVM,
	serviceUser, userHost string, port int, identityFile, knownHosts string) string {
	spec, ok, err := buildCacheSpecForVM(b.cfg.Cache, b.cfg.Provider, vm, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(os.Stderr, "ra8-ci: cache hook disabled for %s (fail-open): %v\n", vm.InstanceID, err)
		return ""
	}
	if !ok {
		return ""
	}
	if spec.reverseTunnel {
		if err := b.ensureCacheReverseTunnel(ctx, vm, userHost, port, identityFile, knownHosts, spec.serverURL, false); err != nil {
			fmt.Fprintf(os.Stderr, "ra8-ci: cache reverse tunnel failed for %s (fail-open): %v\n", vm.InstanceID, err)
			return ""
		}
	}
	if len(spec.caPEM) > 0 {
		if out, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, bytes.NewReader(spec.caPEM),
			"sudo -n /bin/sh -c 'install -d -m 0755 /etc/ra8-ci && install -m 0644 /dev/stdin /etc/ra8-ci/cache-ca.crt'"); err != nil {
			fmt.Fprintf(os.Stderr, "ra8-ci: install cache CA on %s (fail-open): %v: %s\n", vm.InstanceID, err, out)
			return ""
		}
	}
	tokCmd := fmt.Sprintf("sudo -n /bin/bash -c 'umask 077 && install -d -m 0700 -o %s -g %s /run/ra8-ci-cache && cat > /run/ra8-ci-cache/cache.token && chown %s:%s /run/ra8-ci-cache/cache.token && chmod 0600 /run/ra8-ci-cache/cache.token'",
		serviceUser, serviceUser, serviceUser, serviceUser)
	if out, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, strings.NewReader(spec.token+"\n"), tokCmd); err != nil {
		fmt.Fprintf(os.Stderr, "ra8-ci: deliver cache token to %s (fail-open): %v: %s\n", vm.InstanceID, err, out)
		return ""
	}

	cacheDir := fmt.Sprintf("/home/%s/.cache/zig", serviceUser)
	caLine := ""
	caFlag := ""
	if len(spec.caPEM) > 0 {
		caLine = "RA8_CI_CACHE_CA_FILE=/etc/ra8-ci/cache-ca.crt\n"
		caFlag = " --ca-file /etc/ra8-ci/cache-ca.crt"
	}

	innerPrefetch := fmt.Sprintf(
		"mkdir -p %s && /usr/local/bin/ra8-ci cache prefetch --url %s --token-file /run/ra8-ci-cache/cache.token%s --repo %s --cache-dir %s --seed-dir %s --timeout %ds || true",
		posixSingleQuote(cacheDir), posixSingleQuote(spec.serverURL), caFlag, posixSingleQuote(spec.repository), posixSingleQuote(cacheDir), posixSingleQuote(spec.seedDir), spec.prefetchSecs,
	)
	prefetchCmd := fmt.Sprintf("sudo -n -u %s /bin/bash -c %s", posixSingleQuote(serviceUser), posixSingleQuote(innerPrefetch))
	if out, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, nil, prefetchCmd); err != nil {
		fmt.Fprintf(os.Stderr, "ra8-ci: linux cache prefetch fail-open on %s: %v: %s\n", vm.InstanceID, err, out)
	}

	if spec.syncOnExit {
		syncScript := fmt.Sprintf("#!/bin/bash\nset -u\nsudo -n -u %s /usr/local/bin/ra8-ci cache sync --url %s --token-file /run/ra8-ci-cache/cache.token%s --repo %s --cache-dir %s --seed-dir %s --timeout %ds || true\n",
			posixSingleQuote(serviceUser), posixSingleQuote(spec.serverURL), caFlag, posixSingleQuote(spec.repository), posixSingleQuote(cacheDir), posixSingleQuote(spec.seedDir), spec.syncSecs)
		if out, err := guestSSHRun(ctx, userHost, port, identityFile, knownHosts, strings.NewReader(syncScript),
			"sudo -n /bin/sh -c 'cat > /run/ra8-ci-cache/sync-on-exit.sh && chmod 0755 /run/ra8-ci-cache/sync-on-exit.sh'"); err != nil {
			fmt.Fprintf(os.Stderr, "ra8-ci: linux cache sync-on-exit install fail-open on %s: %v: %s\n", vm.InstanceID, err, out)
		}
	}

	return "ZIG_GLOBAL_CACHE_DIR=" + cacheDir + "\n" +
		"RA8_CI_CACHE_URL=" + spec.serverURL + "\n" +
		caLine +
		"RA8_CI_CACHE_TOKEN_FILE=/run/ra8-ci-cache/cache.token\n" +
		"RA8_CI_CACHE_REPO=" + spec.repository + "\n" +
		"RA8_CI_CACHE_SEED_DIR=" + spec.seedDir + "\n"
}

func (b *sshGuestBootstrapper) configureWindowsCacheHook(ctx context.Context, vm store.RunnerVM,
	serviceUser, userHost string, port int, identityFile, knownHosts string) {
	spec, ok, err := buildCacheSpecForVM(b.cfg.Cache, b.cfg.Provider, vm, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(os.Stderr, "ra8-ci: Windows cache hook disabled for %s (fail-open): %v\n", vm.InstanceID, err)
		return
	}
	if !ok {
		return
	}
	if spec.reverseTunnel {
		if err := b.ensureCacheReverseTunnel(ctx, vm, userHost, port, identityFile, knownHosts, spec.serverURL, true); err != nil {
			fmt.Fprintf(os.Stderr, "ra8-ci: Windows cache reverse tunnel failed for %s (fail-open): %v\n", vm.InstanceID, err)
			return
		}
	}
	b64Token := base64.StdEncoding.EncodeToString([]byte(spec.token))
	b64CA := ""
	caEnvLine := ""
	if len(spec.caPEM) > 0 {
		b64CA = base64.StdEncoding.EncodeToString(spec.caPEM)
		caEnvLine = "$env:RA8_CI_CACHE_CA_FILE = 'C:\\ProgramData\\ra8-ci-cache\\cache-ca.crt'\n"
	}
	syncVal := "0"
	if spec.syncOnExit {
		syncVal = "1"
	}
	envScript := fmt.Sprintf(
		"$env:ZIG_GLOBAL_CACHE_DIR = 'C:\\ProgramData\\ra8\\zig-cache'\n"+
			"$env:RA8_CI_CACHE_URL = %s\n"+
			"$env:RA8_CI_CACHE_TOKEN_FILE = 'C:\\ProgramData\\ra8-ci-cache\\cache.token'\n"+
			"$env:RA8_CI_CACHE_REPO = %s\n"+
			"$env:RA8_CI_CACHE_PREFETCH_TIMEOUT = '%ds'\n"+
			"$env:RA8_CI_CACHE_SYNC_TIMEOUT = '%ds'\n"+
			"$env:RA8_CI_CACHE_SYNC_ON_EXIT = '%s'\n%s",
		psSingleQuote(spec.serverURL), psSingleQuote(spec.repository), spec.prefetchSecs, spec.syncSecs, syncVal, caEnvLine,
	)
	b64EnvScript := base64.StdEncoding.EncodeToString([]byte(envScript))
	ps := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$dir = 'C:\ProgramData\ra8-ci-cache'
$zigDir = 'C:\ProgramData\ra8\zig-cache'
New-Item -ItemType Directory -Force -Path $dir, $zigDir | Out-Null
icacls $dir /inheritance:r /grant:r %s 'SYSTEM:(OI)(CI)(F)' | Out-Null
$tok = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s'))
[IO.File]::WriteAllText((Join-Path $dir 'cache.token'), $tok, [Text.UTF8Encoding]::new($false))
icacls (Join-Path $dir 'cache.token') /inheritance:r /grant:r %s 'SYSTEM:(F)' | Out-Null
$b64ca = '%s'
if (-not [string]::IsNullOrWhiteSpace($b64ca)) {
  $caBytes = [Convert]::FromBase64String($b64ca)
  [IO.File]::WriteAllBytes((Join-Path $dir 'cache-ca.crt'), $caBytes)
}
$envScript = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s'))
[IO.File]::WriteAllText((Join-Path $dir 'cache-env.ps1'), $envScript, [Text.UTF8Encoding]::new($false))
`, psSingleQuote(serviceUser+":(OI)(CI)(F)"), b64Token, psSingleQuote(serviceUser+":(R)"), b64CA, b64EnvScript)
	if out, err := guestPowerShellRun(ctx, userHost, port, identityFile, knownHosts, nil, ps); err != nil {
		fmt.Fprintf(os.Stderr, "ra8-ci: Windows cache hook delivery fail-open on %s: %v: %s\n", vm.InstanceID, err, out)
	}
}

func posixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func psSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func buildCacheTunnelProbeCmd(targetHost, targetPort string, isWindows bool) string {
	if isWindows {
		hostLit := psSingleQuote(targetHost)
		return fmt.Sprintf(
			"$ErrorActionPreference = 'SilentlyContinue'; "+
				"$target = %s; "+
				"$port = %s; "+
				"for ($i = 0; $i -lt 16; $i++) { "+
				"$match = Get-NetTCPConnection -State Listen -LocalPort $port | Where-Object { $_.LocalAddress -eq $target -or $_.LocalAddress -eq '0.0.0.0' -or $_.LocalAddress -eq '::' }; "+
				"if ($match) { exit 0 }; "+
				"Start-Sleep -Milliseconds 250 "+
				"}; exit 1",
			hostLit, targetPort,
		)
	}
	filter := fmt.Sprintf("grep -qF %s", posixSingleQuote(net.JoinHostPort(targetHost, targetPort)))
	return fmt.Sprintf(`for i in $(seq 1 16); do ss -Htnl "sport = :%s" 2>/dev/null | %s && exit 0; sleep 0.25; done; exit 1`, targetPort, filter)
}

func (b *sshGuestBootstrapper) ensureCacheReverseTunnel(ctx context.Context, vm store.RunnerVM,
	userHost string, port int, identityFile, knownHosts, rawURL string, isWindows bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("invalid cache server URL %q", rawURL)
	}
	portStr := u.Port()
	if portStr == "" {
		if u.Scheme == "https" {
			portStr = "443"
		} else {
			portStr = "80"
		}
	}
	if p, err := strconv.Atoi(portStr); err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("invalid cache server port in %q", rawURL)
	}
	var runGuest func(context.Context, string) (string, error)
	if isWindows {
		runGuest = func(c context.Context, script string) (string, error) {
			return guestPowerShellRun(c, userHost, port, identityFile, knownHosts, nil, script)
		}
	} else {
		runGuest = func(c context.Context, cmd string) (string, error) {
			return guestSSHRun(c, userHost, port, identityFile, knownHosts, nil, cmd)
		}
		if out, err := runGuest(ctx, linuxHILTunnelGuestCmd(u.Hostname())); err != nil {
			return fmt.Errorf("configure guest cache tunnel on %s: %w: %s", vm.InstanceID, err, strings.TrimSpace(out))
		}
	}
	return setupCacheTunnelDir(ctx, b.cfg.RuntimeDirectory, b.keys, vm, userHost, port, knownHosts, u.Hostname(), portStr, "ssh", isWindows, runGuest)
}

func setupCacheTunnelDir(ctx context.Context, runtimeDir string, keys *provision.SSHAccessStore, vm store.RunnerVM,
	userHost string, port int, knownHosts, targetHost, targetPort, sshBin string, isWindows bool,
	runGuest func(context.Context, string) (string, error)) error {
	if strings.TrimSpace(runtimeDir) == "" || keys == nil {
		return errors.New("cache reverse tunnel requires runtime directory and SSH key store")
	}
	cleanupStaleCacheTunnels(runtimeDir, vm.InstanceID, vm.ID)
	tunnelDir := filepath.Join(runtimeDir, "cache-tunnels", vm.ID)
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
	done, started, err := startHILTunnelProcess(tunnelDir, sshBin, buildHILTunnelSSHArgs(userHost, port, keyPath, khPath, targetHost, targetPort))
	if err != nil {
		_ = os.RemoveAll(tunnelDir)
		return err
	}
	defer close(started)
	probeCtx, cancelProbe := context.WithTimeout(ctx, 8*time.Second)
	defer cancelProbe()
	probeDone := make(chan error, 1)
	go func() {
		cmd := buildCacheTunnelProbeCmd(targetHost, targetPort, isWindows)
		_, err := runGuest(probeCtx, cmd)
		probeDone <- err
	}()
	select {
	case waitErr := <-done:
		cancelProbe()
		_ = os.RemoveAll(tunnelDir)
		return fmt.Errorf("cache tunnel exited: %w", waitErr)
	case probeErr := <-probeDone:
		if probeErr != nil {
			stopHILTunnelDir(tunnelDir)
			return fmt.Errorf("cache tunnel did not bind %s:%s: %w", targetHost, targetPort, probeErr)
		}
		return nil
	}
}
