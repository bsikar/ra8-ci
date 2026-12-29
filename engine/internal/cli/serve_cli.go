// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/boardsweep"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/envnames"
	"github.com/bsikar/ra8-ci/engine/internal/hilstore"
	"github.com/bsikar/ra8-ci/engine/internal/neutral"
	"github.com/bsikar/ra8-ci/engine/internal/server"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/mtls"
	"github.com/bsikar/ra8-ci/engine/privatefile"
)

func serve(ctx context.Context) error {
	dsn := envnames.Get("DATABASE_URL")
	certPath := envnames.Get("TLS_CERT")
	keyPath := envnames.Get("TLS_KEY")
	caPath := envnames.Get("CLIENT_CA")
	listenAddress := envnames.Get("LISTEN_ADDR")
	stateKeyPath := envnames.Get("TERRAFORM_STATE_KEY_FILE")
	boardAgentKeyPath := envnames.Get("BOARD_AGENT_KEYS_FILE")
	if dsn == "" || certPath == "" || keyPath == "" || caPath == "" || listenAddress == "" || stateKeyPath == "" {
		return errors.New("server requires RA8_CI_DATABASE_URL, RA8_CI_TLS_CERT, RA8_CI_TLS_KEY, RA8_CI_CLIENT_CA, RA8_CI_LISTEN_ADDR, and RA8_CI_TERRAFORM_STATE_KEY_FILE")
	}
	deployment, err := server.LoadDeployment(envnames.Get("DEPLOYMENT_FILE"))
	if err != nil {
		return fmt.Errorf("load deployment configuration: %w", err)
	}
	deployment.DashboardConfigDir = strings.TrimSpace(envnames.Get("DASHBOARD_CONFIG_DIR"))
	deployment.DashboardGitHubOwner = strings.TrimSpace(envnames.Get("DASHBOARD_GITHUB_OWNER"))
	if deployment.DashboardGitHubOwner == "" {
		deployment.DashboardGitHubOwner = strings.TrimSpace(envnames.Get("GITHUB_OWNER"))
	}
	probeRaw := strings.TrimSpace(envnames.Get("DASHBOARD_ENABLE_PROBES"))
	deployment.DashboardEnableProbes = strings.EqualFold(probeRaw, "true") || probeRaw == "1"
	deployment.DashboardCacheMetricsFile = strings.TrimSpace(envnames.Get("CACHE_METRICS_FILE"))
	deployment.DashboardCacheMetricsURL = strings.TrimSpace(envnames.Get("CACHE_METRICS_URL"))
	deployment.DashboardCacheTokenFile = strings.TrimSpace(envnames.Get("CACHE_METRICS_TOKEN_FILE"))
	deployment.DashboardCacheCAFile = strings.TrimSpace(envnames.Get("CACHE_CA_FILE"))
	deployment.DashboardMCPHealthURL = strings.TrimSpace(envnames.Get("DASHBOARD_MCP_URL"))
	deployment.DashboardMCPHealthCAFile = strings.TrimSpace(envnames.Get("DASHBOARD_MCP_CA_FILE"))
	hilCfg, hilUploadListenAddr, hilUploadKey, hilUploadRefs, err := loadHILArtifactServerConfig()
	if err != nil {
		return err
	}
	defer clear(hilUploadKey)
	var hilArtifacts *hilstore.Store
	if hilCfg != nil {
		hilArtifacts, err = hilstore.New(*hilCfg)
		if err != nil {
			return fmt.Errorf("configure HIL artifact store: %w", err)
		}
		if _, err := hilArtifacts.Prune(time.Now().UTC()); err != nil {
			return fmt.Errorf("initial HIL artifact prune: %w", err)
		}
		deployment.HILArtifacts = hilArtifacts
		deployment.HILUploadKey = hilUploadKey
		deployment.HILUploadAllowedRefs = hilUploadRefs
	}
	boardVerifier, err := neutral.LoadVerifierFile(boardAgentKeyPath)
	if err != nil {
		return fmt.Errorf("load board-agent trust allowlist: %w", err)
	}
	// The listener's own identity and the authorities it trusts clients from
	// are both decided here, before the socket opens. Loading them without
	// deciding anything moves every refusal to the first handshake, where an
	// operator sees a connection reset and cannot tell a stale certificate
	// apart from a missing grant.
	cert, err := mtls.LoadServerIdentity(certPath, keyPath, time.Now())
	if err != nil {
		return fmt.Errorf("load TLS identity: %w", err)
	}
	// The startup check above answers the question once. This listener runs
	// for as long as the service is up, so it asks again at every handshake:
	// a certificate that expires under a running server otherwise fails on
	// every client at once with nothing on this side saying why.
	present, err := mtls.ServerIdentitySource(cert, time.Now)
	if err != nil {
		return fmt.Errorf("load TLS identity: %w", err)
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return fmt.Errorf("load client CA: %w", err)
	}
	// Same again for the authorities clients are verified against. They
	// outlive a leaf by years, so a listener started before the root expires
	// runs on past it and then denies every client at once, with nothing on
	// this side saying the trust file ran out rather than the grants being
	// pulled.
	clientCAs, authoritiesUsable, err := mtls.ClientAuthoritySource(caPEM, time.Now)
	if err != nil {
		return fmt.Errorf("load client CA: %w", err)
	}
	decodedStateKey, err := loadTerraformStateKeyFile(stateKeyPath)
	if err != nil {
		return err
	}
	st, err := store.OpenWithTerraformStateKey(ctx, dsn, decodedStateKey)
	clear(decodedStateKey)
	if err != nil {
		return err
	}
	defer st.Close()
	cat, err := catalog.Load()
	if err != nil {
		return err
	}
	api, err := server.NewWithDeployment(st, cat, boardVerifier, envnames.Get("AGENT_TRUSTED_COMMIT"), deployment)
	if err != nil {
		return err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs, GetCertificate: present}
	// Ask the bundle question again at each handshake. Returning a nil config
	// means keep the one the listener already has: only the answer is being
	// re-read here, not the TLS floor or the pool itself.
	tlsConfig.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if err := authoritiesUsable(); err != nil {
			return nil, err
		}
		return nil, nil
	}
	listener, err := net.Listen("tcp", listenAddress)
	if err != nil {
		return err
	}
	defer listener.Close()
	httpServer := &http.Server{Handler: api.Handler(), TLSConfig: tlsConfig, MaxHeaderBytes: 64 << 10, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second}
	var uploadListener net.Listener
	var uploadServer *http.Server
	if hilUploadListenAddr != "" {
		uploadListener, err = net.Listen("tcp", hilUploadListenAddr)
		if err != nil {
			return fmt.Errorf("listen HIL upload address %s: %w", hilUploadListenAddr, err)
		}
		defer uploadListener.Close()
		uploadTLSConfig := &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.NoClientCert, GetCertificate: present}
		uploadServer = &http.Server{Handler: api.HILUploadHandler(), TLSConfig: uploadTLSConfig, MaxHeaderBytes: 64 << 10, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second}
	}
	serverCtx, serverCancel := context.WithCancel(ctx)
	defer serverCancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-serverCtx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
		if uploadServer != nil {
			_ = uploadServer.Shutdown(shutdownCtx)
		}
	}()
	uploadErrCh := make(chan error, 1)
	if uploadServer != nil {
		go func() {
			uErr := uploadServer.Serve(tls.NewListener(uploadListener, uploadServer.TLSConfig))
			if uErr != nil && !errors.Is(uErr, http.ErrServerClosed) {
				uploadErrCh <- uErr
				serverCancel()
				return
			}
			uploadErrCh <- nil
		}()
	}
	// A board whose holder died is only reclaimed when something asks it a
	// question, and an idle bench is asked nothing. This is what gives an
	// idle board a clock; it runs on the maintenance tick already here
	// rather than a timer of its own, so a sweep and the server can never
	// disagree about whether this process is still serving.
	boardSweeper, err := boardsweep.New(st, 100)
	if err != nil {
		return err
	}
	maintenanceFailed := make(chan error, 1)
	maintDone := make(chan struct{})
	lastHILPrune := time.Now().UTC()
	go func() {
		defer close(maintDone)
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-serverCtx.Done():
				return
			case <-ticker.C:
				now := time.Now().UTC()
				checkCtx, stop := context.WithTimeout(serverCtx, 10*time.Second)
				_, maintenanceErr := st.ReapAgentAssignments(checkCtx, cat, 100)
				if maintenanceErr == nil {
					var swept boardsweep.Report
					swept, maintenanceErr = boardSweeper.Pass(checkCtx, now)
					// The counts are what happened either way, so
					// they are reported before the error is, and a
					// quiet bench prints nothing.
					if swept.Notable() {
						fmt.Fprintln(os.Stderr, "ra8-ci:", swept)
					}
					if maintenanceErr != nil {
						maintenanceErr = fmt.Errorf("reclaim expired board leases: %w", maintenanceErr)
					}
				} else {
					maintenanceErr = fmt.Errorf("reap expired agent assignments: %w", maintenanceErr)
				}
				stop()
				if maintenanceErr == nil && hilArtifacts != nil && now.Sub(lastHILPrune) >= 10*time.Minute {
					if stats, pErr := hilArtifacts.Prune(now); pErr != nil {
						fmt.Fprintf(os.Stderr, "ra8-ci: hil artifact prune error: %v\n", pErr)
					} else if stats.RemovedBundles > 0 {
						fmt.Fprintf(os.Stderr, "ra8-ci: pruned %d HIL artifact bundle(s), freed %d bytes\n", stats.RemovedBundles, stats.RemovedBytes)
					}
					lastHILPrune = now
				}
				if maintenanceErr != nil && serverCtx.Err() == nil {
					maintenanceFailed <- maintenanceErr
					serverCancel()
					return
				}
			}
		}
	}()
	err = httpServer.Serve(tls.NewListener(listener, tlsConfig))
	serverCancel()
	<-done
	<-maintDone
	if uploadServer != nil {
		if uErr := <-uploadErrCh; uErr != nil && (err == nil || errors.Is(err, http.ErrServerClosed)) {
			err = uErr
		}
	}
	select {
	case maintenanceErr := <-maintenanceFailed:
		return maintenanceErr
	default:
	}
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

const maxTerraformStateKeyFileBytes = 4096

func loadTerraformStateKeyFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat Terraform state key: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || privatefile.Check(path) != nil {
		return nil, errors.New("Terraform state key must be a regular file readable only by its owner")
	}
	handle, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open Terraform state key: %w", err)
	}
	defer handle.Close()
	opened, err := handle.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() < 1 || opened.Size() > maxTerraformStateKeyFileBytes ||
		privatefile.CheckFile(handle) != nil {
		return nil, errors.New("Terraform state key changed or exceeds policy bounds")
	}
	raw, err := io.ReadAll(io.LimitReader(handle, maxTerraformStateKeyFileBytes+1))
	defer clear(raw)
	if err != nil || int64(len(raw)) != opened.Size() {
		return nil, errors.New("read Terraform state key")
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(string(raw))
	if err != nil {
		return nil, fmt.Errorf("decode Terraform state key: %w", err)
	}
	return decoded, nil
}

func loadHILArtifactServerConfig() (*hilstore.Config, string, []byte, []string, error) {
	dir := strings.TrimSpace(envnames.Get("HIL_ARTIFACT_DIR"))
	uploadListen := strings.TrimSpace(envnames.Get("HIL_UPLOAD_LISTEN_ADDR"))
	uploadKeyFile := strings.TrimSpace(envnames.Get("HIL_UPLOAD_KEY_FILE"))
	allowedRefsRaw := strings.TrimSpace(envnames.Get("HIL_UPLOAD_ALLOWED_WORKFLOW_REFS"))
	maxBytesRaw := strings.TrimSpace(envnames.Get("HIL_ARTIFACT_MAX_BYTES"))
	ttlRaw := strings.TrimSpace(envnames.Get("HIL_ARTIFACT_TTL"))

	if uploadListen != "" && (dir == "" || uploadKeyFile == "" || allowedRefsRaw == "") {
		return nil, "", nil, nil, errors.New("HIL upload listener requires HIL_ARTIFACT_DIR, HIL_UPLOAD_KEY_FILE, and HIL_UPLOAD_ALLOWED_WORKFLOW_REFS")
	}
	if dir == "" {
		return nil, "", nil, nil, nil
	}

	var maxTotal int64
	if maxBytesRaw != "" {
		parsed, err := strconv.ParseInt(maxBytesRaw, 10, 64)
		if err != nil || parsed <= 0 {
			return nil, "", nil, nil, fmt.Errorf("invalid HIL_ARTIFACT_MAX_BYTES %q", maxBytesRaw)
		}
		maxTotal = parsed
	}
	var ttl time.Duration
	if ttlRaw != "" {
		parsed, err := time.ParseDuration(ttlRaw)
		if err != nil || parsed <= 0 {
			return nil, "", nil, nil, fmt.Errorf("invalid HIL_ARTIFACT_TTL %q", ttlRaw)
		}
		ttl = parsed
	}

	var key []byte
	if uploadKeyFile != "" {
		loaded, err := hilstore.LoadKeyFile(uploadKeyFile)
		if err != nil {
			return nil, "", nil, nil, err
		}
		key = loaded
	}

	var refs []string
	if allowedRefsRaw != "" {
		for _, part := range strings.Split(allowedRefsRaw, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				clear(key)
				return nil, "", nil, nil, errors.New("HIL_UPLOAD_ALLOWED_WORKFLOW_REFS contains an empty entry")
			}
			refs = append(refs, trimmed)
		}
	}

	return &hilstore.Config{
		RootDir:       dir,
		MaxTotalBytes: maxTotal,
		TTL:           ttl,
	}, uploadListen, key, refs, nil
}
