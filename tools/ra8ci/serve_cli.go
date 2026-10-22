// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/bsikar/ra8ci/internal/agent"
	"github.com/bsikar/ra8ci/internal/boardsweep"
	"github.com/bsikar/ra8ci/internal/catalog"
	"github.com/bsikar/ra8ci/internal/mtls"
	"github.com/bsikar/ra8ci/internal/neutral"
	"github.com/bsikar/ra8ci/internal/scaler"
	"github.com/bsikar/ra8ci/internal/server"
	"github.com/bsikar/ra8ci/internal/store"
)

func serve(ctx context.Context) error {
	dsn := os.Getenv("RA8CI_DATABASE_URL")
	certPath := os.Getenv("RA8CI_TLS_CERT")
	keyPath := os.Getenv("RA8CI_TLS_KEY")
	caPath := os.Getenv("RA8CI_CLIENT_CA")
	listenAddress := os.Getenv("RA8CI_LISTEN_ADDR")
	stateKeyPath := os.Getenv("RA8CI_TERRAFORM_STATE_KEY_FILE")
	boardAgentKeyPath := os.Getenv("RA8CI_BOARD_AGENT_KEYS_FILE")
	if dsn == "" || certPath == "" || keyPath == "" || caPath == "" || listenAddress == "" || stateKeyPath == "" {
		return errors.New("server requires RA8CI_DATABASE_URL, RA8CI_TLS_CERT, RA8CI_TLS_KEY, RA8CI_CLIENT_CA, RA8CI_LISTEN_ADDR, and RA8CI_TERRAFORM_STATE_KEY_FILE")
	}
	boardVerifier, err := neutral.LoadVerifierFile(boardAgentKeyPath)
	if err != nil {
		return fmt.Errorf("load board-agent trust allowlist: %w", err)
	}
	backupPublicKeyPath := os.Getenv("RA8CI_BACKUP_PUBLIC_KEY_FILE")
	backupAttestationPath := os.Getenv("RA8CI_BACKUP_ATTESTATION_FILE")
	backupApprovalID := os.Getenv("RA8CI_BACKUP_APPROVAL_ID")
	if backupPublicKeyPath == "" || backupAttestationPath == "" || backupApprovalID == "" {
		return errors.New("server requires signed backup readiness configuration")
	}
	backupPublicKey, err := scaler.LoadBackupPublicKey(backupPublicKeyPath)
	if err != nil {
		return err
	}
	backupGate, err := scaler.NewSignedBackupGate(backupAttestationPath, backupPublicKey, backupApprovalID, 20*time.Minute, 48*time.Hour, 90*24*time.Hour)
	if err != nil {
		return err
	}
	if err := backupGate.Check(ctx, backupApprovalID); err != nil {
		return fmt.Errorf("server startup blocked by off-VM backup/restore readiness: %w", err)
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
	stateKeyInfo, err := os.Lstat(stateKeyPath)
	if err != nil {
		return fmt.Errorf("stat Terraform state key: %w", err)
	}
	if !stateKeyInfo.Mode().IsRegular() || stateKeyInfo.Mode().Perm()&0o077 != 0 {
		return errors.New("Terraform state key must be a regular file readable only by its owner")
	}
	stateKey, err := os.ReadFile(stateKeyPath)
	if err != nil {
		return fmt.Errorf("read Terraform state key: %w", err)
	}
	decodedStateKey, err := base64.StdEncoding.Strict().DecodeString(string(stateKey))
	clear(stateKey)
	if err != nil {
		return fmt.Errorf("decode Terraform state key: %w", err)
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
	api, err := server.NewWithOptions(st, cat, boardVerifier, os.Getenv("RA8CI_AGENT_TRUSTED_COMMIT"),
		func(checkCtx context.Context) error { return backupGate.Check(checkCtx, backupApprovalID) })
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
	httpServer := &http.Server{Handler: api.Handler(), TLSConfig: tlsConfig, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	serverCtx, serverCancel := context.WithCancel(ctx)
	defer serverCancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-serverCtx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()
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
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-serverCtx.Done():
				return
			case <-ticker.C:
				checkCtx, stop := context.WithTimeout(serverCtx, 10*time.Second)
				_, maintenanceErr := st.ReapAgentAssignments(checkCtx, cat, 100)
				if maintenanceErr == nil {
					var swept boardsweep.Report
					swept, maintenanceErr = boardSweeper.Pass(checkCtx, time.Now().UTC())
					// The counts are what happened either way, so
					// they are reported before the error is, and a
					// quiet bench prints nothing.
					if swept.Notable() {
						fmt.Fprintln(os.Stderr, "ra8ci:", swept)
					}
					if maintenanceErr != nil {
						maintenanceErr = fmt.Errorf("reclaim expired board leases: %w", maintenanceErr)
					}
				} else {
					maintenanceErr = fmt.Errorf("reap expired agent assignments: %w", maintenanceErr)
				}
				stop()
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

func runAgent(ctx context.Context) error {
	endpoint, err := resolveClientEndpoint("ra8ci agent", roleRunnerAgent, os.Getenv, envAgentRoot)
	if err != nil {
		return err
	}
	config := agent.Config{
		ServerURL: endpoint.ServerURL,
		CAFile:    endpoint.CAFile,
		CertFile:  endpoint.CertFile,
		KeyFile:   endpoint.KeyFile,
		Root:      os.Getenv(envAgentRoot),
	}
	if text := os.Getenv("RA8CI_AGENT_POLL_WAIT"); text != "" {
		wait, err := time.ParseDuration(text)
		if err != nil || wait < 0 || wait > 25*time.Second {
			return errors.New("RA8CI_AGENT_POLL_WAIT must be a duration between zero and 25 seconds")
		}
		config.PollWait = wait
	}
	client, err := agent.New(config)
	if err != nil {
		return err
	}
	err = client.Run(ctx)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
