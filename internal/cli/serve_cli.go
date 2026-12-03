// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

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

	"github.com/bsikar/benchci/internal/boardsweep"
	"github.com/bsikar/benchci/internal/catalog"
	"github.com/bsikar/benchci/internal/envnames"
	"github.com/bsikar/benchci/internal/neutral"
	"github.com/bsikar/benchci/internal/server"
	"github.com/bsikar/benchci/internal/store"
	"github.com/bsikar/benchci/mtls"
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
		return errors.New("server requires BENCHCI_DATABASE_URL, BENCHCI_TLS_CERT, BENCHCI_TLS_KEY, BENCHCI_CLIENT_CA, BENCHCI_LISTEN_ADDR, and BENCHCI_TERRAFORM_STATE_KEY_FILE")
	}
	deployment, err := server.LoadDeployment(envnames.Get("DEPLOYMENT_FILE"))
	if err != nil {
		return fmt.Errorf("load deployment configuration: %w", err)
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
						fmt.Fprintln(os.Stderr, "benchci:", swept)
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
