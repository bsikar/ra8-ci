// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/envnames"
	"github.com/bsikar/ra8-ci/engine/internal/spool"
	"github.com/bsikar/ra8-ci/engine/internal/syncclient"
	"github.com/bsikar/ra8-ci/engine/mtls"
)

// syncLocalRuns reports historical evidence. It cannot schedule a task, and
// it never upgrades an unverified local run into a trusted CI result.
func syncLocalRuns(ctx context.Context) error {
	endpoint, err := resolveClientEndpoint("ra8ci sync", roleOperator, envnames.GetVariable)
	if err != nil {
		return err
	}
	caPEM, err := os.ReadFile(endpoint.CAFile)
	if err != nil {
		return fmt.Errorf("read server CA: %w", err)
	}
	roots, err := mtls.ServerAuthorities(caPEM, time.Now())
	if err != nil {
		return fmt.Errorf("sync server trust: %w", err)
	}
	identity, err := mtls.LoadClientIdentity(endpoint.CertFile, endpoint.KeyFile, time.Now())
	if err != nil {
		return fmt.Errorf("sync client identity: %w", err)
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		IdleConnTimeout:       60 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: roots,
			Certificates: []tls.Certificate{identity},
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	directory, err := spool.DefaultDirectory()
	if err != nil {
		return err
	}
	outbox, err := spool.Open(directory)
	if err != nil {
		return err
	}
	report, err := syncclient.SyncPending(ctx, outbox, endpoint.ServerURL, client)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "ra8-ci: synced %d local runs; %d legacy records need manual review\n", report.Synced, report.Quarantined)
	return nil
}
