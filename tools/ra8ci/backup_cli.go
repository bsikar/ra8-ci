// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/bsikar/ra8ci/internal/scaler"
)

// backupCommand is invoked only by the isolated, privileged backup-monitor unit.
func backupCommand(ctx context.Context, args []string) error {
	if len(args) == 1 && args[0] == "keygen" {
		if err := scaler.CreateBackupSigningKeyPair(os.Getenv("RA8CI_BACKUP_SIGNING_KEY"), os.Getenv("RA8CI_BACKUP_PUBLIC_KEY_FILE")); err != nil {
			return fmt.Errorf("create backup signing key pair: %w", err)
		}
		return nil
	}
	if len(args) != 1 || args[0] != "refresh" {
		return errors.New("usage: ra8ci backup refresh|keygen")
	}
	config := scaler.BackupMonitorConfig{
		PgBackRestPath:   os.Getenv("RA8CI_PGBACKREST_PATH"),
		PrivateKeyPath:   os.Getenv("RA8CI_BACKUP_SIGNING_KEY"),
		RestoreDrillPath: os.Getenv("RA8CI_RESTORE_DRILL_RECEIPT"),
		AttestationPath:  os.Getenv("RA8CI_BACKUP_ATTESTATION_FILE"),
		ApprovalID:       os.Getenv("RA8CI_BACKUP_APPROVAL_ID"),
		Stanza:           os.Getenv("RA8CI_PGBACKREST_STANZA"),
	}
	if err := scaler.RefreshBackupAttestation(ctx, config); err != nil {
		return fmt.Errorf("refresh backup attestation: %w", err)
	}
	return nil
}
