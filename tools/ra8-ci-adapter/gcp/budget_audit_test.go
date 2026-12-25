// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestBudgetLedgerBoundedReadAndSymlinkSaveGuard(t *testing.T) {
	tmp := t.TempDir()
	oversizedPath := filepath.Join(tmp, "oversized.json")
	if err := os.WriteFile(oversizedPath, bytes.Repeat([]byte(" "), maxBudgetLedgerBytes+64), 0o600); err != nil {
		t.Fatalf("write oversized ledger: %v", err)
	}

	tr := newBudgetTracker(ProviderConfig{
		ProjectID: "test-proj",
		Budget:    &BudgetConfig{LocalLedgerFile: oversizedPath},
	}, nil, func() time.Time { return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC) })

	if _, err := tr.CheckBillingAndBudget(nil, false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for nil context, got %v", err)
	}
	if _, err := tr.CheckBillingAndBudget(context.Background(), false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for oversized ledger, got %v", err)
	}

	if runtime.GOOS != "windows" {
		realTarget := filepath.Join(tmp, "real.json")
		if err := os.WriteFile(realTarget, []byte("{}\n"), 0o600); err != nil {
			t.Fatalf("write real target: %v", err)
		}
		linkPath := filepath.Join(tmp, "link.json")
		if err := os.Symlink(realTarget, linkPath); err != nil {
			t.Fatalf("create symlink: %v", err)
		}
		trLink := newBudgetTracker(ProviderConfig{
			ProjectID: "test-proj",
			Budget:    &BudgetConfig{LocalLedgerFile: linkPath},
		}, nil, nil)
		trLink.mu.Lock()
		err := trLink.saveLedgerLocked(time.Now().UTC())
		trLink.mu.Unlock()
		if !errors.Is(err, ErrDenied) {
			t.Fatalf("expected ErrDenied saving ledger over symlink, got %v", err)
		}
	}
}
