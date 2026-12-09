// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/envnames"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

func runDBPrune(ctx context.Context, args []string, out io.Writer) error {
	dryRun := false
	switch len(args) {
	case 0:
	case 1:
		if args[0] != "--dry-run" {
			return errors.New("usage: ra8-ci db migrate | ra8-ci db prune [--dry-run]")
		}
		dryRun = true
	default:
		return errors.New("usage: ra8-ci db migrate | ra8-ci db prune [--dry-run]")
	}

	dsn := envnames.Get("MIGRATION_DATABASE_URL")
	if dsn == "" {
		return errors.New("RA8_CI_MIGRATION_DATABASE_URL is required")
	}

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()

	policy := store.DefaultRetentionPolicy()
	now := time.Now().UTC()
	var counts []store.PruneCount
	if dryRun {
		counts, err = store.PruneDryRun(ctx, pool, policy, now)
	} else {
		counts, err = store.Prune(ctx, pool, policy, now)
	}
	if err != nil {
		return err
	}

	return printPruneOutput(out, counts, dryRun)
}

func printPruneOutput(out io.Writer, counts []store.PruneCount, dryRun bool) error {
	if dryRun {
		if _, err := fmt.Fprintln(out, "dry run: nothing deleted"); err != nil {
			return err
		}
	}
	var total int64
	for _, c := range counts {
		total += c.Deleted
		if _, err := fmt.Fprintf(out, "%s\t%d\n", c.Table, c.Deleted); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(out, "total\t%d\n", total); err != nil {
		return err
	}
	return nil
}
