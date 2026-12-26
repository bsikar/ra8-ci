// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/envnames"
	"github.com/bsikar/ra8-ci/engine/labsupply"
)

const defaultOrphanReapMaxAge = 90 * time.Minute

func githubReapOrphansCommand(ctx context.Context, args []string, _ io.Reader, out io.Writer) error {
	if ctx == nil || out == nil {
		return errors.New("github reap-orphans requires a context and output writer")
	}
	flags := flag.NewFlagSet("github reap-orphans", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	cfgFlag := flags.String("config", "", "path to controller JSON config")
	maxAgeFlag := flags.Duration("max-age", defaultOrphanReapMaxAge, "minimum age before reaping managed orphan VMs/disks")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("usage: ra8-ci github reap-orphans --config <path> [--max-age 90m]: %w", err)
	}
	if flags.NArg() != 0 {
		return errors.New("usage: ra8-ci github reap-orphans --config <path> [--max-age 90m]")
	}
	if *maxAgeFlag <= 0 {
		return errors.New("github reap-orphans --max-age must be positive")
	}
	cfgPath := strings.TrimSpace(*cfgFlag)
	if cfgPath == "" {
		cfgPath = strings.TrimSpace(envnames.GetVariable(envControllerConfigFile))
	}
	if cfgPath == "" {
		return errors.New("usage: ra8-ci github reap-orphans --config <path> [--max-age 90m]")
	}
	ctrlCfg, err := loadControllerConfig(cfgPath)
	if err != nil {
		return err
	}
	report, err := runControllerOrphanReap(ctx, ctrlCfg, *maxAgeFlag)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"provider":    ctrlCfg.Provider,
		"config_file": cfgPath,
		"max_age":     maxAgeFlag.String(),
		"report":      report,
	})
}

func runControllerOrphanReap(ctx context.Context, ctrlCfg controllerConfig, maxAge time.Duration) (any, error) {
	driver, ok := labsupply.Lookup(ctrlCfg.Provider)
	if !ok {
		return nil, fmt.Errorf("provider driver %q is not registered in this binary", ctrlCfg.Provider)
	}
	rt, cleanup, err := driver.Gather(ctx, labsupply.GatherInput{
		RepositoryRoot:   ctrlCfg.RepositoryRoot,
		WrapperHome:      ctrlCfg.WrapperHome,
		RuntimeDirectory: ctrlCfg.RuntimeDirectory,
	}, ctrlCfg.topology)
	if err != nil {
		return nil, fmt.Errorf("gather %s provider runtime: %w", ctrlCfg.Provider, err)
	}
	if cleanup != nil {
		defer cleanup()
	}
	if rt.ReapOrphans == nil {
		return nil, fmt.Errorf("provider %q does not implement ReapOrphans", ctrlCfg.Provider)
	}
	if _, err := driver.NewController(ctx, rt, ctrlCfg.topology); err != nil {
		return nil, fmt.Errorf("initialize %s provider controller: %w", ctrlCfg.Provider, err)
	}
	return rt.ReapOrphans(ctx, maxAge)
}
