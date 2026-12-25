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
	"os"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/cache"
	"github.com/bsikar/ra8-ci/engine/internal/envnames"
	"github.com/bsikar/ra8-ci/engine/internal/materialize"
)

func depsCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ra8-ci deps <materialize> [flags]")
	}
	switch args[0] {
	case "materialize":
		return depsMaterializeCommand(ctx, args[1:])
	default:
		return fmt.Errorf("unknown deps subcommand %q (expected materialize)", args[0])
	}
}

func depsMaterializeCommand(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("deps materialize", flag.ContinueOnError)
	flags.SetOutput(io.Discard)

	emuCommit := flags.String("emulator-commit", "", "40-hex bsikar/ra8-emulator candidate commit SHA")
	emuHash := flags.String("emulator-zig-hash", "", "expected Zig 0.17.0 package hash for ra8-emulator")
	fwRPCCommit := flags.String("fw-rpc-commit", "", "optional 40-hex bsikar/fw-rpc candidate commit SHA")
	fwRPCHash := flags.String("fw-rpc-zig-hash", "", "expected Zig 0.17.0 package hash for fw-rpc")
	tmCommit := flags.String("target-model-commit", "", "optional 40-hex bsikar/ra8-target-model candidate commit SHA")
	tmHash := flags.String("target-model-zig-hash", "", "expected Zig 0.17.0 package hash for ra8-target-model")
	systemDir := flags.String("system-dir", os.Getenv("ZIG_SYSTEM_DIR"), "offline Zig --system root directory (populates <dir>/p)")
	candidateDir := flags.String("candidate-dir", "/tmp/ra8-candidates", "directory for extracted verified --fork candidate trees")
	receiptPath := flags.String("receipt", "dep-receipt.json", "output path for dep-receipt.json")
	emuOptimize := flags.String("emu-optimize", "ReleaseSafe", "Stage-2 -Demu-optimize mode (ReleaseSafe|ReleaseFast)")
	buildFile := flags.String("build-file", "tools/eil_harness/build.zig", "Stage-2 build.zig path")
	zigBin := flags.String("zig", "zig", "Zig binary path for Stage-1 hash verification")
	cacheURL := flags.String("cache-url", envnames.Get("CACHE_URL"), "optional Layer-1 ra8-ci-cache server URL")
	cacheTokenFile := flags.String("cache-token-file", envnames.Get("CACHE_TOKEN_FILE"), "optional cache bearer token file")
	cacheToken := flags.String("cache-token", envnames.Get("CACHE_TOKEN"), "optional cache bearer token")
	cacheCAFile := flags.String("cache-ca-file", envnames.Get("CACHE_CA_FILE"), "optional cache CA bundle")
	printForkArgs := flags.Bool("print-fork-args", false, "print Stage-2 --fork=... arguments on stdout instead of JSON receipt")

	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("deps materialize accepts no positional arguments")
	}

	var candidates []materialize.CandidateSpec
	addIfSet := func(name, repo, commit, hash string) error {
		cTrim := strings.TrimSpace(commit)
		hTrim := strings.TrimSpace(hash)
		if cTrim == "" && hTrim == "" {
			return nil
		}
		if cTrim == "" || hTrim == "" {
			return fmt.Errorf("candidate %s requires both commit SHA and expected Zig hash", repo)
		}
		candidates = append(candidates, materialize.CandidateSpec{
			Name:            name,
			Repo:            repo,
			Commit:          cTrim,
			ExpectedZigHash: hTrim,
		})
		return nil
	}
	if err := addIfSet("emu-candidate", "ra8-emulator", *emuCommit, *emuHash); err != nil {
		return err
	}
	if err := addIfSet("fw-rpc-candidate", "fw-rpc", *fwRPCCommit, *fwRPCHash); err != nil {
		return err
	}
	if err := addIfSet("target-model-candidate", "ra8-target-model", *tmCommit, *tmHash); err != nil {
		return err
	}
	if len(candidates) == 0 {
		return errors.New("deps materialize requires at least --emulator-commit + --emulator-zig-hash (or leaf candidate pair)")
	}

	var cacheClient *cache.Client
	if strings.TrimSpace(*cacheURL) != "" {
		if cl, err := cache.NewClient(cache.ClientConfig{
			BaseURL:         *cacheURL,
			Token:           *cacheToken,
			TokenFile:       *cacheTokenFile,
			CAFile:          *cacheCAFile,
			RequestTimeout:  10 * time.Second,
			TransferTimeout: 2 * time.Minute,
		}); err == nil {
			cacheClient = cl
		}
	}

	receipt, err := materialize.Materialize(ctx, materialize.Options{
		Candidates:   candidates,
		SystemDir:    *systemDir,
		CandidateDir: *candidateDir,
		ReceiptPath:  *receiptPath,
		EmuOptimize:  *emuOptimize,
		BuildFile:    *buildFile,
		CacheClient:  cacheClient,
		ZigBinary:    *zigBin,
	})
	if err != nil {
		return err
	}
	if *printForkArgs {
		for _, c := range receipt.Candidates {
			fmt.Println("--fork=" + c.ForkPath)
		}
		return nil
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(receipt)
}
