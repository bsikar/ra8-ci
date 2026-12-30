// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/cache"
	"github.com/bsikar/ra8-ci/engine/internal/envnames"
)

func cacheSeedCommand(args []string) error {
	flags := flag.NewFlagSet("cache seed", flag.ContinueOnError)
	seedDir := flags.String("seed-dir", envOrDefault("CACHE_SEED_DIR", cache.DefaultZigSeedDir), "baked Layer-0 Zig seed directory")
	cacheDir := flags.String("cache-dir", defaultZigCacheDir(), "destination ZIG_GLOBAL_CACHE_DIR")
	jsonOut := flags.Bool("json", false, "emit JSON result")
	if helped, err := parseFlagSet(flags, args, os.Stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	res, err := cache.SeedZigCache(*seedDir, *cacheDir)
	if err != nil {
		return err
	}
	if *jsonOut {
		return json.NewEncoder(os.Stdout).Encode(res)
	}
	return nil
}

func cachePkgGetCommand(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("cache pkg-get", flag.ContinueOnError)
	rawURL := flags.String("url", envnames.Get("CACHE_URL"), "cache server base URL")
	tokenFile := flags.String("token-file", envnames.Get("CACHE_TOKEN_FILE"), "bearer token file")
	tokenStr := flags.String("token", envnames.Get("CACHE_TOKEN"), "bearer token")
	caFile := flags.String("ca-file", envnames.Get("CACHE_CA_FILE"), "optional cache CA bundle")
	pkgHash := flags.String("pkg", "", "immutable Zig package hash (with or without .tar.zst)")
	shaHex := flags.String("sha256", "", "optional expected archive SHA-256 hex")
	outPath := flags.String("out", "", "output file path")
	timeout := flags.Duration("timeout", 2*time.Minute, "transfer timeout")
	if helped, err := parseFlagSet(flags, args, os.Stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	if strings.TrimSpace(*pkgHash) == "" || strings.TrimSpace(*outPath) == "" {
		return errors.New("cache pkg-get requires --pkg and --out")
	}
	client, err := cache.NewClient(cache.ClientConfig{
		BaseURL:         *rawURL,
		Token:           *tokenStr,
		TokenFile:       *tokenFile,
		CAFile:          *caFile,
		TransferTimeout: *timeout,
	})
	if err != nil {
		return err
	}
	_, _, err = client.GetSharedPkgToFile(ctx, *pkgHash, *shaHex, *outPath)
	return err
}

func cachePkgPutCommand(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("cache pkg-put", flag.ContinueOnError)
	rawURL := flags.String("url", envnames.Get("CACHE_URL"), "cache server base URL")
	tokenFile := flags.String("token-file", envnames.Get("CACHE_TOKEN_FILE"), "bearer token file")
	tokenStr := flags.String("token", envnames.Get("CACHE_TOKEN"), "bearer token")
	caFile := flags.String("ca-file", envnames.Get("CACHE_CA_FILE"), "optional cache CA bundle")
	pkgHash := flags.String("pkg", "", "immutable Zig package hash")
	filePath := flags.String("file", "", "input .tar.zst archive path")
	timeout := flags.Duration("timeout", 2*time.Minute, "transfer timeout")
	if helped, err := parseFlagSet(flags, args, os.Stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	if strings.TrimSpace(*pkgHash) == "" || strings.TrimSpace(*filePath) == "" {
		return errors.New("cache pkg-put requires --pkg and --file")
	}
	shaHex, err := sha256FileDigest(*filePath)
	if err != nil {
		return err
	}
	client, err := cache.NewClient(cache.ClientConfig{
		BaseURL:         *rawURL,
		Token:           *tokenStr,
		TokenFile:       *tokenFile,
		CAFile:          *caFile,
		TransferTimeout: *timeout,
	})
	if err != nil {
		return err
	}
	res, err := client.PutSharedPkgFile(ctx, *pkgHash, shaHex, *filePath)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}

func cacheArtifactGetCommand(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("cache artifact-get", flag.ContinueOnError)
	rawURL := flags.String("url", envnames.Get("CACHE_URL"), "cache server base URL")
	tokenFile := flags.String("token-file", envnames.Get("CACHE_TOKEN_FILE"), "bearer token file")
	tokenStr := flags.String("token", envnames.Get("CACHE_TOKEN"), "bearer token")
	caFile := flags.String("ca-file", envnames.Get("CACHE_CA_FILE"), "optional cache CA bundle")
	repo := flags.String("repo", envnames.Get("CACHE_REPO"), "repository slug (owner/repo)")
	name := flags.String("name", "", "artifact name (e.g. ra8_eil, ra8_ci_tools, ra8_verify)")
	key := flags.String("key", "", "artifact content key (e.g. <hash>.zst)")
	shaHex := flags.String("sha256", "", "optional expected compressed SHA-256 hex")
	outPath := flags.String("out", "", "output file path")
	decompress := flags.Bool("decompress", false, "zstd-decompress fetched artifact into --out")
	executable := flags.Bool("executable", false, "mark decompressed output executable (0755)")
	timeout := flags.Duration("timeout", 2*time.Minute, "transfer timeout")
	if helped, err := parseFlagSet(flags, args, os.Stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	if strings.TrimSpace(*name) == "" || strings.TrimSpace(*key) == "" || strings.TrimSpace(*outPath) == "" {
		return errors.New("cache artifact-get requires --name, --key, and --out")
	}
	owner, repoName, err := cache.ParseRepoSlug(*repo)
	if err != nil {
		return err
	}
	client, err := cache.NewClient(cache.ClientConfig{
		BaseURL:         *rawURL,
		Token:           *tokenStr,
		TokenFile:       *tokenFile,
		CAFile:          *caFile,
		TransferTimeout: *timeout,
	})
	if err != nil {
		return err
	}
	if !*decompress {
		_, _, err = client.GetArtifactToFile(ctx, owner, repoName, *name, *key, *shaHex, *outPath)
		return err
	}
	tmp, err := os.CreateTemp("", "ra8-artifact-dl-*.zst")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, _, err := client.GetArtifactToFile(ctx, owner, repoName, *name, *key, *shaHex, tmpPath); err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if *executable {
		mode = 0o755
	}
	_, err = cache.DecompressFileZstd(tmpPath, *outPath, "", mode)
	return err
}

func cacheArtifactPutCommand(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("cache artifact-put", flag.ContinueOnError)
	rawURL := flags.String("url", envnames.Get("CACHE_URL"), "cache server base URL")
	tokenFile := flags.String("token-file", envnames.Get("CACHE_TOKEN_FILE"), "bearer token file")
	tokenStr := flags.String("token", envnames.Get("CACHE_TOKEN"), "bearer token")
	caFile := flags.String("ca-file", envnames.Get("CACHE_CA_FILE"), "optional cache CA bundle")
	repo := flags.String("repo", envnames.Get("CACHE_REPO"), "repository slug (owner/repo)")
	name := flags.String("name", "", "artifact name (e.g. ra8_eil, ra8_ci_tools, ra8_verify)")
	key := flags.String("key", "", "artifact content key (e.g. <hash>.zst)")
	filePath := flags.String("file", "", "input file path")
	compress := flags.Bool("compress", false, "zstd-compress (level 3) --file before uploading")
	timeout := flags.Duration("timeout", 2*time.Minute, "transfer timeout")
	if helped, err := parseFlagSet(flags, args, os.Stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	if strings.TrimSpace(*name) == "" || strings.TrimSpace(*key) == "" || strings.TrimSpace(*filePath) == "" {
		return errors.New("cache artifact-put requires --name, --key, and --file")
	}
	owner, repoName, err := cache.ParseRepoSlug(*repo)
	if err != nil {
		return err
	}
	uploadPath := *filePath
	var shaHex string
	if *compress {
		tmp, tmpErr := os.CreateTemp("", "ra8-artifact-up-*.zst")
		if tmpErr != nil {
			return tmpErr
		}
		tmpPath := tmp.Name()
		_ = tmp.Close()
		defer func() { _ = os.Remove(tmpPath) }()
		digest, _, _, _, compErr := cache.CompressFileZstd(*filePath, tmpPath)
		if compErr != nil {
			return fmt.Errorf("compress artifact: %w", compErr)
		}
		uploadPath = tmpPath
		shaHex = digest
	} else {
		shaHex, err = sha256FileDigest(uploadPath)
		if err != nil {
			return err
		}
	}
	client, err := cache.NewClient(cache.ClientConfig{
		BaseURL:         *rawURL,
		Token:           *tokenStr,
		TokenFile:       *tokenFile,
		CAFile:          *caFile,
		TransferTimeout: *timeout,
	})
	if err != nil {
		return err
	}
	res, err := client.PutArtifactFile(ctx, owner, repoName, *name, *key, shaHex, uploadPath)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}
