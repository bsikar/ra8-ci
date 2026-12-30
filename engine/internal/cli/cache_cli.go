// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/cache"
	"github.com/bsikar/ra8-ci/engine/internal/envnames"
	"github.com/bsikar/ra8-ci/engine/mtls"
)

func cacheServerCommand(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("cache-server", flag.ContinueOnError)

	listenAddr := flags.String("listen", envOrDefault("CACHE_LISTEN_ADDR", "127.0.0.1:8082"), "HTTP(S) listen address")
	backend := flags.String("backend", envOrDefault("CACHE_BACKEND", "local"), "backing store: local, s3, or azure-blob")
	rootDir := flags.String("root-dir", envOrDefault("CACHE_DIR", "/var/lib/ra8-ci/cache"), "local cache root directory")
	maxBytes := flags.Int64("max-bytes", envInt64("CACHE_MAX_BYTES", cache.DefaultMaxTotalBytes), "aggregate LRU cache byte cap")
	maxRepoBytes := flags.Int64("max-repo-bytes", envInt64("CACHE_MAX_REPO_BYTES", 0), "optional per-repository byte cap")
	maxObjectBytes := flags.Int64("max-object-bytes", envInt64("CACHE_MAX_OBJECT_BYTES", cache.DefaultMaxObjectBytes), "single object byte cap")
	ttlStr := flags.String("ttl", envOrDefault("CACHE_TTL", "336h"), "idle object TTL (0 disables expiry)")
	keyFile := flags.String("key-file", envnames.Get("CACHE_KEY_FILE"), "owner-only base64 HMAC signing key file")
	tlsCert := flags.String("tls-cert", envnames.Get("CACHE_TLS_CERT"), "optional TLS certificate file")
	tlsKey := flags.String("tls-key", envnames.Get("CACHE_TLS_KEY"), "optional TLS private key file")
	metricsFile := flags.String("metrics-file", envnames.Get("CACHE_METRICS_FILE"), "optional atomic JSON metrics snapshot path")
	allowUnauthLocal := flags.Bool("allow-unauth-local", envBool("CACHE_ALLOW_UNAUTH_LOCAL"), "allow unauthenticated /v1/cache/metrics and /prune on loopback")
	s3Endpoint := flags.String("s3-endpoint", envnames.Get("CACHE_S3_ENDPOINT"), "S3/MinIO/SeaweedFS endpoint URL")
	s3Bucket := flags.String("s3-bucket", envnames.Get("CACHE_S3_BUCKET"), "S3 bucket name")
	s3Region := flags.String("s3-region", envOrDefault("CACHE_S3_REGION", "us-east-1"), "S3 region")
	s3Prefix := flags.String("s3-prefix", envnames.Get("CACHE_S3_PREFIX"), "S3 object prefix")
	s3AccessKey := flags.String("s3-access-key", envnames.Get("CACHE_S3_ACCESS_KEY"), "S3 access key")
	s3SecretKey := flags.String("s3-secret-key", envnames.Get("CACHE_S3_SECRET_KEY"), "S3 secret key")
	s3CAFile := flags.String("s3-ca-file", envnames.Get("CACHE_S3_CA_FILE"), "optional S3 CA PEM bundle")
	s3PathStyle := flags.Bool("s3-path-style", envBool("CACHE_S3_USE_PATH_STYLE"), "use path-style S3 URLs")
	s3AllowHTTP := flags.Bool("s3-allow-http", envBool("CACHE_S3_ALLOW_INSECURE_HTTP"), "allow non-loopback plain HTTP S3 endpoint")
	azureEndpoint := flags.String("azure-endpoint", envnames.Get("CACHE_AZURE_ENDPOINT"), "Azure Blob Storage endpoint URL")
	azureContainer := flags.String("azure-container", envnames.Get("CACHE_AZURE_CONTAINER"), "Azure Blob Storage container name")
	azurePrefix := flags.String("azure-prefix", envnames.Get("CACHE_AZURE_PREFIX"), "optional Azure Blob object prefix")
	azureAccountName := flags.String("azure-account-name", envnames.Get("CACHE_AZURE_ACCOUNT_NAME"), "Azure Blob account name")
	azureAccountKey := flags.String("azure-account-key", envnames.Get("CACHE_AZURE_ACCOUNT_KEY"), "Azure Blob account key (base64)")
	azureSASToken := flags.String("azure-sas-token", envnames.Get("CACHE_AZURE_SAS_TOKEN"), "Azure Blob SAS token")
	azureCAFile := flags.String("azure-ca-file", envnames.Get("CACHE_AZURE_CA_FILE"), "optional Azure Blob CA PEM bundle")

	if helped, err := parseFlagSet(flags, args, os.Stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	if flags.NArg() != 0 {
		return errors.New("cache-server accepts no positional arguments")
	}
	ttl, err := time.ParseDuration(*ttlStr)
	if err != nil || ttl < 0 {
		return fmt.Errorf("invalid cache TTL %q", *ttlStr)
	}
	var authKey []byte
	if strings.TrimSpace(*keyFile) != "" {
		authKey, err = cache.LoadKeyFile(*keyFile)
		if err != nil {
			return err
		}
		defer clear(authKey)
	}
	storeCfg := cache.Config{
		Backend:        *backend,
		RootDir:        *rootDir,
		MaxTotalBytes:  *maxBytes,
		MaxRepoBytes:   *maxRepoBytes,
		MaxObjectBytes: *maxObjectBytes,
		TTL:            ttl,
		S3: cache.S3Config{
			Endpoint:          *s3Endpoint,
			Region:            *s3Region,
			Bucket:            *s3Bucket,
			Prefix:            *s3Prefix,
			AccessKey:         *s3AccessKey,
			SecretKey:         *s3SecretKey,
			CAFile:            *s3CAFile,
			UsePathStyle:      *s3PathStyle,
			AllowInsecureHTTP: *s3AllowHTTP,
		},
		AzureBlob: cache.AzureBlobConfig{
			Endpoint:    *azureEndpoint,
			Container:   *azureContainer,
			Prefix:      *azurePrefix,
			AccountName: *azureAccountName,
			AccountKey:  *azureAccountKey,
			SASToken:    *azureSASToken,
			CAFile:      *azureCAFile,
		},
	}
	st, err := cache.NewStore(ctx, storeCfg)
	if err != nil {
		return err
	}
	if _, err := st.Prune(ctx, time.Now().UTC()); err != nil {
		return fmt.Errorf("initial cache prune: %w", err)
	}
	if *metricsFile != "" {
		if err := st.WriteMetricsFile(*metricsFile); err != nil {
			return fmt.Errorf("write initial cache metrics: %w", err)
		}
	}
	handler, err := cache.NewHandler(cache.ServerConfig{
		Store:            st,
		AuthKey:          authKey,
		AllowUnauthLocal: *allowUnauthLocal,
		MetricsFile:      *metricsFile,
	})
	if err != nil {
		return err
	}
	return serveCacheHTTP(ctx, *listenAddr, *tlsCert, *tlsKey, *metricsFile, st, handler)
}

func serveCacheHTTP(ctx context.Context, listenAddr, tlsCert, tlsKey, metricsFile string, st *cache.Store, handler http.Handler) error {
	var tlsConfig *tls.Config
	if strings.TrimSpace(tlsCert) != "" || strings.TrimSpace(tlsKey) != "" {
		if strings.TrimSpace(tlsCert) == "" || strings.TrimSpace(tlsKey) == "" {
			return errors.New("cache-server TLS requires both --tls-cert and --tls-key")
		}
		cert, err := mtls.LoadServerIdentity(tlsCert, tlsKey, time.Now())
		if err != nil {
			return fmt.Errorf("load cache TLS identity: %w", err)
		}
		present, err := mtls.ServerIdentitySource(cert, time.Now)
		if err != nil {
			return fmt.Errorf("load cache TLS identity: %w", err)
		}
		tlsConfig = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: present,
		}
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()

	srv := &http.Server{
		Handler:           handler,
		TLSConfig:         tlsConfig,
		MaxHeaderBytes:    64 << 10,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Minute,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}

	srvCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-srvCtx.Done()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	}()

	maintDone := make(chan struct{})
	go func() {
		defer close(maintDone)
		pruneTicker := time.NewTicker(15 * time.Minute)
		metricsTicker := time.NewTicker(15 * time.Second)
		defer pruneTicker.Stop()
		defer metricsTicker.Stop()
		for {
			select {
			case <-srvCtx.Done():
				return
			case <-pruneTicker.C:
				_, _ = st.Prune(srvCtx, time.Now().UTC())
				if metricsFile != "" {
					_ = st.WriteMetricsFile(metricsFile)
				}
			case <-metricsTicker.C:
				if metricsFile != "" {
					_ = st.WriteMetricsFile(metricsFile)
				}
			}
		}
	}()

	if tlsConfig != nil {
		err = srv.Serve(tls.NewListener(ln, tlsConfig))
	} else {
		err = srv.Serve(ln)
	}
	cancel()
	<-done
	<-maintDone
	if metricsFile != "" {
		_ = st.WriteMetricsFile(metricsFile)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func cacheCommand(ctx context.Context, args []string) error {
	const cacheUsage = "usage: ra8-ci cache <seed|prefetch|sync|pkg-get|pkg-put|artifact-get|artifact-put|get|put|metrics|mint-token> [flags]"
	if len(args) == 0 {
		return errors.New(cacheUsage)
	}
	if isHelpArg(args[0]) {
		fmt.Fprintln(os.Stderr, cacheUsage)
		return nil
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "seed":
		return cacheSeedCommand(rest)
	case "prefetch":
		return cachePrefetchOrSync(ctx, true, rest)
	case "sync":
		return cachePrefetchOrSync(ctx, false, rest)
	case "pkg-get":
		return cachePkgGetCommand(ctx, rest)
	case "pkg-put":
		return cachePkgPutCommand(ctx, rest)
	case "artifact-get":
		return cacheArtifactGetCommand(ctx, rest)
	case "artifact-put":
		return cacheArtifactPutCommand(ctx, rest)
	case "get":
		return cacheGetCommand(ctx, rest)
	case "put":
		return cachePutCommand(ctx, rest)
	case "metrics":
		return cacheMetricsCommand(ctx, rest)
	case "mint-token":
		return cacheMintTokenCommand(rest)
	default:
		return fmt.Errorf("unknown cache subcommand %q (expected seed, prefetch, sync, pkg-get, pkg-put, artifact-get, artifact-put, get, put, metrics, mint-token)", sub)
	}
}

func cachePrefetchOrSync(ctx context.Context, isPrefetch bool, args []string) error {
	name := "cache sync"
	if isPrefetch {
		name = "cache prefetch"
	}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)

	rawURL := flags.String("url", envnames.Get("CACHE_URL"), "cache server base URL")
	tokenFile := flags.String("token-file", envnames.Get("CACHE_TOKEN_FILE"), "bearer token file")
	tokenStr := flags.String("token", envnames.Get("CACHE_TOKEN"), "bearer token")
	caFile := flags.String("ca-file", envnames.Get("CACHE_CA_FILE"), "optional cache CA bundle")
	repo := flags.String("repo", envnames.Get("CACHE_REPO"), "repository slug (owner/repo)")
	cacheDir := flags.String("cache-dir", defaultZigCacheDir(), "Zig global cache directory")
	seedDir := flags.String("seed-dir", envOrDefault("CACHE_SEED_DIR", cache.DefaultZigSeedDir), "baked Layer-0 Zig seed directory")
	workspace := flags.String("workspace", "", "workspace root for build.zig(.zon) key hashing")
	key := flags.String("key", "", "explicit cache manifest key")
	fallbackKey := flags.String("fallback-key", "", "optional fallback manifest key")
	scope := flags.String("scope", "global", "cache scope label")
	jobFamily := flags.String("job-family", envnames.Get("CACHE_JOB_FAMILY"), "delta cache job family (arm-m85, arm-m33, host-tests, eil-harness)")
	zigVersion := flags.String("zig-version", "", "override Zig version string")
	concurrency := flags.Int("concurrency", 0, "max concurrent Layer-3 blob transfers (default 8)")
	timeout := flags.Duration("timeout", 45*time.Second, "fail-open transfer timeout")
	strict := flags.Bool("strict", false, "return non-zero on offline or corrupt cache")
	jsonOut := flags.Bool("json", false, "emit JSON result")

	if helped, err := parseFlagSet(flags, args, os.Stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	if strings.TrimSpace(*workspace) == "" {
		if cwd, err := os.Getwd(); err == nil {
			*workspace = cwd
		}
	}
	if strings.TrimSpace(*repo) == "" {
		if slug, err := configuredRepository(); err == nil {
			*repo = slug
		}
	}

	var client *cache.Client
	var clientErr error
	if strings.TrimSpace(*rawURL) != "" {
		client, clientErr = cache.NewClient(cache.ClientConfig{
			BaseURL:         *rawURL,
			Token:           *tokenStr,
			TokenFile:       *tokenFile,
			CAFile:          *caFile,
			RequestTimeout:  10 * time.Second,
			TransferTimeout: *timeout,
		})
	}
	opts := cache.ZigSyncOptions{
		Repository:  *repo,
		Workspace:   *workspace,
		CacheDir:    *cacheDir,
		SeedDir:     *seedDir,
		Key:         *key,
		FallbackKey: *fallbackKey,
		Scope:       *scope,
		JobFamily:   *jobFamily,
		ZigVersion:  *zigVersion,
		Concurrency: *concurrency,
	}

	var res cache.SyncResult
	if clientErr != nil {
		op := "sync"
		if isPrefetch {
			op = "prefetch"
		}
		res = cache.SyncResult{
			Operation:  op,
			Repository: *repo,
			FailOpen:   true,
			Warning:    fmt.Sprintf("cache client init fail-open: %v", clientErr),
		}
	} else {
		runCtx, cancel := context.WithTimeout(ctx, *timeout)
		defer cancel()
		if isPrefetch {
			res = cache.PrefetchZigCache(runCtx, client, opts)
		} else {
			res = cache.SyncZigCache(runCtx, client, opts)
		}
	}
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(res)
	} else if res.Warning != "" {
		fmt.Fprintln(os.Stderr, "ra8-ci:", res.Warning)
	}
	if *strict && res.FailOpen {
		return errors.New(res.Warning)
	}
	return nil
}

func cacheGetCommand(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("cache get", flag.ContinueOnError)
	rawURL := flags.String("url", envnames.Get("CACHE_URL"), "cache server base URL")
	tokenFile := flags.String("token-file", envnames.Get("CACHE_TOKEN_FILE"), "bearer token file")
	tokenStr := flags.String("token", envnames.Get("CACHE_TOKEN"), "bearer token")
	caFile := flags.String("ca-file", envnames.Get("CACHE_CA_FILE"), "optional cache CA bundle")
	repo := flags.String("repo", envnames.Get("CACHE_REPO"), "repository slug (owner/repo)")
	shaHex := flags.String("sha256", "", "blob SHA-256")
	key := flags.String("key", "", "manifest key")
	outPath := flags.String("out", "", "output file path")
	if helped, err := parseFlagSet(flags, args, os.Stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	if *outPath == "" || (*shaHex == "" && *key == "") {
		return errors.New("cache get requires --out and either --sha256 or --key")
	}
	owner, repoName, err := cache.ParseRepoSlug(*repo)
	if err != nil {
		return err
	}
	client, err := cache.NewClient(cache.ClientConfig{
		BaseURL:   *rawURL,
		Token:     *tokenStr,
		TokenFile: *tokenFile,
		CAFile:    *caFile,
	})
	if err != nil {
		return err
	}
	digest := strings.TrimSpace(*shaHex)
	if digest == "" {
		m, err := client.GetManifest(ctx, owner, repoName, *key)
		if err != nil {
			return err
		}
		digest = m.BlobSHA256
	}
	_, err = client.GetBlobToFile(ctx, owner, repoName, digest, *outPath)
	return err
}

func cachePutCommand(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("cache put", flag.ContinueOnError)
	rawURL := flags.String("url", envnames.Get("CACHE_URL"), "cache server base URL")
	tokenFile := flags.String("token-file", envnames.Get("CACHE_TOKEN_FILE"), "bearer token file")
	tokenStr := flags.String("token", envnames.Get("CACHE_TOKEN"), "bearer token")
	caFile := flags.String("ca-file", envnames.Get("CACHE_CA_FILE"), "optional cache CA bundle")
	repo := flags.String("repo", envnames.Get("CACHE_REPO"), "repository slug (owner/repo)")
	filePath := flags.String("file", "", "input file path")
	key := flags.String("key", "", "optional manifest key to bind")
	if helped, err := parseFlagSet(flags, args, os.Stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	if *filePath == "" {
		return errors.New("cache put requires --file")
	}
	owner, repoName, err := cache.ParseRepoSlug(*repo)
	if err != nil {
		return err
	}
	shaHex, err := sha256FileDigest(*filePath)
	if err != nil {
		return err
	}
	client, err := cache.NewClient(cache.ClientConfig{
		BaseURL:   *rawURL,
		Token:     *tokenStr,
		TokenFile: *tokenFile,
		CAFile:    *caFile,
	})
	if err != nil {
		return err
	}
	res, err := client.PutBlobFile(ctx, owner, repoName, shaHex, *filePath)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*key) != "" {
		if _, err := client.PutManifest(ctx, owner, repoName, *key, cache.Manifest{
			BlobSHA256: res.SHA256,
			SizeBytes:  res.SizeBytes,
		}); err != nil {
			return err
		}
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}

func cacheMetricsCommand(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("cache metrics", flag.ContinueOnError)
	rawURL := flags.String("url", envnames.Get("CACHE_URL"), "cache server base URL")
	tokenFile := flags.String("token-file", envnames.Get("CACHE_TOKEN_FILE"), "bearer token file")
	tokenStr := flags.String("token", envnames.Get("CACHE_TOKEN"), "bearer token")
	caFile := flags.String("ca-file", envnames.Get("CACHE_CA_FILE"), "optional cache CA bundle")
	if helped, err := parseFlagSet(flags, args, os.Stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	client, err := cache.NewClient(cache.ClientConfig{
		BaseURL:   *rawURL,
		Token:     *tokenStr,
		TokenFile: *tokenFile,
		CAFile:    *caFile,
	})
	if err != nil {
		return err
	}
	snap, err := client.GetMetrics(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(snap)
}

func cacheMintTokenCommand(args []string) error {
	flags := flag.NewFlagSet("cache mint-token", flag.ContinueOnError)
	keyFile := flags.String("key-file", envnames.Get("CACHE_KEY_FILE"), "HMAC signing key file")
	repo := flags.String("repo", "*", "repository slug (owner/repo or * for metrics)")
	scope := flags.String("scope", cache.ScopeReadWrite, "token scope: read, readwrite, or metrics")
	resID := flags.String("reservation-id", "operator", "optional reservation identifier")
	ttl := flags.Duration("ttl", 2*time.Hour, "token lifetime")
	if helped, err := parseFlagSet(flags, args, os.Stderr); err != nil {
		return err
	} else if helped {
		return nil
	}
	key, err := cache.LoadKeyFile(*keyFile)
	if err != nil {
		return err
	}
	defer clear(key)
	tok, err := cache.SignToken(key, cache.TokenClaims{
		Version:       1,
		ReservationID: *resID,
		Repository:    *repo,
		Scope:         *scope,
		ExpiresAt:     time.Now().UTC().Add(*ttl).Unix(),
	})
	if err != nil {
		return err
	}
	fmt.Println(tok)
	return nil
}

func sha256FileDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func defaultZigCacheDir() string {
	if v := strings.TrimSpace(os.Getenv("ZIG_GLOBAL_CACHE_DIR")); v != "" {
		return v
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".cache", "zig")
	}
	return ""
}

func envOrDefault(name, fallback string) string {
	if v := strings.TrimSpace(envnames.Get(name)); v != "" {
		return v
	}
	return fallback
}

func envInt64(name string, fallback int64) int64 {
	v := strings.TrimSpace(envnames.Get(name))
	if v == "" {
		return fallback
	}
	var parsed int64
	if _, err := fmt.Sscanf(v, "%d", &parsed); err != nil || parsed < 0 {
		return fallback
	}
	return parsed
}

func envBool(name string) bool {
	v := strings.TrimSpace(envnames.Get(name))
	return strings.EqualFold(v, "true") || v == "1"
}
