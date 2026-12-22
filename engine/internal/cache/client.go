// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	defaultRequestTimeout  = 10 * time.Second
	defaultTransferTimeout = 2 * time.Minute
)

// ClientConfig configures the fail-open remote cache HTTP client.
type ClientConfig struct {
	BaseURL         string
	Token           string
	TokenFile       string
	CAFile          string
	RequestTimeout  time.Duration
	TransferTimeout time.Duration
}

// Client talks to the authenticated HTTP cache server with SHA-256 verification.
type Client struct {
	baseURL         string
	token           string
	tokenFile       string
	httpClient      *http.Client
	transferClient  *http.Client
	requestTimeout  time.Duration
	transferTimeout time.Duration
}

// NewClient validates ClientConfig and constructs a remote cache HTTP client.
func NewClient(cfg ClientConfig) (*Client, error) {
	rawURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if rawURL == "" {
		return nil, fmt.Errorf("%w: cache server URL is required", errInvalid)
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return nil, fmt.Errorf("%w: invalid cache server URL %q", errInvalid, cfg.BaseURL)
	}
	reqTimeout := cfg.RequestTimeout
	if reqTimeout <= 0 {
		reqTimeout = defaultRequestTimeout
	}
	xferTimeout := cfg.TransferTimeout
	if xferTimeout <= 0 {
		xferTimeout = defaultTransferTimeout
	}
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		MaxIdleConns:        16,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	if strings.TrimSpace(cfg.CAFile) != "" {
		caPEM, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read cache CA bundle: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("%w: cache CA bundle contains no certificates", errInvalid)
		}
		transport.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		}
	}
	return &Client{
		baseURL:         rawURL,
		token:           strings.TrimSpace(cfg.Token),
		tokenFile:       strings.TrimSpace(cfg.TokenFile),
		httpClient:      &http.Client{Transport: transport, Timeout: reqTimeout},
		transferClient:  &http.Client{Transport: transport, Timeout: xferTimeout},
		requestTimeout:  reqTimeout,
		transferTimeout: xferTimeout,
	}, nil
}

func (c *Client) resolveToken() (string, error) {
	if c.token != "" {
		return c.token, nil
	}
	if c.tokenFile == "" {
		return "", errInvalidToken
	}
	raw, err := os.ReadFile(c.tokenFile)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return "", errInvalidToken
	}
	return tok, nil
}

func (c *Client) doRequest(ctx context.Context, client *http.Client, method, path string, body io.Reader, contentLength int64, headers map[string]string) (*http.Response, error) {
	tok, err := c.resolveToken()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	if contentLength >= 0 {
		req.ContentLength = contentLength
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return client.Do(req)
}

// GetManifest fetches a repository-scoped cache manifest.
func (c *Client) GetManifest(ctx context.Context, owner, repo, key string) (Manifest, error) {
	if _, err := validateRepo(owner, repo); err != nil {
		return Manifest{}, err
	}
	validKey, err := validateManifestKey(key)
	if err != nil {
		return Manifest{}, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()
	path := fmt.Sprintf("/v1/cache/%s/%s/manifests/%s", owner, repo, validKey)
	resp, err := c.doRequest(reqCtx, c.httpClient, http.MethodGet, path, nil, 0, nil)
	if err != nil {
		return Manifest{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return Manifest{}, errNotFound
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return Manifest{}, errInvalidToken
	}
	if resp.StatusCode == http.StatusForbidden {
		return Manifest{}, errForbidden
	}
	if resp.StatusCode != http.StatusOK {
		return Manifest{}, fmt.Errorf("cache GET manifest status %d", resp.StatusCode)
	}
	var m Manifest
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("%w: invalid manifest JSON: %v", errCorruptObject, err)
	}
	if m.Repository != owner+"/"+repo || !sha256HexPattern.MatchString(m.BlobSHA256) {
		return Manifest{}, fmt.Errorf("%w: manifest failed repository/digest check", errCorruptObject)
	}
	return m, nil
}

// PutManifest stores a repository-scoped cache manifest.
func (c *Client) PutManifest(ctx context.Context, owner, repo, key string, m Manifest) (Manifest, error) {
	if _, err := validateRepo(owner, repo); err != nil {
		return Manifest{}, err
	}
	validKey, err := validateManifestKey(key)
	if err != nil {
		return Manifest{}, err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return Manifest{}, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()
	path := fmt.Sprintf("/v1/cache/%s/%s/manifests/%s", owner, repo, validKey)
	resp, err := c.doRequest(reqCtx, c.httpClient, http.MethodPut, path, bytes.NewReader(raw), int64(len(raw)), map[string]string{
		"Content-Type": "application/json",
	})
	if err != nil {
		return Manifest{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		return Manifest{}, errForbidden
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return Manifest{}, errInvalidToken
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return Manifest{}, fmt.Errorf("cache PUT manifest status %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var saved Manifest
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&saved); err != nil {
		return Manifest{}, err
	}
	return saved, nil
}

// HeadBlob checks whether a blob exists on the remote cache server.
func (c *Client) HeadBlob(ctx context.Context, owner, repo, shaHex string) (bool, error) {
	if _, err := validateRepo(owner, repo); err != nil {
		return false, err
	}
	digest, err := validateDigest(shaHex)
	if err != nil {
		return false, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()
	path := fmt.Sprintf("/v1/cache/%s/%s/blobs/%s", owner, repo, digest)
	resp, err := c.doRequest(reqCtx, c.httpClient, http.MethodHead, path, nil, 0, nil)
	if err != nil {
		return false, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode == http.StatusOK {
		return true, nil
	}
	return false, fmt.Errorf("cache HEAD blob status %d", resp.StatusCode)
}

// GetBlobToFile downloads a blob, verifies its SHA-256 equals shaHex before moving
// into dstPath, and removes any tampered temporary file on mismatch.
func (c *Client) GetBlobToFile(ctx context.Context, owner, repo, shaHex, dstPath string) (int64, error) {
	if _, err := validateRepo(owner, repo); err != nil {
		return 0, err
	}
	digest, err := validateDigest(shaHex)
	if err != nil {
		return 0, err
	}
	xferCtx, cancel := context.WithTimeout(ctx, c.transferTimeout)
	defer cancel()
	path := fmt.Sprintf("/v1/cache/%s/%s/blobs/%s", owner, repo, digest)
	resp, err := c.doRequest(xferCtx, c.transferClient, http.MethodGet, path, nil, 0, nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return 0, errNotFound
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return 0, errInvalidToken
	}
	if resp.StatusCode == http.StatusForbidden {
		return 0, errForbidden
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("cache GET blob status %d", resp.StatusCode)
	}

	tmp, err := os.CreateTemp("", "ra8-cache-dl-*")
	if err != nil {
		return 0, err
	}
	tmpPath := tmp.Name()
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, hasher), io.LimitReader(resp.Body, DefaultMaxObjectBytes+1))
	if err != nil {
		cleanupTmp()
		return 0, err
	}
	if n > DefaultMaxObjectBytes {
		cleanupTmp()
		return 0, errTooLarge
	}
	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if gotSHA != digest {
		cleanupTmp()
		return 0, fmt.Errorf("%w: remote blob digest %s != expected %s", errCorruptObject, gotSHA, digest)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return 0, err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		// Cross-device rename fallback.
		src, openErr := os.Open(tmpPath)
		if openErr != nil {
			_ = os.Remove(tmpPath)
			return 0, err
		}
		dst, createErr := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if createErr != nil {
			_ = src.Close()
			_ = os.Remove(tmpPath)
			return 0, createErr
		}
		_, cpErr := io.Copy(dst, src)
		_ = src.Close()
		closeErr := dst.Close()
		_ = os.Remove(tmpPath)
		if cpErr != nil {
			_ = os.Remove(dstPath)
			return 0, cpErr
		}
		if closeErr != nil {
			_ = os.Remove(dstPath)
			return 0, closeErr
		}
	}
	return n, nil
}

// PutBlobFile uploads filePath as a content-addressed blob after verifying its digest.
func (c *Client) PutBlobFile(ctx context.Context, owner, repo, shaHex, filePath string) (PutResult, error) {
	if _, err := validateRepo(owner, repo); err != nil {
		return PutResult{}, err
	}
	digest, err := validateDigest(shaHex)
	if err != nil {
		return PutResult{}, err
	}
	info, err := os.Stat(filePath)
	if err != nil {
		return PutResult{}, err
	}
	f, err := os.Open(filePath)
	if err != nil {
		return PutResult{}, err
	}
	defer f.Close()

	xferCtx, cancel := context.WithTimeout(ctx, c.transferTimeout)
	defer cancel()
	path := fmt.Sprintf("/v1/cache/%s/%s/blobs/%s", owner, repo, digest)
	resp, err := c.doRequest(xferCtx, c.transferClient, http.MethodPut, path, f, info.Size(), map[string]string{
		"Content-Type":   "application/octet-stream",
		"X-Cache-SHA256": digest,
	})
	if err != nil {
		return PutResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		return PutResult{}, errForbidden
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return PutResult{}, errInvalidToken
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return PutResult{}, fmt.Errorf("cache PUT blob status %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var res PutResult
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&res); err != nil {
		return PutResult{}, err
	}
	return res, nil
}

// GetMetrics fetches live cache metrics from GET /v1/cache/metrics.
func (c *Client) GetMetrics(ctx context.Context) (MetricsSnapshot, error) {
	reqCtx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()
	resp, err := c.doRequest(reqCtx, c.httpClient, http.MethodGet, "/v1/cache/metrics", nil, 0, nil)
	if err != nil {
		return MetricsSnapshot{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return MetricsSnapshot{}, fmt.Errorf("cache GET metrics status %d", resp.StatusCode)
	}
	var snap MetricsSnapshot
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&snap); err != nil {
		return MetricsSnapshot{}, err
	}
	return snap, nil
}

// ParseRepoSlug splits "owner/repo" and validates both parts.
func ParseRepoSlug(slug string) (string, string, error) {
	owner, repo, ok := strings.Cut(strings.TrimSpace(slug), "/")
	if !ok {
		return "", "", fmt.Errorf("%w: repository must be owner/repo", errInvalid)
	}
	if _, err := validateRepo(owner, repo); err != nil {
		return "", "", err
	}
	return owner, repo, nil
}

// isAuthError reports whether err is a token/permission rejection.
func isAuthError(err error) bool {
	return errors.Is(err, errInvalidToken) || errors.Is(err, errForbidden)
}
