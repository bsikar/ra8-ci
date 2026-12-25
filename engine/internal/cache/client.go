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
	"net"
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
	respHeaderTimeout := 30 * time.Second
	if xferTimeout < respHeaderTimeout {
		respHeaderTimeout = xferTimeout
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: respHeaderTimeout,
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
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{
		baseURL:         rawURL,
		token:           strings.TrimSpace(cfg.Token),
		tokenFile:       strings.TrimSpace(cfg.TokenFile),
		httpClient:      &http.Client{Transport: transport, Timeout: reqTimeout, CheckRedirect: noRedirect},
		transferClient:  &http.Client{Transport: transport, Timeout: xferTimeout, CheckRedirect: noRedirect},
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

// GetManifest fetches a repository-scoped cache manifest (v1 or v2).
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
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("%w: invalid manifest JSON: %v", errCorruptObject, err)
	}
	if m.Repository != owner+"/"+repo {
		return Manifest{}, fmt.Errorf("%w: manifest failed repository check", errCorruptObject)
	}
	if m.SchemaVersion == ManifestSchemaDelta {
		if _, _, err := validateDeltaManifestEntries(&m); err != nil {
			return Manifest{}, fmt.Errorf("%w: %v", errCorruptObject, err)
		}
		return m, nil
	}
	if !sha256HexPattern.MatchString(m.BlobSHA256) {
		return Manifest{}, fmt.Errorf("%w: manifest failed digest check", errCorruptObject)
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
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&saved); err != nil {
		return Manifest{}, err
	}
	return saved, nil
}

// MissingBlobs queries POST /v1/cache/{owner}/{repo}/blobs/missing in batches
// to determine which Layer-3 CAS blobs need to be uploaded.
func (c *Client) MissingBlobs(ctx context.Context, owner, repo string, digests []string) (MissingBlobsResponse, error) {
	if _, err := validateRepo(owner, repo); err != nil {
		return MissingBlobsResponse{}, err
	}
	if len(digests) == 0 {
		return MissingBlobsResponse{Missing: []string{}, Present: []string{}}, nil
	}
	combined := MissingBlobsResponse{
		Missing: make([]string, 0, len(digests)),
		Present: make([]string, 0, len(digests)),
	}
	path := fmt.Sprintf("/v1/cache/%s/%s/blobs/missing", owner, repo)
	for start := 0; start < len(digests); start += MaxMissingBatchDigests {
		end := start + MaxMissingBatchDigests
		if end > len(digests) {
			end = len(digests)
		}
		raw, err := json.Marshal(MissingBlobsRequest{Digests: digests[start:end]})
		if err != nil {
			return MissingBlobsResponse{}, err
		}
		reqCtx, cancel := context.WithTimeout(ctx, c.requestTimeout)
		resp, err := c.doRequest(reqCtx, c.httpClient, http.MethodPost, path, bytes.NewReader(raw), int64(len(raw)), map[string]string{
			"Content-Type": "application/json",
		})
		if err != nil {
			cancel()
			return MissingBlobsResponse{}, err
		}
		var chunk MissingBlobsResponse
		status := resp.StatusCode
		var readErr error
		if status == http.StatusOK {
			readErr = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&chunk)
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		}
		_ = resp.Body.Close()
		cancel()

		if status == http.StatusUnauthorized {
			return MissingBlobsResponse{}, errInvalidToken
		}
		if status == http.StatusForbidden {
			return MissingBlobsResponse{}, errForbidden
		}
		if status != http.StatusOK {
			return MissingBlobsResponse{}, fmt.Errorf("cache POST blobs/missing status %d", status)
		}
		if readErr != nil {
			return MissingBlobsResponse{}, readErr
		}
		combined.Missing = append(combined.Missing, chunk.Missing...)
		combined.Present = append(combined.Present, chunk.Present...)
	}
	return combined, nil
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
	path := fmt.Sprintf("/v1/cache/%s/%s/blobs/%s", owner, repo, digest)
	n, _, err := c.downloadVerifiedToFile(ctx, path, digest, dstPath)
	return n, err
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
	path := fmt.Sprintf("/v1/cache/%s/%s/blobs/%s", owner, repo, digest)
	return c.uploadFile(ctx, path, digest, filePath, "application/octet-stream")
}

// PutBlobBytes uploads an in-memory content-addressed blob with SHA-256 verification.
func (c *Client) PutBlobBytes(ctx context.Context, owner, repo, shaHex string, data []byte) (PutResult, error) {
	if _, err := validateRepo(owner, repo); err != nil {
		return PutResult{}, err
	}
	digest, err := validateDigest(shaHex)
	if err != nil {
		return PutResult{}, err
	}
	xferCtx, cancel := context.WithTimeout(ctx, c.transferTimeout)
	defer cancel()
	path := fmt.Sprintf("/v1/cache/%s/%s/blobs/%s", owner, repo, digest)
	resp, err := c.doRequest(xferCtx, c.transferClient, http.MethodPut, path, bytes.NewReader(data), int64(len(data)), map[string]string{
		"Content-Type":   "application/octet-stream",
		"X-Cache-SHA256": digest,
	})
	if err != nil {
		return PutResult{}, err
	}
	defer resp.Body.Close()
	return parsePutResponse(resp)
}

// HeadSharedPkg checks whether a Layer-1 immutable Zig package archive exists.
func (c *Client) HeadSharedPkg(ctx context.Context, pkgHash string) (bool, string, error) {
	validPkg, err := validateSharedPkgParam(pkgHash)
	if err != nil {
		return false, "", err
	}
	reqCtx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()
	path := fmt.Sprintf("/v1/cache/shared/zig-pkg/%s.tar.zst", validPkg)
	resp, err := c.doRequest(reqCtx, c.httpClient, http.MethodHead, path, nil, 0, nil)
	if err != nil {
		return false, "", err
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, "", nil
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return false, "", errInvalidToken
	}
	if resp.StatusCode == http.StatusForbidden {
		return false, "", errForbidden
	}
	if resp.StatusCode != http.StatusOK {
		return false, "", fmt.Errorf("cache HEAD shared zig-pkg status %d", resp.StatusCode)
	}
	return true, strings.ToLower(strings.TrimSpace(resp.Header.Get("X-Cache-SHA256"))), nil
}

// GetSharedPkgToFile downloads a Layer-1 immutable Zig package archive (.tar.zst)
// to dstPath and verifies its SHA-256 against expectedSHA (or server X-Cache-SHA256).
func (c *Client) GetSharedPkgToFile(ctx context.Context, pkgHash, expectedSHA, dstPath string) (int64, string, error) {
	validPkg, err := validateSharedPkgParam(pkgHash)
	if err != nil {
		return 0, "", err
	}
	path := fmt.Sprintf("/v1/cache/shared/zig-pkg/%s.tar.zst", validPkg)
	return c.downloadVerifiedToFile(ctx, path, expectedSHA, dstPath)
}

// PutSharedPkgFile uploads a Layer-1 immutable Zig package archive (.tar.zst).
func (c *Client) PutSharedPkgFile(ctx context.Context, pkgHash, expectedSHA, filePath string) (PutResult, error) {
	validPkg, err := validateSharedPkgParam(pkgHash)
	if err != nil {
		return PutResult{}, err
	}
	path := fmt.Sprintf("/v1/cache/shared/zig-pkg/%s.tar.zst", validPkg)
	return c.uploadFile(ctx, path, expectedSHA, filePath, "application/zstd")
}

// HeadArtifact checks whether a Layer-2 compiled harness/tool artifact exists.
func (c *Client) HeadArtifact(ctx context.Context, owner, repo, name, contentKey string) (bool, string, error) {
	if _, err := validateRepo(owner, repo); err != nil {
		return false, "", err
	}
	validName, err := validateArtifactName(name)
	if err != nil {
		return false, "", err
	}
	validKey, err := validateArtifactKey(contentKey)
	if err != nil {
		return false, "", err
	}
	reqCtx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()
	path := fmt.Sprintf("/v1/cache/%s/%s/artifacts/%s/%s", owner, repo, validName, validKey)
	resp, err := c.doRequest(reqCtx, c.httpClient, http.MethodHead, path, nil, 0, nil)
	if err != nil {
		return false, "", err
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, "", nil
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return false, "", errInvalidToken
	}
	if resp.StatusCode == http.StatusForbidden {
		return false, "", errForbidden
	}
	if resp.StatusCode != http.StatusOK {
		return false, "", fmt.Errorf("cache HEAD artifact status %d", resp.StatusCode)
	}
	return true, strings.ToLower(strings.TrimSpace(resp.Header.Get("X-Cache-SHA256"))), nil
}

// GetArtifactToFile downloads a Layer-2 compiled harness/tool artifact to dstPath
// with SHA-256 verification.
func (c *Client) GetArtifactToFile(ctx context.Context, owner, repo, name, contentKey, expectedSHA, dstPath string) (int64, string, error) {
	if _, err := validateRepo(owner, repo); err != nil {
		return 0, "", err
	}
	validName, err := validateArtifactName(name)
	if err != nil {
		return 0, "", err
	}
	validKey, err := validateArtifactKey(contentKey)
	if err != nil {
		return 0, "", err
	}
	path := fmt.Sprintf("/v1/cache/%s/%s/artifacts/%s/%s", owner, repo, validName, validKey)
	return c.downloadVerifiedToFile(ctx, path, expectedSHA, dstPath)
}

// PutArtifactFile uploads a Layer-2 compiled harness/tool artifact file.
func (c *Client) PutArtifactFile(ctx context.Context, owner, repo, name, contentKey, expectedSHA, filePath string) (PutResult, error) {
	if _, err := validateRepo(owner, repo); err != nil {
		return PutResult{}, err
	}
	validName, err := validateArtifactName(name)
	if err != nil {
		return PutResult{}, err
	}
	validKey, err := validateArtifactKey(contentKey)
	if err != nil {
		return PutResult{}, err
	}
	path := fmt.Sprintf("/v1/cache/%s/%s/artifacts/%s/%s", owner, repo, validName, validKey)
	return c.uploadFile(ctx, path, expectedSHA, filePath, "application/zstd")
}

func (c *Client) downloadVerifiedToFile(ctx context.Context, reqPath, expectedSHA, dstPath string) (int64, string, error) {
	var wantSHA string
	if strings.TrimSpace(expectedSHA) != "" {
		var err error
		wantSHA, err = validateDigest(expectedSHA)
		if err != nil {
			return 0, "", err
		}
	}
	xferCtx, cancel := context.WithTimeout(ctx, c.transferTimeout)
	defer cancel()
	resp, err := c.doRequest(xferCtx, c.transferClient, http.MethodGet, reqPath, nil, 0, nil)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return 0, "", errNotFound
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return 0, "", errInvalidToken
	}
	if resp.StatusCode == http.StatusForbidden {
		return 0, "", errForbidden
	}
	if resp.StatusCode != http.StatusOK {
		return 0, "", fmt.Errorf("cache GET %s status %d", reqPath, resp.StatusCode)
	}
	hdrSHA := strings.ToLower(strings.TrimSpace(resp.Header.Get("X-Cache-SHA256")))
	if wantSHA == "" && sha256HexPattern.MatchString(hdrSHA) {
		wantSHA = hdrSHA
	}

	tmp, err := os.CreateTemp("", "ra8-cache-dl-*")
	if err != nil {
		return 0, "", err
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
		return 0, "", err
	}
	if n > DefaultMaxObjectBytes {
		cleanupTmp()
		return 0, "", errTooLarge
	}
	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if wantSHA != "" && gotSHA != wantSHA {
		cleanupTmp()
		return 0, "", fmt.Errorf("%w: remote object digest %s != expected %s", errCorruptObject, gotSHA, wantSHA)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return 0, "", err
	}
	if err := moveTempFile(tmpPath, dstPath); err != nil {
		return 0, "", err
	}
	return n, gotSHA, nil
}

func moveTempFile(tmpPath, dstPath string) error {
	if err := os.Rename(tmpPath, dstPath); err == nil {
		return nil
	}
	src, openErr := os.Open(tmpPath)
	if openErr != nil {
		_ = os.Remove(tmpPath)
		return openErr
	}
	dst, createErr := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if createErr != nil {
		_ = src.Close()
		_ = os.Remove(tmpPath)
		return createErr
	}
	_, cpErr := io.Copy(dst, src)
	_ = src.Close()
	closeErr := dst.Close()
	_ = os.Remove(tmpPath)
	if cpErr != nil {
		_ = os.Remove(dstPath)
		return cpErr
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return closeErr
	}
	return nil
}

func (c *Client) uploadFile(ctx context.Context, reqPath, expectedSHA, filePath, contentType string) (PutResult, error) {
	info, err := os.Stat(filePath)
	if err != nil {
		return PutResult{}, err
	}
	f, err := os.Open(filePath)
	if err != nil {
		return PutResult{}, err
	}
	defer f.Close()

	headers := map[string]string{
		"Content-Type": contentType,
	}
	if strings.TrimSpace(expectedSHA) != "" {
		digest, err := validateDigest(expectedSHA)
		if err != nil {
			return PutResult{}, err
		}
		headers["X-Cache-SHA256"] = digest
	}

	xferCtx, cancel := context.WithTimeout(ctx, c.transferTimeout)
	defer cancel()
	resp, err := c.doRequest(xferCtx, c.transferClient, http.MethodPut, reqPath, f, info.Size(), headers)
	if err != nil {
		return PutResult{}, err
	}
	defer resp.Body.Close()
	return parsePutResponse(resp)
}

func parsePutResponse(resp *http.Response) (PutResult, error) {
	if resp.StatusCode == http.StatusForbidden {
		return PutResult{}, errForbidden
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return PutResult{}, errInvalidToken
	}
	if resp.StatusCode == http.StatusConflict {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return PutResult{}, fmt.Errorf("%w: %s", errImmutableConflict, strings.TrimSpace(string(msg)))
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return PutResult{}, fmt.Errorf("cache PUT status %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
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
