// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package pinbot

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v4"

	"github.com/bsikar/ra8-ci/engine/privatefile"
)

const (
	githubAPIVersion         = "2022-11-28"
	maxGitHubPrivateKeyBytes = 64 * 1024
	maxGitHubResponseBytes   = 2 * 1024 * 1024
)

// AppConfig holds GitHub App authentication settings for ra8-pin-bot.
type AppConfig struct {
	APIBaseURL     string
	AppID          string
	InstallationID int64
	PrivateKeyFile string
	PrivateKeyPEM  []byte
	HTTPClient     *http.Client
	AllowCustomURL bool
}

// AppTokenSource mints and caches scoped GitHub App installation access tokens.
type AppTokenSource struct {
	apiURL         *url.URL
	appID          string
	installationID int64
	key            *rsa.PrivateKey
	client         *http.Client

	mu    sync.Mutex
	cache map[string]cachedToken
}

type cachedToken struct {
	token     string
	expiresAt time.Time
}

// NewAppTokenSource constructs a validated GitHub App token minter.
func NewAppTokenSource(cfg AppConfig) (*AppTokenSource, error) {
	if strings.TrimSpace(cfg.AppID) == "" {
		return nil, errors.New("GitHub App ID is required")
	}
	if cfg.InstallationID <= 0 {
		return nil, errors.New("GitHub App installation ID must be positive")
	}
	apiURL, err := validateGitHubAPIURL(cfg.APIBaseURL, cfg.AllowCustomURL)
	if err != nil {
		return nil, err
	}
	var key *rsa.PrivateKey
	switch {
	case len(cfg.PrivateKeyPEM) > 0:
		key, err = parsePrivateKeyPEM(cfg.PrivateKeyPEM)
	case strings.TrimSpace(cfg.PrivateKeyFile) != "":
		key, err = loadPrivateKeyFile(cfg.PrivateKeyFile)
	default:
		return nil, errors.New("GitHub App private key file or PEM bytes required")
	}
	if err != nil {
		return nil, err
	}
	return &AppTokenSource{
		apiURL:         apiURL,
		appID:          strings.TrimSpace(cfg.AppID),
		installationID: cfg.InstallationID,
		key:            key,
		client:         newSafeHTTPClient(cfg.HTTPClient),
		cache:          make(map[string]cachedToken),
	}, nil
}

// MintToken mints (or returns a cached) installation access token scoped to the
// requested repositories (short repo names, e.g. "ra8-emulator") and minimal
// permissions map (e.g. {"contents":"write","pull_requests":"write"}).
func (s *AppTokenSource) MintToken(ctx context.Context, repositories []string, permissions map[string]string) (string, time.Time, error) {
	if s == nil || ctx == nil {
		return "", time.Time{}, errors.New("GitHub App token source and context are required")
	}
	if len(repositories) == 0 {
		return "", time.Time{}, errors.New("at least one target repository is required for installation token")
	}
	if len(permissions) == 0 {
		return "", time.Time{}, errors.New("at least one permission is required for installation token")
	}
	cacheKey := buildTokenCacheKey(repositories, permissions)
	s.mu.Lock()
	if entry, ok := s.cache[cacheKey]; ok && time.Until(entry.expiresAt) > time.Minute {
		s.mu.Unlock()
		return entry.token, entry.expiresAt, nil
	}
	s.mu.Unlock()

	issued := time.Now().Add(-time.Minute)
	claims := jwt.RegisteredClaims{
		Issuer:    s.appID,
		IssuedAt:  jwt.NewNumericDate(issued),
		ExpiresAt: jwt.NewNumericDate(issued.Add(8 * time.Minute)),
	}
	appJWT, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(s.key)
	if err != nil {
		return "", time.Time{}, errors.New("sign GitHub App JWT")
	}

	reqBody, err := json.Marshal(struct {
		Repositories []string          `json:"repositories"`
		Permissions  map[string]string `json:"permissions"`
	}{
		Repositories: repositories,
		Permissions:  permissions,
	})
	if err != nil {
		return "", time.Time{}, err
	}

	endpoint := *s.apiURL
	endpoint.Path = path.Join(endpoint.Path, "app", "installations", fmt.Sprint(s.installationID), "access_tokens")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(reqBody))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+appJWT)
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)

	resp, err := s.client.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("request installation token: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusCreated {
		return "", time.Time{}, fmt.Errorf("GitHub installation token endpoint returned HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxGitHubResponseBytes)).Decode(&parsed); err != nil {
		return "", time.Time{}, errors.New("decode GitHub installation token response")
	}
	if parsed.Token == "" || !parsed.ExpiresAt.After(time.Now().Add(time.Minute)) {
		return "", time.Time{}, errors.New("GitHub returned invalid installation token metadata")
	}

	s.mu.Lock()
	s.cache[cacheKey] = cachedToken{token: parsed.Token, expiresAt: parsed.ExpiresAt}
	s.mu.Unlock()
	return parsed.Token, parsed.ExpiresAt, nil
}

// GitHubAPI defines the GitHub REST operations used by Wave 1, Wave 2, and
// cross-repo silicon parity dispatch.
type GitHubAPI interface {
	FetchFileAtRef(ctx context.Context, repo, filePath, ref string) (string, error)
	UpsertRollingPR(ctx context.Context, req RollingPRRequest) (RollingPRResult, error)
	DispatchWorkflow(ctx context.Context, repo, workflowFile, ref string, inputs map[string]string) error
}

// RollingPRRequest describes a rolling bot PR (update if open, create otherwise).
type RollingPRRequest struct {
	Repo  string
	Head  string
	Base  string
	Title string
	Body  string
}

// RollingPRResult describes the created or updated pull request.
type RollingPRResult struct {
	Number  int    `json:"number"`
	URL     string `json:"url"`
	Created bool   `json:"created"`
}

// HTTPClientGitHub implements GitHubAPI over REST using a bearer token or AppTokenSource.
type HTTPClientGitHub struct {
	apiURL      *url.URL
	client      *http.Client
	staticToken string
	tokenSource *AppTokenSource
}

// NewHTTPClientGitHub builds a GitHub REST client backed by an AppTokenSource
// or an already-minted bearer token (e.g. passed by pin-propagate.yml).
func NewHTTPClientGitHub(apiBaseURL string, allowCustomURL bool, tokenSource *AppTokenSource, staticToken string, httpClient *http.Client) (*HTTPClientGitHub, error) {
	apiURL, err := validateGitHubAPIURL(apiBaseURL, allowCustomURL)
	if err != nil {
		return nil, err
	}
	return &HTTPClientGitHub{
		apiURL:      apiURL,
		client:      newSafeHTTPClient(httpClient),
		staticToken: strings.TrimSpace(staticToken),
		tokenSource: tokenSource,
	}, nil
}

func (c *HTTPClientGitHub) bearerFor(ctx context.Context, repo string, perms map[string]string) (string, error) {
	if c.tokenSource != nil {
		parts := strings.Split(repo, "/")
		if len(parts) != 2 {
			return "", fmt.Errorf("invalid repo slug %q", repo)
		}
		tok, _, err := c.tokenSource.MintToken(ctx, []string{parts[1]}, perms)
		return tok, err
	}
	if c.staticToken != "" {
		return c.staticToken, nil
	}
	return "", errors.New("no GitHub App token source or bearer token configured")
}

// FetchFileAtRef reads a single UTF-8 file from a repository at a commit or tag ref.
func (c *HTTPClientGitHub) FetchFileAtRef(ctx context.Context, repo, filePath, ref string) (string, error) {
	if c == nil || ctx == nil {
		return "", errors.New("GitHub client and context are required")
	}
	if err := validateRepoSlug(repo); err != nil {
		return "", err
	}
	tok, err := c.bearerFor(ctx, repo, map[string]string{"contents": "read"})
	if err != nil {
		return "", err
	}
	endpoint := *c.apiURL
	endpoint.Path = path.Join(endpoint.Path, "repos", repo, "contents", filePath)
	q := endpoint.Query()
	q.Set("ref", ref)
	endpoint.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)

	resp, err := c.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch %s@%s:%s: %w", repo, ref, filePath, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch %s@%s:%s returned HTTP %d", repo, ref, filePath, resp.StatusCode)
	}
	var payload struct {
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxGitHubResponseBytes)).Decode(&payload); err != nil {
		return "", fmt.Errorf("decode contents response for %s:%s: %w", repo, filePath, err)
	}
	if payload.Encoding != "base64" {
		return "", fmt.Errorf("unexpected content encoding %q for %s:%s", payload.Encoding, repo, filePath)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(payload.Content, "\n", ""))
	if err != nil {
		return "", fmt.Errorf("decode base64 content for %s:%s: %w", repo, filePath, err)
	}
	return string(raw), nil
}

// UpsertRollingPR updates an existing open PR for req.Head -> req.Base or
// opens a new PR via the GitHub App installation token so Actions CI triggers.
func (c *HTTPClientGitHub) UpsertRollingPR(ctx context.Context, req RollingPRRequest) (RollingPRResult, error) {
	if c == nil || ctx == nil {
		return RollingPRResult{}, errors.New("GitHub client and context are required")
	}
	if err := validateRepoSlug(req.Repo); err != nil {
		return RollingPRResult{}, err
	}
	tok, err := c.bearerFor(ctx, req.Repo, map[string]string{
		"contents":      "write",
		"pull_requests": "write",
	})
	if err != nil {
		return RollingPRResult{}, err
	}
	owner := strings.Split(req.Repo, "/")[0]
	listURL := *c.apiURL
	listURL.Path = path.Join(listURL.Path, "repos", req.Repo, "pulls")
	q := listURL.Query()
	q.Set("state", "open")
	q.Set("head", owner+":"+req.Head)
	q.Set("base", req.Base)
	listURL.RawQuery = q.Encode()

	listReq, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL.String(), nil)
	if err != nil {
		return RollingPRResult{}, err
	}
	listReq.Header.Set("Accept", "application/vnd.github+json")
	listReq.Header.Set("Authorization", "Bearer "+tok)
	listReq.Header.Set("X-GitHub-Api-Version", githubAPIVersion)

	listResp, err := c.client.Do(listReq)
	if err != nil {
		return RollingPRResult{}, fmt.Errorf("list open PRs on %s: %w", req.Repo, err)
	}
	var existing []struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	listStatus := listResp.StatusCode
	var listDecodeErr error
	if listStatus == http.StatusOK {
		listDecodeErr = json.NewDecoder(io.LimitReader(listResp.Body, maxGitHubResponseBytes)).Decode(&existing)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(listResp.Body, 4096))
	_ = listResp.Body.Close()
	if listStatus != http.StatusOK {
		return RollingPRResult{}, fmt.Errorf("list open PRs on %s returned HTTP %d", req.Repo, listStatus)
	}
	if listDecodeErr != nil {
		return RollingPRResult{}, fmt.Errorf("decode open PR list on %s: %w", req.Repo, listDecodeErr)
	}

	if len(existing) > 0 {
		return c.patchRollingPR(ctx, tok, req.Repo, existing[0].Number, existing[0].HTMLURL, req.Title, req.Body)
	}
	return c.createRollingPR(ctx, tok, req)
}

func (c *HTTPClientGitHub) patchRollingPR(ctx context.Context, tok, repo string, number int, htmlURL, title, body string) (RollingPRResult, error) {
	patchBody, err := json.Marshal(map[string]string{
		"title": title,
		"body":  body,
	})
	if err != nil {
		return RollingPRResult{}, err
	}
	patchURL := *c.apiURL
	patchURL.Path = path.Join(patchURL.Path, "repos", repo, "pulls", fmt.Sprint(number))
	patchReq, err := http.NewRequestWithContext(ctx, http.MethodPatch, patchURL.String(), bytes.NewReader(patchBody))
	if err != nil {
		return RollingPRResult{}, err
	}
	patchReq.Header.Set("Accept", "application/vnd.github+json")
	patchReq.Header.Set("Content-Type", "application/json")
	patchReq.Header.Set("Authorization", "Bearer "+tok)
	patchReq.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	patchResp, err := c.client.Do(patchReq)
	if err != nil {
		return RollingPRResult{}, fmt.Errorf("update rolling PR #%d on %s: %w", number, repo, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(patchResp.Body, 4096))
		_ = patchResp.Body.Close()
	}()
	if patchResp.StatusCode != http.StatusOK {
		return RollingPRResult{}, fmt.Errorf("update rolling PR #%d on %s returned HTTP %d", number, repo, patchResp.StatusCode)
	}
	return RollingPRResult{Number: number, URL: htmlURL, Created: false}, nil
}

func (c *HTTPClientGitHub) createRollingPR(ctx context.Context, tok string, req RollingPRRequest) (RollingPRResult, error) {
	createBody, err := json.Marshal(map[string]string{
		"title": req.Title,
		"head":  req.Head,
		"base":  req.Base,
		"body":  req.Body,
	})
	if err != nil {
		return RollingPRResult{}, err
	}
	createURL := *c.apiURL
	createURL.Path = path.Join(createURL.Path, "repos", req.Repo, "pulls")
	createReq, err := http.NewRequestWithContext(ctx, http.MethodPost, createURL.String(), bytes.NewReader(createBody))
	if err != nil {
		return RollingPRResult{}, err
	}
	createReq.Header.Set("Accept", "application/vnd.github+json")
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("Authorization", "Bearer "+tok)
	createReq.Header.Set("X-GitHub-Api-Version", githubAPIVersion)

	createResp, err := c.client.Do(createReq)
	if err != nil {
		return RollingPRResult{}, fmt.Errorf("create rolling PR on %s: %w", req.Repo, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(createResp.Body, 4096))
		_ = createResp.Body.Close()
	}()
	if createResp.StatusCode != http.StatusCreated {
		return RollingPRResult{}, fmt.Errorf("create rolling PR on %s returned HTTP %d", req.Repo, createResp.StatusCode)
	}
	var created struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.NewDecoder(io.LimitReader(createResp.Body, maxGitHubResponseBytes)).Decode(&created); err != nil {
		return RollingPRResult{}, fmt.Errorf("decode created PR response on %s: %w", req.Repo, err)
	}
	return RollingPRResult{Number: created.Number, URL: created.HTMLURL, Created: true}, nil
}

// DispatchWorkflow triggers a workflow_dispatch run on a target repository.
func (c *HTTPClientGitHub) DispatchWorkflow(ctx context.Context, repo, workflowFile, ref string, inputs map[string]string) error {
	if c == nil || ctx == nil {
		return errors.New("GitHub client and context are required")
	}
	if err := validateRepoSlug(repo); err != nil {
		return err
	}
	tok, err := c.bearerFor(ctx, repo, map[string]string{"actions": "write"})
	if err != nil {
		return err
	}
	body, err := json.Marshal(struct {
		Ref    string            `json:"ref"`
		Inputs map[string]string `json:"inputs,omitempty"`
	}{
		Ref:    ref,
		Inputs: inputs,
	})
	if err != nil {
		return err
	}
	endpoint := *c.apiURL
	endpoint.Path = path.Join(endpoint.Path, "repos", repo, "actions", "workflows", workflowFile, "dispatches")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("dispatch workflow %s on %s: %w", workflowFile, repo, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("dispatch workflow %s on %s returned HTTP %d", workflowFile, repo, resp.StatusCode)
	}
	return nil
}

func validateGitHubAPIURL(base string, allowCustom bool) (*url.URL, error) {
	if strings.TrimSpace(base) == "" {
		base = "https://api.github.com"
	}
	parsed, err := url.Parse(base)
	if err != nil || parsed == nil {
		return nil, errors.New("invalid GitHub API base URL")
	}
	if allowCustom {
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return nil, errors.New("custom GitHub API URL must use http or https")
		}
		return parsed, nil
	}
	if !strings.EqualFold(parsed.Scheme, "https") ||
		!strings.EqualFold(parsed.Hostname(), "api.github.com") ||
		(parsed.Port() != "" && parsed.Port() != "443") ||
		parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("GitHub API base URL must be https://api.github.com")
	}
	return parsed, nil
}

func loadPrivateKeyFile(filePath string) (*rsa.PrivateKey, error) {
	info, err := os.Lstat(filePath)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxGitHubPrivateKeyBytes || privatefile.Check(filePath) != nil {
		return nil, errors.New("GitHub App private key must be a private bounded regular file")
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("open GitHub App private key: %w", err)
	}
	defer f.Close()
	openedInfo, err := f.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) || privatefile.CheckFile(f) != nil {
		return nil, errors.New("GitHub App private key changed or is not a private regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxGitHubPrivateKeyBytes+1))
	if err != nil || len(raw) < 1 || len(raw) > maxGitHubPrivateKeyBytes {
		return nil, errors.New("GitHub App private key exceeds bounded file size")
	}
	defer clear(raw)
	return parsePrivateKeyPEM(raw)
}

func parsePrivateKeyPEM(raw []byte) (*rsa.PrivateKey, error) {
	if len(raw) == 0 || len(raw) > maxGitHubPrivateKeyBytes {
		return nil, errors.New("GitHub App private key PEM is empty or exceeds size limit")
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("GitHub App private key is not valid PEM")
	}
	key, err := jwt.ParseRSAPrivateKeyFromPEM(pem.EncodeToMemory(block))
	if err != nil {
		return nil, errors.New("GitHub App private key must contain an RSA private key")
	}
	return key, nil
}

func newSafeHTTPClient(seam *http.Client) *http.Client {
	if seam == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.Proxy = nil
		return &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	cp := *seam
	if cp.Timeout <= 0 {
		cp.Timeout = 30 * time.Second
	}
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cp
}

func buildTokenCacheKey(repositories []string, permissions map[string]string) string {
	sortedRepos := append([]string(nil), repositories...)
	sort.Strings(sortedRepos)
	keys := make([]string, 0, len(permissions))
	for k := range permissions {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(strings.Join(sortedRepos, ","))
	b.WriteByte('|')
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(permissions[k])
		b.WriteByte(';')
	}
	return b.String()
}
