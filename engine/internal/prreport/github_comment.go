// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package prreport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultGitHubAPIBase  = "https://api.github.com"
	githubAPIVersion      = "2022-11-28"
	maxGitHubRespBytes    = 2 << 20
	maxErrorBodyBytes     = 512
	maxBodyDrainBytes     = 4096
	defaultGitHubTimeout  = 30 * time.Second
	maxCommentSearchPages = 10
)

func safeGitHubClient(seam *http.Client) *http.Client {
	if seam == nil {
		return &http.Client{
			Timeout: defaultGitHubTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	cp := *seam
	if cp.Timeout <= 0 {
		cp.Timeout = defaultGitHubTimeout
	}
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cp
}

func truncateErrorBody(raw []byte) string {
	s := strings.TrimSpace(string(raw))
	if len(s) > maxErrorBodyBytes {
		return s[:maxErrorBodyBytes] + "...(truncated)"
	}
	return s
}

// GitHubCommentConfig configures PR comment publishing via the GitHub REST API.
type GitHubCommentConfig struct {
	APIBaseURL string
	Token      string
	DryRun     bool
	HTTPClient *http.Client
}

// CommentResult describes the PR comment created, updated, or previewed.
type CommentResult struct {
	Action    string `json:"action"`
	CommentID int64  `json:"comment_id,omitempty"`
	HTMLURL   string `json:"html_url,omitempty"`
	Body      string `json:"body"`
}

type githubIssueComment struct {
	ID      int64  `json:"id"`
	Body    string `json:"body"`
	HTMLURL string `json:"html_url"`
}

// UpsertPRComment renders report and creates or updates the single bot-managed
// comment on report.Repository PR #report.PRNumber.
func UpsertPRComment(ctx context.Context, cfg GitHubCommentConfig, report Report) (CommentResult, error) {
	if ctx == nil {
		return CommentResult{}, errors.New("context is required")
	}
	owner, repo, err := splitRepoSlug(report.Repository)
	if err != nil {
		return CommentResult{}, err
	}
	if report.PRNumber <= 0 {
		return CommentResult{}, errors.New("pr_number must be positive")
	}
	body := renderMarkdown(report)
	if cfg.DryRun {
		return CommentResult{Action: "dry-run", Body: body}, nil
	}
	if strings.TrimSpace(cfg.Token) == "" {
		return CommentResult{}, errors.New("github bearer token is required")
	}
	baseRaw := strings.TrimSpace(cfg.APIBaseURL)
	if baseRaw == "" {
		baseRaw = defaultGitHubAPIBase
	}
	baseURL, err := validateGitHubOrigin(baseRaw)
	if err != nil {
		return CommentResult{}, err
	}
	client := safeGitHubClient(cfg.HTTPClient)

	existingID, err := findExistingComment(ctx, client, baseURL, cfg.Token, owner, repo, report.PRNumber)
	if err != nil {
		return CommentResult{}, err
	}

	payload, err := json.Marshal(map[string]string{"body": body})
	if err != nil {
		return CommentResult{}, fmt.Errorf("marshal github comment payload: %w", err)
	}
	var method, endpoint, action string
	if existingID > 0 {
		method = http.MethodPatch
		action = "updated"
		u := *baseURL
		u.Path = fmt.Sprintf("%s/repos/%s/%s/issues/comments/%d", baseURL.Path, url.PathEscape(owner), url.PathEscape(repo), existingID)
		endpoint = u.String()
	} else {
		method = http.MethodPost
		action = "created"
		u := *baseURL
		u.Path = fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments", baseURL.Path, url.PathEscape(owner), url.PathEscape(repo), report.PRNumber)
		endpoint = u.String()
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
	if err != nil {
		return CommentResult{}, err
	}
	setGitHubHeaders(req, cfg.Token, true)
	resp, err := client.Do(req)
	if err != nil {
		return CommentResult{}, fmt.Errorf("publish github PR comment: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBodyDrainBytes))
		_ = resp.Body.Close()
	}()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubRespBytes+1))
	if err != nil {
		return CommentResult{}, err
	}
	if len(raw) > maxGitHubRespBytes {
		return CommentResult{}, errors.New("github comment response exceeds size limit")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return CommentResult{}, fmt.Errorf("github comment API returned HTTP %d: %s", resp.StatusCode, truncateErrorBody(raw))
	}
	var saved githubIssueComment
	if err := json.Unmarshal(raw, &saved); err != nil {
		return CommentResult{}, fmt.Errorf("decode github comment response: %w", err)
	}
	return CommentResult{
		Action:    action,
		CommentID: saved.ID,
		HTMLURL:   saved.HTMLURL,
		Body:      body,
	}, nil
}

func findExistingComment(
	ctx context.Context,
	client *http.Client,
	baseURL *url.URL,
	token, owner, repo string,
	prNumber int,
) (int64, error) {
	for page := 1; page <= maxCommentSearchPages; page++ {
		u := *baseURL
		u.Path = fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments", baseURL.Path, url.PathEscape(owner), url.PathEscape(repo), prNumber)
		q := url.Values{}
		q.Set("per_page", "100")
		q.Set("page", fmt.Sprint(page))
		u.RawQuery = q.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return 0, err
		}
		setGitHubHeaders(req, token, false)
		resp, err := client.Do(req)
		if err != nil {
			return 0, fmt.Errorf("list PR comments: %w", err)
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxGitHubRespBytes+1))
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBodyDrainBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			return 0, readErr
		}
		if len(raw) > maxGitHubRespBytes {
			return 0, errors.New("github comment list exceeds size limit")
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return 0, fmt.Errorf("list PR comments returned HTTP %d: %s", resp.StatusCode, truncateErrorBody(raw))
		}
		var comments []githubIssueComment
		if err := json.Unmarshal(raw, &comments); err != nil {
			return 0, fmt.Errorf("decode PR comments: %w", err)
		}
		for _, c := range comments {
			if strings.Contains(c.Body, CommentMarker) {
				return c.ID, nil
			}
		}
		if len(comments) < 100 {
			break
		}
	}
	return 0, nil
}

func setGitHubHeaders(req *http.Request, token string, hasJSON bool) {
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	if hasJSON {
		req.Header.Set("Content-Type", "application/json")
	}
}

func splitRepoSlug(slug string) (string, string, error) {
	parts := strings.Split(strings.TrimSpace(slug), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" ||
		parts[0] == "." || parts[0] == ".." || parts[1] == "." || parts[1] == ".." {
		return "", "", fmt.Errorf("repository must be owner/repo, got %q", slug)
	}
	return parts[0], parts[1], nil
}

func validateGitHubOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, errors.New("github API base URL must be a valid origin")
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, errors.New("non-loopback github API URL must use https")
		}
	default:
		return nil, errors.New("github API base URL must use https")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u, nil
}
