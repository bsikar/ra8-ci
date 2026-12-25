// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxMetadataResponse          = 1 << 20
	githubAPIVersion             = "2022-11-28"
	maxMetadataRequestAttempts   = 3
	maxMetadataJobLookupAttempts = 4
	metadataJobLookupBaseDelay   = 250 * time.Millisecond
	maxMetadataCacheEntries      = 512
)

var repositoryPart = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)

// JobMetadata is obtained independently from GitHub's Actions API and is used
// to bind a queued scale-set job to a precise workflow attempt and source SHA.
type JobMetadata struct {
	WorkflowAttempt int
	CommitSHA       string
	JobID           string
	ActionsJobID    int64
	WorkflowRunID   int64
	Repository      string
	BaseBranch      string
}

// MetadataConfig grants read-only Actions access to one repository. APIBaseURL
// is restricted to the public https://api.github.com origin.
type MetadataConfig struct {
	APIBaseURL     string
	AppClientID    string
	InstallationID int64
	PrivateKeyFile string
	Owner          string
	Repository     string
	// httpClient is an internal deterministic-test seam; production callers use direct transport.
	httpClient *http.Client
}

// MetadataResolver fetches trusted workflow-run metadata with a repository-
// scoped, read-only GitHub App installation token.
type metadataCacheKey struct {
	workflowRunID int64
	workflowRef   string
	eventName     string
	displayName   string
}

type MetadataResolver struct {
	config MetadataConfig
	apiURL *url.URL
	client *http.Client
	tokens *appInstallation

	sleep      func(context.Context, time.Duration) error
	cacheMu    sync.Mutex
	cache      map[metadataCacheKey]JobMetadata
	cacheOrder []metadataCacheKey
	cacheHead  int
}

type installationTokenRequest struct {
	Repositories []string          `json:"repositories"`
	Permissions  map[string]string `json:"permissions"`
}

type installationTokenResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

type workflowRunResponse struct {
	ID         int64  `json:"id"`
	RunAttempt int    `json:"run_attempt"`
	HeadSHA    string `json:"head_sha"`
	HeadBranch string `json:"head_branch"`
	Path       string `json:"path"`
	Event      string `json:"event"`
	Repository struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
	} `json:"repository"`
	PullRequests []workflowRunPullRequest `json:"pull_requests"`
}

type workflowRunPullRequest struct {
	Number int64 `json:"number"`
	Head   struct {
		Ref  string `json:"ref"`
		SHA  string `json:"sha"`
		Repo struct {
			ID int64 `json:"id"`
		} `json:"repo"`
	} `json:"head"`
	Base struct {
		Ref  string `json:"ref"`
		Repo struct {
			ID int64 `json:"id"`
		} `json:"repo"`
	} `json:"base"`
}

// matchesPullRequestWorkflow binds a PR's @refs/pull/<N>/merge workflow
// execution to a single same-repository pull request and returns its base branch.
func (r workflowRunResponse) matchesPullRequestWorkflow(prNumber int64) (string, bool) {
	if r.Event != "pull_request" || prNumber <= 0 || len(r.PullRequests) != 1 || r.Repository.ID <= 0 {
		return "", false
	}
	pr := r.PullRequests[0]
	if pr.Number != prNumber || pr.Base.Repo.ID != r.Repository.ID || pr.Head.Repo.ID != r.Repository.ID ||
		pr.Base.Ref == "" || pr.Head.Ref == "" || pr.Head.Ref != r.HeadBranch {
		return "", false
	}
	return pr.Base.Ref, true
}

// matchesWorkflowBranch binds a PR's base to the trusted workflow branch
// while independently checking that its head identifies this Actions run.
func (r workflowRunResponse) matchesWorkflowBranch(branch string) bool {
	if r.Event != "pull_request" {
		return r.HeadBranch == branch
	}
	if len(r.PullRequests) != 1 || r.Repository.ID <= 0 {
		return false
	}
	pr := r.PullRequests[0]
	return pr.Number > 0 && pr.Base.Repo.ID == r.Repository.ID &&
		pr.Base.Ref == branch && pr.Head.Ref != "" && pr.Head.Ref == r.HeadBranch &&
		strings.EqualFold(pr.Head.SHA, r.HeadSHA)
}

type workflowJobsResponse struct {
	TotalCount int `json:"total_count"`
	Jobs       []struct {
		ID         int64  `json:"id"`
		RunID      int64  `json:"run_id"`
		Name       string `json:"name"`
		HeadSHA    string `json:"head_sha"`
		HeadBranch string `json:"head_branch"`
	} `json:"jobs"`
}

// NewMetadataResolver validates and loads the App key without contacting GitHub.
func NewMetadataResolver(config MetadataConfig) (*MetadataResolver, error) {
	apiURL, err := validAppAPIOrigin(config.APIBaseURL)
	if err != nil {
		return nil, err
	}
	if config.APIBaseURL == "" {
		config.APIBaseURL = "https://api.github.com"
	}
	if config.AppClientID == "" || len(config.AppClientID) > 256 || config.InstallationID <= 0 ||
		config.PrivateKeyFile == "" || !ownerName.MatchString(config.Owner) || !repositoryPart.MatchString(config.Repository) {
		return nil, errors.New("invalid GitHub metadata resolver configuration")
	}
	privateKey, err := loadAppPrivateKey(config.PrivateKeyFile)
	if err != nil {
		return nil, err
	}
	client := appHTTPClient(config.httpClient)
	return &MetadataResolver{config: config, apiURL: apiURL, client: client, tokens: &appInstallation{
		apiURL: apiURL, key: privateKey, client: client,
		clientID: config.AppClientID, installationID: config.InstallationID,
		repository: config.Repository, permissions: map[string]string{"actions": "read"},
	}}, nil
}

// Resolve fetches the workflow run and checks its repo/ref/event/source against
// the scale-set message before returning immutable run metadata.
func (r *MetadataResolver) Resolve(ctx context.Context, job Job) (JobMetadata, error) {
	if r == nil || ctx == nil || job.Owner != r.config.Owner || job.Repository != r.config.Repository ||
		job.WorkflowRunID <= 0 || job.JobID == "" || len(job.JobID) > 256 || job.DisplayName == "" || job.EventName == "" {
		return JobMetadata{}, rejectJob(errors.New("invalid or foreign scale-set job metadata request"))
	}
	workflowPath, branch, ok := parseWorkflowRef(job.WorkflowRef, job.Owner, job.Repository)
	var prNumber int64
	if !ok && job.EventName == "pull_request" {
		workflowPath, prNumber, ok = parsePullRequestWorkflowRef(job.WorkflowRef, job.Owner, job.Repository)
	}
	if !ok {
		return JobMetadata{}, rejectJob(errors.New("scale-set workflow reference is not an exact branch or PR merge ref"))
	}
	if cached, hit := r.lookupCachedMetadata(job); hit {
		return cached, nil
	}
	token, err := r.installationToken(ctx)
	if err != nil {
		return JobMetadata{}, err
	}
	for attempt := 0; attempt < maxMetadataJobLookupAttempts; attempt++ {
		run, actionsJobID, baseBranch, err := r.resolveWorkflowRunAndJob(ctx, token, job, workflowPath, branch, prNumber)
		if err != nil {
			return JobMetadata{}, err
		}
		if actionsJobID > 0 {
			meta := JobMetadata{WorkflowAttempt: run.RunAttempt, CommitSHA: strings.ToLower(run.HeadSHA),
				JobID: job.JobID, ActionsJobID: actionsJobID, WorkflowRunID: run.ID, Repository: run.Repository.FullName, BaseBranch: baseBranch}
			r.storeCachedMetadata(job, meta)
			return meta, nil
		}
		// GitHub can deliver a scale-set JobAssigned message tens of milliseconds
		// before its REST workflow-jobs index includes the job.
		if attempt < maxMetadataJobLookupAttempts-1 {
			backoff := metadataJobLookupBaseDelay << attempt
			if err := r.waitForRetry(ctx, backoff); err != nil {
				return JobMetadata{}, err
			}
		}
	}
	return JobMetadata{}, rejectJob(errors.New("GitHub workflow attempt does not contain the scale-set job"))
}

func (r *MetadataResolver) resolveWorkflowRunAndJob(ctx context.Context, token string, job Job, workflowPath, branch string, prNumber int64) (workflowRunResponse, int64, string, error) {
	endpoint := *r.apiURL
	endpoint.Path = path.Join(endpoint.Path, "repos", job.Owner, job.Repository, "actions", "runs", fmt.Sprint(job.WorkflowRunID))
	response, err := r.doRequestWithRetry(ctx, func() (*http.Request, error) {
		return newMetadataGETRequest(ctx, endpoint.String(), token, "build GitHub workflow metadata request")
	})
	if err != nil {
		return workflowRunResponse{}, 0, "", fmt.Errorf("fetch GitHub workflow metadata: %w", err)
	}
	defer drainAndCloseBody(response.Body)
	if response.StatusCode != http.StatusOK {
		metaErr := fmt.Errorf("GitHub workflow metadata returned HTTP %d", response.StatusCode)
		if response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusGone {
			return workflowRunResponse{}, 0, "", rejectJob(metaErr)
		}
		return workflowRunResponse{}, 0, "", metaErr
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxMetadataResponse+1))
	if err != nil || len(body) > maxMetadataResponse {
		return workflowRunResponse{}, 0, "", errors.New("GitHub workflow metadata response is unreadable or too large")
	}
	var run workflowRunResponse
	if err := json.Unmarshal(body, &run); err != nil {
		return workflowRunResponse{}, 0, "", errors.New("GitHub workflow metadata response is invalid")
	}
	baseBranch := branch
	matchedBranch := false
	if prNumber > 0 {
		baseBranch, matchedBranch = run.matchesPullRequestWorkflow(prNumber)
	} else {
		matchedBranch = run.matchesWorkflowBranch(branch)
	}
	if run.ID != job.WorkflowRunID || run.RunAttempt < 1 || run.Repository.FullName != job.Owner+"/"+job.Repository ||
		run.Event != job.EventName || !matchedBranch || path.Clean(strings.SplitN(run.Path, "@", 2)[0]) != workflowPath ||
		!validCommitSHA(run.HeadSHA) {
		return workflowRunResponse{}, 0, "", rejectJob(errors.New("GitHub workflow metadata does not match the scale-set job"))
	}
	actionsJobID, err := r.findWorkflowJob(ctx, token, job, run)
	if err != nil {
		return workflowRunResponse{}, 0, "", err
	}
	return run, actionsJobID, baseBranch, nil
}

func (r *MetadataResolver) findWorkflowJob(ctx context.Context, token string, job Job, run workflowRunResponse) (int64, error) {
	var found int64
	for page := 1; page <= 10; page++ {
		endpoint := *r.apiURL
		endpoint.Path = path.Join(endpoint.Path, "repos", job.Owner, job.Repository, "actions", "runs", fmt.Sprint(run.ID), "attempts", fmt.Sprint(run.RunAttempt), "jobs")
		query := endpoint.Query()
		query.Set("per_page", "100")
		query.Set("page", fmt.Sprint(page))
		endpoint.RawQuery = query.Encode()
		response, err := r.doRequestWithRetry(ctx, func() (*http.Request, error) {
			return newMetadataGETRequest(ctx, endpoint.String(), token, "build GitHub workflow jobs request")
		})
		if err != nil {
			return 0, fmt.Errorf("fetch GitHub workflow jobs: %w", err)
		}
		if response.StatusCode != http.StatusOK {
			drainAndCloseBody(response.Body)
			return 0, fmt.Errorf("GitHub workflow jobs returned HTTP %d", response.StatusCode)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, maxMetadataResponse+1))
		drainAndCloseBody(response.Body)
		if readErr != nil || len(body) > maxMetadataResponse {
			return 0, errors.New("GitHub workflow jobs response is unreadable or too large")
		}
		var jobs workflowJobsResponse
		if err := json.Unmarshal(body, &jobs); err != nil || jobs.TotalCount < 0 || jobs.TotalCount > 1000 || len(jobs.Jobs) > 100 {
			return 0, errors.New("GitHub workflow jobs response is invalid or exceeds supported bounds")
		}
		for _, candidate := range jobs.Jobs {
			if candidate.ID > 0 && candidate.RunID == run.ID && candidate.Name == job.DisplayName &&
				candidate.HeadBranch == run.HeadBranch && strings.EqualFold(candidate.HeadSHA, run.HeadSHA) {
				if found != 0 && found != candidate.ID {
					return 0, errors.New("scale-set job is ambiguous in its workflow attempt")
				}
				found = candidate.ID
			}
		}
		if len(jobs.Jobs) == 0 || page*100 >= jobs.TotalCount {
			return found, nil
		}
	}
	return 0, errors.New("GitHub workflow attempt has more than 1000 jobs")
}

func parseWorkflowRef(ref, owner, repository string) (string, string, bool) {
	prefix := owner + "/" + repository + "/"
	if !strings.HasPrefix(ref, prefix) {
		return "", "", false
	}
	parts := strings.SplitN(strings.TrimPrefix(ref, prefix), "@", 2)
	if len(parts) != 2 || !strings.HasPrefix(parts[0], ".github/workflows/") ||
		strings.Contains(parts[0], "..") || !strings.HasPrefix(parts[1], "refs/heads/") {
		return "", "", false
	}
	branch := strings.TrimPrefix(parts[1], "refs/heads/")
	if branch == "" || strings.ContainsAny(branch, " \t\r\n") || path.Clean(parts[0]) != parts[0] {
		return "", "", false
	}
	return parts[0], branch, true
}

// ResolvePullRequestBaseBranch returns the verified base branch for a same-repo
// pull_request scale-set job from the authoritative GitHub Actions API.
func (r *MetadataResolver) ResolvePullRequestBaseBranch(ctx context.Context, job Job) (string, error) {
	meta, err := r.Resolve(ctx, job)
	if err != nil {
		return "", err
	}
	if meta.BaseBranch == "" {
		return "", rejectJob(errors.New("pull_request metadata did not resolve a base branch"))
	}
	return meta.BaseBranch, nil
}

func parsePullRequestWorkflowRef(ref, owner, repository string) (string, int64, bool) {
	prefix := owner + "/" + repository + "/"
	if !strings.HasPrefix(ref, prefix) {
		return "", 0, false
	}
	parts := strings.SplitN(strings.TrimPrefix(ref, prefix), "@", 2)
	if len(parts) != 2 || !strings.HasPrefix(parts[0], ".github/workflows/") ||
		strings.Contains(parts[0], "..") || strings.ContainsAny(parts[0], " \t\r\n") || path.Clean(parts[0]) != parts[0] {
		return "", 0, false
	}
	if !strings.HasPrefix(parts[1], "refs/pull/") || !strings.HasSuffix(parts[1], "/merge") {
		return "", 0, false
	}
	rawNum := strings.TrimSuffix(strings.TrimPrefix(parts[1], "refs/pull/"), "/merge")
	if rawNum == "" || rawNum[0] == '0' {
		return "", 0, false
	}
	prNumber, err := strconv.ParseInt(rawNum, 10, 64)
	if err != nil || prNumber <= 0 {
		return "", 0, false
	}
	return parts[0], prNumber, true
}

func validCommitSHA(value string) bool {
	if len(value) != 40 {
		return false
	}
	for _, char := range value {
		if !(char >= '0' && char <= '9' || char >= 'a' && char <= 'f' || char >= 'A' && char <= 'F') {
			return false
		}
	}
	return true
}

// installationToken returns the resolver's read-only Actions token. The
// minting itself lives in appInstallation so the check-run publisher's
// checks:write token is minted the same way and differs only in permissions.
func (r *MetadataResolver) installationToken(ctx context.Context) (string, error) {
	return r.tokens.accessToken(ctx)
}

func newMetadataGETRequest(ctx context.Context, endpoint, token, buildErrMsg string) (*http.Request, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, errors.New(buildErrMsg)
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	return request, nil
}

const maxMetadataRetryAfter = 10 * time.Second

func isRetryableMetadataStatus(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func metadataRetryBackoff(resp *http.Response, attempt int) time.Duration {
	backoff := time.Second << attempt
	if resp == nil {
		return backoff
	}
	raw := strings.TrimSpace(resp.Header.Get("Retry-After"))
	if raw == "" {
		return backoff
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		d := time.Duration(secs) * time.Second
		if d > maxMetadataRetryAfter {
			return maxMetadataRetryAfter
		}
		return d
	}
	return backoff
}

// doRequestWithRetry executes up to maxMetadataRequestAttempts GET attempts with
// bounded backoff (respecting Retry-After on 429) on transport errors or 429/500/502/503/504.
func (r *MetadataResolver) doRequestWithRetry(ctx context.Context, buildReq func() (*http.Request, error)) (*http.Response, error) {
	for attempt := 0; attempt < maxMetadataRequestAttempts; attempt++ {
		request, err := buildReq()
		if err != nil {
			return nil, err
		}
		response, err := r.client.Do(request)
		if err == nil && !isRetryableMetadataStatus(response.StatusCode) {
			return response, nil
		}
		backoff := time.Second << attempt
		if err == nil {
			if attempt == maxMetadataRequestAttempts-1 {
				return response, nil
			}
			backoff = metadataRetryBackoff(response, attempt)
			drainAndCloseBody(response.Body)
		} else if ctx.Err() != nil || attempt == maxMetadataRequestAttempts-1 {
			return nil, err
		}
		if err := r.waitForRetry(ctx, backoff); err != nil {
			return nil, err
		}
	}
	return nil, errors.New("exhausted GitHub metadata request attempts")
}

func drainAndCloseBody(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 4096))
	_ = body.Close()
}

func (r *MetadataResolver) waitForRetry(ctx context.Context, d time.Duration) error {
	if r != nil && r.sleep != nil {
		return r.sleep(ctx, d)
	}
	timer := time.NewTimer(d)
	select {
	case <-ctx.Done():
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func metadataCacheKeyForJob(job Job) metadataCacheKey {
	return metadataCacheKey{
		workflowRunID: job.WorkflowRunID,
		workflowRef:   job.WorkflowRef,
		eventName:     job.EventName,
		displayName:   job.DisplayName,
	}
}

func (r *MetadataResolver) lookupCachedMetadata(job Job) (JobMetadata, bool) {
	key := metadataCacheKeyForJob(job)
	r.cacheMu.Lock()
	defer r.cacheMu.Unlock()
	if r.cache == nil {
		return JobMetadata{}, false
	}
	cached, ok := r.cache[key]
	if !ok {
		return JobMetadata{}, false
	}
	cached.JobID = job.JobID
	return cached, true
}

func (r *MetadataResolver) storeCachedMetadata(job Job, meta JobMetadata) {
	if meta.ActionsJobID <= 0 {
		return
	}
	key := metadataCacheKeyForJob(job)
	cached := meta
	cached.JobID = ""
	r.cacheMu.Lock()
	defer r.cacheMu.Unlock()
	if r.cache == nil {
		r.cache = make(map[metadataCacheKey]JobMetadata, maxMetadataCacheEntries)
	}
	if _, exists := r.cache[key]; exists {
		r.cache[key] = cached
		return
	}
	if len(r.cacheOrder) < maxMetadataCacheEntries {
		r.cacheOrder = append(r.cacheOrder, key)
	} else {
		delete(r.cache, r.cacheOrder[r.cacheHead])
		r.cacheOrder[r.cacheHead] = key
		cacheNext := (r.cacheHead + 1) % maxMetadataCacheEntries
		r.cacheHead = cacheNext
	}
	r.cache[key] = cached
}
