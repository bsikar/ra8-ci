// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package fuzz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"
)

const maxYouTrackResponseBytes = 2 << 20

// YouTrackConfig configures the automated crash-triage bug-filing client.
type YouTrackConfig struct {
	BaseURL    string
	Token      string
	Project    string
	Assignee   string
	SprintName string
	DryRun     bool
	HTTPClient *http.Client
}

// YouTrackClient files deduplicated fuzz crash bugs and attaches reproducer
// inputs and .ra8trace files to YouTrack.
type YouTrackClient struct {
	baseURL    *url.URL
	token      string
	project    string
	assignee   string
	sprintName string
	dryRun     bool
	http       *http.Client
}

// FilingResult describes the action taken for one triaged CrashArtifact.
type FilingResult struct {
	Action      string   `json:"action"`
	IssueID     string   `json:"issue_id,omitempty"`
	Signature   string   `json:"signature"`
	Attachments []string `json:"attachments,omitempty"`
}

// NewYouTrackClient validates cfg and returns a bug-filing client.
func NewYouTrackClient(cfg YouTrackConfig) (*YouTrackClient, error) {
	parsed, err := validateYouTrackURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	project := strings.TrimSpace(cfg.Project)
	if project == "" {
		return nil, errors.New("youtrack project shortName is required")
	}
	token := strings.TrimSpace(cfg.Token)
	if token == "" && !cfg.DryRun {
		return nil, errors.New("youtrack bearer token is required")
	}
	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	var client *http.Client
	if cfg.HTTPClient == nil {
		client = &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: noRedirect,
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 20 * time.Second,
				IdleConnTimeout:       60 * time.Second,
			},
		}
	} else {
		cp := *cfg.HTTPClient
		cp.CheckRedirect = noRedirect
		client = &cp
	}
	return &YouTrackClient{
		baseURL:    parsed,
		token:      token,
		project:    project,
		assignee:   strings.TrimSpace(cfg.Assignee),
		sprintName: strings.TrimSpace(cfg.SprintName),
		dryRun:     cfg.DryRun,
		http:       client,
	}, nil
}

func validateYouTrackURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return nil, errors.New("youtrack base URL must be a valid origin")
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		host := parsed.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, errors.New("non-loopback youtrack base URL must use https")
		}
	default:
		return nil, errors.New("youtrack base URL must use https")
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed, nil
}

type ytSearchIssue struct {
	ID           string          `json:"id"`
	IDReadable   string          `json:"idReadable"`
	Summary      string          `json:"summary"`
	Description  string          `json:"description"`
	CustomFields []ytCustomField `json:"customFields"`
}

type ytCustomField struct {
	Name  string          `json:"name"`
	Value json.RawMessage `json:"value"`
}

func (f ytCustomField) valueName() string {
	var single struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(f.Value, &single); err == nil && single.Name != "" {
		return single.Name
	}
	var multi []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(f.Value, &multi); err == nil && len(multi) > 0 {
		return multi[0].Name
	}
	return ""
}

func isClosedState(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "completed", "done", "canceled", "cancelled", "closed", "resolved", "fixed":
		return true
	default:
		return false
	}
}

// FileOrUpdateCrash searches YouTrack for an open issue carrying crash's
// deduplication signature. If found, it posts a recurrence comment and
// uploads any new attachments; otherwise it creates a new Bug issue and
// attaches the minimized reproducer and .ra8trace.
func (c *YouTrackClient) FileOrUpdateCrash(ctx context.Context, crash CrashArtifact) (FilingResult, error) {
	if c == nil {
		return FilingResult{}, errors.New("youtrack client is nil")
	}
	if strings.TrimSpace(crash.Signature) == "" {
		return FilingResult{}, errors.New("crash artifact signature is required")
	}
	if c.dryRun {
		res := FilingResult{
			Action:    "dry-run",
			Signature: crash.Signature,
		}
		if len(crash.ReproducerBytes) > 0 {
			res.Attachments = append(res.Attachments, attachmentName(crash.ReproducerPath, "reproducer.bin"))
		}
		if len(crash.TraceBytes) > 0 {
			res.Attachments = append(res.Attachments, attachmentName(crash.TracePath, "crash.ra8trace"))
		}
		return res, nil
	}

	existing, found, err := c.findOpenIssue(ctx, crash)
	if err != nil {
		return FilingResult{}, err
	}
	if found {
		if err := c.postRecurrenceComment(ctx, existing.IDReadable, crash); err != nil {
			return FilingResult{}, err
		}
		attached, err := c.uploadCrashAttachments(ctx, existing.IDReadable, crash)
		if err != nil {
			return FilingResult{}, err
		}
		return FilingResult{
			Action:      "commented",
			IssueID:     existing.IDReadable,
			Signature:   crash.Signature,
			Attachments: attached,
		}, nil
	}

	createdID, err := c.createBugIssue(ctx, crash)
	if err != nil {
		return FilingResult{}, err
	}
	attached, err := c.uploadCrashAttachments(ctx, createdID, crash)
	if err != nil {
		return FilingResult{}, err
	}
	return FilingResult{
		Action:      "created",
		IssueID:     createdID,
		Signature:   crash.Signature,
		Attachments: attached,
	}, nil
}

func (c *YouTrackClient) findOpenIssue(ctx context.Context, crash CrashArtifact) (ytSearchIssue, bool, error) {
	query := fmt.Sprintf(`project: %s "%s"`, c.project, crash.Signature)
	u := *c.baseURL
	u.Path = c.baseURL.Path + "/api/issues"
	q := url.Values{}
	q.Set("query", query)
	q.Set("fields", "id,idReadable,summary,description,customFields(name,value(name))")
	u.RawQuery = q.Encode()

	var issues []ytSearchIssue
	if err := c.doJSON(ctx, http.MethodGet, u.String(), nil, &issues); err != nil {
		return ytSearchIssue{}, false, fmt.Errorf("search youtrack crash issues: %w", err)
	}
	marker := crash.SignatureMarker()
	for _, issue := range issues {
		if !strings.Contains(issue.Summary, crash.Signature) &&
			!strings.Contains(issue.Description, marker) &&
			!strings.Contains(issue.Description, crash.Signature) {
			continue
		}
		closed := false
		for _, cf := range issue.CustomFields {
			if strings.EqualFold(cf.Name, "State") && isClosedState(cf.valueName()) {
				closed = true
				break
			}
		}
		if !closed {
			return issue, true, nil
		}
	}
	return ytSearchIssue{}, false, nil
}

func (c *YouTrackClient) createBugIssue(ctx context.Context, crash CrashArtifact) (string, error) {
	summary := fmt.Sprintf("[Fuzz] %s: %s %s", crash.TargetName, truncateOneLine(crash.SummaryLine, 120), crash.SignatureMarker())
	description := formatBugDescription(crash)

	customFields := []map[string]any{
		{"$type": "SingleEnumIssueCustomField", "name": "Type", "value": map[string]any{"name": "Bug"}},
		{"$type": "StateIssueCustomField", "name": "State", "value": map[string]any{"name": "To Do"}},
	}
	if c.assignee != "" {
		customFields = append(customFields, map[string]any{
			"$type": "SingleUserIssueCustomField",
			"name":  "Assignee",
			"value": map[string]any{"login": c.assignee},
		})
	}
	if c.sprintName != "" {
		customFields = append(customFields, map[string]any{
			"$type": "MultiBuildIssueCustomField",
			"name":  "Sprint",
			"value": []map[string]any{{"name": c.sprintName}},
		})
	}

	payload := map[string]any{
		"project":      map[string]any{"shortName": c.project},
		"summary":      summary,
		"description":  description,
		"customFields": customFields,
	}
	u := *c.baseURL
	u.Path = c.baseURL.Path + "/api/issues"
	q := url.Values{}
	q.Set("fields", "id,idReadable")
	u.RawQuery = q.Encode()

	var created struct {
		ID         string `json:"id"`
		IDReadable string `json:"idReadable"`
	}
	if err := c.doJSON(ctx, http.MethodPost, u.String(), payload, &created); err != nil {
		return "", fmt.Errorf("create youtrack bug issue: %w", err)
	}
	if created.IDReadable == "" {
		return "", errors.New("youtrack create issue response missing idReadable")
	}
	return created.IDReadable, nil
}

func (c *YouTrackClient) postRecurrenceComment(ctx context.Context, issueID string, crash CrashArtifact) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Nightly fuzzing observed crash recurrence for `%s`.\n\n", crash.Signature)
	fmt.Fprintf(&b, "- **Target:** `%s` (`%s`)\n", crash.TargetName, crash.TargetKind)
	if crash.Repo != "" {
		fmt.Fprintf(&b, "- **Repository:** `%s`\n", crash.Repo)
	}
	if crash.CommitSHA != "" {
		fmt.Fprintf(&b, "- **Commit:** `%s`\n", crash.CommitSHA)
	}
	if crash.RunID != "" {
		fmt.Fprintf(&b, "- **Run ID:** `%s`\n", crash.RunID)
	}
	fmt.Fprintf(&b, "- **Fault:** `%s` — %s\n", crash.FaultKind, crash.SummaryLine)

	u := *c.baseURL
	u.Path = fmt.Sprintf("%s/api/issues/%s/comments", c.baseURL.Path, url.PathEscape(issueID))
	if err := c.doJSON(ctx, http.MethodPost, u.String(), map[string]string{"text": b.String()}, nil); err != nil {
		return fmt.Errorf("post recurrence comment on %s: %w", issueID, err)
	}
	return nil
}

func (c *YouTrackClient) uploadCrashAttachments(ctx context.Context, issueID string, crash CrashArtifact) ([]string, error) {
	type filePart struct {
		name string
		data []byte
	}
	var parts []filePart
	if len(crash.ReproducerBytes) > 0 {
		parts = append(parts, filePart{
			name: attachmentName(crash.ReproducerPath, "reproducer.bin"),
			data: crash.ReproducerBytes,
		})
	}
	if len(crash.TraceBytes) > 0 {
		parts = append(parts, filePart{
			name: attachmentName(crash.TracePath, "crash.ra8trace"),
			data: crash.TraceBytes,
		})
	}
	if len(parts) == 0 {
		return nil, nil
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	names := make([]string, 0, len(parts))
	for _, p := range parts {
		fw, err := mw.CreateFormFile("files", p.name)
		if err != nil {
			return nil, fmt.Errorf("build attachment form for %s: %w", p.name, err)
		}
		if _, err := fw.Write(p.data); err != nil {
			return nil, fmt.Errorf("write attachment %s: %w", p.name, err)
		}
		names = append(names, p.name)
	}
	if err := mw.Close(); err != nil {
		return nil, fmt.Errorf("finalize attachment multipart body: %w", err)
	}

	u := *c.baseURL
	u.Path = fmt.Sprintf("%s/api/issues/%s/attachments", c.baseURL.Path, url.PathEscape(issueID))
	q := url.Values{}
	q.Set("fields", "id,name")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), &body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", mw.FormDataContentType())

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upload attachments to %s: %w", issueID, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("youtrack attachments returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return names, nil
}

func (c *YouTrackClient) doJSON(ctx context.Context, method, endpoint string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxYouTrackResponseBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > maxYouTrackResponseBytes {
		return errors.New("youtrack response exceeds size limit")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode youtrack JSON: %w", err)
		}
	}
	return nil
}

func formatBugDescription(crash CrashArtifact) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Automated nightly fuzz crash triage detected a failure.\n\n")
	fmt.Fprintf(&b, "- **Dedup Signature:** %s\n", crash.SignatureMarker())
	fmt.Fprintf(&b, "- **Target:** `%s` (`%s`)\n", crash.TargetName, crash.TargetKind)
	if crash.Repo != "" {
		fmt.Fprintf(&b, "- **Repository:** `%s`\n", crash.Repo)
	}
	if crash.CommitSHA != "" {
		fmt.Fprintf(&b, "- **Commit:** `%s`\n", crash.CommitSHA)
	}
	if crash.RunID != "" {
		fmt.Fprintf(&b, "- **Run ID:** `%s`\n", crash.RunID)
	}
	fmt.Fprintf(&b, "- **Fault Kind:** `%s`\n", crash.FaultKind)
	if len(crash.Frames) > 0 {
		b.WriteString("\n### Normalized Stack Frames\n```text\n")
		for _, f := range crash.Frames {
			b.WriteString(f + "\n")
		}
		b.WriteString("```\n")
	}
	if crash.RawLog != "" {
		excerpt := crash.RawLog
		if len(excerpt) > 4096 {
			excerpt = excerpt[:4096] + "\n...(truncated)"
		}
		b.WriteString("\n### Crash Log Excerpt\n```text\n" + excerpt + "\n```\n")
	}
	return b.String()
}

func attachmentName(path, fallback string) string {
	base := filepath.Base(strings.TrimSpace(path))
	if base == "" || base == "." || base == string(filepath.Separator) {
		return fallback
	}
	return base
}

func truncateOneLine(s string, max int) string {
	clean := strings.Join(strings.Fields(s), " ")
	if len(clean) <= max {
		return clean
	}
	if max <= 3 {
		return clean[:max]
	}
	return clean[:max-3] + "..."
}
