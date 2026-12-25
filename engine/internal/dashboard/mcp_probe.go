// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	mcpProbeCacheTTL        = 30 * time.Second
	mcpProbeMaxBodyBytes    = 64 * 1024
	mcpProbeHTTPTimeout     = 3 * time.Second
	mcpWellKnownOAuthPath   = "/.well-known/oauth-protected-resource"
	mcpStreamableHTTPPath   = "/mcp"
	mcpHealthStatusHealthy  = "healthy"
	mcpHealthStatusDegraded = "degraded"
	mcpHealthStatusDown     = "unreachable"
)

// MCPHealthOverview exposes strictly read-only health and RFC 0001 / Cloudflare
// SSE hygiene checks for the hosted MCP Streamable HTTP endpoint.
type MCPHealthOverview struct {
	Enabled             bool      `json:"enabled"`
	BaseURL             string    `json:"base_url"`
	Status              string    `json:"status"`
	Reachable           bool      `json:"reachable"`
	OAuthMetadataOK     bool      `json:"oauth_metadata_ok"`
	OAuthResource       string    `json:"oauth_resource,omitempty"`
	AuthServersCount    int       `json:"auth_servers_count,omitempty"`
	ForwardAuthDetected bool      `json:"forward_auth_detected"`
	MCPAuthFailClosed   bool      `json:"mcp_auth_fail_closed"`
	SSEHeadersOK        bool      `json:"sse_headers_ok"`
	CacheControl        string    `json:"cache_control,omitempty"`
	XAccelBuffering     string    `json:"x_accel_buffering,omitempty"`
	LatencyMS           int64     `json:"latency_ms"`
	CheckedAt           time.Time `json:"checked_at,omitzero"`
	Issues              []string  `json:"issues,omitempty"`
	ProbeError          string    `json:"probe_error,omitempty"`
}

type mcpProbeConfig struct {
	baseURL string
	caFile  string
	client  *http.Client
}

type oauthProtectedResourceDoc struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
}

func newMCPProbeHTTPClient(caFile string) (*http.Client, error) {
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		MaxIdleConns:        2,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 2 * time.Second,
	}
	if caPath := strings.TrimSpace(caFile); caPath != "" {
		pemBytes, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("read mcp probe CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("parse mcp probe CA bundle: no valid certificates")
		}
		tr.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		}
	}
	return &http.Client{
		Timeout:   mcpProbeHTTPTimeout,
		Transport: tr,
		// Never follow redirects so Authentik HTML ForwardAuth 302s are detected directly.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// ProbeMCPHealth performs a strictly read-only probe of a hosted RFC 0001 Mode 3
// MCP Streamable HTTP endpoint, checking RFC 9728 OAuth metadata, zero Authentik
// ForwardAuth HTML interception, fail-closed auth on /mcp, and Cloudflare orange-cloud
// SSE buffering headers (Cache-Control: no-cache, X-Accel-Buffering: no).
func ProbeMCPHealth(ctx context.Context, client *http.Client, rawBaseURL string, now time.Time) MCPHealthOverview {
	base := strings.TrimRight(strings.TrimSpace(rawBaseURL), "/")
	res := MCPHealthOverview{
		Enabled:   base != "",
		BaseURL:   base,
		Status:    mcpHealthStatusDown,
		CheckedAt: now.UTC(),
	}
	if base == "" {
		return res
	}
	parsed, err := url.Parse(base)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		res.ProbeError = "invalid MCP base URL (expected http:// or https://)"
		res.Issues = append(res.Issues, res.ProbeError)
		return res
	}
	if client == nil {
		client, err = newMCPProbeHTTPClient("")
		if err != nil {
			res.ProbeError = err.Error()
			res.Issues = append(res.Issues, res.ProbeError)
			return res
		}
	}
	// Enforce no-redirect policy even if caller supplied a custom http.Client.
	probeClient := *client
	probeClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if probeClient.Timeout <= 0 || probeClient.Timeout > 10*time.Second {
		probeClient.Timeout = mcpProbeHTTPTimeout
	}

	start := time.Now()
	probeOAuthMetadata(ctx, &probeClient, base, &res)
	if res.Reachable {
		probeMCPEndpoint(ctx, &probeClient, base, &res)
	}
	res.LatencyMS = time.Since(start).Milliseconds()

	switch {
	case !res.Reachable:
		res.Status = mcpHealthStatusDown
	case res.ForwardAuthDetected || !res.MCPAuthFailClosed || !res.OAuthMetadataOK || !res.SSEHeadersOK:
		res.Status = mcpHealthStatusDegraded
	default:
		res.Status = mcpHealthStatusHealthy
	}
	return res
}

func probeOAuthMetadata(ctx context.Context, client *http.Client, base string, res *MCPHealthOverview) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+mcpWellKnownOAuthPath, nil)
	if err != nil {
		res.ProbeError = fmt.Sprintf("build oauth metadata request: %v", err)
		res.Issues = append(res.Issues, res.ProbeError)
		return
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ra8-ci-health-probe/1.0")

	resp, err := client.Do(req)
	if err != nil {
		res.ProbeError = fmt.Sprintf("oauth metadata probe failed: %v", err)
		res.Issues = append(res.Issues, res.ProbeError)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, mcpProbeMaxBodyBytes))
	res.Reachable = true

	if isRedirectStatus(resp.StatusCode) || isHTMLResponse(resp.Header.Get("Content-Type"), body) {
		res.ForwardAuthDetected = true
		res.Issues = append(res.Issues, fmt.Sprintf("%s intercepted by HTML/redirect (HTTP %d)", mcpWellKnownOAuthPath, resp.StatusCode))
		return
	}
	if resp.StatusCode != http.StatusOK {
		res.Issues = append(res.Issues, fmt.Sprintf("%s returned HTTP %d (expected 200)", mcpWellKnownOAuthPath, resp.StatusCode))
		return
	}
	var doc oauthProtectedResourceDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		res.Issues = append(res.Issues, fmt.Sprintf("%s returned invalid JSON: %v", mcpWellKnownOAuthPath, err))
		return
	}
	res.OAuthResource = strings.TrimSpace(doc.Resource)
	res.AuthServersCount = len(doc.AuthorizationServers)
	if res.OAuthResource == "" || res.AuthServersCount == 0 {
		res.Issues = append(res.Issues, fmt.Sprintf("%s missing resource or authorization_servers", mcpWellKnownOAuthPath))
		return
	}
	res.OAuthMetadataOK = true
}

func probeMCPEndpoint(ctx context.Context, client *http.Client, base string, res *MCPHealthOverview) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+mcpStreamableHTTPPath, nil)
	if err != nil {
		res.Issues = append(res.Issues, fmt.Sprintf("build mcp probe request: %v", err))
		return
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("User-Agent", "ra8-ci-health-probe/1.0")

	resp, err := client.Do(req)
	if err != nil {
		res.Issues = append(res.Issues, fmt.Sprintf("%s probe failed: %v", mcpStreamableHTTPPath, err))
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))

	res.CacheControl = strings.TrimSpace(resp.Header.Get("Cache-Control"))
	res.XAccelBuffering = strings.TrimSpace(resp.Header.Get("X-Accel-Buffering"))
	res.SSEHeadersOK = hasNoCacheDirective(res.CacheControl) && strings.EqualFold(res.XAccelBuffering, "no")
	if !res.SSEHeadersOK {
		res.Issues = append(res.Issues, fmt.Sprintf(
			"%s missing SSE anti-buffering headers (Cache-Control=%q, X-Accel-Buffering=%q)",
			mcpStreamableHTTPPath, res.CacheControl, res.XAccelBuffering,
		))
	}

	if isRedirectStatus(resp.StatusCode) || isHTMLResponse(resp.Header.Get("Content-Type"), body) {
		res.ForwardAuthDetected = true
		res.Issues = append(res.Issues, fmt.Sprintf("%s intercepted by HTML/redirect (HTTP %d)", mcpStreamableHTTPPath, resp.StatusCode))
		return
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusMethodNotAllowed {
		res.MCPAuthFailClosed = true
		return
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		res.MCPAuthFailClosed = false
		res.Issues = append(res.Issues, fmt.Sprintf("%s accepted unauthenticated request (HTTP %d)", mcpStreamableHTTPPath, resp.StatusCode))
		return
	}
	res.Issues = append(res.Issues, fmt.Sprintf("%s returned unexpected HTTP %d", mcpStreamableHTTPPath, resp.StatusCode))
}

func isRedirectStatus(code int) bool {
	return code == http.StatusMovedPermanently ||
		code == http.StatusFound ||
		code == http.StatusSeeOther ||
		code == http.StatusTemporaryRedirect ||
		code == http.StatusPermanentRedirect
}

func isHTMLResponse(contentType string, body []byte) bool {
	if strings.Contains(strings.ToLower(contentType), "text/html") {
		return true
	}
	trimmed := strings.ToLower(strings.TrimSpace(string(body)))
	return strings.HasPrefix(trimmed, "<!doctype html") || strings.HasPrefix(trimmed, "<html")
}

func hasNoCacheDirective(cacheControl string) bool {
	for _, part := range strings.Split(cacheControl, ",") {
		if strings.EqualFold(strings.TrimSpace(part), "no-cache") {
			return true
		}
	}
	return false
}

func (h *Handler) collectMCPHealth(ctx context.Context, now time.Time) (*MCPHealthOverview, []AlertItem) {
	if h.mcpCfg.baseURL == "" {
		return nil, nil
	}
	h.mcpMu.Lock()
	if h.mcpCached != nil && now.Sub(h.mcpCachedAt) < mcpProbeCacheTTL {
		cp := *h.mcpCached
		h.mcpMu.Unlock()
		return &cp, evaluateMCPAlerts(cp)
	}
	client := h.mcpCfg.client
	h.mcpMu.Unlock()

	if client == nil {
		var err error
		client, err = newMCPProbeHTTPClient(h.mcpCfg.caFile)
		if err != nil {
			res := MCPHealthOverview{
				Enabled:    true,
				BaseURL:    h.mcpCfg.baseURL,
				Status:     mcpHealthStatusDown,
				CheckedAt:  now.UTC(),
				ProbeError: err.Error(),
				Issues:     []string{err.Error()},
			}
			return &res, evaluateMCPAlerts(res)
		}
		h.mcpMu.Lock()
		h.mcpCfg.client = client
		h.mcpMu.Unlock()
	}

	res := ProbeMCPHealth(ctx, client, h.mcpCfg.baseURL, now)
	h.mcpMu.Lock()
	cp := res
	h.mcpCached = &cp
	h.mcpCachedAt = now
	h.mcpMu.Unlock()
	return &res, evaluateMCPAlerts(res)
}

func evaluateMCPAlerts(m MCPHealthOverview) []AlertItem {
	if !m.Enabled {
		return nil
	}
	var alerts []AlertItem
	if !m.Reachable {
		alerts = append(alerts, AlertItem{
			Severity: "critical",
			Category: "mcp_unreachable",
			Provider: "mcp",
			Message:  fmt.Sprintf("hosted MCP endpoint %s is unreachable: %s", m.BaseURL, m.ProbeError),
		})
		return alerts
	}
	if m.ForwardAuthDetected {
		alerts = append(alerts, AlertItem{
			Severity: "critical",
			Category: "mcp_forward_auth_intercept",
			Provider: "mcp",
			Message:  fmt.Sprintf("hosted MCP endpoint %s appears intercepted by HTML/ForwardAuth middleware", m.BaseURL),
		})
	}
	if !m.MCPAuthFailClosed && !m.ForwardAuthDetected {
		alerts = append(alerts, AlertItem{
			Severity: "critical",
			Category: "mcp_auth_bypass",
			Provider: "mcp",
			Message:  fmt.Sprintf("hosted MCP endpoint %s did not fail closed on unauthenticated /mcp request", m.BaseURL),
		})
	}
	if !m.OAuthMetadataOK && !m.ForwardAuthDetected {
		alerts = append(alerts, AlertItem{
			Severity: "warning",
			Category: "mcp_oauth_metadata_invalid",
			Provider: "mcp",
			Message:  fmt.Sprintf("hosted MCP endpoint %s failed RFC 9728 /.well-known/oauth-protected-resource check", m.BaseURL),
		})
	}
	if !m.SSEHeadersOK {
		alerts = append(alerts, AlertItem{
			Severity: "warning",
			Category: "mcp_sse_buffering_risk",
			Provider: "mcp",
			Message:  fmt.Sprintf("hosted MCP endpoint %s missing Cloudflare SSE anti-buffering headers (Cache-Control: no-cache, X-Accel-Buffering: no)", m.BaseURL),
		})
	}
	return alerts
}
