// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/mtls"
)

// DefaultAppRoleSecretIDWarnThreshold is the default remaining-TTL threshold
// below which an OpenBao AppRole secret_id triggers a warning/alert.
const DefaultAppRoleSecretIDWarnThreshold = 7 * 24 * time.Hour

const (
	// AppRoleSecretIDFresh indicates remaining TTL meets or exceeds the warning
	// threshold (or the secret_id is non-expiring).
	AppRoleSecretIDFresh = "fresh"
	// AppRoleSecretIDExpiring indicates remaining TTL is positive but below the
	// warning threshold.
	AppRoleSecretIDExpiring = "expiring"
	// AppRoleSecretIDExpired indicates the secret_id is past expiration or the
	// lookup endpoint returned HTTP 404.
	AppRoleSecretIDExpired = "expired"
)

var appRoleNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,256}$`)
var appRoleAccessorPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,256}$`)

// AppRoleSecretIDTTLConfig holds operator-owned locations and TLS pinning used
// to query remaining TTL for an OpenBao/Vault AppRole secret_id without ever
// logging or returning the secret_id value.
type AppRoleSecretIDTTLConfig struct {
	Address              string
	AuthMount            string
	RoleName             string
	SecretIDFile         string
	SecretIDAccessorFile string
	Token                *AppRoleToken
	TokenFile            string
	CAFile               string
	Timeout              time.Duration
	WarnThreshold        time.Duration
	Now                  func() time.Time
}

// AppRoleSecretIDStatus reports the non-secret lifecycle status returned by an
// OpenBao AppRole secret_id lookup. It intentionally carries no secret_id.
type AppRoleSecretIDStatus struct {
	RoleName        string        `json:"role_name"`
	State           string        `json:"state"`
	ExpiresAt       time.Time     `json:"expires_at,omitempty"`
	Remaining       time.Duration `json:"remaining"`
	WarnThreshold   time.Duration `json:"warn_threshold"`
	SecretIDNumUses int           `json:"secret_id_num_uses,omitempty"`
	SecretIDTTL     int           `json:"secret_id_ttl,omitempty"`
	NonExpiring     bool          `json:"non_expiring,omitempty"`
	Accessor        string        `json:"secret_id_accessor,omitempty"`
	HTTPStatus      int           `json:"http_status,omitempty"`
}

// Warning reports whether operators should be alerted to rotate this secret_id.
func (s AppRoleSecretIDStatus) Warning() bool {
	return s.State == AppRoleSecretIDExpiring || s.State == AppRoleSecretIDExpired
}

// String formats safe metadata without ever exposing credentials.
func (s AppRoleSecretIDStatus) String() string {
	if s.NonExpiring {
		return fmt.Sprintf("AppRoleSecretIDStatus{role=%s state=%s non_expiring=true}", s.RoleName, s.State)
	}
	return fmt.Sprintf("AppRoleSecretIDStatus{role=%s state=%s remaining=%s warn_threshold=%s http_status=%d}",
		s.RoleName, s.State, s.Remaining.Round(time.Second), s.WarnThreshold.Round(time.Second), s.HTTPStatus)
}

// LogFields returns structured alert/log fields with no secret values.
func (s AppRoleSecretIDStatus) LogFields() map[string]any {
	event := "openbao_secret_id_ok"
	switch s.State {
	case AppRoleSecretIDExpiring:
		event = "openbao_secret_id_expiring"
	case AppRoleSecretIDExpired:
		event = "openbao_secret_id_expired"
	}
	fields := map[string]any{
		"event":                  event,
		"role_name":              s.RoleName,
		"state":                  s.State,
		"remaining_seconds":      int64(s.Remaining.Seconds()),
		"warn_threshold_seconds": int64(s.WarnThreshold.Seconds()),
		"non_expiring":           s.NonExpiring,
	}
	if !s.ExpiresAt.IsZero() {
		fields["expires_at"] = s.ExpiresAt.UTC().Format(time.RFC3339)
	}
	if s.Accessor != "" {
		fields["secret_id_accessor"] = s.Accessor
	}
	if s.HTTPStatus != 0 {
		fields["http_status"] = s.HTTPStatus
	}
	return fields
}

type appRoleSecretIDLookupResponse struct {
	Data *struct {
		SecretIDAccessor string `json:"secret_id_accessor"`
		SecretIDNumUses  int    `json:"secret_id_num_uses"`
		SecretIDTTL      int    `json:"secret_id_ttl"`
		CreationTime     string `json:"creation_time"`
		ExpirationTime   string `json:"expiration_time"`
	} `json:"data"`
}

func resolveLookupToken(config AppRoleSecretIDTTLConfig) ([]byte, error) {
	if config.Token != nil {
		if len(config.Token.value) < 16 || !vaultTokenPattern.Match(config.Token.value) {
			return nil, errors.New("AppRole token is unavailable")
		}
		tok := make([]byte, len(config.Token.value))
		copy(tok, config.Token.value)
		return tok, nil
	}
	if config.TokenFile == "" {
		return nil, errors.New("AppRole TTL lookup requires Token or TokenFile")
	}
	raw, err := readRegularFile(config.TokenFile, 4096, true)
	if err != nil {
		return nil, fmt.Errorf("read AppRole lookup token: %w", err)
	}
	trimmed := bytes.TrimSpace(raw)
	if !vaultTokenPattern.Match(trimmed) {
		clear(raw)
		return nil, errors.New("AppRole lookup token file has invalid contents")
	}
	tok := make([]byte, len(trimmed))
	copy(tok, trimmed)
	clear(raw)
	return tok, nil
}

func buildAppRoleLookupRequest(
	ctx context.Context,
	address *url.URL,
	config AppRoleSecretIDTTLConfig,
	token []byte,
) (*http.Request, []byte, error) {
	var (
		subpath string
		body    []byte
		err     error
	)
	if config.SecretIDAccessorFile != "" {
		raw, readErr := readRegularFile(config.SecretIDAccessorFile, 4096, true)
		if readErr != nil {
			return nil, nil, fmt.Errorf("read AppRole secret_id accessor: %w", readErr)
		}
		defer clear(raw)
		accessor := strings.TrimSpace(string(raw))
		if !appRoleAccessorPattern.MatchString(accessor) {
			return nil, nil, errors.New("AppRole secret_id accessor file has invalid contents")
		}
		subpath = "secret-id-accessor/lookup"
		body, err = json.Marshal(struct {
			SecretIDAccessor string `json:"secret_id_accessor"`
		}{SecretIDAccessor: accessor})
	} else {
		raw, readErr := readRegularFile(config.SecretIDFile, 4096, true)
		if readErr != nil {
			return nil, nil, fmt.Errorf("read AppRole secret ID: %w", readErr)
		}
		defer clear(raw)
		secretID := strings.TrimSpace(string(raw))
		if !appRoleSecretPattern.MatchString(secretID) {
			return nil, nil, errors.New("AppRole credential file has invalid contents")
		}
		subpath = "secret-id/lookup"
		body, err = json.Marshal(struct {
			SecretID string `json:"secret_id"`
		}{SecretID: secretID})
	}
	if err != nil {
		clear(body)
		return nil, nil, errors.New("encode AppRole secret-id lookup request")
	}
	lookupURL := *address
	lookupURL.Path = path.Join(
		strings.TrimRight(address.Path, "/"),
		"v1", config.AuthMount, "role", config.RoleName, subpath,
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, lookupURL.String(), bytes.NewReader(body))
	if err != nil {
		clear(body)
		return nil, nil, errors.New("create AppRole secret-id lookup request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Token", string(token))
	return req, body, nil
}

// LookupAppRoleSecretIDStatus calls OpenBao's secret-id/lookup (or
// secret-id-accessor/lookup when SecretIDAccessorFile is set) and classifies
// remaining TTL against WarnThreshold (default 7 days). HTTP 404 is returned
// as State=expired with a nil error so callers can alert without losing status.
func LookupAppRoleSecretIDStatus(ctx context.Context, config AppRoleSecretIDTTLConfig) (AppRoleSecretIDStatus, error) {
	if ctx == nil || strings.TrimSpace(config.Address) != config.Address ||
		!appRoleMountPattern.MatchString(config.AuthMount) ||
		!appRoleNamePattern.MatchString(config.RoleName) ||
		config.RoleName == "." || config.RoleName == ".." ||
		config.CAFile == "" ||
		(config.SecretIDFile == "" && config.SecretIDAccessorFile == "") {
		return AppRoleSecretIDStatus{}, errors.New("invalid AppRole secret-id lookup configuration")
	}
	address, err := url.Parse(config.Address)
	if err != nil || address.Scheme != "https" || address.Hostname() == "" ||
		address.Port() == "" || address.User != nil || address.RawQuery != "" ||
		address.Fragment != "" || personalAppRoleHost(address.Hostname()) {
		return AppRoleSecretIDStatus{}, errors.New("AppRole endpoint must be an approved HTTPS origin")
	}
	timeout := config.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	if timeout < time.Millisecond || timeout > 30*time.Second {
		return AppRoleSecretIDStatus{}, errors.New("AppRole timeout is outside bounded policy")
	}
	threshold := config.WarnThreshold
	if threshold == 0 {
		threshold = DefaultAppRoleSecretIDWarnThreshold
	}
	if threshold < 0 {
		return AppRoleSecretIDStatus{}, errors.New("AppRole warning threshold must be non-negative")
	}
	nowFn := config.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	token, err := resolveLookupToken(config)
	if err != nil {
		return AppRoleSecretIDStatus{}, err
	}
	defer clear(token)
	caPEM, err := readRegularFile(config.CAFile, maxServerCABundleBytes, false)
	if err != nil {
		return AppRoleSecretIDStatus{}, fmt.Errorf("read AppRole CA bundle: %w", err)
	}
	defer clear(caPEM)
	roots, err := mtls.ServerAuthorities(caPEM, time.Now())
	if err != nil {
		return AppRoleSecretIDStatus{}, fmt.Errorf("AppRole CA bundle cannot authenticate the Vault endpoint: %w", err)
	}
	transport := &http.Transport{
		Proxy:               nil,
		TLSClientConfig:     &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext:         (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, reqBody, err := buildAppRoleLookupRequest(ctx, address, config, token)
	if err != nil {
		return AppRoleSecretIDStatus{}, err
	}
	defer clear(reqBody)
	response, err := client.Do(req)
	if err != nil {
		return AppRoleSecretIDStatus{}, errors.New("AppRole secret-id lookup request failed")
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
	}()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAppRoleResponseBytes+1))
	if err != nil || len(body) > maxAppRoleResponseBytes {
		clear(body)
		return AppRoleSecretIDStatus{}, errors.New("AppRole secret-id lookup response is unreadable or oversized")
	}
	defer clear(body)

	if response.StatusCode == http.StatusNotFound {
		return AppRoleSecretIDStatus{
			RoleName:      config.RoleName,
			State:         AppRoleSecretIDExpired,
			Remaining:     0,
			WarnThreshold: threshold,
			HTTPStatus:    http.StatusNotFound,
		}, nil
	}
	if response.StatusCode != http.StatusOK {
		return AppRoleSecretIDStatus{}, fmt.Errorf("AppRole secret-id lookup rejected with HTTP status %d", response.StatusCode)
	}
	return decodeAppRoleSecretIDStatus(body, config.RoleName, threshold, nowFn(), response.StatusCode)
}

func decodeAppRoleSecretIDStatus(
	body []byte,
	roleName string,
	threshold time.Duration,
	now time.Time,
	httpStatus int,
) (AppRoleSecretIDStatus, error) {
	var decoded appRoleSecretIDLookupResponse
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(&decoded); err != nil {
		return AppRoleSecretIDStatus{}, errors.New("AppRole secret-id lookup response is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return AppRoleSecretIDStatus{}, errors.New("AppRole secret-id lookup response has trailing data")
	}
	if decoded.Data == nil {
		return AppRoleSecretIDStatus{}, errors.New("AppRole secret-id lookup response missing data")
	}
	status := AppRoleSecretIDStatus{
		RoleName:        roleName,
		WarnThreshold:   threshold,
		SecretIDNumUses: decoded.Data.SecretIDNumUses,
		SecretIDTTL:     decoded.Data.SecretIDTTL,
		Accessor:        decoded.Data.SecretIDAccessor,
		HTTPStatus:      httpStatus,
	}
	expRaw := strings.TrimSpace(decoded.Data.ExpirationTime)
	var expiresAt time.Time
	if expRaw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, expRaw)
		if err != nil {
			return AppRoleSecretIDStatus{}, errors.New("AppRole secret-id lookup expiration_time is invalid")
		}
		expiresAt = parsed
	}
	if expiresAt.IsZero() {
		if decoded.Data.SecretIDTTL == 0 {
			status.NonExpiring = true
			status.State = AppRoleSecretIDFresh
			return status, nil
		}
		if decoded.Data.SecretIDTTL < 0 || strings.TrimSpace(decoded.Data.CreationTime) == "" {
			return AppRoleSecretIDStatus{}, errors.New("AppRole secret-id lookup missing expiration_time")
		}
		created, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(decoded.Data.CreationTime))
		if err != nil {
			return AppRoleSecretIDStatus{}, errors.New("AppRole secret-id lookup creation_time is invalid")
		}
		expiresAt = created.Add(time.Duration(decoded.Data.SecretIDTTL) * time.Second)
	}
	remaining := expiresAt.Sub(now)
	status.ExpiresAt = expiresAt
	status.Remaining = remaining
	switch {
	case remaining <= 0:
		status.State = AppRoleSecretIDExpired
	case remaining < threshold:
		status.State = AppRoleSecretIDExpiring
	default:
		status.State = AppRoleSecretIDFresh
	}
	return status, nil
}
