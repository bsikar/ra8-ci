// Package boardclient provides a fail-closed mTLS client for the durable board
// lease service. It never touches hardware or implements a local lockfile.
package boardclient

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
	"os"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/boardapi"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/privatefile"

	"github.com/bsikar/ra8-ci/engine/mtls"
)

const maxResponseBytes = 1 << 20

var (
	ErrInvalidConfig       = errors.New("invalid board client configuration")
	ErrInvalidRequest      = errors.New("invalid board request")
	errNotQueued           = errors.New("board request is no longer queued")
	ErrAlreadyGranted      = errors.New("board waiter has already been granted")
	ErrStaleLease          = errors.New("board lease is absent or generation changed")
	ErrYieldRequested      = errors.New("board lease must yield before any new work")
	errNoYieldRequest      = errors.New("board has not requested a yield")
	errRecoveryRequired    = errors.New("board requires recovery or is quarantined")
	ErrNoRecoveryPending   = errors.New("board is not waiting for a recovery plan")
	ErrNeutralUnavailable  = errors.New("authenticated board-agent neutral receipt producer is unavailable")
	ErrInvalidNeutralProof = errors.New("board-agent neutral receipt is absent or invalid")
)

type Config struct {
	ServerURL    string
	CAFile       string
	CertFile     string
	KeyFile      string
	PollInterval time.Duration
}

// Client uses a verified server certificate and a client certificate. The
// server additionally checks database grants; a TLS connection is not a lease.
type Client struct {
	base *url.URL
	http *http.Client
	poll time.Duration
}

func New(config Config) (*Client, error) {
	base, err := url.Parse(config.ServerURL)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil ||
		(base.Path != "" && base.Path != "/") || base.RawQuery != "" || base.Fragment != "" ||
		config.CAFile == "" || config.CertFile == "" || config.KeyFile == "" || config.PollInterval < 0 {
		return nil, ErrInvalidConfig
	}
	caPEM, err := os.ReadFile(config.CAFile)
	if err != nil {
		return nil, fmt.Errorf("%w: read server CA: %v", ErrInvalidConfig, err)
	}
	roots, err := mtls.ServerAuthorities(caPEM, time.Now())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	if err := privatefile.Check(config.KeyFile); err != nil {
		return nil, fmt.Errorf("%w: client private key is not private: %v", ErrInvalidConfig, err)
	}
	certificate, err := mtls.LoadClientIdentity(config.CertFile, config.KeyFile, time.Now())
	if err != nil {
		return nil, fmt.Errorf("%w: client certificate: %v", ErrInvalidConfig, err)
	}
	present, err := mtls.ClientIdentitySource(certificate, time.Now)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	poll := config.PollInterval
	if poll == 0 {
		poll = time.Second
	}
	base.Path, base.RawPath = "", ""
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		IdleConnTimeout:       60 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: roots, GetClientCertificate: present,
		},
	}
	return &Client{base: base, poll: poll, http: &http.Client{
		Transport:     transport,
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *Client) CloseIdleConnections() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}

type httpError struct {
	Status    int
	Code      string
	Detail    string
	Retryable bool
	// CorrelationID is the thread the server used for this request, taken
	// from what the server answered with and never from what was sent. It
	// is empty when the server named none.
	CorrelationID string
}

func (e *httpError) Error() string {
	if e.CorrelationID == "" {
		return fmt.Sprintf("board API status %d (%s): %s", e.Status, e.Code, e.Detail)
	}
	return fmt.Sprintf("board API status %d (%s): %s [correlation %s]", e.Status, e.Code, e.Detail, e.CorrelationID)
}

func (e *httpError) Is(target error) bool {
	other, ok := target.(*httpError)
	return ok && e.Status == other.Status
}

var errNotFound = &httpError{Status: http.StatusNotFound}

type Ticket struct {
	BoardID   string
	RequestID string
	LeaseID   string
	Class     board.Class
	Why       string
	Duration  time.Duration
}

type LeaseToken struct {
	BoardID    string
	RequestID  string
	LeaseID    string
	Generation uint64
	ExpiresAt  time.Time
	Version    uint64
}

// NeutralReceiptProducer must obtain a signed, challenge-bound receipt from
// the authenticated board agent after it actually neutralizes the fixture.
// The server verifies the signature and one-use challenge inside its CAS tx.
// Passing nil never causes a forged or assumed-neutral release.
type NeutralReceiptProducer interface {
	ProduceNeutralReceipt(context.Context, store.NeutralChallenge) ([]byte, error)
}

func validBoardID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

func boardPath(boardID, suffix string) string {
	return "/v1/boards/" + url.PathEscape(boardID) + suffix
}

func (c *Client) request(ctx context.Context, method, path string, input, output any) error {
	if c == nil || c.http == nil || c.base == nil {
		return ErrInvalidConfig
	}
	var body io.Reader
	if input != nil {
		encoded, err := json.Marshal(input)
		if err != nil {
			return fmt.Errorf("%w: encode request: %v", ErrInvalidRequest, err)
		}
		body = bytes.NewReader(encoded)
	}
	endpoint := *c.base
	endpoint.Path = path
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), body)
	if err != nil {
		return fmt.Errorf("%w: HTTP request: %v", ErrInvalidRequest, err)
	}
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// Every request carries a thread, pinned by the caller when one operation
	// spans several requests, minted here otherwise. The server mints its own
	// when this header is absent, so sending one only ever decides WHICH
	// identifier the request is recorded under, never whether it is served.
	if id := correlationIDFrom(ctx); validCorrelationID(id) {
		req.Header.Set(correlationHeader, id)
	} else if minted := newCorrelationID(); minted != "" {
		req.Header.Set(correlationHeader, minted)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	limited := io.LimitReader(resp.Body, maxResponseBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return err
	}
	if len(raw) > maxResponseBytes {
		return fmt.Errorf("%w: server response exceeds limit", ErrInvalidRequest)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		problem := struct {
			Code          string `json:"code"`
			Detail        string `json:"detail"`
			Retryable     bool   `json:"retryable"`
			CorrelationID string `json:"correlation_id"`
		}{}
		_ = json.Unmarshal(raw, &problem)
		return &httpError{Status: resp.StatusCode, Code: problem.Code,
			Detail: problem.Detail, Retryable: problem.Retryable,
			CorrelationID: servedCorrelationID(resp.Header.Get(correlationHeader), problem.CorrelationID)}
	}
	if output != nil {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(output); err != nil {
			return fmt.Errorf("%w: malformed server response: %v", ErrInvalidRequest, err)
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			return fmt.Errorf("%w: trailing server response", ErrInvalidRequest)
		}
	}
	return nil
}

func (c *Client) Status(ctx context.Context, boardID string) (board.Snapshot, error) {
	if !validBoardID(boardID) {
		return board.Snapshot{}, ErrInvalidRequest
	}
	var snapshot board.Snapshot
	if err := c.request(ctx, http.MethodGet, boardPath(boardID, ""), nil, &snapshot); err != nil {
		return board.Snapshot{}, err
	}
	if snapshot.BoardID != boardID || board.Validate(snapshot) != nil {
		return board.Snapshot{}, fmt.Errorf("%w: invalid board snapshot", ErrInvalidRequest)
	}
	return snapshot, nil
}

type commandResponse struct {
	Snapshot board.Snapshot `json:"snapshot"`
	Events   []board.Event  `json:"events"`
}

func (c *Client) command(ctx context.Context, boardID, suffix string, request any) (board.Snapshot, error) {
	var response commandResponse
	if err := c.request(ctx, http.MethodPost, boardPath(boardID, suffix), request, &response); err != nil {
		return board.Snapshot{}, err
	}
	if response.Snapshot.BoardID != boardID || board.Validate(response.Snapshot) != nil {
		return board.Snapshot{}, fmt.Errorf("%w: invalid command result", ErrInvalidRequest)
	}
	return response.Snapshot, nil
}

func isConflict(err error) bool {
	var response *httpError
	return errors.As(err, &response) && response.Status == http.StatusConflict
}

func snapshotOrEmpty(ctx context.Context, c *Client, boardID string) (board.Snapshot, error) {
	snapshot, err := c.Status(ctx, boardID)
	if errors.Is(err, errNotFound) {
		return board.New(boardID)
	}
	return snapshot, err
}

func visibleTicket(snapshot board.Snapshot, ticket Ticket) bool {
	if snapshot.Lease != nil && snapshot.Lease.ID == ticket.LeaseID && snapshot.Lease.WaiterID == ticket.RequestID {
		return true
	}
	for _, waiter := range snapshot.Queue {
		if waiter.ID == ticket.RequestID && waiter.LeaseID == ticket.LeaseID {
			return true
		}
	}
	return false
}

func takeClassName(class board.Class) string {
	switch class {
	case board.ClassHuman:
		return "human"
	case board.ClassCI:
		return "ci"
	case board.ClassAI:
		return "agent"
	default:
		return ""
	}
}

func classDurationLimit(class board.Class) time.Duration {
	switch class {
	case board.ClassHuman:
		return 8 * time.Hour
	case board.ClassCI:
		return 2 * time.Hour
	case board.ClassAI:
		return time.Hour
	default:
		return 0
	}
}

// RequestTake submits one durable waiter. Ticket IDs are returned even when
// transport fails so a caller can reconcile or cancel an ambiguous submission.
// The server, not this client, derives holder identity from the certificate
// and validates the requested priority against its database grant.
func (c *Client) RequestTake(ctx context.Context, boardID string, class board.Class, why string, duration time.Duration) (Ticket, error) {
	if !validBoardID(boardID) || takeClassName(class) == "" || why == "" ||
		len(why) > 500 || strings.TrimSpace(why) != why || duration <= 0 ||
		duration%time.Second != 0 || duration > classDurationLimit(class) {
		return Ticket{}, ErrInvalidRequest
	}
	requestID, err := store.NewID()
	if err != nil {
		return Ticket{}, err
	}
	leaseID, err := store.NewID()
	if err != nil {
		return Ticket{}, err
	}
	ticket := Ticket{BoardID: boardID, RequestID: requestID, LeaseID: leaseID,
		Class: class, Why: why, Duration: duration}
	for {
		snapshot, err := snapshotOrEmpty(ctx, c, boardID)
		if err != nil {
			return ticket, err
		}
		if visibleTicket(snapshot, ticket) {
			return ticket, nil
		}
		result, err := c.command(ctx, boardID, "/take", boardapi.TakeRequest{
			ExpectedVersion: snapshot.Version,
			RequestID:       ticket.RequestID,
			LeaseID:         ticket.LeaseID,
			Class:           takeClassName(class),
			Why:             why,
			DurationSeconds: int64(duration / time.Second),
		})
		if err == nil && !visibleTicket(result, ticket) {
			return ticket, fmt.Errorf("%w: accepted take is absent from board snapshot", ErrInvalidRequest)
		}
		if err == nil {
			return ticket, nil
		}
		if !isConflict(err) {
			return ticket, err
		}
		if err := waitConflict(ctx); err != nil {
			return ticket, err
		}
	}
}

// WaitForGrant blocks until the board agent acknowledges this exact grant.
// A pending grant or queued waiter is not authority to touch the board.
func (c *Client) WaitForGrant(ctx context.Context, ticket Ticket) (LeaseToken, error) {
	if !validBoardID(ticket.BoardID) || !store.ValidID(ticket.RequestID) || !store.ValidID(ticket.LeaseID) {
		return LeaseToken{}, ErrInvalidRequest
	}
	for {
		snapshot, err := c.Status(ctx, ticket.BoardID)
		if err != nil {
			return LeaseToken{}, err
		}
		if snapshot.Phase == board.Quarantined || snapshot.Phase == board.Recovering || snapshot.Phase == board.RecoveryRequired {
			return LeaseToken{}, errRecoveryRequired
		}
		if snapshot.Lease != nil && snapshot.Lease.ID == ticket.LeaseID && snapshot.Lease.WaiterID == ticket.RequestID {
			if !time.Now().Before(snapshot.Lease.ExpiresAt) {
				return LeaseToken{}, errRecoveryRequired
			}
			token := LeaseToken{BoardID: ticket.BoardID, RequestID: ticket.RequestID,
				LeaseID: ticket.LeaseID, Generation: snapshot.Lease.Generation,
				ExpiresAt: snapshot.Lease.ExpiresAt, Version: snapshot.Version}
			switch snapshot.Phase {
			case board.Active:
				return token, nil
			case board.YieldRequested, board.Draining:
				return token, ErrYieldRequested
			}
		} else if !visibleTicket(snapshot, ticket) {
			return LeaseToken{}, errNotQueued
		}
		if err := waitPoll(ctx, c.poll); err != nil {
			return LeaseToken{}, err
		}
	}
}

// AcknowledgeGrant records that the board agent durably installed the granted
// generation. It is idempotent after an ambiguous successful response.
func (c *Client) AcknowledgeGrant(ctx context.Context, token LeaseToken) (board.Snapshot, error) {
	if ctx == nil || !validBoardID(token.BoardID) || !store.ValidID(token.RequestID) ||
		!store.ValidID(token.LeaseID) || token.Generation == 0 {
		return board.Snapshot{}, ErrInvalidRequest
	}
	for {
		snapshot, err := c.Status(ctx, token.BoardID)
		if err != nil {
			return board.Snapshot{}, err
		}
		if !sameLease(snapshot, token) || snapshot.Lease.Generation != token.Generation {
			return board.Snapshot{}, ErrStaleLease
		}
		if snapshot.AgentHighWater == token.Generation &&
			(snapshot.Phase == board.Active || snapshot.Phase == board.YieldRequested || snapshot.Phase == board.Draining) {
			return snapshot, nil
		}
		if snapshot.Phase != board.GrantPending {
			if snapshot.Phase == board.Quarantined || snapshot.Phase == board.Recovering || snapshot.Phase == board.RecoveryRequired {
				return board.Snapshot{}, errRecoveryRequired
			}
			return board.Snapshot{}, ErrStaleLease
		}
		result, err := c.command(ctx, token.BoardID, "/agent/ack", boardapi.AckRequest{
			ExpectedVersion:     snapshot.Version,
			LeaseID:             token.LeaseID,
			Generation:          token.Generation,
			InstalledGeneration: token.Generation,
		})
		if err == nil || !isConflict(err) {
			return result, err
		}
		if err := waitConflict(ctx); err != nil {
			return board.Snapshot{}, err
		}
	}
}

// ObserveAgentGeneration reports the local durable high-water mark. If the
// database was restored behind it, the reducer quarantines rather than
// permitting a stale generation to touch the board.
func (c *Client) ObserveAgentGeneration(ctx context.Context, boardID string, highWater uint64) (board.Snapshot, error) {
	if ctx == nil || !validBoardID(boardID) {
		return board.Snapshot{}, ErrInvalidRequest
	}
	for {
		snapshot, err := c.Status(ctx, boardID)
		if err != nil {
			return board.Snapshot{}, err
		}
		result, err := c.command(ctx, boardID, "/agent/observe", boardapi.ObserveRequest{
			ExpectedVersion: snapshot.Version,
			HighWater:       highWater,
		})
		if err == nil || !isConflict(err) {
			return result, err
		}
		if err := waitConflict(ctx); err != nil {
			return board.Snapshot{}, err
		}
	}
}

// WaitForYieldRequest polls the durable lease until a higher-priority waiter
// asks the holder to yield. It returns only a server-validated snapshot; the
// caller must finish its current indivisible segment before Checkpoint.
func (c *Client) WaitForYieldRequest(ctx context.Context, token LeaseToken) (board.Snapshot, error) {
	if c == nil || ctx == nil || token.ExpiresAt.IsZero() {
		return board.Snapshot{}, ErrInvalidRequest
	}
	for {
		snapshot, err := c.leaseStatus(ctx, token)
		if err != nil {
			return board.Snapshot{}, err
		}
		switch snapshot.Phase {
		case board.YieldRequested, board.Draining:
			return snapshot, nil
		case board.Active:
			// Continue polling while this exact generation still owns the board.
		case board.Quarantined, board.Recovering, board.RecoveryRequired:
			return board.Snapshot{}, errRecoveryRequired
		default:
			return board.Snapshot{}, ErrStaleLease
		}
		if err := waitPoll(ctx, c.poll); err != nil {
			return board.Snapshot{}, err
		}
	}
}
