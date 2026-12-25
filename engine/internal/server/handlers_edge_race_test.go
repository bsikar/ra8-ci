// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
	"github.com/bsikar/ra8-ci/engine/internal/spool"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func makeServerTestCert(t *testing.T, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-agent"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert
}

func TestAgentAndBoardHTTPHelpersAndConcurrency(t *testing.T) {
	now := time.Now().UTC()
	liveCert := makeServerTestCert(t, now.Add(-time.Hour), now.Add(time.Hour))
	expCert := makeServerTestCert(t, now.Add(-2*time.Hour), now.Add(-time.Hour))
	otherCert := makeServerTestCert(t, now.Add(-time.Hour), now.Add(time.Hour))

	if len(certificateFingerprint(liveCert.Raw)) != 64 {
		t.Fatalf("unexpected fingerprint length")
	}

	reqOK := httptest.NewRequest(http.MethodPost, "/v1/agent/claim", nil)
	reqOK.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{liveCert},
		VerifiedChains:   [][]*x509.Certificate{{liveCert}},
	}
	if raw, err := verifiedAgentCertificate(reqOK); err != nil || len(raw) == 0 {
		t.Fatalf("verifiedAgentCertificate valid failed: %v", err)
	}

	reqNoTLS := httptest.NewRequest(http.MethodPost, "/", nil)
	if _, err := verifiedAgentCertificate(reqNoTLS); err != store.ErrDenied {
		t.Fatalf("nil TLS expected ErrDenied, got %v", err)
	}
	reqExp := httptest.NewRequest(http.MethodPost, "/", nil)
	reqExp.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{expCert},
		VerifiedChains:   [][]*x509.Certificate{{expCert}},
	}
	if _, err := verifiedAgentCertificate(reqExp); err != store.ErrDenied {
		t.Fatalf("expired cert expected ErrDenied, got %v", err)
	}
	reqMismatch := httptest.NewRequest(http.MethodPost, "/", nil)
	reqMismatch.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{liveCert},
		VerifiedChains:   [][]*x509.Certificate{{otherCert}},
	}
	if _, err := verifiedAgentCertificate(reqMismatch); err != store.ErrDenied {
		t.Fatalf("mismatched chain expected ErrDenied, got %v", err)
	}

	// accepted helper.
	acc := accepted(3, 9)
	if acc.SchemaVersion != protocol.Version || acc.AssignmentVersion != 3 || acc.FencingToken != 9 || !acc.Accepted {
		t.Fatalf("unexpected accepted response: %+v", acc)
	}

	// decodeAgentRequest & decodeBoardJSON.
	type sampleBody struct {
		Name string `json:"name"`
	}
	doDecode := func(fn func(http.ResponseWriter, *http.Request, any) bool, ct, body string) (int, bool, sampleBody) {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		rr := httptest.NewRecorder()
		var dst sampleBody
		ok := fn(rr, req, &dst)
		return rr.Code, ok, dst
	}

	if code, ok, _ := doDecode(decodeAgentRequest, "text/plain", `{}`); ok || code != http.StatusUnsupportedMediaType {
		t.Fatalf("decodeAgentRequest bad CT got code=%d ok=%v", code, ok)
	}
	if code, ok, _ := doDecode(decodeAgentRequest, "application/json", `{"unknown":1}`); ok || code != http.StatusBadRequest {
		t.Fatalf("decodeAgentRequest unknown field got code=%d ok=%v", code, ok)
	}
	if _, ok, dst := doDecode(decodeAgentRequest, "application/json", `{"name":"ok"}`); !ok || dst.Name != "ok" {
		t.Fatalf("decodeAgentRequest valid failed")
	}

	if code, ok, _ := doDecode(decodeBoardJSON, "text/plain", `{}`); ok || code != http.StatusUnsupportedMediaType {
		t.Fatalf("decodeBoardJSON bad CT got code=%d ok=%v", code, ok)
	}
	if code, ok, _ := doDecode(decodeBoardJSON, "application/json", `{"name":"ok"}{"extra":1}`); ok || code != http.StatusBadRequest {
		t.Fatalf("decodeBoardJSON trailing got code=%d ok=%v", code, ok)
	}
	if _, ok, dst := doDecode(decodeBoardJSON, "application/json; charset=utf-8", `{"name":"board"}`); !ok || dst.Name != "board" {
		t.Fatalf("decodeBoardJSON valid failed")
	}

	// writeBoardError status mapping.
	errCases := []struct {
		err  error
		want int
	}{
		{&board.Error{Code: board.InvalidArgument, Detail: "bad"}, http.StatusBadRequest},
		{&board.Error{Code: board.Denied, Detail: "no"}, http.StatusForbidden},
		{&board.Error{Code: board.StaleGeneration, Detail: "stale"}, http.StatusConflict},
		{store.ErrDenied, http.StatusNotFound},
		{store.ErrNotFound, http.StatusNotFound},
		{store.ErrUnavailable, http.StatusServiceUnavailable},
	}
	for _, tc := range errCases {
		rr := httptest.NewRecorder()
		writeBoardError(rr, tc.err)
		if rr.Code != tc.want {
			t.Errorf("writeBoardError(%v) = %d, want %d", tc.err, rr.Code, tc.want)
		}
	}

	// takeClass & validReason.
	if takeClass("human") != board.ClassHuman || takeClass("ci") != board.ClassCI || takeClass("agent") != board.ClassAI || takeClass("bogus") != 0 {
		t.Fatalf("takeClass mismatch")
	}
	if !validReason("hil-run") || validReason("") || validReason("   ") || validReason(strings.Repeat("x", 1025)) {
		t.Fatalf("validReason mismatch")
	}

	// Liveness & yield plan views.
	lv := newHolderLivenessView(board.HolderLiveness{
		Held: true, LeaseID: "l1", Holder: "h1", LastSeenAt: now,
		Beat: true, Silence: time.Second, Interval: 15 * time.Second,
		ExpiresAt: now.Add(time.Minute),
	})
	if !lv.Held || lv.LastSeenAt == nil || lv.NextBeatBy == nil || lv.ExpiresAt == nil {
		t.Fatalf("unexpected liveness view: %+v", lv)
	}
	lvUnheld := newHolderLivenessView(board.HolderLiveness{})
	if lvUnheld.Held || lvUnheld.LastSeenAt != nil {
		t.Fatalf("unheld liveness view must have nil stamps")
	}
	yp := newYieldPlanView(board.YieldPlan{
		ExpectedNeutralAt: now.Add(time.Minute),
		Estimate:          board.HandoffEstimate{Margin: 5 * time.Second, SafetyBound: time.Minute},
	}, now)
	if yp.ExpectedNeutralAt == nil || yp.Estimate.MarginSeconds != 5 {
		t.Fatalf("unexpected yield plan view: %+v", yp)
	}
	ypZero := newYieldPlanView(board.YieldPlan{}, now)
	if ypZero.ExpectedNeutralAt != nil {
		t.Fatalf("zero ExpectedNeutralAt must stay nil")
	}

	// checkLocalEnvelopeIsStated.
	fin := now.Add(time.Minute)
	if err := checkLocalEnvelopeIsStated(spool.Entry{StartedAt: now, FinishedAt: &fin}); err != nil {
		t.Fatalf("valid envelope failed: %v", err)
	}
	if err := checkLocalEnvelopeIsStated(spool.Entry{StartedAt: now}); err == nil {
		t.Fatalf("nil FinishedAt must fail")
	}
	if err := checkLocalEnvelopeIsStated(spool.Entry{FinishedAt: &fin}); err == nil {
		t.Fatalf("zero StartedAt must fail")
	}
	tooLong := now.Add(maxLocalEnvelope + time.Minute)
	if err := checkLocalEnvelopeIsStated(spool.Entry{StartedAt: now, FinishedAt: &tooLong}); err == nil {
		t.Fatalf("oversized envelope must fail")
	}

	// Concurrent verification under -race.
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := verifiedAgentCertificate(reqOK); err != nil {
				t.Errorf("concurrent verifiedAgentCertificate: %v", err)
			}
			_, ok, _ := doDecode(decodeBoardJSON, "application/json", `{"name":"conc"}`)
			if !ok {
				t.Errorf("concurrent decodeBoardJSON failed")
			}
		}()
	}
	wg.Wait()
}

func FuzzBoardDecodeAndReason(f *testing.F) {
	f.Add("hil-capture", `{"name":"x"}`)
	f.Add("bad\nline", `{`)
	f.Add("", "")
	f.Fuzz(func(_ *testing.T, reason, body string) {
		_ = validReason(reason)
		_ = takeClass(reason)
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		var dst map[string]any
		_ = decodeBoardJSON(rr, req, &dst)
	})
}
