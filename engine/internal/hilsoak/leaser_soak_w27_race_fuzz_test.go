// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hilsoak

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/boardclient"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type w27StubNeutralProducer struct {
	receipt []byte
}

func (p w27StubNeutralProducer) ProduceNeutralReceipt(_ context.Context, _ store.NeutralChallenge) ([]byte, error) {
	return p.receipt, nil
}

func w27NewMTLSBoardServerAndClient(t *testing.T, handler http.Handler) (*httptest.Server, *boardclient.Client) {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ra8-w27-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca: %v", err)
	}

	signLeaf := func(serial int64, cn string, eku x509.ExtKeyUsage, ips []net.IP) ([]byte, []byte) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("leaf key: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			IPAddresses:  ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatalf("leaf cert: %v", err)
		}
		kDER, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatalf("marshal key: %v", err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER})
		return certPEM, keyPEM
	}

	srvCertPEM, srvKeyPEM := signLeaf(2, "ra8-w27-srv", x509.ExtKeyUsageServerAuth, []net.IP{net.ParseIP("127.0.0.1")})
	cliCertPEM, cliKeyPEM := signLeaf(3, "ra8-w27-cli", x509.ExtKeyUsageClientAuth, nil)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvTLSCert, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatalf("srv keypair: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvTLSCert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	certFile := filepath.Join(dir, "cli.pem")
	keyFile := filepath.Join(dir, "cli.key")
	_ = os.WriteFile(caFile, caPEM, 0o600)
	_ = os.WriteFile(certFile, cliCertPEM, 0o600)
	_ = os.WriteFile(keyFile, cliKeyPEM, 0o600)

	cli, err := boardclient.New(boardclient.Config{
		ServerURL:    srv.URL,
		CAFile:       caFile,
		CertFile:     certFile,
		KeyFile:      keyFile,
		PollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("boardclient.New: %v", err)
	}
	t.Cleanup(cli.CloseIdleConnections)
	return srv, cli
}

func TestHILSoakClientBoardLeaserEndToEndW27(t *testing.T) {
	ctx := context.Background()

	// Nil receiver / nil Client fail closed on every ClientBoardLeaser method.
	var nilLeaser *ClientBoardLeaser
	if _, err := nilLeaser.Take(ctx, "ek-ra8d2-01", "why", time.Minute); err == nil {
		t.Fatal("nil Take must fail")
	}
	if _, err := nilLeaser.Heartbeat(ctx, boardclient.LeaseToken{}); err == nil {
		t.Fatal("nil Heartbeat must fail")
	}
	if _, err := nilLeaser.Extend(ctx, boardclient.LeaseToken{}, time.Now().Add(time.Minute), "why"); err == nil {
		t.Fatal("nil Extend must fail")
	}
	if _, err := nilLeaser.Checkpoint(ctx, boardclient.LeaseToken{}); err == nil {
		t.Fatal("nil Checkpoint must fail")
	}
	if _, err := nilLeaser.Free(ctx, boardclient.LeaseToken{}); err == nil {
		t.Fatal("nil Free must fail")
	}

	boardID := "ek-ra8d2-01"
	reqID, _ := store.NewID()
	leaseID, _ := store.NewID()
	chalID, _ := store.NewID()
	var idMu sync.Mutex
	var mode atomic.Int32 // 0=Active, 1=YieldRequested, 2=Quarantined
	var cancelled atomic.Int32

	_, cli := w27NewMTLSBoardServerAndClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := time.Now().UTC()
		idMu.Lock()
		curReqID, curLeaseID := reqID, leaseID
		idMu.Unlock()
		snap := board.Snapshot{
			BoardID:        boardID,
			Phase:          board.Active,
			Generation:     3,
			AgentHighWater: 3,
			Version:        4,
			NextSequence:   2,
			Lease: &board.Lease{
				ID:                curLeaseID,
				WaiterID:          curReqID,
				Holder:            "hil-soak",
				Class:             board.ClassCI,
				Reason:            "soak",
				Generation:        3,
				GrantedAt:         now.Add(-time.Minute),
				ExpiresAt:         now.Add(15 * time.Minute),
				RequestedDuration: 16 * time.Minute,
				DeadlineVersion:   1,
			},
		}
		if mode.Load() == 1 {
			snap.Phase = board.YieldRequested
			snap.Lease.YieldRequestedAt = now.Add(-time.Second)
		} else if mode.Load() == 2 {
			snap.Phase = board.Quarantined
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/boards/"+boardID:
			_ = json.NewEncoder(w).Encode(snap)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/take":
			var takeBody struct {
				RequestID string `json:"request_id"`
				LeaseID   string `json:"lease_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&takeBody)
			if takeBody.RequestID != "" && takeBody.LeaseID != "" {
				idMu.Lock()
				reqID, leaseID = takeBody.RequestID, takeBody.LeaseID
				idMu.Unlock()
				snap.Lease.WaiterID = takeBody.RequestID
				snap.Lease.ID = takeBody.LeaseID
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"snapshot": snap})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/cancel"):
			cancelled.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"snapshot": snap})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/heartbeat"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"snapshot": snap,
				"liveness": map[string]any{
					"held":             true,
					"lease_id":         curLeaseID,
					"holder":           "hil-soak",
					"beat":             true,
					"silence_seconds":  0.0,
					"interval_seconds": 30.0,
					"expires_at":       snap.Lease.ExpiresAt,
				},
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/extend"):
			ext := snap
			l := *snap.Lease
			l.ExpiresAt = l.ExpiresAt.Add(10 * time.Minute)
			l.DeadlineVersion = 2
			ext.Lease = &l
			ext.Version++
			_ = json.NewEncoder(w).Encode(map[string]any{"snapshot": ext})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/checkpoint":
			dr := snap
			dr.Phase = board.Draining
			_ = json.NewEncoder(w).Encode(map[string]any{"snapshot": dr})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/boards/"+boardID+"/neutral-challenge":
			_ = json.NewEncoder(w).Encode(store.NeutralChallenge{
				ID: chalID, BoardID: boardID, SnapshotVersion: snap.Version, Purpose: "release",
				LeaseID: curLeaseID, Generation: 3, Nonce: strings.Repeat("a", 64),
				ProfileSHA256: strings.Repeat("b", 64), FixtureRevision: "rev-1",
				ExpiresAt: now.Add(time.Minute),
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/free"):
			freeSnap := board.Snapshot{BoardID: boardID, Phase: board.Ready, Generation: 3, AgentHighWater: 3, Version: snap.Version + 1}
			_ = json.NewEncoder(w).Encode(map[string]any{"snapshot": freeSnap})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	leaser := &ClientBoardLeaser{
		Client:   cli,
		Producer: w27StubNeutralProducer{receipt: []byte("signed-neutral-proof")},
	}

	// Take -> Heartbeat -> Extend -> Checkpoint (YieldRequested) -> Free.
	mode.Store(0)
	tok, err := leaser.Take(ctx, boardID, "nightly-soak", 15*time.Minute)
	if err != nil || tok.LeaseID == "" {
		t.Fatalf("ClientBoardLeaser.Take = (%+v, %v)", tok, err)
	}
	if snap, err := leaser.Heartbeat(ctx, tok); err != nil || snap.Phase != board.Active {
		t.Fatalf("ClientBoardLeaser.Heartbeat = (%+v, %v)", snap, err)
	}
	if snap, err := leaser.Extend(ctx, tok, tok.ExpiresAt.Add(10*time.Minute), "extend"); err != nil || snap.Lease == nil {
		t.Fatalf("ClientBoardLeaser.Extend = (%+v, %v)", snap, err)
	}
	mode.Store(1)
	if snap, err := leaser.Checkpoint(ctx, tok); err != nil || snap.Phase != board.Draining {
		t.Fatalf("ClientBoardLeaser.Checkpoint = (%+v, %v)", snap, err)
	}
	if snap, err := leaser.Free(ctx, tok); err != nil || snap.Phase != board.Ready {
		t.Fatalf("ClientBoardLeaser.Free = (%+v, %v)", snap, err)
	}

	// WaitForGrant failure triggers Cancel cleanup inside Take.
	mode.Store(2)
	if _, err := leaser.Take(ctx, boardID, "nightly-soak", 15*time.Minute); err == nil {
		t.Fatal("Take on Quarantined board must fail")
	}
}

type w27FakeLeaser struct {
	mu          sync.Mutex
	takeErr     error
	hbErr       error
	hbPhase     board.Phase
	extErr      error
	cpErr       error
	cpPhase     board.Phase
	freeErr     error
	freeCalls   int
	extendCalls int
}

func (f *w27FakeLeaser) Take(_ context.Context, boardID, _ string, d time.Duration) (boardclient.LeaseToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.takeErr != nil {
		return boardclient.LeaseToken{}, f.takeErr
	}
	return boardclient.LeaseToken{BoardID: boardID, LeaseID: "l1", Generation: 1, ExpiresAt: time.Now().Add(d)}, nil
}

func (f *w27FakeLeaser) Heartbeat(_ context.Context, _ boardclient.LeaseToken) (board.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hbErr != nil {
		return board.Snapshot{}, f.hbErr
	}
	phase := f.hbPhase
	if phase == "" {
		phase = board.Active
	}
	return board.Snapshot{Phase: phase}, nil
}

func (f *w27FakeLeaser) Extend(_ context.Context, _ boardclient.LeaseToken, _ time.Time, _ string) (board.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.extendCalls++
	if f.extErr != nil {
		return board.Snapshot{}, f.extErr
	}
	return board.Snapshot{Phase: board.Active}, nil
}

func (f *w27FakeLeaser) Checkpoint(_ context.Context, _ boardclient.LeaseToken) (board.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.cpErr != nil {
		return board.Snapshot{}, f.cpErr
	}
	phase := f.cpPhase
	if phase == "" {
		phase = board.Active
	}
	return board.Snapshot{Phase: phase}, nil
}

func (f *w27FakeLeaser) Free(_ context.Context, _ boardclient.LeaseToken) (board.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.freeCalls++
	if f.freeErr != nil {
		return board.Snapshot{}, f.freeErr
	}
	return board.Snapshot{Phase: board.Ready}, nil
}

type w27FakeRunner struct {
	fn func(ctx context.Context, spec BoardSpec, iter int) (IterationResult, error)
}

func (r w27FakeRunner) RunIteration(ctx context.Context, spec BoardSpec, iter int) (IterationResult, error) {
	return r.fn(ctx, spec, iter)
}

func TestHILSoakOrchestratorErrorBranchesAndRaceW27(t *testing.T) {
	ctx := context.Background()

	// Empty BoardID fails.
	orch := &Orchestrator{
		Leaser: &w27FakeLeaser{},
		Runner: w27FakeRunner{fn: func(context.Context, BoardSpec, int) (IterationResult, error) {
			return IterationResult{Passed: true}, nil
		}},
	}
	if _, err := orch.Run(ctx, Config{Boards: []BoardSpec{{BoardID: "   "}}}); err == nil {
		t.Fatal("empty BoardID must fail")
	}

	// Pre-cancelled context returns ctx.Err().
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := orch.Run(cancelCtx, Config{Boards: []BoardSpec{{BoardID: "b1", SoakDuration: time.Minute}}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Run = %v, want context.Canceled", err)
	}

	// Heartbeat error, Extend error, Checkpoint non-yield error, Checkpoint YieldRequested phase, Free error.
	spec := BoardSpec{BoardID: "ek-ra8d2-01", BoardModel: "EK-RA8D2", TaskName: "soak", SoakDuration: 2 * time.Minute}
	makeClock := func(step time.Duration) func() time.Time {
		var mu sync.Mutex
		cur := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
		return func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			out := cur
			cur = cur.Add(step)
			return out
		}
	}

	for _, tc := range []struct {
		name    string
		leaser  *w27FakeLeaser
		wantErr bool
		yield   bool
	}{
		{"take-err", &w27FakeLeaser{takeErr: errors.New("take boom")}, true, false},
		{"hb-err", &w27FakeLeaser{hbErr: errors.New("hb boom")}, true, false},
		{"ext-err", &w27FakeLeaser{extErr: errors.New("ext boom")}, true, false},
		{"cp-err", &w27FakeLeaser{cpErr: errors.New("cp boom")}, true, false},
		{"cp-yield-err", &w27FakeLeaser{cpErr: boardclient.ErrYieldRequested}, false, true},
		{"cp-yield-phase", &w27FakeLeaser{cpPhase: board.YieldRequested}, false, true},
		{"free-err", &w27FakeLeaser{freeErr: errors.New("free boom"), cpPhase: board.YieldRequested}, true, true},
	} {
		o := &Orchestrator{
			Leaser: tc.leaser,
			Runner: w27FakeRunner{fn: func(context.Context, BoardSpec, int) (IterationResult, error) {
				return IterationResult{Passed: true}, nil
			}},
		}
		sum, err := o.Run(ctx, Config{
			Boards:        []BoardSpec{spec},
			LeaseWindow:   time.Minute,
			RenewLeadTime: 2 * time.Minute, // forces RenewLeadTime >= LeaseWindow clamp
			Now:           makeClock(45 * time.Second),
		})
		if tc.wantErr && err == nil {
			t.Fatalf("%s: expected error", tc.name)
		}
		if !tc.wantErr && err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if tc.yield && (len(sum.Boards) == 0 || !sum.Boards[0].YieldedEarly) {
			t.Fatalf("%s: expected YieldedEarly, got %+v", tc.name, sum)
		}
	}

	// Runner error with StopOnFailure=true stops after 1 iteration and records failure.
	fl := &w27FakeLeaser{}
	oFail := &Orchestrator{
		Leaser: fl,
		Runner: w27FakeRunner{fn: func(context.Context, BoardSpec, int) (IterationResult, error) {
			return IterationResult{Passed: true}, errors.New("flash failed")
		}},
	}
	sum, err := oFail.Run(ctx, Config{
		Boards:        []BoardSpec{spec},
		LeaseWindow:   time.Minute,
		RenewLeadTime: 10 * time.Second,
		StopOnFailure: true,
		Now:           makeClock(10 * time.Second),
	})
	if err != nil || sum.AllPassed || len(sum.Boards) != 1 || sum.Boards[0].Failed != 1 || sum.Boards[0].Iterations != 1 {
		t.Fatalf("StopOnFailure summary = (%+v, %v)", sum, err)
	}

	// 8-goroutine -race concurrent soak runs.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			o := &Orchestrator{
				Leaser: &w27FakeLeaser{},
				Runner: w27FakeRunner{fn: func(context.Context, BoardSpec, int) (IterationResult, error) {
					return IterationResult{Passed: true}, nil
				}},
			}
			s, err := o.Run(ctx, Config{
				Boards:        []BoardSpec{{BoardID: "ek-ra8d2-01", SoakDuration: time.Minute}},
				LeaseWindow:   30 * time.Second,
				RenewLeadTime: 10 * time.Second,
				Now:           makeClock(25 * time.Second),
			})
			if err != nil || !s.AllPassed {
				t.Errorf("worker %d Run = (%+v, %v)", id, s, err)
			}
		}(i)
	}
	wg.Wait()
}

func FuzzHILSoakConfigAndWindowW27(f *testing.F) {
	f.Add(60, 15, 30, true, "soak")
	f.Add(0, 0, 0, false, "")
	f.Add(10, 100, 20, false, "  prefix ")

	f.Fuzz(func(t *testing.T, leaseSec, renewSec, soakSec int, stopOnFail bool, prefix string) {
		if len(prefix) > 64 {
			return
		}
		if soakSec <= 0 || soakSec > 300 {
			soakSec = 30
		}
		var mu sync.Mutex
		cur := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
		nowFn := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			out := cur
			cur = cur.Add(15 * time.Second)
			return out
		}
		o := &Orchestrator{
			Leaser: &w27FakeLeaser{},
			Runner: w27FakeRunner{fn: func(_ context.Context, _ BoardSpec, iter int) (IterationResult, error) {
				return IterationResult{Passed: iter%2 == 1}, nil
			}},
		}
		_, _ = o.Run(context.Background(), Config{
			Boards:        []BoardSpec{{BoardID: "ek-ra8d2-01", SoakDuration: time.Duration(soakSec) * time.Second}},
			LeaseWindow:   time.Duration(leaseSec) * time.Second,
			RenewLeadTime: time.Duration(renewSec) * time.Second,
			StopOnFailure: stopOnFail,
			WhyPrefix:     prefix,
			Now:           nowFn,
		})
	})
}
