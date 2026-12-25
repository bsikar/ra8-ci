// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/boardclient"
	"github.com/bsikar/ra8-ci/engine/internal/cache"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/hilsoak"
	"github.com/bsikar/ra8-ci/engine/internal/runclient"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func TestW34BoardCommandsMTLS(t *testing.T) {
	bundle := w34NewMTLSBundle(t)
	boardID := "ek-ra8d2-w34"
	reqID := "01955555-5555-7555-8555-555555555561"
	leaseID := "01955555-5555-7555-8555-555555555562"
	planID := "01955555-5555-7555-8555-555555555563"
	now := time.Now().UTC()

	var alreadyGranted bool
	var cancelQueued bool
	var recoverReady bool
	var noRecovery bool
	var staleLease bool
	var waitFail bool

	grantedAt := now.Add(-time.Minute).Truncate(time.Second)
	snap := board.Snapshot{
		BoardID:        boardID,
		Version:        1,
		Generation:     1,
		AgentHighWater: 1,
		Phase:          board.Active,
		Lease: &board.Lease{
			ID:                leaseID,
			WaiterID:          reqID,
			Generation:        1,
			Class:             board.ClassHuman,
			Holder:            "w34-client",
			Reason:            "bench",
			GrantedAt:         grantedAt,
			RequestedDuration: 30 * time.Minute,
			DeadlineVersion:   1,
			ExpiresAt:         grantedAt.Add(30 * time.Minute),
		},
	}
	if err := board.Validate(snap); err != nil {
		t.Fatalf("invalid test board snapshot: %v", err)
	}

	srv := w34StartMTLSServer(t, bundle, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && p == "/v1/boards/"+boardID:
			if cancelQueued && !alreadyGranted {
				qSnap := snap
				otherLease := *snap.Lease
				otherLease.ID = "01955555-5555-7555-8555-555555555599"
				otherLease.WaiterID = "01955555-5555-7555-8555-555555555598"
				qSnap.Lease = &otherLease
				qSnap.NextSequence = 2
				qSnap.Queue = []board.Waiter{{ID: reqID, LeaseID: leaseID, Holder: "w34-client", Class: board.ClassHuman, Reason: "bench", Duration: 30 * time.Minute, Sequence: 1, QueuedAt: now}}
				_ = json.NewEncoder(w).Encode(qSnap)
				return
			}
			if recoverReady && !noRecovery {
				rSnap := snap
				rSnap.Lease = nil
				rSnap.Phase = board.RecoveryRequired
				_ = json.NewEncoder(w).Encode(rSnap)
				return
			}
			if staleLease {
				sSnap := snap
				sSnap.Lease = nil
				sSnap.Phase = board.Ready
				_ = json.NewEncoder(w).Encode(sSnap)
				return
			}
			_ = json.NewEncoder(w).Encode(snap)
		case r.Method == http.MethodPost && p == "/v1/boards/"+boardID+"/requests":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"board_id":   boardID,
				"request_id": reqID,
				"lease_id":   leaseID,
				"state":      "granted",
			})
		case r.Method == http.MethodGet && p == "/v1/boards/"+boardID+"/requests/"+reqID:
			if waitFail {
				http.Error(w, "denied", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"board_id":   boardID,
				"request_id": reqID,
				"lease_id":   leaseID,
				"state":      "granted",
				"token": boardclient.LeaseToken{
					BoardID:    boardID,
					LeaseID:    leaseID,
					Generation: 1,
					ExpiresAt:  now.Add(time.Hour),
				},
			})
		case r.Method == http.MethodPost && p == "/v1/boards/"+boardID+"/waiters/"+reqID+"/cancel":
			_ = json.NewEncoder(w).Encode(map[string]any{"snapshot": snap, "events": []any{}})
		case r.Method == http.MethodPost && p == "/v1/boards/"+boardID+"/checkpoint":
			_ = json.NewEncoder(w).Encode(map[string]any{"snapshot": snap, "events": []any{}})
		case r.Method == http.MethodPost && p == "/v1/boards/"+boardID+"/leases/"+leaseID+"/extend":
			_ = json.NewEncoder(w).Encode(map[string]any{"snapshot": snap, "events": []any{}})
		case r.Method == http.MethodPost && p == "/v1/boards/"+boardID+"/leases/"+leaseID+"/heartbeat":
			if staleLease {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":"stale_lease"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"snapshot": snap,
				"events":   []any{}, "liveness": map[string]any{"held": true, "lease_id": leaseID, "holder": "w34-client", "beat": true, "silence_seconds": 0, "expires_at": snap.Lease.ExpiresAt},
			})
		case r.Method == http.MethodGet && p == "/v1/boards/"+boardID+"/liveness":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"snapshot": snap,
				"liveness": map[string]any{"held": true, "lease_id": leaseID, "holder": "w34-client", "silence_seconds": 1},
			})
		case r.Method == http.MethodPost && p == "/v1/boards/"+boardID+"/recovery/start":
			if noRecovery {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":"no_recovery_pending"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"snapshot": snap, "events": []any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	w34SetOperatorEnv(t, bundle, srv.URL)
	leaseDir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", leaseDir)
	t.Setenv("HOME", leaseDir)

	// Usage / validation errors
	if err := boardCommand(context.Background(), nil); err == nil {
		t.Fatal("expected board usage error")
	}
	if err := boardCommand(context.Background(), []string{"unknown"}); err == nil {
		t.Fatal("expected unknown board subcommand error")
	}
	if err := boardCommand(context.Background(), []string{"status"}); err == nil {
		t.Fatal("expected status arg error")
	}
	if err := boardCommand(context.Background(), []string{"checkpoint", "bad/id"}); err == nil {
		t.Fatal("expected checkpoint bad id error")
	}
	if err := boardCommand(context.Background(), []string{"heartbeat", "bad/id"}); err == nil {
		t.Fatal("expected heartbeat bad id error")
	}
	if err := boardCommand(context.Background(), []string{"liveness", "bad/id"}); err == nil {
		t.Fatal("expected liveness bad id error")
	}
	if err := boardCommand(context.Background(), []string{"free", "bad/id"}); err == nil {
		t.Fatal("expected free bad id error")
	}
	if err := boardCommand(context.Background(), []string{"finish-recovery", "bad/id"}); err == nil {
		t.Fatal("expected finish-recovery bad id error")
	}
	for _, badTake := range [][]string{
		{"take"},
		{"take", boardID, "--bad-flag"},
		{"take", boardID, "--why", "test"},
		{"take", boardID, "--class", "bogus", "--why", "x", "--duration", "10s"},
		{"take", boardID, "--class", "agent", "--why", "x", "--duration", "2h"},
		{"take", boardID, "--class", "ci", "--why", "x", "--duration", "500ms"},
	} {
		if err := boardCommand(context.Background(), badTake); err == nil {
			t.Fatalf("boardCommand(%v) expected error", badTake)
		}
	}
	for _, badExt := range [][]string{
		{"extend"},
		{"extend", boardID, "--bad"},
		{"extend", boardID, "--why", "x"},
		{"extend", boardID, "--why", "x", "--duration", "10h"},
	} {
		if err := boardCommand(context.Background(), badExt); err == nil {
			t.Fatalf("boardCommand(%v) expected error", badExt)
		}
	}
	for _, badRec := range [][]string{
		{"recover"},
		{"recover", boardID, "--bad"},
		{"recover", boardID, "--plan", planID},
		{"recover", boardID, "--plan", "not-a-uuid", "--why", "fix"},
	} {
		if err := boardCommand(context.Background(), badRec); err == nil {
			t.Fatalf("boardCommand(%v) expected error", badRec)
		}
	}
	if err := boardCommand(context.Background(), []string{"cancel", boardID, "bad", leaseID}); err == nil {
		t.Fatal("expected bad cancel args error")
	}

	// Happy paths via mTLS server
	if err := boardCommand(context.Background(), []string{"status", boardID}); err != nil {
		t.Fatalf("board status: %v", err)
	}
	if err := boardCommand(context.Background(), []string{"liveness", boardID}); err != nil {
		t.Fatalf("board liveness: %v", err)
	}
	cancelQueued = true
	if err := boardCommand(context.Background(), []string{"cancel", boardID, reqID, leaseID}); err != nil {
		t.Fatalf("board cancel: %v", err)
	}
	cancelQueued = false
	alreadyGranted = true
	if err := boardCommand(context.Background(), []string{"cancel", boardID, reqID, leaseID}); err == nil {
		t.Fatal("expected already-granted cancel error")
	}
	alreadyGranted = false

	recoverReady = true
	if err := boardCommand(context.Background(), []string{"recover", boardID, "--plan", planID, "--why", "reset"}); err != nil {
		t.Fatalf("board recover: %v", err)
	}
	recoverReady = false
	noRecovery = true
	if err := boardCommand(context.Background(), []string{"recover", boardID, "--plan", planID, "--why", "reset"}); err == nil {
		t.Fatal("expected no-recovery-pending error")
	}
	noRecovery = false

	// Save a lease token, then exercise checkpoint / extend / heartbeat
	if dir, err := currentBoardLeaseDirectory(); err == nil {
		tok := boardclient.LeaseToken{
			BoardID:    boardID,
			RequestID:  reqID,
			LeaseID:    leaseID,
			Generation: 1,
			Version:    1,
			ExpiresAt:  now.Add(time.Hour),
		}
		if err := writeBoardLeaseToken(dir, tok); err != nil {
			t.Fatalf("writeBoardLeaseToken: %v", err)
		}
		if err := boardCommand(context.Background(), []string{"checkpoint", boardID}); err == nil {
			t.Fatal("expected board checkpoint no-yield error")
		}
		if err := boardCommand(context.Background(), []string{"extend", boardID, "--why", "more", "--duration", "45m"}); err != nil {
			t.Fatalf("board extend: %v", err)
		}
		if err := boardCommand(context.Background(), []string{"heartbeat", boardID}); err != nil {
			t.Fatalf("board heartbeat: %v", err)
		}
		staleLease = true
		if err := boardCommand(context.Background(), []string{"heartbeat", boardID}); err == nil {
			t.Fatal("expected stale lease heartbeat error")
		}
		staleLease = false
	}

	// WaitForGrant failure path triggers cancel cleanup
	waitFail = true
	takeCtx, takeCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer takeCancel()
	_ = boardCommand(takeCtx, []string{"take", boardID, "--class", "human", "--why", "bench", "--duration", "60s"})
	waitFail = false
}

func TestW34BoardFreeAndNeutralHelpers(t *testing.T) {
	// limitedBuffer bounds
	var b bytes.Buffer
	lb := &limitedBuffer{buf: &b, max: 5}
	if _, err := lb.Write([]byte("abc")); err != nil {
		t.Fatalf("limitedBuffer write 3: %v", err)
	}
	if _, err := lb.Write([]byte("def")); err == nil {
		t.Fatal("expected ceiling error on limitedBuffer")
	}

	// custodianHelperProducer nil/empty guards
	if _, err := (custodianHelperProducer{}).ProduceNeutralReceipt(nil, store.NeutralChallenge{}); err == nil {
		t.Fatal("expected error for nil ctx / empty helper")
	}

	// resolveNeutralProducer partial env & invalid key id / seed
	if _, err := resolveNeutralProducer(func(k string) string {
		if k == envNeutralKeyID {
			return "key-1"
		}
		return ""
	}); err == nil {
		t.Fatal("expected partial neutral env error")
	}

	// readNeutralSigningSeed validation
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "seed.b64")
	seed := make([]byte, ed25519.SeedSize)
	_, _ = rand.Read(seed)
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(seed)+"\n"), 0o600); err != nil {
		t.Fatalf("write seed: %v", err)
	}
	gotSeed, err := readNeutralSigningSeed(keyPath)
	if err != nil || !bytes.Equal(gotSeed, seed) {
		t.Fatalf("readNeutralSigningSeed valid = (%d bytes, %v)", len(gotSeed), err)
	}
	badPerm := filepath.Join(dir, "world.b64")
	_ = os.WriteFile(badPerm, []byte(base64.StdEncoding.EncodeToString(seed)), 0o644)
	if _, err := readNeutralSigningSeed(badPerm); err == nil {
		t.Fatal("expected non-private key file error")
	}
	badContent := filepath.Join(dir, "bad.b64")
	_ = os.WriteFile(badContent, []byte("not-valid-base64!!!"), 0o600)
	if _, err := readNeutralSigningSeed(badContent); err == nil {
		t.Fatal("expected invalid base64 seed error")
	}
	if _, err := readNeutralSigningSeed(filepath.Join(dir, "missing.b64")); err == nil {
		t.Fatal("expected missing key file error")
	}

	// custodianNeutralHelperAvailable on missing, non-root, and symlink files
	if ok, err := custodianNeutralHelperAvailable(filepath.Join(dir, "nope")); err != nil || ok {
		t.Fatalf("custodianNeutralHelperAvailable missing = (%v, %v)", ok, err)
	}
	nonRoot := filepath.Join(dir, "helper")
	_ = os.WriteFile(nonRoot, []byte("#!/bin/sh\n"), 0o755)
	if _, err := custodianNeutralHelperAvailable(nonRoot); err == nil {
		t.Fatal("expected non-root helper error")
	}
	worldWritable := filepath.Join(dir, "helper-w")
	_ = os.WriteFile(worldWritable, []byte("#!/bin/sh\n"), 0o777)
	_ = os.Chmod(worldWritable, 0o777)
	if _, err := custodianNeutralHelperAvailable(worldWritable); err == nil {
		t.Fatal("expected group/world writable helper error")
	}
}

func TestW34HILCommandsAndSignNeutral(t *testing.T) {
	if err := hilCommand(context.Background(), nil); err == nil {
		t.Fatal("expected hil usage error")
	}
	if err := hilCommand(context.Background(), []string{"unknown"}); err == nil {
		t.Fatal("expected hil unknown subcommand error")
	}

	// hilBudgetCommand validation
	for _, bad := range [][]string{
		{"budget", "--bad"},
		{"budget", "--board-id", "b1"},
		{"budget", "--board-id", "b1", "--manifest", "examples/a/hil.conf", "--board-model", "ek-ra8d2", "--program-family", "blink", "--flash-restore-bound", "0s"},
		{"budget", "--board-id", "b1", "--manifest", "examples/a/hil.conf", "--board-model", "ek-ra8d2", "--program-family", "blink", "--flash-restore-bound", "10s", "--safety-maximum", "2h"},
	} {
		if err := hilCommand(context.Background(), bad); err == nil {
			t.Fatalf("hilCommand(%v) expected error", bad)
		}
	}

	// hilVerifyCaptureCommand & verifyHILCapture with temp firmware root
	fwRoot, _ := w34InitGitRepo(t)
	exDir := filepath.Join(fwRoot, "examples", "demo")
	if err := os.MkdirAll(exDir, 0o755); err != nil {
		t.Fatalf("mkdir examples: %v", err)
	}
	confPath := filepath.Join(exDir, "hil.conf")
	confText := "HIL_MODE=uart_scrape\nHIL_EXPECT=\"READY_OK_1234\"\nHIL_TIMEOUT_S=10\n"
	if err := os.WriteFile(confPath, []byte(confText), 0o644); err != nil {
		t.Fatalf("write hil.conf: %v", err)
	}
	capFile := filepath.Join(t.TempDir(), "uart.log")
	if err := os.WriteFile(capFile, []byte("boot\nREADY_OK_1234\n"), 0o644); err != nil {
		t.Fatalf("write capture: %v", err)
	}
	t.Setenv("RA8_CI_FIRMWARE_ROOT", fwRoot)
	if err := hilVerifyCaptureCommand(context.Background(), []string{"--manifest", "examples/demo/hil.conf", "--capture", capFile}); err != nil {
		t.Fatalf("hilVerifyCaptureCommand valid: %v", err)
	}
	// Error cases
	if err := hilVerifyCaptureCommand(context.Background(), []string{"--bad"}); err == nil {
		t.Fatal("expected flag error")
	}
	if err := hilVerifyCaptureCommand(context.Background(), []string{"--manifest", "examples/demo/hil.conf"}); err == nil {
		t.Fatal("expected missing capture error")
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := hilVerifyCaptureCommand(cancelled, []string{"--manifest", "examples/demo/hil.conf", "--capture", capFile}); err == nil {
		t.Fatal("expected cancelled context error")
	}
	symCap := filepath.Join(t.TempDir(), "sym.log")
	_ = os.Symlink(capFile, symCap)
	if err := hilVerifyCaptureCommand(context.Background(), []string{"--manifest", "examples/demo/hil.conf", "--capture", symCap}); err == nil {
		t.Fatal("expected symlink capture refusal")
	}
	if _, err := verifyHILCapture("", "examples/demo/hil.conf", strings.NewReader("READY_OK_1234")); err == nil {
		t.Fatal("expected empty root error")
	}
	if _, err := verifyHILCapture(fwRoot, "examples/demo/hil.conf", strings.NewReader("NOPE")); err == nil {
		t.Fatal("expected mismatched capture error")
	}

	// parseSignNeutralArgs & decodeNeutralChallenge & hilSignNeutralCommand error paths
	if _, _, _, err := parseSignNeutralArgs([]string{"--bad"}); err == nil {
		t.Fatal("expected flag error")
	}
	if _, _, _, err := parseSignNeutralArgs([]string{"--profile", "/p", "--key-id", "k1"}); err == nil {
		t.Fatal("expected missing key-file error")
	}
	if _, _, _, err := parseSignNeutralArgs([]string{"--profile", "/p", "--key-id", "../bad", "--key-file", "/k"}); err == nil {
		t.Fatal("expected bad key-id error")
	}
	p, k, kf, err := parseSignNeutralArgs([]string{"--profile", "/p", "--key-id", "key-01", "--key-file", "/k"})
	if err != nil || p != "/p" || k != "key-01" || kf != "/k" {
		t.Fatalf("parseSignNeutralArgs valid = (%q,%q,%q,%v)", p, k, kf, err)
	}
	if err := hilSignNeutralCommand(cancelled, []string{"--profile", "/p", "--key-id", "key-01", "--key-file", "/k"}); err == nil {
		t.Fatal("expected cancelled ctx error")
	}

	if _, err := decodeNeutralChallenge(nil); err == nil {
		t.Fatal("expected nil reader error")
	}
	if _, err := decodeNeutralChallenge(strings.NewReader("")); err == nil {
		t.Fatal("expected empty reader error")
	}
	if _, err := decodeNeutralChallenge(strings.NewReader(`{"unknown":1}`)); err == nil {
		t.Fatal("expected unknown field error")
	}
	if _, err := decodeNeutralChallenge(strings.NewReader(`{} {}`)); err == nil {
		t.Fatal("expected trailing data error")
	}
	if _, err := decodeNeutralChallenge(strings.NewReader(`{}`)); err != nil {
		t.Fatalf("decodeNeutralChallenge empty obj: %v", err)
	}
}

func TestW34CacheServerAndNightlyPinBotCLI(t *testing.T) {
	w34SetCatalogEnv(t)
	// Cache helpers
	t.Setenv("RA8_CI_CACHE_DIR", "")
	if got := envOrDefault("CACHE_DIR", "fallback"); got != "fallback" {
		t.Fatalf("envOrDefault = %q, want fallback", got)
	}
	t.Setenv("RA8_CI_CACHE_DIR", "val")
	if got := envOrDefault("CACHE_DIR", "fallback"); got != "val" {
		t.Fatalf("envOrDefault set = %q, want val", got)
	}
	_ = defaultZigCacheDir()

	// serveCacheHTTP starts on 127.0.0.1:0 and shuts down cleanly on cancel
	cacheRoot := t.TempDir()
	keyBytes := make([]byte, 32)
	_, _ = rand.Read(keyBytes)
	cStore, err := cache.NewStore(context.Background(), cache.Config{
		RootDir:       cacheRoot,
		MaxTotalBytes: 64 << 20,
		TTL:           time.Hour,
	})
	if err != nil {
		t.Fatalf("cache.NewStore: %v", err)
	}
	metricsFile := filepath.Join(t.TempDir(), "metrics.json")
	srvCtx, srvCancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(80 * time.Millisecond)
		srvCancel()
	}()
	if err := serveCacheHTTP(srvCtx, "127.0.0.1:0", "", "", metricsFile, cStore, http.NewServeMux()); err != nil {
		t.Fatalf("serveCacheHTTP: %v", err)
	}
	if err := serveCacheHTTP(context.Background(), "127.0.0.1:0", "only-cert.pem", "", "", cStore, http.NewServeMux()); err == nil {
		t.Fatal("expected partial TLS config error")
	}

	// Nightly usage, soak dry-run, and RunIteration via mTLS server
	if err := nightlyUsageError(); err == nil {
		t.Fatal("expected nightlyUsageError")
	}
	var out bytes.Buffer
	if err := nightlyCommand(context.Background(), nil, &out); err == nil {
		t.Fatal("expected nightly empty args error")
	}
	if err := nightlyCommand(context.Background(), []string{"unknown"}, &out); err == nil {
		t.Fatal("expected nightly unknown subcommand error")
	}
	if err := nightlyCommand(context.Background(), []string{"soak", "--dry-run", "--boards", "ek-ra8d2"}, &out); err != nil {
		t.Fatalf("nightly soak dry-run text: %v", err)
	}
	out.Reset()
	if err := nightlyCommand(context.Background(), []string{"soak", "--dry-run", "--json", "--boards", "ek-ra8d2,fpb-ra8e1"}, &out); err != nil {
		t.Fatalf("nightly soak dry-run json: %v", err)
	}
	if err := nightlyCommand(context.Background(), []string{"soak", "--boards", "unknown-board"}, &out); err == nil {
		t.Fatal("expected unknown soak board error")
	}
	if err := nightlyCommand(context.Background(), []string{"soak", "--boards", " , "}, &out); err == nil {
		t.Fatal("expected empty soak boards error")
	}

	// hilSoakRunClientRunner.RunIteration against mTLS server
	bundle := w34NewMTLSBundle(t)
	runID := "01955555-5555-7555-8555-555555555569"
	srv := w34StartMTLSServer(t, bundle, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/runs":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(runclient.Receipt{ID: runID, State: "queued"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/runs/"+runID:
			_ = json.NewEncoder(w).Encode(store.Run{ID: runID, State: "terminal", ExecutionResult: "passed"})
		default:
			http.NotFound(w, r)
		}
	}))
	w34SetOperatorEnv(t, bundle, srv.URL)
	rc, err := newRunClient()
	if err != nil {
		t.Fatalf("newRunClient: %v", err)
	}
	defer rc.Close()
	cat, err := catalog.Load()
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	soakRunner := &hilSoakRunClientRunner{runClient: rc, catalog: cat, repository: "bsikar/ra8-firmware"}
	iterRes, err := soakRunner.RunIteration(context.Background(), hilsoak.BoardSpec{BoardID: "ek-ra8d2", TaskName: cat.Names()[0]}, 1)
	if err != nil || !iterRes.Passed {
		t.Fatalf("RunIteration = (%+v, %v)", iterRes, err)
	}

	// pinBotCommand dispatch, multiStringFlag, and pinBotMintToken against fake GitHub API
	var mf multiStringFlag
	if err := mf.Set("a.zon"); err != nil {
		t.Fatalf("multiStringFlag.Set: %v", err)
	}
	_ = mf.Set("b.zon")
	if mf.String() != "a.zon,b.zon" {
		t.Fatalf("multiStringFlag.String = %q", mf.String())
	}
	if err := pinBotCommand(context.Background(), nil); err == nil {
		t.Fatal("expected pin-bot usage error")
	}
	if err := pinBotCommand(context.Background(), []string{"unknown"}); err == nil {
		t.Fatal("expected pin-bot unknown subcommand error")
	}

	rsaKey := w34NewRSAKeyFile(t)
	t.Setenv("RA8_PIN_BOT_APP_ID", "12345")
	t.Setenv("RA8_PIN_BOT_INSTALLATION_ID", "not-a-number")
	t.Setenv("RA8_PIN_BOT_PRIVATE_KEY_FILE", rsaKey)

	var pOut, pErr bytes.Buffer
	if err := runPinBotCommand(context.Background(), []string{"mint-token", "--repos", "ra8-emulator,ra8-firmware", "--permissions", "contents=write,pull_requests=write"}, &pOut, &pErr); err == nil {
		t.Fatal("expected invalid installation id error")
	}
	if err := runPinBotCommand(context.Background(), []string{"mint-token", "--repos", "ra8-emulator", "--permissions", "badpair"}, &pOut, &pErr); err == nil {
		t.Fatal("expected bad permissions error")
	}
	if err := runPinBotCommand(context.Background(), []string{"parity-dispatch", "--sha", strings.Repeat("a", 40), "--zig-hash", "ra8_target_model-0.1.0-Pd-ljctFAABgjgygeIw518k8iNelW8WZ0wZASc28LElN", "--dry-run", "--json"}, &pOut, &pErr); err != nil {
		t.Fatalf("pin-bot parity-dispatch dry-run: %v", err)
	}
	if err := runPinBotCommand(context.Background(), []string{"mint-token"}, &pOut, &pErr); err == nil {
		t.Fatal("expected mint-token missing repos error")
	}
}

func TestW34ConcurrentBoardHILValidationRace(t *testing.T) {
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				_, _ = decodeNeutralChallenge(strings.NewReader(`{}`))
				_, _, _, _ = parseSignNeutralArgs([]string{"--profile", "/p", "--key-id", "k1", "--key-file", "/k"})
				_ = boardUsage()
				_ = hilUsage()
				_ = nightlyUsage()
			}
		}()
	}
	wg.Wait()
}

func FuzzW34DecodeNeutralChallenge(f *testing.F) {
	f.Add(`{}`)
	f.Add(`{"unknown":1}`)
	f.Add(``)
	f.Add(`{} {}`)
	f.Fuzz(func(t *testing.T, data string) {
		_, _ = decodeNeutralChallenge(strings.NewReader(data))
	})
}
