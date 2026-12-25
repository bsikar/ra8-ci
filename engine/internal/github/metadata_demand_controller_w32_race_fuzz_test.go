// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/actions/scaleset"
	"github.com/bsikar/ra8-ci/engine/internal/demand"
)

func w32WriteRSAPEM(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	file := filepath.Join(t.TempDir(), "app.pem")
	body := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(file, body, 0o600); err != nil {
		t.Fatalf("write rsa pem: %v", err)
	}
	return file
}

type w32RewriteRT struct {
	target *url.URL
	base   http.RoundTripper
}

func (rt w32RewriteRT) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = rt.target.Scheme
	clone.URL.Host = rt.target.Host
	clone.Host = rt.target.Host
	return rt.base.RoundTrip(clone)
}

type w32FakeMetadata struct {
	meta JobMetadata
	err  error
}

func (f *w32FakeMetadata) Resolve(_ context.Context, _ Job) (JobMetadata, error) {
	return f.meta, f.err
}

type w32FakeJIT struct {
	byName  RunnerIdentity
	found   bool
	nameErr error
	jit     JITRunnerConfig
	jitErr  error
}

func (f *w32FakeJIT) GenerateJIT(_ context.Context, name string) (JITRunnerConfig, error) {
	if f.jitErr != nil {
		return JITRunnerConfig{}, f.jitErr
	}
	out := f.jit
	if out.Runner.Name == "" {
		out.Runner.Name = name
	}
	return out, nil
}

func (f *w32FakeJIT) RunnerByName(_ context.Context, _ string) (RunnerIdentity, bool, error) {
	return f.byName, f.found, f.nameErr
}

type w32FakeListenerClient struct {
	mu      sync.Mutex
	msg     *scaleset.RunnerScaleSetMessage
	getErr  error
	delErr  error
	acqIDs  []int64
	acqErr  error
	session scaleset.RunnerScaleSetSession
}

func (f *w32FakeListenerClient) GetMessage(_ context.Context, _, _ int) (*scaleset.RunnerScaleSetMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.msg, f.getErr
}

func (f *w32FakeListenerClient) DeleteMessage(_ context.Context, _ int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.delErr
}

func (f *w32FakeListenerClient) AcquireJobs(_ context.Context, ids []int64) ([]int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.acqErr != nil {
		return nil, f.acqErr
	}
	if f.acqIDs != nil {
		return f.acqIDs, nil
	}
	return ids, nil
}

func (f *w32FakeListenerClient) Session() scaleset.RunnerScaleSetSession {
	return f.session
}

type w32FakeInbox struct {
	mu      sync.Mutex
	saved   []Message
	saveErr error
	markErr error
}

func (f *w32FakeInbox) Save(_ context.Context, msg Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.saveErr != nil {
		return f.saveErr
	}
	f.saved = append(f.saved, msg)
	return nil
}

func (f *w32FakeInbox) Pending(_ context.Context, _ int) ([]Message, error) { return nil, nil }
func (f *w32FakeInbox) MarkProcessed(_ context.Context, _ Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.markErr
}
func (f *w32FakeInbox) CompletedJobIDs(_ context.Context, _ []string) (map[string]struct{}, error) {
	return map[string]struct{}{}, nil
}

type w32FakeRecorder struct{}

func (w32FakeRecorder) Record(context.Context, demand.Event) error { return nil }

type w32FakeHandler struct{}

func (w32FakeHandler) Process(_ context.Context, _ Message) error { return nil }
func (w32FakeHandler) Reconcile(_ context.Context, _ Statistics) error {
	return nil
}

func TestGitHubMetadataResolverAndPRWorkflowRefW32(t *testing.T) {
	keyFile := w32WriteRSAPEM(t)
	sha := strings.Repeat("a", 40)

	// NewMetadataResolver validation errors.
	if _, err := NewMetadataResolver(MetadataConfig{APIBaseURL: "http://insecure.example.test"}); err == nil {
		t.Fatal("insecure APIBaseURL must fail")
	}
	if _, err := NewMetadataResolver(MetadataConfig{Owner: "bsikar", Repository: "ra8-ci"}); err == nil {
		t.Fatal("missing app config must fail")
	}
	if _, err := NewMetadataResolver(MetadataConfig{
		AppClientID: "Iv1.abc", InstallationID: 42, PrivateKeyFile: filepath.Join(t.TempDir(), "missing.pem"),
		Owner: "bsikar", Repository: "ra8-ci",
	}); err == nil {
		t.Fatal("missing private key must fail")
	}

	// parsePullRequestWorkflowRef matrix.
	wf, prNum, ok := parsePullRequestWorkflowRef("bsikar/ra8-ci/.github/workflows/ci.yml@refs/pull/123/merge", "bsikar", "ra8-ci")
	if !ok || wf != ".github/workflows/ci.yml" || prNum != 123 {
		t.Fatalf("parsePullRequestWorkflowRef valid = (%q, %d, %v)", wf, prNum, ok)
	}
	for _, bad := range []string{
		"other/ra8-ci/.github/workflows/ci.yml@refs/pull/1/merge",
		"bsikar/ra8-ci/other/ci.yml@refs/pull/1/merge",
		"bsikar/ra8-ci/.github/workflows/../ci.yml@refs/pull/1/merge",
		"bsikar/ra8-ci/.github/workflows/ci.yml@refs/pull/01/merge",
		"bsikar/ra8-ci/.github/workflows/ci.yml@refs/pull/abc/merge",
		"bsikar/ra8-ci/.github/workflows/ci.yml@refs/heads/main",
	} {
		if _, _, ok := parsePullRequestWorkflowRef(bad, "bsikar", "ra8-ci"); ok {
			t.Fatalf("parsePullRequestWorkflowRef(%q) must be false", bad)
		}
	}

	// Live TLS mock driving NewMetadataResolver + Resolve (branch ref + cache hit + PR merge ref).
	var runCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/access_tokens"):
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      "ghs_w32testtoken",
				"expires_at": time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
			})
		case strings.HasSuffix(r.URL.Path, "/actions/runs/500"):
			runCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 500, "run_attempt": 1, "head_sha": sha, "head_branch": "main",
				"event": "push", "path": ".github/workflows/ci.yml",
				"repository":      map[string]any{"full_name": "bsikar/ra8-ci"},
				"head_repository": map[string]any{"full_name": "bsikar/ra8-ci"},
			})
		case strings.HasSuffix(r.URL.Path, "/actions/runs/500/attempts/1/jobs"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_count": 1,
				"jobs": []map[string]any{{
					"id": 9001, "run_id": 500, "name": "test-go", "head_sha": sha, "head_branch": "main",
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	srvURL, _ := url.Parse(srv.URL)
	rewriteClient := &http.Client{Transport: w32RewriteRT{target: srvURL, base: srv.Client().Transport}}
	res, err := NewMetadataResolver(MetadataConfig{
		APIBaseURL: "", AppClientID: "Iv1.w32", InstallationID: 77,
		PrivateKeyFile: keyFile, Owner: "bsikar", Repository: "ra8-ci",
		httpClient: rewriteClient,
	})
	if err != nil {
		t.Fatalf("NewMetadataResolver valid: %v", err)
	}
	job := Job{
		Owner: "bsikar", Repository: "ra8-ci", WorkflowRunID: 500,
		JobID: "9001", DisplayName: "test-go", EventName: "push",
		WorkflowRef: "bsikar/ra8-ci/.github/workflows/ci.yml@refs/heads/main",
	}
	meta, err := res.Resolve(context.Background(), job)
	if err != nil || meta.ActionsJobID != 9001 || meta.CommitSHA != sha {
		t.Fatalf("Resolve branch = (%+v, %v)", meta, err)
	}
	// Second Resolve hits cache (no extra /actions/runs/500 call).
	meta2, err := res.Resolve(context.Background(), job)
	if err != nil || meta2.ActionsJobID != 9001 || runCalls.Load() != 1 {
		t.Fatalf("Resolve cached = (%+v, %v, calls=%d)", meta2, err, runCalls.Load())
	}
	// Invalid/foreign job rejected.
	if _, err := res.Resolve(context.Background(), Job{Owner: "other", Repository: "ra8-ci"}); !errors.Is(err, ErrJobRejected) {
		t.Fatalf("Resolve foreign = %v, want ErrJobRejected", err)
	}
	badRefJob := job
	badRefJob.WorkflowRef = "bad-ref"
	if _, err := res.Resolve(context.Background(), badRefJob); !errors.Is(err, ErrJobRejected) {
		t.Fatalf("Resolve bad ref = %v, want ErrJobRejected", err)
	}
}

func TestGitHubScaleSetDemandAndRegistrarW32(t *testing.T) {
	if _, err := NewScaleSetSource(nil, nil); err == nil {
		t.Fatal("NewScaleSetSource nil args must fail")
	}
	regDisabled, err := demand.NewRegistry(w32FakeRecorder{})
	if err != nil {
		t.Fatalf("NewRegistry disabled: %v", err)
	}
	srcDisabled, err := NewScaleSetSource(regDisabled, &w32FakeMetadata{})
	if err != nil {
		t.Fatalf("NewScaleSetSource: %v", err)
	}
	if srcDisabled.Adapter() != demand.ScaleSetAdapter || srcDisabled.Enabled() {
		t.Fatalf("Adapter=%q Enabled=%v", srcDisabled.Adapter(), srcDisabled.Enabled())
	}
	if rep, err := srcDisabled.Observe(context.Background(), Message{Available: []Job{{JobID: "1"}}}); err != nil || rep.Scanned != 0 {
		t.Fatalf("disabled Observe = (%+v, %v)", rep, err)
	}
	var nilSrc *ScaleSetSource
	if _, err := nilSrc.Observe(context.Background(), Message{}); err == nil {
		t.Fatal("nil Observe must fail")
	}

	regEnabled, err := demand.NewRegistry(w32FakeRecorder{}, demand.ScaleSetAdapter)
	if err != nil {
		t.Fatalf("NewRegistry enabled: %v", err)
	}
	sha := strings.Repeat("b", 40)
	metaSrc := &w32FakeMetadata{
		meta: JobMetadata{
			WorkflowAttempt: 1, CommitSHA: sha, JobID: "101",
			ActionsJobID: 101, WorkflowRunID: 55, Repository: "bsikar/ra8-ci",
		},
	}
	src, err := NewScaleSetSource(regEnabled, metaSrc)
	if err != nil {
		t.Fatalf("NewScaleSetSource enabled: %v", err)
	}
	now := time.Now().UTC()
	validJob := Job{
		JobID: "101", WorkflowRunID: 55, Owner: "bsikar", Repository: "ra8-ci",
		WorkflowRef: "bsikar/ra8-ci/.github/workflows/ci.yml@refs/heads/main",
		DisplayName: "build", Labels: []string{"ra8-linux"}, QueueTime: now, AssignTime: now,
	}
	rep, err := src.Observe(context.Background(), Message{
		MessageID: 7,
		Assigned:  []Job{validJob},
		Started:   []Job{{JobID: "bad-id"}, {JobID: "999", WorkflowRunID: 55}}, // triggers bad jobID + mismatched metadata
	})
	if err == nil || rep.Recorded != 1 || rep.Failed != 2 || rep.Scanned != 3 {
		t.Fatalf("Observe mixed = (%+v, %v)", rep, err)
	}

	// demandRegistrar Register & Registered.
	if _, err := newDemandRegistrar(nil); err == nil {
		t.Fatal("newDemandRegistrar nil must fail")
	}
	fakeJIT := &w32FakeJIT{}
	registrar, err := newDemandRegistrar(fakeJIT)
	if err != nil {
		t.Fatalf("newDemandRegistrar: %v", err)
	}
	ev := demand.Event{
		Adapter: demand.ScaleSetAdapter, DeliveryID: "d-1", Phase: demand.PhaseQueued,
		JobID: 101, RunID: 55, RunAttempt: 1, Owner: "bsikar", Repository: "ra8-ci",
		Workflow: "ci.yml", JobName: "build", CommitSHA: sha, Labels: []string{"ra8-linux"},
		QueuedAt: now, ObservedAt: now,
	}
	var nilReg *demandRegistrar
	if _, err := nilReg.Register(context.Background(), ev); err == nil {
		t.Fatal("nil Register must fail")
	}
	if _, _, err := nilReg.Registered(context.Background(), ev); err == nil {
		t.Fatal("nil Registered must fail")
	}
	jitCfg, err := registrar.Register(context.Background(), ev)
	if err != nil || !strings.HasPrefix(jitCfg.Runner.Name, demandRunnerPrefix) {
		t.Fatalf("Register valid = (%+v, %v)", jitCfg, err)
	}
	// Mismatched runner name rejected.
	fakeJIT.jit = JITRunnerConfig{Runner: RunnerIdentity{Name: "wrong-runner"}, EncodedConfig: []byte("tok")}
	if _, err := registrar.Register(context.Background(), ev); err == nil {
		t.Fatal("Register mismatched runner name must fail")
	}
	// Already registered refused.
	fakeJIT.found = true
	fakeJIT.byName = RunnerIdentity{ID: 7, Name: jitCfg.Runner.Name}
	if _, err := registrar.Register(context.Background(), ev); !errors.Is(err, errAlreadyRegistered) {
		t.Fatalf("Register already registered = %v", err)
	}
	gotID, ok, err := registrar.Registered(context.Background(), ev)
	if err != nil || !ok || gotID.ID != 7 {
		t.Fatalf("Registered = (%+v, %v, %v)", gotID, ok, err)
	}
}

func TestGitHubControllerSessionGuardedAndEnumsW32(t *testing.T) {
	// PublishDecision.String, ReconciledPublish.Repeat, ExternalIDStanding.String, acknowledgedUnderThisSession, sameCheckRun, sameCheckRunExternalID.
	for _, d := range []PublishDecision{PublishNeeded, PublishSettled, PublishInFlight, PublishConflicts, PublishDecision(99)} {
		if d.String() == "" {
			t.Fatalf("empty PublishDecision.String for %d", d)
		}
	}
	if !(ReconciledPublish{Decision: PublishNeeded}).Repeat() || (ReconciledPublish{Decision: PublishSettled}).Repeat() {
		t.Fatal("ReconciledPublish.Repeat mismatch")
	}
	for _, s := range []ExternalIDStanding{
		ExternalIDStanding(0), ExternalIDStanding(1), ExternalIDStanding(2), ExternalIDStanding(3), ExternalIDStanding(99),
	} {
		if s.String() == "" {
			t.Fatalf("empty ExternalIDStanding.String for %d", s)
		}
	}
	if err := acknowledgedUnderThisSession(1, "sess-1", "sess-1"); err != nil {
		t.Fatalf("matching session = %v", err)
	}
	if err := acknowledgedUnderThisSession(1, "sess-1", "sess-2"); err == nil {
		t.Fatal("mismatched session must fail")
	}
	if err := acknowledgedUnderThisSession(1, "", "sess-1"); err == nil {
		t.Fatal("empty recorded session must fail")
	}

	intended := TaskCheckRun{
		Name: "ra8ci / test", HeadSHA: strings.Repeat("A", 40), Status: "completed", Conclusion: "success",
		Title: "OK", Mode: ModeAuthoritative, Observed: "success",
	}
	pub := PublishedCheckRun{
		Name: "ra8ci / test", Status: "completed", Conclusion: "success",
		Title: "OK", Mode: ModeAuthoritative,
	}
	if !sameCheckRun(intended, pub) {
		t.Fatal("expected matching sameCheckRun == true")
	}
	pubDiff := pub
	pubDiff.Conclusion = "failure"
	if sameCheckRun(intended, pubDiff) {
		t.Fatal("expected different Conclusion sameCheckRun == false")
	}
	_ = sameCheckRunExternalID(intended, pub)

	// guardedClient constructor + methods.
	if _, err := newGuardedClient(nil, nil, 0); err == nil {
		t.Fatal("newGuardedClient invalid must fail")
	}
	fc := &w32FakeListenerClient{
		session: scaleset.RunnerScaleSetSession{},
		msg:     &scaleset.RunnerScaleSetMessage{MessageID: 11},
	}
	inbox := &w32FakeInbox{}
	gc, err := newGuardedClient(fc, inbox, 5)
	if err != nil {
		t.Fatalf("newGuardedClient: %v", err)
	}
	if ids, err := gc.AcquireJobs(context.Background(), []int64{1, 2}); err != nil || len(ids) != 2 {
		t.Fatalf("AcquireJobs = (%v, %v)", ids, err)
	}
	_ = gc.Session()
	// DeleteMessage fails when message wasn't saved with current session.
	if err := gc.DeleteMessage(context.Background(), 11); err == nil {
		t.Fatal("DeleteMessage without matching session must fail")
	}

	// Controller + composeControllerSession + ControllerSession methods.
	if _, err := NewController(nil, nil, nil, nil, 0, 0, 0); err == nil {
		t.Fatal("NewController nil deps must fail")
	}
	adm, err := NewPolicy("bsikar", "ra8-ci", []string{"bsikar/ra8-ci/.github/workflows/ci.yml@refs/heads/main"}, []string{"push"}, []string{"ra8-linux"}, []string{"main"})
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	var closed atomic.Int32
	fakeSess := &Session{
		Client:     fc,
		scaleSetID: 5,
		close: func(context.Context) error {
			closed.Add(1)
			return nil
		},
	}
	// Missing deps rejected.
	if _, err := composeControllerSession(nil, inbox, adm, 2, time.Second, nil); err == nil {
		t.Fatal("composeControllerSession nil must fail")
	}
	// Handler factory error closes session.
	if _, err := composeControllerSession(fakeSess, inbox, adm, 2, time.Second, func(*Session) (Handler, error) {
		return nil, errors.New("factory fail")
	}); err == nil || closed.Load() != 1 {
		t.Fatalf("factory fail must close session: err=%v closed=%d", err, closed.Load())
	}
	// Invalid maxRunners closes session via NewController error.
	if _, err := composeControllerSession(fakeSess, inbox, adm, -1, time.Second, func(*Session) (Handler, error) {
		return w32FakeHandler{}, nil
	}); err == nil || closed.Load() != 2 {
		t.Fatalf("NewController fail must close session: err=%v closed=%d", err, closed.Load())
	}
	// Happy compose -> SetCapacityFunc, SetAcquireGate, ObserveDemand, Run (canceled ctx closes session).
	cs, err := composeControllerSession(fakeSess, inbox, adm, 2, time.Second, func(*Session) (Handler, error) {
		return w32FakeHandler{}, nil
	})
	if err != nil {
		t.Fatalf("composeControllerSession valid: %v", err)
	}
	cs.SetCapacityFunc(func(context.Context) (int, error) { return 2, nil })
	cs.SetAcquireGate(func(context.Context, Job, []Job) error { return nil })
	if cs.controller.effectiveInFlightTTL() <= 0 {
		t.Fatal("effectiveInFlightTTL must be positive")
	}
	if k := inFlightAcquireKey(Job{JobID: "42", RunnerRequestID: 9}); k == "" {
		t.Fatal("inFlightAcquireKey must be non-empty")
	}
	reg, _ := demand.NewRegistry(w32FakeRecorder{}, demand.ScaleSetAdapter)
	ds, _ := NewScaleSetSource(reg, &w32FakeMetadata{})
	if err := cs.ObserveDemand(ds, nil); err != nil {
		t.Fatalf("ObserveDemand: %v", err)
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = cs.Run(cctx)
	if closed.Load() != 3 {
		t.Fatalf("Run must close session, closed=%d", closed.Load())
	}
	var nilCS *ControllerSession
	nilCS.SetCapacityFunc(nil)
	nilCS.SetAcquireGate(nil)
	if err := nilCS.ObserveDemand(ds, nil); err == nil {
		t.Fatal("nil ControllerSession ObserveDemand must fail")
	}
	if err := nilCS.Run(context.Background()); err == nil {
		t.Fatal("nil ControllerSession Run must fail")
	}
	// OpenControllerWithHandlerFactory invalid config fails cleanly.
	if _, err := OpenControllerWithHandlerFactory(context.Background(), SessionConfig{}, inbox, adm, time.Second, func(*Session) (Handler, error) {
		return w32FakeHandler{}, nil
	}); err == nil {
		t.Fatal("OpenControllerWithHandlerFactory invalid config must fail")
	}
}

func TestGitHubMetadataDemandAndGuardedRaceW32(t *testing.T) {
	reg, _ := demand.NewRegistry(w32FakeRecorder{}, demand.ScaleSetAdapter)
	sha := strings.Repeat("c", 40)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			src, err := NewScaleSetSource(reg, &w32FakeMetadata{
				meta: JobMetadata{WorkflowAttempt: 1, CommitSHA: sha, JobID: "10", WorkflowRunID: 20},
			})
			if err != nil {
				return
			}
			_ = src.Adapter()
			_ = src.Enabled()
			_, _, _ = parsePullRequestWorkflowRef("bsikar/ra8-ci/.github/workflows/ci.yml@refs/pull/42/merge", "bsikar", "ra8-ci")
			_ = inFlightAcquireKey(Job{JobID: "10", RunnerRequestID: int64(id)})
		}(g)
	}
	wg.Wait()
}

func FuzzGitHubPRWorkflowRefAndExternalIDW32(f *testing.F) {
	f.Add("bsikar/ra8-ci/.github/workflows/ci.yml@refs/pull/42/merge", "bsikar", "ra8-ci", "ext-1")
	f.Add("bsikar/ra8-ci/.github/workflows/ci.yml@refs/heads/main", "bsikar", "ra8-ci", "ext-2")
	f.Add("../bad", "o", "r", "")
	f.Fuzz(func(_ *testing.T, ref, owner, repo, ext string) {
		if len(ref) > 256 || len(owner) > 64 || len(repo) > 64 || len(ext) > 128 {
			return
		}
		_, _, _ = parsePullRequestWorkflowRef(ref, owner, repo)
		_ = sameCheckRunExternalID(
			TaskCheckRun{Name: "ra8ci / t", HeadSHA: strings.Repeat("a", 40), Status: "completed", Conclusion: "success", Mode: ModeAuthoritative},
			PublishedCheckRun{Name: "ra8ci / t", ExternalID: ext, Status: "completed", Conclusion: "success", Mode: ModeAuthoritative},
		)
	})
}

type w32FakeRunnerRegistry struct {
	byName    RunnerIdentity
	byID      RunnerIdentity
	exists    bool
	lookupErr error
	removeErr error
	removed   int
}

func (f *w32FakeRunnerRegistry) RunnerByName(context.Context, string) (RunnerIdentity, bool, error) {
	return f.byName, f.exists, f.lookupErr
}

func (f *w32FakeRunnerRegistry) RunnerByID(context.Context, int) (RunnerIdentity, bool, error) {
	return f.byID, f.exists, f.lookupErr
}

func (f *w32FakeRunnerRegistry) RemoveRunner(context.Context, int) error {
	f.removed++
	return f.removeErr
}

func TestGitHubRevokerPolicyEnvKeyAndRetryW32(t *testing.T) {
	// RegistrationRevoker full matrix.
	if _, err := NewRegistrationRevoker(nil); err == nil {
		t.Fatal("NewRegistrationRevoker(nil) must fail")
	}
	reg := &w32FakeRunnerRegistry{
		byName: RunnerIdentity{ID: 55, Name: "ra8ci-job-1"},
		byID:   RunnerIdentity{ID: 55, Name: "ra8ci-job-1"},
		exists: true,
	}
	rev, err := NewRegistrationRevoker(reg, WithOwnedRunnerNames("custom-slot", "", "bad name with spaces"))
	if err != nil {
		t.Fatalf("NewRegistrationRevoker: %v", err)
	}
	if !minted("ra8ci-job-1") || !minted("runner-9101") || minted("bad name") || minted("foreign-runner") {
		t.Fatal("minted() classification mismatch")
	}
	var nilRev *RegistrationRevoker
	if _, err := nilRev.Revoke(context.Background(), RunnerRef{ID: 1}); err == nil {
		t.Fatal("nil Revoke must fail")
	}
	if removed, err := rev.Revoke(context.Background(), RunnerRef{}); err != nil || removed {
		t.Fatalf("unregistered Revoke = (%v, %v)", removed, err)
	}
	if removed, err := rev.Revoke(context.Background(), RunnerRef{ID: 55, Name: "ra8ci-job-1"}); err != nil || !removed || reg.removed != 1 {
		t.Fatalf("happy Revoke = (%v, %v, removed=%d)", removed, err, reg.removed)
	}
	// Owned custom name via WithOwnedRunnerNames.
	reg.byName = RunnerIdentity{ID: 56, Name: "custom-slot"}
	reg.byID = reg.byName
	if removed, err := rev.Revoke(context.Background(), RunnerRef{Name: "custom-slot"}); err != nil || !removed {
		t.Fatalf("custom-slot Revoke = (%v, %v)", removed, err)
	}
	// Foreign runner refused.
	reg.byName = RunnerIdentity{ID: 57, Name: "someone-else"}
	reg.byID = reg.byName
	if _, err := rev.Revoke(context.Background(), RunnerRef{ID: 57}); !errors.Is(err, errForeignRunner) {
		t.Fatalf("foreign Revoke = %v", err)
	}
	// Mismatched ID & mismatched Name refused.
	reg.byName = RunnerIdentity{ID: 58, Name: "ra8ci-job-2"}
	reg.byID = reg.byName
	if _, err := rev.Revoke(context.Background(), RunnerRef{ID: 99, Name: "ra8ci-job-2"}); !errors.Is(err, errForeignRunner) {
		t.Fatalf("mismatched ID Revoke = %v", err)
	}
	if _, err := rev.Revoke(context.Background(), RunnerRef{ID: 58, Name: "ra8ci-other"}); !errors.Is(err, errForeignRunner) {
		t.Fatalf("mismatched Name Revoke = %v", err)
	}
	// RemoveRunner error & absent runner.
	reg.removeErr = errors.New("rm fail")
	if _, err := rev.Revoke(context.Background(), RunnerRef{ID: 58}); err == nil {
		t.Fatal("RemoveRunner error must propagate")
	}
	reg.removeErr = nil
	reg.exists = false
	if removed, err := rev.Revoke(context.Background(), RunnerRef{ID: 58}); err != nil || removed {
		t.Fatalf("absent Revoke = (%v, %v)", removed, err)
	}

	// Controller nil/edge helpers + inFlightAcquireKey branches.
	var nilCtrl *Controller
	nilCtrl.SetCapacityFunc(nil)
	nilCtrl.SetAcquireGate(nil)
	if nilCtrl.effectiveInFlightTTL() != defaultInFlightAcquireTTL {
		t.Fatal("nil controller TTL mismatch")
	}
	customCtrl := &Controller{inFlightTTL: 5 * time.Second}
	if customCtrl.effectiveInFlightTTL() != 5*time.Second {
		t.Fatal("custom TTL mismatch")
	}
	if err := nilCtrl.ObserveDemand(nil, nil); err == nil {
		t.Fatal("nil controller ObserveDemand must fail")
	}
	if inFlightAcquireKey(Job{RunnerRequestID: 9}) != "req:9" || inFlightAcquireKey(Job{}) != "" {
		t.Fatal("inFlightAcquireKey fallback mismatch")
	}
	if got := filterJobsWithID([]Job{{JobID: "1"}, {JobID: "2"}}, map[string]struct{}{"2": {}}); len(got) != 1 || got[0].JobID != "2" {
		t.Fatalf("filterJobsWithID = %+v", got)
	}

	// rejectJob(nil), validRunnerRequestID, NewWorkflowPolicy errors, ExternalIDStandingOf/externalIDVersionOf.
	if rejectJob(nil) != nil {
		t.Fatal("rejectJob(nil) must return nil")
	}
	if validRunnerRequestID(Job{Kind: scaleset.MessageTypeJobAvailable, RunnerRequestID: 0}) ||
		!validRunnerRequestID(Job{Kind: scaleset.MessageTypeJobAvailable, RunnerRequestID: 1}) ||
		validRunnerRequestID(Job{RunnerRequestID: -1}) {
		t.Fatal("validRunnerRequestID mismatch")
	}
	if _, err := NewWorkflowPolicy("", "repo", nil, nil); err == nil {
		t.Fatal("NewWorkflowPolicy empty must fail")
	}
	_, _ = ExternalIDStandingOf(PublishedCheckRun{ExternalID: ""}, "")
	_, _ = ExternalIDStandingOf(PublishedCheckRun{ExternalID: "v99:bogus"}, "v1:abc")
	_, _ = externalIDVersionOf("")
	_, _ = externalIDVersionOf("v1:abc")
	_, _ = externalIDVersionOf("bad")

	// loadAppPrivateKey PKCS#8 + invalid PEM + missing file.
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	if err != nil {
		t.Fatalf("marshal pkcs8: %v", err)
	}
	pkcs8File := filepath.Join(t.TempDir(), "pkcs8.pem")
	_ = os.WriteFile(pkcs8File, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Bytes}), 0o600)
	if _, err := loadAppPrivateKey(pkcs8File); err != nil {
		t.Fatalf("loadAppPrivateKey PKCS8: %v", err)
	}
	badKeyFile := filepath.Join(t.TempDir(), "bad.pem")
	_ = os.WriteFile(badKeyFile, []byte("not pem"), 0o600)
	if _, err := loadAppPrivateKey(badKeyFile); err == nil {
		t.Fatal("bad PEM must fail")
	}

	// doRequestWithRetry: 503 then 200 OK.
	var attempts atomic.Int32
	retrySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer retrySrv.Close()
	mr := &MetadataResolver{client: retrySrv.Client()}
	resp, err := mr.doRequestWithRetry(context.Background(), func() (*http.Request, error) {
		return http.NewRequestWithContext(context.Background(), http.MethodGet, retrySrv.URL, nil)
	})
	if err != nil || resp.StatusCode != http.StatusOK || attempts.Load() != 2 {
		t.Fatalf("doRequestWithRetry = (%v, %v, attempts=%d)", resp, err, attempts.Load())
	}
	drainAndCloseBody(resp.Body)
	drainAndCloseBody(nil)

	// usableEnvironmentValue & LoadSessionConfigFromEnv error branch.
	if err := usableEnvironmentValue("RA8_TEST", "   ", true); err == nil {
		t.Fatal("blank required env value must fail")
	}
	if err := usableEnvironmentValue("RA8_TEST", "ok", true); err != nil {
		t.Fatalf("usableEnvironmentValue = %v", err)
	}
	t.Setenv("RA8_CI_GITHUB_CONFIG_URL", "")
	t.Setenv("RA8_CI_GITHUB_APP_CLIENT_ID", "")
	if _, _, err := LoadSessionConfigFromEnv(); err == nil {
		t.Fatal("LoadSessionConfigFromEnv with empty env must fail")
	}
}
