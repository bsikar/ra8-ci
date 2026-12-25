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
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/actions/scaleset"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type w29FakeAdminAPI struct {
	mu         sync.Mutex
	jit        *scaleset.RunnerScaleSetJitRunnerConfig
	jitErr     error
	runner     *scaleset.RunnerReference
	runnerErr  error
	removeErr  error
	removedIDs []int64
}

func (a *w29FakeAdminAPI) GenerateJitRunnerConfig(_ context.Context, _ *scaleset.RunnerScaleSetJitRunnerSetting, _ int) (*scaleset.RunnerScaleSetJitRunnerConfig, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.jit, a.jitErr
}

func (a *w29FakeAdminAPI) GetRunner(_ context.Context, _ int) (*scaleset.RunnerReference, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.runner, a.runnerErr
}

func (a *w29FakeAdminAPI) GetRunnerByName(_ context.Context, _ string) (*scaleset.RunnerReference, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.runner, a.runnerErr
}

func (a *w29FakeAdminAPI) RemoveRunner(_ context.Context, id int64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.removedIDs = append(a.removedIDs, id)
	return a.removeErr
}

type w29FakeInboxStore struct {
	mu        sync.Mutex
	rows      map[string]store.GitHubMessage
	processed map[string]bool
	completed map[string]struct{}
	err       error
}

func newW29FakeInboxStore() *w29FakeInboxStore {
	return &w29FakeInboxStore{
		rows:      make(map[string]store.GitHubMessage),
		processed: make(map[string]bool),
		completed: make(map[string]struct{}),
	}
}

func (s *w29FakeInboxStore) key(repo, ssID, sessID, msgID string) string {
	return repo + "|" + ssID + "|" + sessID + "|" + msgID
}

func (s *w29FakeInboxStore) SaveGitHubMessage(_ context.Context, ssID, sessID, msgID string, payload json.RawMessage) error {
	return s.SaveGitHubMessageForRepository(context.Background(), "", ssID, sessID, msgID, payload)
}

func (s *w29FakeInboxStore) SaveGitHubMessageForRepository(_ context.Context, repo, ssID, sessID, msgID string, payload json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.rows[s.key(repo, ssID, sessID, msgID)] = store.GitHubMessage{
		ScaleSetID: ssID, SessionID: sessID, MessageID: msgID, Payload: append(json.RawMessage(nil), payload...),
	}
	return nil
}

func (s *w29FakeInboxStore) MarkGitHubMessageProcessed(_ context.Context, ssID, sessID, msgID string) error {
	return s.MarkGitHubMessageProcessedForRepository(context.Background(), "", ssID, sessID, msgID)
}

func (s *w29FakeInboxStore) MarkGitHubMessageProcessedForRepository(_ context.Context, repo, ssID, sessID, msgID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.processed[s.key(repo, ssID, sessID, msgID)] = true
	return nil
}

func (s *w29FakeInboxStore) ListPendingGitHubMessagesForScaleSet(_ context.Context, ssID string, limit int) ([]store.GitHubMessage, error) {
	return s.ListPendingGitHubMessagesForRepoScaleSet(context.Background(), "", ssID, limit)
}

func (s *w29FakeInboxStore) ListPendingGitHubMessagesForRepoScaleSet(_ context.Context, repo, ssID string, limit int) ([]store.GitHubMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	var out []store.GitHubMessage
	prefix := repo + "|" + ssID + "|"
	for k, row := range s.rows {
		if strings.HasPrefix(k, prefix) && !s.processed[k] {
			out = append(out, row)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (s *w29FakeInboxStore) ListCompletedGitHubJobIDsForScaleSet(_ context.Context, _ string, jobIDs []string) (map[string]struct{}, error) {
	return s.ListCompletedGitHubJobIDsForRepoScaleSet(context.Background(), "", "", jobIDs)
}

func (s *w29FakeInboxStore) ListCompletedGitHubJobIDsForRepoScaleSet(_ context.Context, _, _ string, jobIDs []string) (map[string]struct{}, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	out := make(map[string]struct{})
	for _, id := range jobIDs {
		if _, ok := s.completed[id]; ok {
			out[id] = struct{}{}
		}
	}
	return out, nil
}

func w29WriteTempRSAPrivateKey(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(k),
	})
	path := filepath.Join(t.TempDir(), "app.pem")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write app.pem: %v", err)
	}
	return path
}

func TestGitHubRunnerAdminScaleSetEnvAndSessionGuardsW29(t *testing.T) {
	ctx := context.Background()

	// JITRunnerConfig.String redacts credential and Clear zeroes bytes.
	jit := JITRunnerConfig{Runner: RunnerIdentity{ID: 7, Name: "r-1"}, EncodedConfig: []byte("secret-jit-token")}
	if strings.Contains(jit.String(), "secret-jit-token") || !strings.Contains(jit.String(), "[REDACTED]") {
		t.Fatalf("JITRunnerConfig.String leaked secret: %q", jit.String())
	}
	jit.Clear()
	for _, b := range jit.EncodedConfig {
		if b != 0 {
			t.Fatal("JITRunnerConfig.Clear did not zero buffer")
		}
	}

	// Runner admin methods: GenerateJIT, RunnerByName, RunnerByID, RemoveRunner.
	admin := &w29FakeAdminAPI{}
	sess := &Session{admin: admin, scaleSetID: 42}

	if _, err := (*Session)(nil).GenerateJIT(ctx, "r-1"); err == nil {
		t.Fatal("nil session GenerateJIT must fail")
	}
	if _, err := sess.GenerateJIT(ctx, "bad name!"); err == nil {
		t.Fatal("invalid name GenerateJIT must fail")
	}
	admin.jitErr = errors.New("api err")
	if _, err := sess.GenerateJIT(ctx, "r-1"); err == nil {
		t.Fatal("admin err GenerateJIT must fail")
	}
	admin.jitErr = nil
	admin.jit = &scaleset.RunnerScaleSetJitRunnerConfig{
		Runner:           &scaleset.RunnerReference{ID: 7, Name: "r-1", RunnerScaleSetID: 999},
		EncodedJITConfig: "encoded",
	}
	if _, err := sess.GenerateJIT(ctx, "r-1"); err == nil {
		t.Fatal("mismatched scaleSetID GenerateJIT must fail")
	}
	admin.jit.Runner.RunnerScaleSetID = 42
	gotJIT, err := sess.GenerateJIT(ctx, "r-1")
	if err != nil || gotJIT.Runner.ID != 7 || string(gotJIT.EncodedConfig) != "encoded" {
		t.Fatalf("GenerateJIT valid = (%+v, %v)", gotJIT, err)
	}

	// RunnerByName & RunnerByID: invalid, NotFound, err, nil, foreign, valid.
	if _, _, err := sess.RunnerByName(ctx, "bad name"); err == nil {
		t.Fatal("RunnerByName invalid name must fail")
	}
	if _, _, err := sess.RunnerByID(ctx, 0); err == nil {
		t.Fatal("RunnerByID zero id must fail")
	}
	admin.runnerErr = scaleset.RunnerNotFoundError
	if _, found, err := sess.RunnerByName(ctx, "r-1"); err != nil || found {
		t.Fatalf("RunnerByName not found = (%v, %v)", found, err)
	}
	if _, found, err := sess.RunnerByID(ctx, 7); err != nil || found {
		t.Fatalf("RunnerByID not found = (%v, %v)", found, err)
	}
	admin.runnerErr = errors.New("boom")
	if _, _, err := sess.RunnerByName(ctx, "r-1"); err == nil {
		t.Fatal("RunnerByName error expected")
	}
	if _, _, err := sess.RunnerByID(ctx, 7); err == nil {
		t.Fatal("RunnerByID error expected")
	}
	admin.runnerErr = nil
	admin.runner = nil
	if _, found, err := sess.RunnerByName(ctx, "r-1"); err != nil || found {
		t.Fatalf("RunnerByName nil = (%v, %v)", found, err)
	}
	if _, found, err := sess.RunnerByID(ctx, 7); err != nil || found {
		t.Fatalf("RunnerByID nil = (%v, %v)", found, err)
	}
	admin.runner = &scaleset.RunnerReference{ID: 7, Name: "r-1", RunnerScaleSetID: 99}
	if _, _, err := sess.RunnerByName(ctx, "r-1"); err == nil {
		t.Fatal("RunnerByName foreign expected error")
	}
	if _, _, err := sess.RunnerByID(ctx, 7); err == nil {
		t.Fatal("RunnerByID foreign expected error")
	}
	admin.runner.RunnerScaleSetID = 42
	if r, found, err := sess.RunnerByName(ctx, "r-1"); err != nil || !found || r.ID != 7 {
		t.Fatalf("RunnerByName valid = (%+v, %v, %v)", r, found, err)
	}
	if r, found, err := sess.RunnerByID(ctx, 7); err != nil || !found || r.Name != "r-1" {
		t.Fatalf("RunnerByID valid = (%+v, %v, %v)", r, found, err)
	}
	if err := sess.RemoveRunner(ctx, 0); err == nil {
		t.Fatal("RemoveRunner zero id must fail")
	}
	if err := sess.RemoveRunner(ctx, 7); err != nil || len(admin.removedIDs) != 1 {
		t.Fatalf("RemoveRunner valid = (%v, %v)", err, admin.removedIDs)
	}

	// validateGitHubConfigURL, rejectGitHubEnterpriseOverride, noGitHubProxy, newScaleSetAppClient.
	for _, bad := range []string{
		"http://github.com/bsikar/ra8-ci",
		"https://evil.example/bsikar/ra8-ci",
		"https://user@github.com/bsikar/ra8-ci",
		"https://github.com/bsikar/ra8-ci?x=1",
		"https://github.com/bsikar/ra8-ci/",
		"https://github.com/other/ra8-ci",
		"https://github.com/bsikar/a/b",
	} {
		if err := validateGitHubConfigURL(bad, "bsikar"); err == nil {
			t.Fatalf("validateGitHubConfigURL(%q) expected error", bad)
		}
	}
	if err := validateGitHubConfigURL("https://github.com/bsikar", "bsikar"); err != nil {
		t.Fatalf("validateGitHubConfigURL org = %v", err)
	}
	if err := validateGitHubConfigURL("https://github.com/bsikar/ra8-ci", "bsikar"); err != nil {
		t.Fatalf("validateGitHubConfigURL repo = %v", err)
	}

	t.Setenv("GITHUB_ACTIONS_FORCE_GHES", "1")
	if err := rejectGitHubEnterpriseOverride(); err == nil {
		t.Fatal("GITHUB_ACTIONS_FORCE_GHES must be rejected")
	}
	_ = os.Unsetenv("GITHUB_ACTIONS_FORCE_GHES")
	if err := rejectGitHubEnterpriseOverride(); err != nil {
		t.Fatalf("unset GHES = %v", err)
	}

	if _, err := noGitHubProxy(nil); err == nil {
		t.Fatal("nil request noGitHubProxy must fail")
	}
	for _, rawURL := range []string{
		"http://github.com/",
		"https://github.com:8443/",
		"https://evil.example/",
	} {
		u, _ := url.Parse(rawURL)
		if _, err := noGitHubProxy(&http.Request{URL: u}); err == nil {
			t.Fatalf("noGitHubProxy(%q) expected error", rawURL)
		}
	}
	for _, okURL := range []string{
		"https://github.com/bsikar",
		"https://api.github.com/app",
		"https://pipelines.actions.githubusercontent.com/msg",
	} {
		u, _ := url.Parse(okURL)
		if proxy, err := noGitHubProxy(&http.Request{URL: u}); err != nil || proxy != nil {
			t.Fatalf("noGitHubProxy(%q) = (%v, %v)", okURL, proxy, err)
		}
	}

	// newScaleSetAppClient with real RSA PEM key builds *scaleset.Client without network I/O.
	keyPath := w29WriteTempRSAPrivateKey(t)
	if _, err := newScaleSetAppClient("https://github.com/bsikar/ra8-ci", "bsikar", "Iv1.test", 123, filepath.Join(t.TempDir(), "missing.pem"), 1, "admin"); err == nil {
		t.Fatal("missing key newScaleSetAppClient must fail")
	}
	if api, err := newScaleSetAppClient("https://github.com/bsikar/ra8-ci", "bsikar", "Iv1.test", 123, keyPath, 1, "admin"); err != nil || api == nil {
		t.Fatalf("newScaleSetAppClient valid = (%v, %v)", api, err)
	}

	// LoadScaleSetRegistrationConfigFromEnv matrix + EnsureScaleSet/DeleteScaleSet/OpenSession guards.
	for _, name := range scaleSetRegistrationEnvironmentNames {
		t.Setenv(name, "")
		_ = os.Unsetenv(name)
	}
	if _, enabled, err := LoadScaleSetRegistrationConfigFromEnv(); err != nil || enabled {
		t.Fatalf("unset scale set env = (%v, %v)", enabled, err)
	}
	t.Setenv(envConfigURL, "https://github.com/bsikar/ra8-ci")
	if _, _, err := LoadScaleSetRegistrationConfigFromEnv(); err == nil {
		t.Fatal("partial scale set env must fail")
	}
	t.Setenv(envAppClientID, "Iv1.abc")
	t.Setenv(envInstallationID, "12345")
	t.Setenv(envPrivateKeyFile, keyPath)
	t.Setenv(envOwner, "bsikar")
	t.Setenv(envScaleSetName, "ra8-linux-ss")
	regCfg, enabled, err := LoadScaleSetRegistrationConfigFromEnv()
	if err != nil || !enabled || regCfg.ScaleSetName != "ra8-linux-ss" || regCfg.InstallationID != 12345 {
		t.Fatalf("valid LoadScaleSetRegistrationConfigFromEnv = (%+v, %v, %v)", regCfg, enabled, err)
	}
	t.Setenv(envScaleSetName, "bad name!")
	if _, _, err := LoadScaleSetRegistrationConfigFromEnv(); err == nil {
		t.Fatal("whitespace ScaleSetName must fail")
	}
	if _, err := EnsureScaleSet(nil, ScaleSetRegistrationConfig{}); err == nil {
		t.Fatal("EnsureScaleSet nil ctx must fail")
	}
	if err := DeleteScaleSet(nil, SessionConfig{}); err == nil {
		t.Fatal("DeleteScaleSet nil ctx must fail")
	}
	if _, err := OpenSession(nil, SessionConfig{}); err == nil {
		t.Fatal("OpenSession nil ctx must fail")
	}
	if _, err := openController(nil, SessionConfig{}, nil, nil, nil, time.Second); err == nil {
		t.Fatal("openController nil ctx must fail")
	}
	(*ControllerSession)(nil).SetAcquireGate(nil)
}

func TestGitHubStoreInboxPolicyAndHelpersW29(t *testing.T) {
	ctx := context.Background()

	// StoreInbox & RepoInboxStore full lifecycle + error checks.
	if _, err := newStoreInbox(nil, 1); err == nil {
		t.Fatal("nil backend newStoreInbox must fail")
	}
	if _, err := NewStoreInboxForRepository(nil, "bsikar/ra8-ci", 1); err == nil {
		t.Fatal("nil backend NewStoreInboxForRepository must fail")
	}
	backing := newW29FakeInboxStore()
	backing.completed["job-done"] = struct{}{}
	inbox, err := newStoreInbox(backing, 10)
	if err != nil {
		t.Fatalf("newStoreInbox: %v", err)
	}
	repoInbox, err := NewStoreInboxForRepository(backing, "bsikar/ra8-ci", 10)
	if err != nil {
		t.Fatalf("NewStoreInboxForRepository: %v", err)
	}
	msg := Message{ScaleSetID: 10, SessionID: "sess-1", MessageID: 5}
	for _, ib := range []*StoreInbox{inbox, repoInbox} {
		if err := ib.Save(ctx, Message{ScaleSetID: 99, SessionID: "s", MessageID: 1}); err == nil {
			t.Fatal("mismatched scaleSetID Save must fail")
		}
		if err := ib.Save(ctx, msg); err != nil {
			t.Fatalf("Save: %v", err)
		}
		if _, err := ib.Pending(ctx, 0); err == nil {
			t.Fatal("Pending limit=0 must fail")
		}
		pending, err := ib.Pending(ctx, 10)
		if err != nil || len(pending) != 1 || pending[0].MessageID != 5 {
			t.Fatalf("Pending = (%+v, %v)", pending, err)
		}
		if err := ib.MarkProcessed(ctx, msg); err != nil {
			t.Fatalf("MarkProcessed: %v", err)
		}
		pending, err = ib.Pending(ctx, 10)
		if err != nil || len(pending) != 0 {
			t.Fatalf("Pending after mark = (%+v, %v)", pending, err)
		}
		done, err := ib.CompletedJobIDs(ctx, []string{"job-done", "job-open"})
		if err != nil || len(done) != 1 {
			t.Fatalf("CompletedJobIDs = (%v, %v)", done, err)
		}
		if empty, err := ib.CompletedJobIDs(ctx, nil); err != nil || len(empty) != 0 {
			t.Fatalf("CompletedJobIDs(nil) = (%v, %v)", empty, err)
		}
	}

	// Policy.Allow full matrix including PR base resolver, ErrJobRejected unwrapping, labels, triggers.
	pol, err := NewWorkflowPolicy("bsikar", "ra8-ci", []WorkflowRule{
		{WorkflowRef: "bsikar/ra8-ci/.github/workflows/ci.yml@refs/heads/main", Events: []string{"push", "pull_request"}, JobNames: []string{"build"}},
	}, []string{"ra8-linux"})
	if err != nil {
		t.Fatalf("NewWorkflowPolicy: %v", err)
	}
	baseJob := Job{
		Kind:            scaleset.MessageTypeJobAvailable,
		Owner:           "bsikar",
		Repository:      "ra8-ci",
		RunnerRequestID: 1,
		JobID:           "job-1",
		WorkflowRunID:   100,
		Labels:          []string{"ra8-linux"},
		WorkflowRef:     "bsikar/ra8-ci/.github/workflows/ci.yml@refs/heads/main",
		EventName:       "push",
		DisplayName:     "build",
	}
	if err := (*Policy)(nil).Allow(ctx, baseJob); !errors.Is(err, ErrJobRejected) {
		t.Fatalf("nil policy Allow = %v", err)
	}
	if err := pol.Allow(ctx, baseJob); err != nil {
		t.Fatalf("valid push Allow = %v", err)
	}
	noLabel := baseJob
	noLabel.Labels = nil
	if err := pol.Allow(ctx, noLabel); !errors.Is(err, ErrJobRejected) || errors.Unwrap(err) == nil {
		t.Fatalf("no labels Allow = %v", err)
	}
	badLabel := baseJob
	badLabel.Labels = []string{"untrusted"}
	if err := pol.Allow(ctx, badLabel); !errors.Is(err, ErrJobRejected) {
		t.Fatalf("untrusted label Allow = %v", err)
	}
	// PR workflow ref without resolver -> rejected; with resolver returning main -> allowed; with error -> wrapped.
	prJob := baseJob
	prJob.EventName = "pull_request"
	prJob.WorkflowRef = "bsikar/ra8-ci/.github/workflows/ci.yml@refs/pull/42/merge"
	if err := pol.Allow(ctx, prJob); !errors.Is(err, ErrJobRejected) {
		t.Fatalf("PR without resolver = %v", err)
	}
	pol.SetPullRequestBaseResolver(func(context.Context, Job) (string, error) { return "main", nil })
	if err := pol.Allow(ctx, prJob); err != nil {
		t.Fatalf("PR with main resolver = %v", err)
	}
	pol.SetPullRequestBaseResolver(func(context.Context, Job) (string, error) { return "", nil })
	if err := pol.Allow(ctx, prJob); !errors.Is(err, ErrJobRejected) {
		t.Fatalf("PR empty base branch = %v", err)
	}
	pol.SetPullRequestBaseResolver(func(context.Context, Job) (string, error) { return "", errors.New("transient 502") })
	if err := pol.Allow(ctx, prJob); err == nil || errors.Is(err, ErrJobRejected) {
		t.Fatalf("PR transient resolver err = %v", err)
	}

	// Small 0%-covered helpers: ScaleSetSource.Adapter, ReconciledPublish.Repeat/String, ExternalIDStanding.String.
	if got := ((*ScaleSetSource)(nil)).Adapter(); got == "" {
		t.Fatal("ScaleSetSource.Adapter() returned empty")
	}
	_ = PublishNeeded.String()
	_ = ReconciledPublish{Decision: PublishNeeded}.Repeat()
	_ = ExternalIDAbsent.String()
	_ = ExternalIDForeign.String()

	// 8-goroutine -race stress on Policy.Allow + StoreInbox + RunnerAdmin.
	pol.SetPullRequestBaseResolver(func(context.Context, Job) (string, error) { return "main", nil })
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if err := pol.Allow(ctx, prJob); err != nil {
				t.Errorf("worker %d Allow: %v", id, err)
			}
			m := Message{ScaleSetID: 10, SessionID: "sess-race", MessageID: 100 + id}
			if err := repoInbox.Save(ctx, m); err != nil {
				t.Errorf("worker %d Save: %v", id, err)
			}
			_, _ = repoInbox.CompletedJobIDs(ctx, []string{"job-done"})
		}(i)
	}
	wg.Wait()
}

func FuzzGitHubSessionURLProxyAndPolicyW29(f *testing.F) {
	f.Add("https://github.com/bsikar/ra8-ci", "bsikar", "ra8-linux", "build")
	f.Add("http://evil.example/a/b", "bsikar", "other", "evil")
	f.Add("https://api.github.com/app", "org-1", "", "")

	pol, _ := NewWorkflowPolicy("bsikar", "ra8-ci", []WorkflowRule{
		{WorkflowRef: "bsikar/ra8-ci/.github/workflows/ci.yml@refs/heads/main", Events: []string{"push"}, JobNames: []string{"build"}},
	}, []string{"ra8-linux"})

	f.Fuzz(func(t *testing.T, rawURL, owner, label, jobName string) {
		if len(rawURL) > 256 || len(owner) > 64 || len(label) > 64 || len(jobName) > 64 {
			return
		}
		_ = validateGitHubConfigURL(rawURL, owner)
		if u, err := url.Parse(rawURL); err == nil {
			_, _ = noGitHubProxy(&http.Request{URL: u})
		}
		_ = pol.Allow(context.Background(), Job{
			Kind:            scaleset.MessageTypeJobAvailable,
			Owner:           owner,
			Repository:      "ra8-ci",
			RunnerRequestID: 1,
			JobID:           "j1",
			WorkflowRunID:   1,
			Labels:          []string{label},
			WorkflowRef:     "bsikar/ra8-ci/.github/workflows/ci.yml@refs/heads/main",
			EventName:       "push",
			DisplayName:     jobName,
		})
	})
}
