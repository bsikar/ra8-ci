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
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/actions/scaleset"
	"github.com/bsikar/ra8ci/internal/testprivatefile"
)

func compactObjectOfSize(t *testing.T, v any, size int) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil || len(raw) < 2 || raw[len(raw)-1] != '}' {
		t.Fatalf("marshal compact JSON: %v", err)
	}
	pad := size - len(raw)
	if pad < 0 {
		t.Fatalf("target size %d smaller than %d-byte JSON", size, len(raw))
	}
	out := make([]byte, 0, size)
	out = append(out, raw[:len(raw)-1]...)
	out = append(out, strings.Repeat(" ", pad)...)
	out = append(out, '}')
	if len(out) != size {
		t.Fatalf("built %d bytes, want %d", len(out), size)
	}
	return out
}

func testAppClientAndKey(t *testing.T, handler http.Handler) (*http.Client, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "app.pem")
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := testprivatefile.OwnerOnly(keyPath); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.ServerName = "example.com"
	client := &http.Client{Transport: checkRunTestTransport{
		inner: transport,
		host:  strings.TrimPrefix(server.URL, "https://"),
	}}
	return client, keyPath
}

func TestCheckRunResponseAtMaxAndOnePast(t *testing.T) {
	for _, tc := range []struct {
		size    int
		wantErr string
	}{
		{size: maxCheckRunResponse},
		{size: maxCheckRunResponse + 1, wantErr: "GitHub returned invalid check run metadata"},
	} {
		client, keyPath := testAppClientAndKey(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/access_tokens") {
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(installationTokenResponse{
					Token: "tok", ExpiresAt: time.Now().Add(time.Hour),
				})
				return
			}
			var req checkRunRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			resp := checkRunResponse{ID: 4242, Name: req.Name, HeadSHA: req.HeadSHA, Status: req.Status, Conclusion: req.Conclusion}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write(compactObjectOfSize(t, resp, tc.size))
		}))
		pub, err := NewCheckRunPublisher(CheckRunPublisherConfig{
			AppClientID: "Iv1.test", InstallationID: 7, PrivateKeyFile: keyPath,
			Owner: "fixture-owner", Repository: "ra8-firmware", Mode: ModeShadow, httpClient: client,
		})
		if err != nil {
			t.Fatal(err)
		}
		run, err := NewTaskCheckRun(ModeShadow, "build", testHeadSHA, "failed")
		if err != nil {
			t.Fatal(err)
		}
		id, err := pub.Publish(context.Background(), run, "summary")
		if tc.wantErr == "" && (err != nil || id != 4242) {
			t.Fatalf("check run response at %d bytes failed: id=%d err=%v", tc.size, id, err)
		}
		if tc.wantErr != "" && (err == nil || err.Error() != tc.wantErr) {
			t.Fatalf("check run response at %d bytes got id=%d err=%v, want %q", tc.size, id, err, tc.wantErr)
		}
	}
}

func TestBranchProtectionResponseAtMaxAndOnePast(t *testing.T) {
	reader, server := newRequiredCheckReader(t)
	base := map[string]any{"required_status_checks": map[string]any{
		"checks": []map[string]any{{"context": "ra8ci / build"}},
	}}
	server.serve(http.StatusOK, string(compactObjectOfSize(t, base, maxBranchProtectionResponse)))
	contexts, err := reader.RequiredContexts(context.Background(), "main")
	if err != nil || len(contexts) != 1 || contexts[0] != "ra8ci / build" {
		t.Fatalf("protection response at %d bytes: contexts=%v err=%v", maxBranchProtectionResponse, contexts, err)
	}

	server.serve(http.StatusOK, string(compactObjectOfSize(t, base, maxBranchProtectionResponse+1)))
	_, err = reader.RequiredContexts(context.Background(), "main")
	if !errors.Is(err, ErrBranchProtectionUnreadable) {
		t.Fatalf("protection response at %d bytes got %v, want ErrBranchProtectionUnreadable",
			maxBranchProtectionResponse+1, err)
	}
}

func TestGenerateJITAtMaxAndOnePast(t *testing.T) {
	for _, tc := range []struct {
		size    int
		wantErr string
	}{
		{size: maxJITConfigBytes},
		{size: maxJITConfigBytes + 1, wantErr: "GitHub returned a mismatched or invalid JIT runner config"},
	} {
		session := &Session{
			admin: &fakeScaleSetAdmin{jit: &scaleset.RunnerScaleSetJitRunnerConfig{
				Runner:           &scaleset.RunnerReference{ID: 7, Name: "ra8-lab-7", RunnerScaleSetID: 42},
				EncodedJITConfig: strings.Repeat("j", tc.size),
			}},
			scaleSetID: 42,
		}
		got, err := session.GenerateJIT(context.Background(), "ra8-lab-7")
		if tc.wantErr == "" && (err != nil || len(got.EncodedConfig) != maxJITConfigBytes) {
			t.Fatalf("JIT config of %d bytes: len=%d err=%v", tc.size, len(got.EncodedConfig), err)
		}
		if tc.wantErr != "" && (err == nil || err.Error() != tc.wantErr) {
			t.Fatalf("JIT config of %d bytes got %v, want %q", tc.size, err, tc.wantErr)
		}
	}
}

func TestMetadataResponsesAtMaxAndOnePast(t *testing.T) {
	job := Job{
		Owner: "fixture-owner", Repository: "ra8-firmware", JobID: "job-1", WorkflowRunID: 1234,
		WorkflowRef: "fixture-owner/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
		DisplayName: "build", EventName: "push",
	}
	runObj := workflowRunResponse{
		ID: 1234, RunAttempt: 2, HeadSHA: strings.Repeat("a", 40),
		HeadBranch: "dev", Path: ".github/workflows/ci.yml@dev", Event: "push",
	}
	runObj.Repository.FullName = "fixture-owner/ra8-firmware"
	jobsObj := map[string]any{"total_count": 1, "jobs": []map[string]any{{
		"id": 91, "run_id": 1234, "name": "build", "head_sha": strings.Repeat("a", 40), "head_branch": "dev",
	}}}

	for _, tc := range []struct {
		name                             string
		tokenSize, runSize, jobsPageSize int
		wantErr                          string
	}{
		{name: "all three at maxMetadataResponse", tokenSize: maxMetadataResponse, runSize: maxMetadataResponse, jobsPageSize: maxMetadataResponse},
		{name: "token at maxMetadataResponse+1", tokenSize: maxMetadataResponse + 1, runSize: 256, jobsPageSize: 256, wantErr: "GitHub returned invalid installation token metadata"},
		{name: "run at maxMetadataResponse+1", tokenSize: 256, runSize: maxMetadataResponse + 1, jobsPageSize: 256, wantErr: "GitHub workflow metadata response is unreadable or too large"},
		{name: "jobs at maxMetadataResponse+1", tokenSize: 256, runSize: 256, jobsPageSize: maxMetadataResponse + 1, wantErr: "GitHub workflow jobs response is unreadable or too large"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tokObj := installationTokenResponse{Token: "tok", ExpiresAt: time.Now().Add(time.Hour)}
			client, keyPath := testAppClientAndKey(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/access_tokens"):
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write(compactObjectOfSize(t, tokObj, tc.tokenSize))
				case strings.HasSuffix(r.URL.Path, "/jobs"):
					_, _ = w.Write(compactObjectOfSize(t, jobsObj, tc.jobsPageSize))
				default:
					_, _ = w.Write(compactObjectOfSize(t, runObj, tc.runSize))
				}
			}))
			resolver, err := NewMetadataResolver(MetadataConfig{
				AppClientID: "client-id", InstallationID: 42, PrivateKeyFile: keyPath,
				Owner: "fixture-owner", Repository: "ra8-firmware", httpClient: client,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = resolver.Resolve(context.Background(), job)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("Resolve at maxMetadataResponse failed: %v", err)
			}
			if tc.wantErr != "" && (err == nil || err.Error() != tc.wantErr) {
				t.Fatalf("Resolve got %v, want %q", err, tc.wantErr)
			}
		})
	}
}

type selectiveMetadataStub struct {
	fail map[string]error
	meta JobMetadata
}

func (s *selectiveMetadataStub) Resolve(_ context.Context, job Job) (JobMetadata, error) {
	if err := s.fail[job.JobID]; err != nil {
		return JobMetadata{}, err
	}
	meta := s.meta
	meta.JobID = job.JobID
	meta.WorkflowRunID = job.WorkflowRunID
	return meta, nil
}

func TestScaleSetDemandFailuresAtMaxMinusOneAndMax(t *testing.T) {
	buildBatch := func(failures int) ([]Job, *selectiveMetadataStub) {
		stub := &selectiveMetadataStub{fail: map[string]error{}, meta: scaleSetMetadata()}
		jobs := make([]Job, 0, failures+1)
		for i := 0; i < failures; i++ {
			j := scaleSetJob()
			j.JobID = fmt.Sprintf("%d", 1000+i)
			stub.fail[j.JobID] = errors.New("metadata down")
			jobs = append(jobs, j)
		}
		healthy := scaleSetJob()
		healthy.JobID = fmt.Sprintf("%d", 2000+failures)
		jobs = append(jobs, healthy)
		return jobs, stub
	}

	underJobs, underStub := buildBatch(maxScaleSetDemandFailures - 1)
	underSource, underRec := enabledScaleSetSource(t, underStub)
	report, err := underSource.Observe(context.Background(), Message{ScaleSetID: 3, MessageID: 1, Available: underJobs})
	if err == nil || report.Failed != maxScaleSetDemandFailures-1 || report.Recorded != 1 || len(underRec.events) != 1 {
		t.Fatalf("at %d failures: report=%+v recorded=%d err=%v",
			maxScaleSetDemandFailures-1, report, len(underRec.events), err)
	}

	atJobs, atStub := buildBatch(maxScaleSetDemandFailures)
	if len(atJobs) != maxScaleSetDemandFailures+1 {
		t.Fatalf("batch len = %d, want %d", len(atJobs), maxScaleSetDemandFailures+1)
	}
	atSource, atRec := enabledScaleSetSource(t, atStub)
	report, err = atSource.Observe(context.Background(), Message{ScaleSetID: 3, MessageID: 2, Available: atJobs})
	if err == nil || report.Scanned != maxScaleSetDemandFailures || report.Failed != maxScaleSetDemandFailures || report.Recorded != 0 || len(atRec.events) != 0 {
		t.Fatalf("at %d failures: report=%+v recorded=%d err=%v",
			maxScaleSetDemandFailures, report, len(atRec.events), err)
	}
}
