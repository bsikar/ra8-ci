// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/envnames"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
	"github.com/bsikar/ra8-ci/engine/internal/telemetryemit"
	"github.com/bsikar/ra8-ci/engine/mtls"
)

func telemetryCommand(ctx context.Context, args []string) int {
	if len(args) == 0 {
		return usageError("usage: ra8-ci telemetry <emit|ingest|delta> [flags]")
	}
	switch args[0] {
	case "emit":
		root, err := os.Getwd()
		if err != nil {
			return reportError(err)
		}
		return telemetryemit.Run(ctx, root, args[1:], os.Stdout, os.Stderr)
	case "ingest":
		return reportError(runTelemetryIngest(ctx, args[1:], os.Stdin, os.Stdout))
	case "delta":
		return reportError(runTelemetryDelta(ctx, args[1:], os.Stdout))
	default:
		return usageError("usage: ra8-ci telemetry <emit|ingest|delta> [flags]")
	}
}

func runTelemetryIngest(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("telemetry ingest", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	filePath := fs.String("file", "", "path to standardized telemetry JSON (defaults to stdin)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errors.New("usage: ra8-ci telemetry ingest [--file PATH]")
	}
	var raw []byte
	var err error
	if *filePath != "" {
		raw, err = os.ReadFile(*filePath)
	} else {
		raw, err = io.ReadAll(io.LimitReader(stdin, protocol.MaxJSONBytes+1))
	}
	if err != nil {
		return err
	}
	if len(raw) > protocol.MaxJSONBytes {
		return errors.New("telemetry payload exceeds maximum JSON size")
	}
	var req telemetry.IngestRequest
	if err := protocol.DecodeStrict(bytes.NewReader(raw), &req); err != nil {
		return fmt.Errorf("invalid telemetry JSON: %w", err)
	}
	if err := req.Validate(); err != nil {
		return err
	}

	client, base, err := buildTelemetryMTLSClient("ra8ci telemetry ingest")
	if err != nil {
		return err
	}
	base.Path = "/v1/telemetry/ingest"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, base.String(), bytes.NewReader(raw))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("telemetry ingest returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	_, err = fmt.Fprintf(stdout, "%s\n", strings.TrimSpace(string(respBody)))
	return err
}

func runTelemetryDelta(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("telemetry delta", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	baseFile := fs.String("base", "", "path to base (dev) telemetry JSON file")
	headFile := fs.String("head", "", "path to head (PR) telemetry JSON file")
	repo := fs.String("repo", "", "repository owner/name (server mode)")
	baseBranch := fs.String("base-branch", "dev", "base branch name")
	headBranch := fs.String("head-branch", "", "head branch name")
	headCommit := fs.String("head-commit", "", "head commit SHA")
	prNum := fs.Int("pr", 0, "pull request number")
	format := fs.String("format", "markdown", "output format (markdown|json)")
	outFile := fs.String("out", "", "optional output file path")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errors.New("usage: ra8-ci telemetry delta (--base FILE --head FILE | --repo OWNER/REPO --pr N) [--format markdown|json] [--out PATH]")
	}

	var report telemetry.DeltaReport
	var err error
	if *baseFile != "" || *headFile != "" {
		if *baseFile == "" || *headFile == "" {
			return errors.New("both --base and --head are required for local file comparison")
		}
		report, err = buildDeltaFromFiles(*baseFile, *headFile, *baseBranch, *headBranch, *prNum)
	} else {
		if strings.TrimSpace(*repo) == "" || (*prNum <= 0 && *headCommit == "" && *headBranch == "") {
			return errors.New("specify --base/--head files or --repo with --pr/--head-commit/--head-branch")
		}
		report, err = fetchDeltaFromServer(ctx, *repo, *baseBranch, *headBranch, *headCommit, *prNum)
	}
	if err != nil {
		return err
	}

	var rendered string
	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "markdown", "md":
		rendered = report.RenderMarkdown()
	case "json":
		raw, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		rendered = string(raw) + "\n"
	default:
		return fmt.Errorf("unsupported format %q (want markdown or json)", *format)
	}

	if *outFile != "" {
		return os.WriteFile(*outFile, []byte(rendered), 0o644)
	}
	_, err = io.WriteString(stdout, rendered)
	return err
}

func buildDeltaFromFiles(basePath, headPath, baseBranch, headBranch string, prNum int) (telemetry.DeltaReport, error) {
	baseReq, err := readIngestFile(basePath)
	if err != nil {
		return telemetry.DeltaReport{}, err
	}
	headReq, err := readIngestFile(headPath)
	if err != nil {
		return telemetry.DeltaReport{}, err
	}
	if baseBranch == "" {
		baseBranch = baseReq.Branch
	}
	if headBranch == "" {
		headBranch = headReq.Branch
	}
	if prNum == 0 {
		prNum = headReq.PRNumber
	}
	repo := headReq.Repository
	if repo == "" {
		repo = baseReq.Repository
	}
	return telemetry.BuildDeltaReport(repo, baseBranch, headBranch, prNum, pointsFromRequest(baseReq), pointsFromRequest(headReq)), nil
}

func readIngestFile(path string) (telemetry.IngestRequest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return telemetry.IngestRequest{}, err
	}
	var req telemetry.IngestRequest
	if err := protocol.DecodeStrict(bytes.NewReader(raw), &req); err != nil {
		return telemetry.IngestRequest{}, fmt.Errorf("decode %s: %w", path, err)
	}
	if err := req.Validate(); err != nil {
		return telemetry.IngestRequest{}, fmt.Errorf("validate %s: %w", path, err)
	}
	return req, nil
}

func pointsFromRequest(req telemetry.IngestRequest) []telemetry.Point {
	pts := make([]telemetry.Point, 0, len(req.Samples))
	for _, s := range req.Samples {
		s.ELFSections.ComputeTotals()
		pts = append(pts, telemetry.Point{
			Repository:      req.Repository,
			Branch:          req.Branch,
			CommitSHA:       req.CommitSHA,
			PRNumber:        req.PRNumber,
			WorkflowRunID:   req.WorkflowRunID,
			Source:          s.Source,
			Target:          s.Target,
			ELFPath:         s.ELFPath,
			ELFSHA256:       s.ELFSHA256,
			ELFSections:     s.ELFSections,
			TestDurationMS:  s.TestDurationMS,
			EmulatorMIPS:    s.EmulatorMIPS,
			MCDCCoveragePct: s.MCDCCoveragePct,
			CloudCostUSD:    s.CloudCostUSD,
			Provider:        s.Provider,
			CommitTimestamp: req.CommitTimestamp,
		})
	}
	return pts
}

func fetchDeltaFromServer(ctx context.Context, repo, baseBranch, headBranch, headCommit string, prNum int) (telemetry.DeltaReport, error) {
	client, base, err := buildTelemetryMTLSClient("ra8ci telemetry delta")
	if err != nil {
		return telemetry.DeltaReport{}, err
	}
	base.Path = "/v1/telemetry/delta"
	q := url.Values{}
	q.Set("repository", repo)
	q.Set("base_branch", baseBranch)
	if headBranch != "" {
		q.Set("head_branch", headBranch)
	}
	if headCommit != "" {
		q.Set("head_commit", headCommit)
	}
	if prNum > 0 {
		q.Set("pr", fmt.Sprint(prNum))
	}
	base.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String(), nil)
	if err != nil {
		return telemetry.DeltaReport{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return telemetry.DeltaReport{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return telemetry.DeltaReport{}, errors.New("delta report exceeds response limit")
	}
	if resp.StatusCode != http.StatusOK {
		return telemetry.DeltaReport{}, fmt.Errorf("telemetry delta returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var report telemetry.DeltaReport
	if err := json.Unmarshal(data, &report); err != nil {
		return telemetry.DeltaReport{}, fmt.Errorf("decode delta report: %w", err)
	}
	return report, nil
}

func buildTelemetryMTLSClient(command string) (*http.Client, *url.URL, error) {
	endpoint, err := resolveClientEndpoint(command, roleOperator, envnames.GetVariable)
	if err != nil {
		return nil, nil, err
	}
	base, err := url.Parse(endpoint.ServerURL)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil ||
		(base.Path != "" && base.Path != "/") || base.RawQuery != "" || base.Fragment != "" {
		return nil, nil, errors.New("RA8_CI_SERVER_URL must be an HTTPS origin")
	}
	caPEM, err := os.ReadFile(endpoint.CAFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read server CA: %w", err)
	}
	roots, err := mtls.ServerAuthorities(caPEM, time.Now())
	if err != nil {
		return nil, nil, fmt.Errorf("telemetry server trust: %w", err)
	}
	identity, err := mtls.LoadClientIdentity(endpoint.CertFile, endpoint.KeyFile, time.Now())
	if err != nil {
		return nil, nil, fmt.Errorf("telemetry client identity: %w", err)
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		IdleConnTimeout:       60 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      roots,
			Certificates: []tls.Certificate{identity},
		},
	}
	return &http.Client{
		Transport:     transport,
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, base, nil
}
