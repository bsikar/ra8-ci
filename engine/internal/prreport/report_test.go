// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package prreport

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRenderMarkdownSummarizesFailuresSizesAndBenchmarks(t *testing.T) {
	rep := Report{
		Repository: "bsikar/ra8-firmware",
		PRNumber:   42,
		CommitSHA:  "abcdef1234567890",
		BaseBranch: "dev",
		RunID:      "run-77",
		TestFailures: []TestFailure{{
			Suite:      "test-suites",
			Name:       "spi_dma_loopback",
			ExitCode:   1,
			Summary:    "RX timeout after 500ms",
			LogExcerpt: "FAIL spi_dma_loopback: expected 64 bytes, got 0",
		}},
		BinarySizeDeltas: []BinarySizeDelta{{
			Target:   "blink.elf",
			Board:    "ek-ra8d2",
			Baseline: SectionSizes{Text: 10000, Rodata: 2000, Data: 500, BSS: 1500},
			Current:  SectionSizes{Text: 11200, Rodata: 2000, Data: 500, BSS: 1700},
		}},
		BenchmarkRegressions: []BenchmarkRegression{
			{
				Name:           "emulator_dhrystone",
				Unit:           "MIPS",
				HigherIsBetter: true,
				Baseline:       120.0,
				Current:        100.0, // -16.67% -> REGRESSION
			},
			{
				Name:           "irq_latency",
				Unit:           "ns",
				HigherIsBetter: false,
				Baseline:       200.0,
				Current:        205.0, // +2.5% -> ok
			},
		},
	}

	if !rep.HasRegressionsOrFailures() {
		t.Fatal("expected HasRegressionsOrFailures=true")
	}
	md := RenderMarkdown(rep)
	for _, want := range []string{
		CommentMarker,
		"## ra8-ci PR Report: FAIL",
		"spi_dma_loopback",
		"+1200 B (+9.60%)",
		"BLOAT",
		"REGRESSION",
		"-16.67%",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("rendered markdown missing %q:\n%s", want, md)
		}
	}
}

func TestUpsertPRCommentCreatesThenUpdatesInPlace(t *testing.T) {
	var comments []githubIssueComment
	var methods []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gh-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		methods = append(methods, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/bsikar/ra8-firmware/issues/19/comments":
			_ = json.NewEncoder(w).Encode(comments)
		case r.Method == http.MethodPost && r.URL.Path == "/repos/bsikar/ra8-firmware/issues/19/comments":
			raw, _ := io.ReadAll(r.Body)
			var payload struct {
				Body string `json:"body"`
			}
			_ = json.Unmarshal(raw, &payload)
			c := githubIssueComment{ID: 501, Body: payload.Body, HTMLURL: "https://github.com/bsikar/ra8-firmware/pull/19#issuecomment-501"}
			comments = append(comments, c)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(c)
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/bsikar/ra8-firmware/issues/comments/501":
			raw, _ := io.ReadAll(r.Body)
			var payload struct {
				Body string `json:"body"`
			}
			_ = json.Unmarshal(raw, &payload)
			comments[0].Body = payload.Body
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(comments[0])
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := GitHubCommentConfig{APIBaseURL: srv.URL, Token: "gh-tok"}
	rep := Report{Repository: "bsikar/ra8-firmware", PRNumber: 19, CommitSHA: "111111"}

	res1, err := UpsertPRComment(context.Background(), cfg, rep)
	if err != nil {
		t.Fatalf("UpsertPRComment create: %v", err)
	}
	if res1.Action != "created" || res1.CommentID != 501 {
		t.Fatalf("expected created #501, got %+v", res1)
	}

	rep.CommitSHA = "222222"
	res2, err := UpsertPRComment(context.Background(), cfg, rep)
	if err != nil {
		t.Fatalf("UpsertPRComment update: %v", err)
	}
	if res2.Action != "updated" || res2.CommentID != 501 || len(comments) != 1 {
		t.Fatalf("expected in-place update on #501, got %+v (comments=%d)", res2, len(comments))
	}
	if !strings.Contains(comments[0].Body, "222222") {
		t.Fatalf("updated comment missing new commit SHA: %s", comments[0].Body)
	}
}
