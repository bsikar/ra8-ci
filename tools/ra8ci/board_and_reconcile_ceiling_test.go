// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestBoardTakeMaxDurationCeilingPerClass(t *testing.T) {
	for _, row := range []struct {
		class       string
		maxDuration time.Duration
	}{
		{class: "human", maxDuration: 8 * time.Hour},
		{class: "ci", maxDuration: 2 * time.Hour},
		{class: "agent", maxDuration: time.Hour},
	} {
		t.Run(row.class, func(t *testing.T) {
			noServerNamed(t)
			wantErr := fmt.Sprintf("board lease duration must be a whole number of seconds between 1s and %s", row.maxDuration)
			for _, rejected := range []time.Duration{row.maxDuration + 1, row.maxDuration + time.Second} {
				err := boardTakeCommand(context.Background(),
					[]string{pinnedBoard, "--class", row.class, "--why", "ceiling check", "--duration", rejected.String()})
				if err == nil || err.Error() != wantErr {
					t.Fatalf("duration %s got %v, want %q", rejected, err, wantErr)
				}
			}
			var gotSeconds float64
			servingBoard(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(readyBoard(pinnedBoard))
					return
				}
				if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/take") {
					body := map[string]any{}
					_ = json.NewDecoder(r.Body).Decode(&body)
					gotSeconds, _ = body["duration_seconds"].(float64)
				}
				w.WriteHeader(http.StatusBadRequest)
			})
			_, err := spoken(t, func() error {
				return boardTakeCommand(context.Background(),
					[]string{pinnedBoard, "--class", row.class, "--why", "ceiling check", "--duration", row.maxDuration.String()})
			})
			if err != nil && strings.Contains(err.Error(), "whole number of seconds") {
				t.Fatalf("duration at maxDuration (%s) failed duration ceiling: %v", row.maxDuration, err)
			}
			if int64(gotSeconds) != int64(row.maxDuration/time.Second) {
				t.Fatalf("plane received duration_seconds=%v, want %d", gotSeconds, int64(row.maxDuration/time.Second))
			}
		})
	}
}

func TestExcerptCheckRunSummaryAtMaxAndOnePast(t *testing.T) {
	for _, unit := range []string{"a", "\u00e9"} {
		atLimit := strings.Repeat(unit, maxReportedCheckRunSummary)
		got, truncated := excerptCheckRunSummary(atLimit)
		if truncated || got != atLimit {
			t.Fatalf("summary of %d runes (%q): got len=%d truncated=%v",
				maxReportedCheckRunSummary, unit, len([]rune(got)), truncated)
		}
		onePast := strings.Repeat(unit, maxReportedCheckRunSummary+1)
		got, truncated = excerptCheckRunSummary(onePast)
		if !truncated || got != atLimit {
			t.Fatalf("summary of %d runes (%q): got len=%d truncated=%v",
				maxReportedCheckRunSummary+1, unit, len([]rune(got)), truncated)
		}
	}
}

func TestReadReconcileSurveyAtMaxAndOnePast(t *testing.T) {
	head := `{"commit":"` + strings.Repeat("a", 40) + `","mode":"authoritative","settled":true,"tasks":[{"task":"build","name":"ra8ci / build","decision":"settled"}]`
	atLimit := paddedToExactly(t, head, `}`, maxSurveyDocumentBytes)
	report, err := readReconcileSurvey(strings.NewReader(atLimit))
	if err != nil || len(report.Tasks) != 1 {
		t.Fatalf("survey of %d bytes rejected: report=%+v err=%v", maxSurveyDocumentBytes, report, err)
	}

	onePast := paddedToExactly(t, head, `}`, maxSurveyDocumentBytes+1)
	_, err = readReconcileSurvey(strings.NewReader(onePast))
	want := fmt.Sprintf("read reconcile survey: larger than %d bytes", maxSurveyDocumentBytes)
	if err == nil || err.Error() != want {
		t.Fatalf("survey of %d bytes got %v, want %q", maxSurveyDocumentBytes+1, err, want)
	}
}
