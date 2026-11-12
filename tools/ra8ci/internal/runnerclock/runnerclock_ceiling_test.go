// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package runnerclock

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestActionsAPIGetAtMaxBodyAndOnePast(t *testing.T) {
	buildBody := func(size int) []byte {
		head := `{"workflow_runs":[`
		tail := `]}`
		pad := size - len(head) - len(tail)
		if pad < 0 {
			t.Fatalf("size %d too small", size)
		}
		return []byte(head + strings.Repeat(" ", pad) + tail)
	}

	for _, tc := range []struct {
		size    int
		wantErr string
	}{
		{size: maxBody},
		{size: maxBody + 1, wantErr: fmt.Sprintf("GitHub API response exceeds %d bytes", maxBody)},
	} {
		payload := buildBody(tc.size)
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(payload)
		}))
		api, err := newActionsAPIAt(server.URL, "test-token", server.Client())
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		var target runList
		err = api.get(context.Background(), "repos/owner/repo/actions/runs", url.Values{}, &target)
		server.Close()
		if tc.wantErr == "" && err != nil {
			t.Fatalf("response of %d bytes refused: %v", tc.size, err)
		}
		if tc.wantErr != "" && (err == nil || err.Error() != tc.wantErr) {
			t.Fatalf("response of %d bytes got %v, want %q", tc.size, err, tc.wantErr)
		}
	}
}

func TestRunJobsAndRunsPageCeilings(t *testing.T) {
	under, reqs, err := walkJobs(t, &jobPages{supply: maxJobPage - 1, skewedIndex: -1})
	if err != nil || len(under) != maxJobPage-1 || len(reqs) != 1 {
		t.Fatalf("supply %d: len=%d reqs=%v err=%v", maxJobPage-1, len(under), reqs, err)
	}
	exact, reqs, err := walkJobs(t, &jobPages{supply: maxJobPage, skewedIndex: -1})
	if err != nil || len(exact) != maxJobPage || len(reqs) != 2 {
		t.Fatalf("supply %d: len=%d reqs=%v err=%v", maxJobPage, len(exact), reqs, err)
	}
	onePast, reqs, err := walkJobs(t, &jobPages{supply: maxJobPage + 1, skewedIndex: -1})
	if err != nil || len(onePast) != maxJobPage+1 || len(reqs) != 2 {
		t.Fatalf("supply %d: len=%d reqs=%v err=%v", maxJobPage+1, len(onePast), reqs, err)
	}

	recent := time.Now().UTC().Format(time.RFC3339)
	atPage, runReqs := walk(t, maxRunPage+5, maxRunPage, nil, recent)
	if len(atPage) != maxRunPage || len(runReqs) != 1 || runReqs[0][0] != maxRunPage {
		t.Fatalf("limit %d: len=%d reqs=%v", maxRunPage, len(atPage), runReqs)
	}
	overPage, runReqs := walk(t, maxRunPage+5, maxRunPage+1, nil, recent)
	if len(overPage) != maxRunPage+1 || len(runReqs) != 2 || runReqs[0][0] != maxRunPage || runReqs[1][0] != maxRunPage {
		t.Fatalf("limit %d: len=%d reqs=%v", maxRunPage+1, len(overPage), runReqs)
	}
}

// runJobs caps its HTTP walk at maxRunJobs/maxJobPage pages, making < maxRunJobs
// the strict job ceiling: 9999 finishes on page 100, while 10000 and 10001 fill
// page 100 and are refused without issuing page 101.
func TestRunJobsStrictMaxRunJobsWalkBound(t *testing.T) {
	accepted, reqs, err := walkJobs(t, &jobPages{supply: maxRunJobs - 1, skewedIndex: -1})
	if err != nil || len(accepted) != maxRunJobs-1 || len(reqs) != maxRunJobs/maxJobPage {
		t.Fatalf("supply %d: len=%d pages=%d err=%v", maxRunJobs-1, len(accepted), len(reqs), err)
	}

	want := fmt.Sprintf("run 1 lists more than %d jobs; refusing to report on part of it", maxRunJobs)
	for _, rejected := range []int{maxRunJobs, maxRunJobs + 1} {
		_, reqs, err := walkJobs(t, &jobPages{supply: rejected, skewedIndex: -1})
		if err == nil || err.Error() != want || len(reqs) != maxRunJobs/maxJobPage {
			t.Fatalf("supply %d: pages=%d err=%v, want %q", rejected, len(reqs), err, want)
		}
	}
}
