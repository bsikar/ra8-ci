// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package staleness produces report-only comparisons of pinned vs latest
// upstream versions and age across authorities.
package staleness

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
)

// stalenessPin represents one version-pinned dependency and its upstream status.
type stalenessPin struct {
	Authority string `json:"authority"`
	Name      string `json:"name"`
	Pinned    string `json:"pinned"`
	Upstream  string `json:"upstream,omitempty"`
	Latest    string `json:"latest"`
	Age       string `json:"age"`
	Status    string `json:"status"`
}

// inventory is a collection of tracked version pins.
type inventory struct {
	Pins []stalenessPin `json:"pins"`
}

// queryResult represents the dynamically evaluated upstream state for a pin.
type queryResult struct {
	Latest string
	Age    string
	Status string // "current", "stale", "snapshot", "unknown"
}

// stalenessResolver queries upstream authorities to evaluate pin staleness.
type stalenessResolver struct {
	client        *http.Client
	now           func() time.Time
	githubBaseURL string
	pypiBaseURL   string
	goDevBaseURL  string
}

const (
	maxInventoryBytes     = 2 << 20
	maxStalenessRespBytes = 4 << 20
	maxBodyDrainBytes     = 4096
	defaultHTTPTimeout    = 10 * time.Second
)

func newSafeHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (r *stalenessResolver) httpClient() *http.Client {
	if r == nil || r.client == nil {
		return newSafeHTTPClient(defaultHTTPTimeout)
	}
	cp := *r.client
	if cp.Timeout <= 0 {
		cp.Timeout = defaultHTTPTimeout
	}
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cp
}

func (r *stalenessResolver) nowTime() time.Time {
	if r == nil || r.now == nil {
		return time.Now()
	}
	return r.now()
}

func drainAndCloseBody(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, maxBodyDrainBytes))
	_ = body.Close()
}

func readBoundedBody(body io.Reader, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("upstream response exceeds %d byte limit", limit)
	}
	return raw, nil
}

// newResolver constructs a Resolver configured for live production queries.
func newResolver() *stalenessResolver {
	return &stalenessResolver{
		client: newSafeHTTPClient(defaultHTTPTimeout),
		now:    time.Now,
	}
}

// load reads the configured pin inventory from a bounded regular file.
func load(path string) (*inventory, error) {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return nil, errors.New("configure an explicit pin inventory with --inventory")
	}
	info, err := os.Lstat(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("read inventory %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("inventory %q must be a regular file", path)
	}
	if info.Size() > maxInventoryBytes {
		return nil, fmt.Errorf("inventory %q exceeds %d byte limit", path, maxInventoryBytes)
	}
	f, err := os.Open(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("read inventory %q: %w", path, err)
	}
	defer f.Close()
	openedInfo, err := f.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		return nil, fmt.Errorf("inventory %q changed or is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxInventoryBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read inventory %q: %w", path, err)
	}
	if len(data) > maxInventoryBytes {
		return nil, fmt.Errorf("inventory %q exceeds %d byte limit", path, maxInventoryBytes)
	}

	var inv inventory
	if err := json.Unmarshal(data, &inv); err != nil {
		return nil, fmt.Errorf("parse inventory JSON: %w", err)
	}
	return &inv, nil
}

// Query evaluates a single pin against its designated upstream authority.
// If the upstream query fails or cannot be resolved, the snapshot value is
// retained and visibly labeled with status "snapshot" or "unknown".
func (r *stalenessResolver) Query(ctx context.Context, pin stalenessPin) queryResult {
	snapshot := queryResult{
		Latest: pin.Latest,
		Age:    pin.Age,
		Status: "snapshot",
	}
	if r == nil || ctx == nil {
		return snapshot
	}

	upstream := strings.TrimSpace(pin.Upstream)
	if upstream == "" {
		return snapshot
	}

	var res queryResult
	var err error

	switch {
	case strings.Contains(upstream, "github.com/"):
		res, err = r.queryGitHub(ctx, pin)
	case strings.Contains(upstream, "pypi.org/"):
		res, err = r.queryPyPI(ctx, pin)
	case strings.Contains(upstream, "go.dev/dl") || strings.Contains(upstream, "golang.org/dl"):
		res, err = r.queryGoDev(ctx, pin)
	default:
		res, err = r.queryGenericHTTP(ctx, pin)
	}

	if err != nil {
		return snapshot
	}
	return res
}

func parseGitHubRepo(u string) (string, string, error) {
	u = strings.TrimSpace(u)
	u = strings.TrimSuffix(u, ".git")
	idx := strings.Index(u, "github.com/")
	if idx == -1 {
		return "", "", fmt.Errorf("not a github repository: %s", u)
	}
	sub := strings.TrimPrefix(u[idx+len("github.com/"):], "/")
	parts := strings.Split(sub, "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" ||
		parts[0] == "." || parts[0] == ".." || parts[1] == "." || parts[1] == ".." ||
		strings.ContainsAny(parts[0], " \t\r\n?#") || strings.ContainsAny(parts[1], " \t\r\n?#") {
		return "", "", fmt.Errorf("invalid github repository path: %s", u)
	}
	return parts[0], parts[1], nil
}

func normalizeVersion(tag, pinned, name string) string {
	tag = strings.TrimSpace(tag)
	if strings.HasPrefix(pinned, "v") {
		return tag
	}
	if strings.HasPrefix(tag, "v") {
		return strings.TrimPrefix(tag, "v")
	}
	if name != "" && strings.HasPrefix(tag, name+"-") {
		return strings.TrimPrefix(tag, name+"-")
	}
	if strings.HasPrefix(tag, "llvmorg-") {
		return strings.TrimPrefix(tag, "llvmorg-")
	}
	return tag
}

func (r *stalenessResolver) queryGitHub(ctx context.Context, pin stalenessPin) (queryResult, error) {
	owner, repo, err := parseGitHubRepo(pin.Upstream)
	if err != nil {
		return queryResult{}, err
	}

	endpoint := fmt.Sprintf("https://api.github.com/repos/%s/%s/releases/latest", url.PathEscape(owner), url.PathEscape(repo))
	if r.githubBaseURL != "" {
		endpoint = fmt.Sprintf("%s/repos/%s/%s/releases/latest", strings.TrimRight(r.githubBaseURL, "/"), url.PathEscape(owner), url.PathEscape(repo))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return queryResult{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "ra8-ci-staleness/1.0")
	if token := os.Getenv("GITHUB_TOKEN"); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	} else if token := os.Getenv("GH_TOKEN"); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := r.httpClient().Do(req)
	if err != nil {
		return queryResult{}, err
	}
	defer drainAndCloseBody(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return queryResult{}, fmt.Errorf("github api status %s", resp.Status)
	}

	raw, err := readBoundedBody(resp.Body, maxStalenessRespBytes)
	if err != nil {
		return queryResult{}, err
	}
	var ghResp struct {
		TagName     string `json:"tag_name"`
		PublishedAt string `json:"published_at"`
	}
	if err := json.Unmarshal(raw, &ghResp); err != nil {
		return queryResult{}, err
	}

	latest := normalizeVersion(ghResp.TagName, pin.Pinned, pin.Name)
	age := pin.Age
	if ghResp.PublishedAt != "" {
		if t, err := time.Parse(time.RFC3339, ghResp.PublishedAt); err == nil {
			d := int(r.nowTime().Sub(t).Hours() / 24)
			if d < 0 {
				d = 0
			}
			age = fmt.Sprintf("%dd", d)
		}
	}

	status := "current"
	if latest != pin.Pinned {
		status = "stale"
	}

	return queryResult{
		Latest: latest,
		Age:    age,
		Status: status,
	}, nil
}

func pypiPackage(u, pinName string) string {
	u = strings.TrimRight(u, "/")
	idx := strings.Index(u, "pypi.org/project/")
	if idx != -1 {
		pkg := u[idx+len("pypi.org/project/"):]
		if slash := strings.Index(pkg, "/"); slash != -1 {
			pkg = pkg[:slash]
		}
		if pkg != "" {
			return pkg
		}
	}
	return pinName
}

func (r *stalenessResolver) queryPyPI(ctx context.Context, pin stalenessPin) (queryResult, error) {
	pkg := pypiPackage(pin.Upstream, pin.Name)
	if pkg == "" {
		return queryResult{}, errors.New("empty pypi package name")
	}

	endpoint := fmt.Sprintf("https://pypi.org/pypi/%s/json", url.PathEscape(pkg))
	if r.pypiBaseURL != "" {
		endpoint = fmt.Sprintf("%s/pypi/%s/json", strings.TrimRight(r.pypiBaseURL, "/"), url.PathEscape(pkg))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return queryResult{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ra8-ci-staleness/1.0")

	resp, err := r.httpClient().Do(req)
	if err != nil {
		return queryResult{}, err
	}
	defer drainAndCloseBody(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return queryResult{}, fmt.Errorf("pypi api status %s", resp.Status)
	}

	raw, err := readBoundedBody(resp.Body, maxStalenessRespBytes)
	if err != nil {
		return queryResult{}, err
	}
	var pypiResp struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
		Releases map[string][]struct {
			UploadTimeISO8601 string `json:"upload_time_iso_8601"`
			UploadTime        string `json:"upload_time"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(raw, &pypiResp); err != nil {
		return queryResult{}, err
	}

	latest := pypiResp.Info.Version
	if latest == "" {
		return queryResult{}, errors.New("empty version from pypi")
	}

	age := pin.Age
	if rels, ok := pypiResp.Releases[latest]; ok && len(rels) > 0 {
		iso := rels[0].UploadTimeISO8601
		if iso == "" {
			iso = rels[0].UploadTime
		}
		if t, err := time.Parse(time.RFC3339, iso); err == nil {
			d := int(r.nowTime().Sub(t).Hours() / 24)
			if d < 0 {
				d = 0
			}
			age = fmt.Sprintf("%dd", d)
		} else if t, err := time.Parse("2006-01-02T15:04:05", iso); err == nil {
			d := int(r.nowTime().Sub(t).Hours() / 24)
			if d < 0 {
				d = 0
			}
			age = fmt.Sprintf("%dd", d)
		}
	}

	status := "current"
	if latest != pin.Pinned {
		status = "stale"
	}

	return queryResult{
		Latest: latest,
		Age:    age,
		Status: status,
	}, nil
}

func (r *stalenessResolver) queryGoDev(ctx context.Context, pin stalenessPin) (queryResult, error) {
	endpoint := "https://go.dev/dl/?mode=json"
	if r.goDevBaseURL != "" {
		endpoint = strings.TrimRight(r.goDevBaseURL, "/") + "/dl/?mode=json"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return queryResult{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ra8-ci-staleness/1.0")

	resp, err := r.httpClient().Do(req)
	if err != nil {
		return queryResult{}, err
	}
	defer drainAndCloseBody(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return queryResult{}, fmt.Errorf("go.dev status %s", resp.Status)
	}

	raw, err := readBoundedBody(resp.Body, maxStalenessRespBytes)
	if err != nil {
		return queryResult{}, err
	}
	var releases []struct {
		Version string `json:"version"`
		Stable  bool   `json:"stable"`
	}
	if err := json.Unmarshal(raw, &releases); err != nil {
		return queryResult{}, err
	}

	var latest string
	for _, rel := range releases {
		if rel.Stable {
			latest = rel.Version
			break
		}
	}
	if latest == "" && len(releases) > 0 {
		latest = releases[0].Version
	}
	if latest == "" {
		return queryResult{}, errors.New("no stable go versions found")
	}

	if !strings.HasPrefix(pin.Pinned, "go") {
		latest = strings.TrimPrefix(latest, "go")
	}

	status := "current"
	if latest != pin.Pinned {
		status = "stale"
	}

	return queryResult{
		Latest: latest,
		Age:    pin.Age,
		Status: status,
	}, nil
}

func (r *stalenessResolver) queryGenericHTTP(ctx context.Context, pin stalenessPin) (queryResult, error) {
	targetURL := strings.TrimSpace(pin.Upstream)
	if !strings.Contains(targetURL, "://") {
		targetURL = "https://" + targetURL
	}
	parsed, err := url.Parse(targetURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil {
		return queryResult{}, fmt.Errorf("invalid generic upstream URL %q", pin.Upstream)
	}

	client := r.httpClient()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, parsed.String(), nil)
	if err != nil {
		return queryResult{}, err
	}
	req.Header.Set("User-Agent", "ra8-ci-staleness/1.0")

	resp, err := client.Do(req)
	if err != nil {
		// Fallback to GET in case server rejects HEAD requests
		req2, err2 := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
		if err2 != nil {
			return queryResult{}, err
		}
		req2.Header.Set("User-Agent", "ra8-ci-staleness/1.0")
		resp, err = client.Do(req2)
		if err != nil {
			return queryResult{}, err
		}
	}
	defer drainAndCloseBody(resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return queryResult{}, fmt.Errorf("generic http status %s", resp.Status)
	}

	age := pin.Age
	if lm := resp.Header.Get("Last-Modified"); lm != "" {
		if t, err := http.ParseTime(lm); err == nil {
			d := int(r.nowTime().Sub(t).Hours() / 24)
			if d >= 0 {
				age = fmt.Sprintf("%dd", d)
			}
		}
	}

	// For generic web targets where version cannot be determined safely,
	// retain snapshot latest and mark status as snapshot.
	return queryResult{
		Latest: pin.Latest,
		Age:    age,
		Status: "snapshot",
	}, nil
}

// ResolveInventory resolves the status of all pins concurrently using a bounded worker pool.
func (r *stalenessResolver) ResolveInventory(ctx context.Context, inv *inventory) *inventory {
	if inv == nil {
		return &inventory{}
	}
	out := &inventory{
		Pins: make([]stalenessPin, len(inv.Pins)),
	}
	copy(out.Pins, inv.Pins)

	if len(out.Pins) == 0 || r == nil || ctx == nil {
		return out
	}

	type workItem struct {
		idx int
		pin stalenessPin
	}
	type workResult struct {
		idx int
		res queryResult
	}

	jobs := make(chan workItem, len(out.Pins))
	results := make(chan workResult, len(out.Pins))

	workerCount := 8
	if len(out.Pins) < workerCount {
		workerCount = len(out.Pins)
	}
	if workerCount < 1 {
		workerCount = 1
	}

	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range jobs {
				qr := r.Query(ctx, item.pin)
				results <- workResult{idx: item.idx, res: qr}
			}
		}()
	}

	for i, p := range out.Pins {
		jobs <- workItem{idx: i, pin: p}
	}
	close(jobs)

	wg.Wait()
	close(results)

	for item := range results {
		out.Pins[item.idx].Latest = item.res.Latest
		out.Pins[item.idx].Age = item.res.Age
		out.Pins[item.idx].Status = item.res.Status
	}

	return out
}

// filterInventory filters pins by authority substring/equality and/or only-stale status.
func filterInventory(inv *inventory, authorityFilter string, onlyStale bool) *inventory {
	if inv == nil {
		return &inventory{}
	}
	auth := strings.TrimSpace(authorityFilter)
	var filtered []stalenessPin
	for _, p := range inv.Pins {
		if auth != "" {
			if !strings.EqualFold(p.Authority, auth) && !strings.Contains(strings.ToLower(p.Authority), strings.ToLower(auth)) {
				continue
			}
		}
		if onlyStale {
			if p.Status != "stale" {
				continue
			}
		}
		filtered = append(filtered, p)
	}
	return &inventory{Pins: filtered}
}

// renderTable writes an aligned plain-text table to w.
func renderTable(w io.Writer, inv *inventory) error {
	if w == nil {
		return errors.New("nil output writer")
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "AUTHORITY\tNAME\tPINNED\tLATEST\tAGE\tSTATUS")
	if inv != nil {
		for _, p := range inv.Pins {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
				p.Authority, p.Name, p.Pinned, p.Latest, p.Age, p.Status)
		}
	}
	return tw.Flush()
}

// renderJSON writes indented JSON to w.
func renderJSON(w io.Writer, inv *inventory) error {
	if w == nil {
		return errors.New("nil output writer")
	}
	if inv == nil {
		inv = &inventory{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(inv)
}

// Run executes the staleness command with the default live resolver.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runWithResolver(ctx, args, stdout, stderr, newResolver())
}

func runWithResolver(ctx context.Context, args []string, stdout, stderr io.Writer, resolver *stalenessResolver) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if resolver == nil {
		resolver = newResolver()
	}
	fs := flag.NewFlagSet("staleness", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		inventoryPath   string
		jsonOutput      bool
		authorityFilter string
		onlyStale       bool
		selftest        bool
	)
	fs.StringVar(&inventoryPath, "inventory", "", "path to pin inventory JSON")
	fs.BoolVar(&jsonOutput, "json", false, "output report as JSON")
	fs.StringVar(&authorityFilter, "authority", "", "filter report by authority name")
	fs.BoolVar(&onlyStale, "only-stale", false, "filter report to only stale rows")
	fs.BoolVar(&selftest, "selftest", false, "run staleness reporter selftest")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if selftest {
		return runSelftest(stdout, stderr)
	}

	inv, err := load(inventoryPath)
	if err != nil {
		fmt.Fprintf(stderr, "staleness: %v\n", err)
		return 1
	}

	resolved := resolver.ResolveInventory(ctx, inv)
	filtered := filterInventory(resolved, authorityFilter, onlyStale)

	if jsonOutput {
		if err := renderJSON(stdout, filtered); err != nil {
			fmt.Fprintf(stderr, "staleness: render json: %v\n", err)
			return 1
		}
		return 0
	}

	if err := renderTable(stdout, filtered); err != nil {
		fmt.Fprintf(stderr, "staleness: render table: %v\n", err)
		return 1
	}
	return 0
}

func runSelftest(stdout, stderr io.Writer) int {
	nowFixed := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	resolver := &stalenessResolver{
		client: newSafeHTTPClient(5 * time.Second),
		now:    func() time.Time { return nowFixed },
	}

	inv := &inventory{
		Pins: []stalenessPin{
			{
				Authority: "test authority",
				Name:      "test-pkg",
				Pinned:    "1.0.0",
				Latest:    "1.0.0",
				Age:       "0d",
				Status:    "current",
			},
			{
				Authority: "test authority",
				Name:      "stale-pkg",
				Pinned:    "1.0.0",
				Latest:    "2.0.0",
				Age:       "10d",
				Status:    "stale",
			},
		},
	}

	filteredStale := filterInventory(inv, "", true)
	if len(filteredStale.Pins) != 1 || filteredStale.Pins[0].Name != "stale-pkg" {
		fmt.Fprintf(stderr, "selftest: only-stale filter failed\n")
		return 1
	}

	filteredAuth := filterInventory(inv, "test authority", false)
	if len(filteredAuth.Pins) != 2 {
		fmt.Fprintf(stderr, "selftest: authority filter failed\n")
		return 1
	}

	var buf strings.Builder
	if err := renderTable(&buf, filteredStale); err != nil {
		fmt.Fprintf(stderr, "selftest: table render failed: %v\n", err)
		return 1
	}
	if !strings.Contains(buf.String(), "stale-pkg") {
		fmt.Fprintf(stderr, "selftest: table output missing expected row\n")
		return 1
	}

	buf.Reset()
	if err := renderJSON(&buf, filteredStale); err != nil {
		fmt.Fprintf(stderr, "selftest: json render failed: %v\n", err)
		return 1
	}
	if !strings.Contains(buf.String(), `"stale-pkg"`) {
		fmt.Fprintf(stderr, "selftest: json output missing expected row\n")
		return 1
	}

	// Verify query failure behavior keeps snapshot values and sets status snapshot
	failPin := stalenessPin{
		Authority: "broken",
		Name:      "broken-pkg",
		Pinned:    "1.0.0",
		Upstream:  "http://127.0.0.1:0/unreachable",
		Latest:    "1.0.0",
		Age:       "5d",
		Status:    "current",
	}
	res := resolver.Query(context.Background(), failPin)
	if res.Latest != "1.0.0" || res.Age != "5d" || res.Status != "snapshot" {
		fmt.Fprintf(stderr, "selftest: query failure handling invalid: %+v\n", res)
		return 1
	}

	fmt.Fprintln(stdout, "staleness reporter --selftest: PASS")
	return 0
}
