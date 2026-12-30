// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const defaultColdProbeWait = 50 * time.Millisecond

type cachedHostProber struct {
	ttl      time.Duration
	timeout  time.Duration
	coldWait time.Duration
	now      func() time.Time
	inner    HostProber

	bgCtx    context.Context
	bgCancel context.CancelFunc

	mu       sync.Mutex
	cache    map[string]cachedProbeEntry
	inFlight map[string]chan struct{}
}

type cachedProbeEntry struct {
	result          HostProbeResult
	expiresAt       time.Time
	lastReachableAt time.Time
}

func newCachedHostProber(inner HostProber, ttl time.Duration, now func() time.Time) *cachedHostProber {
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())
	return &cachedHostProber{
		ttl:      ttl,
		timeout:  3 * time.Second,
		coldWait: defaultColdProbeWait,
		now:      now,
		inner:    inner,
		bgCtx:    bgCtx,
		bgCancel: bgCancel,
		cache:    make(map[string]cachedProbeEntry),
		inFlight: make(map[string]chan struct{}),
	}
}

func (p *cachedHostProber) Close() {
	if p != nil && p.bgCancel != nil {
		p.bgCancel()
	}
}

func hostProbeKey(target hostProbeTarget) string {
	return target.Name + "|" + target.SSHHost + "|" + strconv.Itoa(target.SSHPort)
}

func baseHostProbeResult(target hostProbeTarget) HostProbeResult {
	return HostProbeResult{
		Host:          target.Name,
		Role:          target.Role,
		VSwitch:       target.VSwitch,
		MaxConcurrent: target.MaxConcurrentVMs,
		MaxVCPUs:      target.MaxVCPUs,
		MaxMemoryMB:   target.MaxMemoryMB,
		AllowHIL:      target.AllowPrivilegedHIL,
		Disabled:      target.Disabled,
	}
}

// WarmAsync triggers background probes for all non-disabled targets without
// blocking the caller.
func (p *cachedHostProber) WarmAsync(targets []hostProbeTarget) {
	if p == nil || p.inner == nil || len(targets) == 0 {
		return
	}
	now := p.now().UTC()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, target := range targets {
		if target.Disabled {
			continue
		}
		key := hostProbeKey(target)
		if entry, ok := p.cache[key]; ok && now.Before(entry.expiresAt) {
			continue
		}
		p.startRefreshLocked(key, target, now)
	}
}

// Probe returns cached host status immediately when available and refreshes
// expired entries asynchronously in a background goroutine so HTTP requests
// never stall waiting on offline SSH hosts.
func (p *cachedHostProber) Probe(ctx context.Context, target hostProbeTarget) HostProbeResult {
	res := p.ProbeBatch(ctx, []hostProbeTarget{target})
	return res[hostProbeKey(target)]
}

// ProbeBatch probes a batch of host targets concurrently in the background,
// returning fresh/stale cached results immediately and bounding any initial
// cold-start wait across all targets jointly rather than serially.
func (p *cachedHostProber) ProbeBatch(ctx context.Context, targets []hostProbeTarget) map[string]HostProbeResult {
	results := make(map[string]HostProbeResult, len(targets))
	if len(targets) == 0 {
		return results
	}
	now := p.now().UTC()

	type pendingTarget struct {
		key    string
		target hostProbeTarget
		done   chan struct{}
	}
	var coldPending []pendingTarget

	p.mu.Lock()
	for _, target := range targets {
		key := hostProbeKey(target)
		if _, exists := results[key]; exists {
			continue
		}
		base := baseHostProbeResult(target)
		if target.Disabled || p.inner == nil {
			results[key] = base
			continue
		}
		if entry, ok := p.cache[key]; ok {
			if now.Before(entry.expiresAt) {
				results[key] = entry.result
				continue
			}
			// Expired cache entry: serve cached state immediately with stale_since
			// while refreshing asynchronously in the background.
			p.startRefreshLocked(key, target, now)
			stale := entry.result
			if stale.StaleSince == nil {
				t := entry.expiresAt
				stale.StaleSince = &t
			}
			results[key] = stale
			continue
		}
		// Cold cache miss: kick off background probe and optionally allow a short
		// bounded shared wait so fast probes resolve immediately while slow/offline
		// hosts never stall /api/overview.
		done := p.startRefreshLocked(key, target, now)
		coldPending = append(coldPending, pendingTarget{key: key, target: target, done: done})
	}
	p.mu.Unlock()

	if len(coldPending) == 0 {
		return results
	}

	if p.coldWait > 0 {
		timer := time.NewTimer(p.coldWait)
		defer timer.Stop()
		timedOut := false
		for _, pending := range coldPending {
			if timedOut {
				break
			}
			select {
			case <-pending.done:
			case <-timer.C:
				timedOut = true
			case <-ctx.Done():
				timedOut = true
			}
		}
	}

	p.mu.Lock()
	for _, pending := range coldPending {
		if entry, ok := p.cache[pending.key]; ok {
			results[pending.key] = entry.result
		} else {
			res := baseHostProbeResult(pending.target)
			res.ProbeError = "probe in progress"
			staleAt := now
			res.StaleSince = &staleAt
			results[pending.key] = res
		}
	}
	p.mu.Unlock()

	return results
}

func (p *cachedHostProber) startRefreshLocked(key string, target hostProbeTarget, startedAt time.Time) chan struct{} {
	if existing, ok := p.inFlight[key]; ok {
		return existing
	}
	done := make(chan struct{})
	p.inFlight[key] = done
	go func() {
		defer func() {
			p.mu.Lock()
			delete(p.inFlight, key)
			p.mu.Unlock()
			close(done)
		}()
		probeCtx, cancel := context.WithTimeout(p.bgCtx, p.timeout)
		defer cancel()
		res := p.inner.Probe(probeCtx, target)
		p.storeProbeResult(key, target, res, startedAt)
	}()
	return done
}

func (p *cachedHostProber) storeProbeResult(key string, target hostProbeTarget, res HostProbeResult, startedAt time.Time) {
	base := baseHostProbeResult(target)
	if res.Host == "" {
		res.Host = base.Host
	}
	if res.Role == "" {
		res.Role = base.Role
	}
	res.VSwitch = base.VSwitch
	res.MaxConcurrent = base.MaxConcurrent
	res.MaxVCPUs = base.MaxVCPUs
	res.MaxMemoryMB = base.MaxMemoryMB
	res.AllowHIL = base.AllowHIL
	res.Disabled = base.Disabled
	if res.DrainNote == "" {
		res.DrainNote = sanitizeDrainNote(res.Draining, res.Reasons)
	}
	if res.CheckedAt.IsZero() {
		res.CheckedAt = startedAt
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	prev, hadPrev := p.cache[key]
	lastReachable := prev.lastReachableAt
	if res.Reachable && res.ProbeError == "" {
		lastReachable = res.CheckedAt
		res.StaleSince = nil
	} else if !res.Reachable || res.ProbeError != "" {
		if !lastReachable.IsZero() {
			t := lastReachable
			res.StaleSince = &t
		} else if hadPrev && prev.result.StaleSince != nil {
			t := *prev.result.StaleSince
			res.StaleSince = &t
		} else {
			t := res.CheckedAt
			res.StaleSince = &t
		}
	}
	p.cache[key] = cachedProbeEntry{
		result:          res,
		expiresAt:       startedAt.Add(p.ttl),
		lastReachableAt: lastReachable,
	}
}

func buildSSHDrainProbeArgs(target hostProbeTarget) ([]string, bool) {
	host := strings.TrimSpace(target.SSHHost)
	user := strings.TrimSpace(target.SSHUser)
	script := strings.TrimSpace(target.DrainCheckScript)
	if host == "" || strings.HasPrefix(host, "-") || strings.ContainsAny(host, " \t\r\n\x00") {
		return nil, false
	}
	if strings.HasPrefix(user, "-") || strings.ContainsAny(user, " \t\r\n\x00@") {
		return nil, false
	}
	if script == "" || strings.ContainsAny(script, "\r\n\x00") {
		return nil, false
	}
	args := []string{
		"-T", "-n",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=3",
		"-o", "StrictHostKeyChecking=yes",
	}
	if target.SSHPort > 0 && target.SSHPort != 22 {
		args = append(args, "-p", strconv.Itoa(target.SSHPort))
	}
	if target.SSHIdentityFile != "" {
		args = append(args, "-i", target.SSHIdentityFile, "-o", "IdentitiesOnly=yes")
	}
	if target.SSHKnownHostsFile != "" {
		args = append(args, "-o", "UserKnownHostsFile="+target.SSHKnownHostsFile)
	}
	dest := host
	if user != "" {
		dest = user + "@" + host
	}
	quotedScript := "'" + strings.ReplaceAll(script, "'", "''") + "'"
	args = append(args, "--", dest,
		"powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-File", quotedScript,
	)
	return args, true
}

// sanitizeProbeError produces a concise, secret-free diagnostic category from
// an SSH/probe execution failure without leaking hostnames, IPs, usernames, or
// local key paths from stderr.
func sanitizeProbeError(err error, stderr string) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "ssh probe timed out"
	}
	lower := strings.ToLower(strings.TrimSpace(stderr))
	switch {
	case strings.Contains(lower, "timed out") || strings.Contains(lower, "operation timed out"):
		return "ssh probe timed out"
	case strings.Contains(lower, "host key verification failed") || strings.Contains(lower, "remote host identification has changed"):
		return "ssh host key verification failed"
	case strings.Contains(lower, "permission denied") || strings.Contains(lower, "authentication failed"):
		return "ssh authentication failed"
	case strings.Contains(lower, "connection refused"):
		return "ssh connection refused"
	case strings.Contains(lower, "no route to host") || strings.Contains(lower, "network is unreachable"):
		return "host network unreachable"
	case strings.Contains(lower, "could not resolve hostname") || strings.Contains(lower, "name or service not known"):
		return "ssh hostname resolution failed"
	case strings.Contains(lower, "connection reset") || strings.Contains(lower, "broken pipe") || strings.Contains(lower, "closed by remote host"):
		return "ssh connection reset"
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() > 0 && exitErr.ExitCode() != 255 {
		return "drain probe exited with status " + strconv.Itoa(exitErr.ExitCode())
	}
	return "host unreachable"
}

type sshDrainProber struct{}

func (sshDrainProber) Probe(ctx context.Context, target hostProbeTarget) HostProbeResult {
	res := HostProbeResult{
		Host:      target.Name,
		Role:      target.Role,
		CheckedAt: time.Now().UTC(),
	}
	if strings.ToLower(target.Transport) != "ssh" || target.SSHHost == "" || target.DrainCheckScript == "" {
		return res
	}
	args, ok := buildSSHDrainProbeArgs(target)
	if !ok {
		res.ProbeError = "invalid drain probe target"
		return res
	}

	cmd := exec.CommandContext(ctx, "ssh", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		res.Reachable = false
		res.ProbeError = sanitizeProbeError(err, stderr.String())
		return res
	}

	raw := bytes.TrimPrefix(bytes.TrimSpace(stdout.Bytes()), []byte{0xEF, 0xBB, 0xBF})
	var payload struct {
		Host            string   `json:"host"`
		Role            string   `json:"role"`
		Draining        bool     `json:"draining"`
		Reasons         []string `json:"reasons"`
		ApolloStreaming bool     `json:"apollo_streaming"`
		ActiveGames     []string `json:"active_games"`
		FreeMemoryMB    int      `json:"free_memory_mb"`
		FreeDiskGB      int      `json:"free_disk_gb"`
		RunningVMCount  int      `json:"running_vm_count"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		res.Reachable = true
		res.ProbeError = "invalid drain status payload"
		return res
	}
	res.Reachable = true
	res.Draining = payload.Draining
	res.Reasons = payload.Reasons
	res.DrainNote = sanitizeDrainNote(payload.Draining, payload.Reasons)
	res.ApolloStreaming = payload.ApolloStreaming
	res.ActiveGames = payload.ActiveGames
	res.FreeMemoryMB = payload.FreeMemoryMB
	res.FreeDiskGB = payload.FreeDiskGB
	res.RunningVMCount = payload.RunningVMCount
	return res
}

func sanitizeDrainNote(draining bool, reasons []string) string {
	if !draining {
		return ""
	}
	seen := make(map[string]bool, len(reasons))
	out := make([]string, 0, len(reasons))
	for _, raw := range reasons {
		norm := strings.ToLower(strings.TrimSpace(raw))
		if norm == "" {
			continue
		}
		var label string
		switch norm {
		case "drain_sentinel":
			label = "Maintenance drain active"
		case "apollo_streaming", "active_game", "active_games":
			label = "Host busy with local session"
		case "low_free_memory":
			label = "Low free memory"
		case "low_free_disk":
			label = "Low free disk space"
		case "memory_probe_failed":
			label = "Memory check failed"
		case "disk_probe_failed":
			label = "Disk check failed"
		default:
			label = strings.ReplaceAll(strings.TrimSpace(raw), "_", " ")
		}
		if !seen[label] {
			seen[label] = true
			out = append(out, label)
		}
	}
	if len(out) == 0 {
		return "Draining"
	}
	return strings.Join(out, "; ")
}

const defaultBudgetStaleThreshold = 15 * time.Minute

func budgetStaleThreshold(pollIntervalSeconds int) time.Duration {
	threshold := defaultBudgetStaleThreshold
	if pollIntervalSeconds > 0 {
		candidate := 3 * time.Duration(pollIntervalSeconds) * time.Second
		if candidate > threshold {
			threshold = candidate
		}
	}
	return threshold
}

func isBudgetStale(updatedAt time.Time, pollIntervalSeconds int, now time.Time) bool {
	if updatedAt.IsZero() {
		return true
	}
	return now.UTC().Sub(updatedAt.UTC()) >= budgetStaleThreshold(pollIntervalSeconds)
}
