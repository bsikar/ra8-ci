// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

type cachedHostProber struct {
	ttl     time.Duration
	timeout time.Duration
	now     func() time.Time
	inner   HostProber

	mu    sync.Mutex
	cache map[string]cachedProbeEntry
}

type cachedProbeEntry struct {
	result    HostProbeResult
	expiresAt time.Time
}

func newCachedHostProber(inner HostProber, ttl time.Duration, now func() time.Time) *cachedHostProber {
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &cachedHostProber{
		ttl:     ttl,
		timeout: 3 * time.Second,
		now:     now,
		inner:   inner,
		cache:   make(map[string]cachedProbeEntry),
	}
}

func (p *cachedHostProber) Probe(ctx context.Context, target hostProbeTarget) HostProbeResult {
	base := HostProbeResult{
		Host:          target.Name,
		Role:          target.Role,
		VSwitch:       target.VSwitch,
		MaxConcurrent: target.MaxConcurrentVMs,
		MaxVCPUs:      target.MaxVCPUs,
		MaxMemoryMB:   target.MaxMemoryMB,
		AllowHIL:      target.AllowPrivilegedHIL,
		Disabled:      target.Disabled,
	}
	if target.Disabled || p.inner == nil {
		return base
	}
	key := target.Name + "|" + target.SSHHost + "|" + strconv.Itoa(target.SSHPort)
	now := p.now()

	p.mu.Lock()
	if entry, ok := p.cache[key]; ok && now.Before(entry.expiresAt) {
		p.mu.Unlock()
		return entry.result
	}
	p.mu.Unlock()

	probeCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	res := p.inner.Probe(probeCtx, target)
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
		res.CheckedAt = now
	}

	p.mu.Lock()
	p.cache[key] = cachedProbeEntry{
		result:    res,
		expiresAt: now.Add(p.ttl),
	}
	p.mu.Unlock()
	return res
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
		res.ProbeError = "host unreachable"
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
