// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"context"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type authScopeContextKey struct{}

// AuthScope carries the caller's dashboard repository authorization scope.
// When Restricted is true and FleetWide is false, every dashboard API response
// must be filtered strictly to Repositories and explicit requests for any
// unauthorized repository must be rejected with HTTP 403 Forbidden.
type AuthScope struct {
	Restricted   bool
	FleetWide    bool
	Principal    string
	Repositories []string
}

// NewAuthScope builds a normalized AuthScope from a principal ID and its
// granted repository list. A "*" entry grants fleet-wide read visibility.
func NewAuthScope(principal string, repositories []string) AuthScope {
	scope := AuthScope{
		Restricted: true,
		Principal:  strings.TrimSpace(principal),
	}
	seen := make(map[string]struct{}, len(repositories))
	for _, raw := range repositories {
		repo := strings.TrimSpace(raw)
		if repo == "" {
			continue
		}
		if repo == "*" {
			scope.FleetWide = true
			continue
		}
		if _, exists := seen[repo]; exists {
			continue
		}
		seen[repo] = struct{}{}
		scope.Repositories = append(scope.Repositories, repo)
	}
	sort.Strings(scope.Repositories)
	return scope
}

// FleetAuthScope constructs an explicit fleet-wide AuthScope.
func FleetAuthScope(principal string) AuthScope {
	return AuthScope{
		Restricted: true,
		FleetWide:  true,
		Principal:  strings.TrimSpace(principal),
	}
}

// WithAuthScope attaches scope to ctx for downstream dashboard handlers.
func WithAuthScope(ctx context.Context, scope AuthScope) context.Context {
	return context.WithValue(ctx, authScopeContextKey{}, scope)
}

// AuthScopeFromContext extracts the attached AuthScope, if any.
func AuthScopeFromContext(ctx context.Context) (AuthScope, bool) {
	if ctx == nil {
		return AuthScope{}, false
	}
	scope, ok := ctx.Value(authScopeContextKey{}).(AuthScope)
	return scope, ok
}

// IsScoped returns true when queries must be filtered to specific repositories.
func (s AuthScope) IsScoped() bool {
	return s.Restricted && !s.FleetWide
}

// HasAnyAccess reports whether the caller has at least one authorized scope.
func (s AuthScope) HasAnyAccess() bool {
	if !s.Restricted || s.FleetWide {
		return true
	}
	return len(s.Repositories) > 0
}

// canonicalizeRepoSlug normalizes a repository reference using defaultOwner
// only when the reference has no explicit owner prefix. Full owner/repo slugs
// are never stripped so orgA/repo can never match orgB/repo.
func canonicalizeRepoSlug(repo, defaultOwner string) string {
	r := strings.TrimSpace(repo)
	if r == "" {
		return ""
	}
	if !strings.Contains(r, "/") {
		if owner := strings.TrimSpace(defaultOwner); owner != "" {
			return owner + "/" + r
		}
	}
	return r
}

// AllowsRepo reports whether scope authorizes access to repo.
func (s AuthScope) AllowsRepo(repo, defaultOwner string) bool {
	if !s.Restricted || s.FleetWide {
		return true
	}
	target := strings.TrimSpace(repo)
	if target == "" {
		return false
	}
	targetCanon := canonicalizeRepoSlug(target, defaultOwner)
	for _, granted := range s.Repositories {
		if granted == target {
			return true
		}
		if canonicalizeRepoSlug(granted, defaultOwner) == targetCanon {
			return true
		}
	}
	return false
}

// QueryRepositories returns the repository names to pass to scoped store
// queries, including both exact grant values and owner-canonicalized variants
// (when defaultOwner is configured) so controller rows stored with or without
// the configured default owner prefix are matched without cross-org collisions.
func (s AuthScope) QueryRepositories(defaultOwner string) []string {
	if !s.IsScoped() {
		return nil
	}
	seen := make(map[string]struct{}, len(s.Repositories)*2)
	out := make([]string, 0, len(s.Repositories)*2)
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if _, ok := seen[v]; ok {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	ownerPrefix := ""
	if owner := strings.TrimSpace(defaultOwner); owner != "" {
		ownerPrefix = owner + "/"
	}
	for _, granted := range s.Repositories {
		add(granted)
		if ownerPrefix != "" {
			if !strings.Contains(granted, "/") {
				add(ownerPrefix + granted)
			} else if strings.HasPrefix(granted, ownerPrefix) {
				short := strings.TrimPrefix(granted, ownerPrefix)
				if short != "" && !strings.Contains(short, "/") {
					add(short)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// filterCacheOverviewForScope restricts a fleet CacheOverview to only the
// caller's authorized repositories so cross-repo cache stats cannot leak.
func filterCacheOverviewForScope(ov *CacheOverview, scope AuthScope, defaultOwner string) *CacheOverview {
	if ov == nil || !scope.IsScoped() {
		return ov
	}
	filteredRepos := make([]CacheRepoOverview, 0, len(ov.Repositories))
	var hits, misses, puts, evictions, corrupt, bytesDown, bytesUp uint64
	var storedBytes int64
	var objCount int
	for _, r := range ov.Repositories {
		if !scope.AllowsRepo(r.Repository, defaultOwner) {
			continue
		}
		filteredRepos = append(filteredRepos, r)
		hits += r.Hits
		misses += r.Misses
		puts += r.Puts
		evictions += r.Evictions
		corrupt += r.CorruptObjects
		bytesDown += r.BytesDownloaded
		bytesUp += r.BytesUploaded
		storedBytes += r.StoredBytes
		objCount += r.ObjectCount
	}
	if len(filteredRepos) == 0 {
		return nil
	}
	out := *ov
	out.Hits = hits
	out.Misses = misses
	if hits+misses > 0 {
		out.HitRatePercent = math.Round((float64(hits)*100.0/float64(hits+misses))*100) / 100
	} else {
		out.HitRatePercent = 0
	}
	out.Puts = puts
	out.Evictions = evictions
	out.CorruptObjects = corrupt
	out.BytesDownloaded = bytesDown
	out.BytesUploaded = bytesUp
	out.StoredBytes = storedBytes
	out.ObjectCount = objCount
	if out.MaxBytes > 0 {
		out.UtilizationPercent = math.Round((float64(storedBytes)*100.0/float64(out.MaxBytes))*100) / 100
	} else {
		out.UtilizationPercent = 0
	}
	out.Repositories = filteredRepos
	return &out
}

// computeProviderStatsFromVMs derives per-provider stats strictly from
// already-filtered active and recent VMs (used as a defense-in-depth fallback
// when a StoreReader does not implement scopedStoreReader).
func computeProviderStatsFromVMs(activeRows, recentRows []store.DashboardVM, now time.Time) []store.DashboardProviderStat {
	byProv := make(map[string]*store.DashboardProviderStat)
	ensure := func(provider string) *store.DashboardProviderStat {
		p := strings.TrimSpace(provider)
		if p == "" {
			p = "unknown"
		}
		st, ok := byProv[p]
		if !ok {
			st = &store.DashboardProviderStat{Provider: p}
			byProv[p] = st
		}
		return st
	}
	dayStart := now.UTC().Add(-24 * time.Hour)
	monthStart := now.UTC().Add(-30 * 24 * time.Hour)

	for _, row := range activeRows {
		st := ensure(row.Provider)
		st.ActiveTotal++
		switch row.State {
		case "running":
			st.Running++
		case "reserved", "cloning", "stopped", "starting":
			st.Provisioning++
		case "registered":
			st.Registered++
		case "draining", "stopping", "deleting":
			st.Stopping++
		}
		if isStaleUnknownOutcome(row, now) {
			st.UnknownOutcome++
		}
		if row.EstimatedCostUSD > 0 {
			st.Spend24hUSD += row.EstimatedCostUSD
			st.Spend30dUSD += row.EstimatedCostUSD
		}
	}
	for _, row := range recentRows {
		st := ensure(row.Provider)
		endAt := vmEndTime(row)
		if !endAt.Before(dayStart) {
			st.Completed24h++
			if row.EstimatedCostUSD > 0 {
				st.Spend24hUSD += row.EstimatedCostUSD
			}
		}
		if !endAt.Before(monthStart) && row.EstimatedCostUSD > 0 {
			st.Spend30dUSD += row.EstimatedCostUSD
		}
	}
	out := make([]store.DashboardProviderStat, 0, len(byProv))
	for _, st := range byProv {
		st.Spend24hUSD = math.Round(st.Spend24hUSD*1e6) / 1e6
		st.Spend30dUSD = math.Round(st.Spend30dUSD*1e6) / 1e6
		out = append(out, *st)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Provider < out[j].Provider
	})
	return out
}
