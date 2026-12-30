// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/cache"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

//go:embed static/*
var staticFiles embed.FS

// Handler serves the strictly read-only fleet dashboard HTML, static assets,
// and JSON overview API.
type Handler struct {
	store                  StoreReader
	configDir              string
	recentLimit            int
	githubOwner            string
	prober                 *cachedHostProber
	cacheCfg               cacheProbeConfig
	cacheClientMu          sync.Mutex
	cacheClient            *cache.Client
	cacheHTTPClient        *http.Client
	mcpCfg                 mcpProbeConfig
	mcpMu                  sync.Mutex
	mcpCached              *MCPHealthOverview
	mcpCachedAt            time.Time
	now                    func() time.Time
	boardHeartbeatInterval time.Duration
	mux                    *http.ServeMux
}

// NewHandler builds a read-only dashboard HTTP handler backed by st and cfg.
func NewHandler(st StoreReader, cfg Config) (*Handler, error) {
	if st == nil {
		return nil, fmt.Errorf("dashboard requires a store reader")
	}
	recentLimit := cfg.RecentLimit
	if recentLimit <= 0 {
		recentLimit = 40
	}
	if recentLimit > 200 {
		recentLimit = 200
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	var prober *cachedHostProber
	if cfg.HostProber != nil {
		prober = newCachedHostProber(cfg.HostProber, 15*time.Second, nowFn)
	} else if cfg.EnableProbing {
		prober = newCachedHostProber(sshDrainProber{}, 15*time.Second, nowFn)
	}
	hbInterval := cfg.BoardHeartbeatInterval
	if hbInterval <= 0 || hbInterval > board.MaxHeartbeatInterval {
		hbInterval = time.Minute
	}
	h := &Handler{
		store:       st,
		configDir:   strings.TrimSpace(cfg.ConfigDir),
		recentLimit: recentLimit,
		githubOwner: strings.TrimSpace(cfg.GitHubOwner),
		prober:      prober,
		cacheCfg: cacheProbeConfig{
			metricsFile: strings.TrimSpace(cfg.CacheMetricsFile),
			metricsURL:  strings.TrimSpace(cfg.CacheMetricsURL),
			tokenFile:   strings.TrimSpace(cfg.CacheMetricsToken),
			caFile:      strings.TrimSpace(cfg.CacheMetricsCAFile),
		},
		mcpCfg: mcpProbeConfig{
			baseURL: strings.TrimSpace(cfg.MCPHealthURL),
			caFile:  strings.TrimSpace(cfg.MCPHealthCAFile),
			client:  cfg.MCPHealthClient,
		},
		cacheHTTPClient: &http.Client{
			Timeout: 2 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: 2 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				MaxIdleConns:          4,
				IdleConnTimeout:       30 * time.Second,
				TLSHandshakeTimeout:   2 * time.Second,
				ResponseHeaderTimeout: 2 * time.Second,
			},
		},
		now:                    nowFn,
		boardHeartbeatInterval: hbInterval,
		mux:                    http.NewServeMux(),
	}
	if cfg.EnableProbing && cfg.HostProber == nil && h.prober != nil && h.configDir != "" {
		discovered := discoverControllers(h.configDir, nowFn().UTC())
		var warmTargets []hostProbeTarget
		for _, ctrl := range discovered {
			for _, tier := range ctrl.Tiers {
				warmTargets = append(warmTargets, tier.HostTargets...)
			}
		}
		h.prober.WarmAsync(warmTargets)
	}
	staticFS, err := fs.Sub(staticFiles, "static")
	if err != nil {
		return nil, err
	}
	fileServer := http.FileServer(http.FS(staticFS))

	h.mux.HandleFunc("/healthz", h.handleHealthz)
	h.mux.HandleFunc("/api/overview", h.handleOverview)
	h.mux.HandleFunc("/api/telemetry/trends", h.handleTelemetryTrends)
	h.mux.HandleFunc("/api/telemetry/costs", h.handleTelemetryCosts)
	h.mux.HandleFunc("/api/pipeline-health", h.handlePipelineHealth)
	h.mux.HandleFunc("/api/cache-savings", h.handleCacheSavings)
	h.mux.HandleFunc("/api/spot-recovery", h.handleSpotRecovery)
	h.mux.Handle("/app.css", fileServer)
	h.mux.Handle("/app.js", fileServer)
	h.mux.Handle("/telemetry.css", fileServer)
	h.mux.Handle("/telemetry.js", fileServer)
	h.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "" {
			http.NotFound(w, r)
			return
		}
		data, err := staticFiles.ReadFile("static/index.html")
		if err != nil {
			http.Error(w, "dashboard UI unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	})
	return h, nil
}

// Close cancels background host-probe goroutines associated with the handler.
func (h *Handler) Close() {
	if h != nil && h.prober != nil {
		h.prober.Close()
	}
}

// GitHubOwner returns the default GitHub owner configured on this handler.
func (h *Handler) GitHubOwner() string {
	if h == nil {
		return ""
	}
	return h.githubOwner
}

// ServeHTTP enforces strict read-only methods and defense-in-depth headers.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func writeDashboardForbidden(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	if msg == "" {
		msg = "forbidden"
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (h *Handler) checkRequestRepositoryScope(r *http.Request) (AuthScope, string, bool) {
	scope, _ := AuthScopeFromContext(r.Context())
	if !scope.HasAnyAccess() {
		return scope, "", false
	}
	reqRepo := strings.TrimSpace(r.URL.Query().Get("repository"))
	if reqRepo != "" && scope.IsScoped() && !scope.AllowsRepo(reqRepo, h.githubOwner) {
		return scope, reqRepo, false
	}
	return scope, reqRepo, true
}

func (h *Handler) handleOverview(w http.ResponseWriter, r *http.Request) {
	if _, _, allowed := h.checkRequestRepositoryScope(r); !allowed {
		writeDashboardForbidden(w, "repository not authorized")
		return
	}
	overview, err := h.BuildOverview(r.Context())
	if err != nil {
		if errors.Is(err, store.ErrDenied) {
			writeDashboardForbidden(w, "repository not authorized")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "fleet data temporarily unavailable"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(overview)
}

func (h *Handler) fetchScopedDashboardVMs(ctx context.Context, scope AuthScope, repoFilter string) ([]store.DashboardVM, []store.DashboardVM, []store.DashboardProviderStat, error) {
	var (
		activeRows    []store.DashboardVM
		recentRows    []store.DashboardVM
		providerStats []store.DashboardProviderStat
		err           error
	)
	now := h.now().UTC()
	if scope.IsScoped() {
		qRepos := scope.QueryRepositories(h.githubOwner)
		if sr, ok := h.store.(scopedStoreReader); ok {
			activeRows, err = sr.ListDashboardActiveVMsForRepositories(ctx, qRepos)
			if err != nil {
				return nil, nil, nil, err
			}
			recentRows, err = sr.ListDashboardRecentCompletedVMsForRepositories(ctx, h.recentLimit, qRepos)
			if err != nil {
				return nil, nil, nil, err
			}
			providerStats, err = sr.ListDashboardProviderStatsForRepositories(ctx, qRepos)
			if err != nil {
				return nil, nil, nil, err
			}
		} else {
			activeRows, err = h.store.ListDashboardActiveVMs(ctx)
			if err != nil {
				return nil, nil, nil, err
			}
			recentRows, err = h.store.ListDashboardRecentCompletedVMs(ctx, h.recentLimit)
			if err != nil {
				return nil, nil, nil, err
			}
		}
		filteredActive := make([]store.DashboardVM, 0, len(activeRows))
		for _, row := range activeRows {
			if scope.AllowsRepo(row.Repository, h.githubOwner) {
				filteredActive = append(filteredActive, row)
			}
		}
		activeRows = filteredActive

		filteredRecent := make([]store.DashboardVM, 0, len(recentRows))
		for _, row := range recentRows {
			if scope.AllowsRepo(row.Repository, h.githubOwner) {
				filteredRecent = append(filteredRecent, row)
			}
		}
		recentRows = filteredRecent

		if _, ok := h.store.(scopedStoreReader); !ok {
			providerStats = computeProviderStatsFromVMs(activeRows, recentRows, now)
		}
	} else {
		activeRows, err = h.store.ListDashboardActiveVMs(ctx)
		if err != nil {
			return nil, nil, nil, err
		}
		recentRows, err = h.store.ListDashboardRecentCompletedVMs(ctx, h.recentLimit)
		if err != nil {
			return nil, nil, nil, err
		}
		providerStats, err = h.store.ListDashboardProviderStats(ctx)
		if err != nil {
			return nil, nil, nil, err
		}
	}

	if rf := strings.TrimSpace(repoFilter); rf != "" {
		rfScope := NewAuthScope("", []string{rf})
		filteredActive := make([]store.DashboardVM, 0, len(activeRows))
		for _, row := range activeRows {
			if rfScope.AllowsRepo(row.Repository, h.githubOwner) {
				filteredActive = append(filteredActive, row)
			}
		}
		filteredRecent := make([]store.DashboardVM, 0, len(recentRows))
		for _, row := range recentRows {
			if rfScope.AllowsRepo(row.Repository, h.githubOwner) {
				filteredRecent = append(filteredRecent, row)
			}
		}
		activeRows = filteredActive
		recentRows = filteredRecent
		providerStats = computeProviderStatsFromVMs(activeRows, recentRows, now)
	}
	return activeRows, recentRows, providerStats, nil
}

// BuildOverview assembles the live, provider-agnostic fleet overview snapshot.
func (h *Handler) BuildOverview(ctx context.Context) (Overview, error) {
	scope, _ := AuthScopeFromContext(ctx)
	if !scope.HasAnyAccess() {
		return Overview{}, store.ErrDenied
	}

	now := h.now().UTC()
	activeRows, recentRows, providerStats, err := h.fetchScopedDashboardVMs(ctx, scope, "")
	if err != nil {
		return Overview{}, err
	}

	discoveredAll := discoverControllers(h.configDir, now)
	discovered := make([]discoveredController, 0, len(discoveredAll))
	for _, ctrl := range discoveredAll {
		if scope.IsScoped() && !scope.AllowsRepo(ctrl.Repository, h.githubOwner) {
			continue
		}
		discovered = append(discovered, ctrl)
	}

	// Probe all unique host targets asynchronously in one parallel batch so
	// offline SSH hosts never stall /api/overview serially.
	var batchedHostResults map[string]HostProbeResult
	if h.prober != nil {
		var uniqueTargets []hostProbeTarget
		seenTargetKeys := make(map[string]struct{})
		for _, ctrl := range discovered {
			for _, tier := range ctrl.Tiers {
				for _, ht := range tier.HostTargets {
					k := hostProbeKey(ht)
					if _, dup := seenTargetKeys[k]; dup {
						continue
					}
					seenTargetKeys[k] = struct{}{}
					uniqueTargets = append(uniqueTargets, ht)
				}
			}
		}
		if len(uniqueTargets) > 0 {
			batchedHostResults = h.prober.ProbeBatch(ctx, uniqueTargets)
		}
	}

	seenRepos := make(map[string]bool)
	var alerts []AlertItem

	activeViews := make([]VMView, 0, len(activeRows))
	for _, row := range activeRows {
		seenRepos[row.Repository] = true
		v := h.toVMView(row, now)
		activeViews = append(activeViews, v)
		if isStaleUnknownOutcome(row, now) {
			alerts = append(alerts, AlertItem{
				Severity:   "critical",
				Category:   "unknown_outcome",
				Provider:   row.Provider,
				Repository: row.Repository,
				InstanceID: row.InstanceID,
				Message:    fmt.Sprintf("%s instance %s has a stale unresolved operation in state %s", row.Provider, row.InstanceID, row.State),
			})
		}
	}

	recentViews := make([]VMView, 0, len(recentRows))
	for _, row := range recentRows {
		seenRepos[row.Repository] = true
		recentViews = append(recentViews, h.toVMView(row, now))
	}

	// Build provider map dynamically from DB stats + discovered controller configs.
	provMap := make(map[string]*ProviderView)
	ensureProv := func(name string) *ProviderView {
		name = strings.TrimSpace(name)
		if name == "" {
			name = "unknown"
		}
		pv, ok := provMap[name]
		if !ok {
			pv = &ProviderView{Provider: name, LowestPriority: math.MaxInt}
			provMap[name] = pv
		}
		return pv
	}

	var summary FleetSummary
	for _, st := range providerStats {
		pv := ensureProv(st.Provider)
		pv.ActiveVMs = st.ActiveTotal
		pv.Running = st.Running
		pv.Provisioning = st.Provisioning
		pv.Registered = st.Registered
		pv.Stopping = st.Stopping
		pv.UnknownOutcome = st.UnknownOutcome
		pv.Completed24h = st.Completed24h
		pv.Spend24hUSD = st.Spend24hUSD
		pv.Spend30dUSD = st.Spend30dUSD
		summary.ActiveTotal += st.ActiveTotal
		summary.Running += st.Running
		summary.Provisioning += st.Provisioning
		summary.Registered += st.Registered
		summary.Stopping += st.Stopping
		summary.UnknownOutcome += st.UnknownOutcome
		summary.Completed24h += st.Completed24h
	}

	// Track per-provider capacity (summed across controllers, with physical host
	// deduplication for host-backed providers) and deduplicated metadata.
	provCapSum := make(map[string]int)
	seenHostProbes := make(map[string]HostProbeResult)
	seenProviderHosts := make(map[string]map[string]bool)
	seenProviderRegions := make(map[string]map[string]bool)
	seenProviderMachines := make(map[string]map[string]bool)
	seenBudgetAlert := make(map[string]bool)
	seenBudgetStaleAlert := make(map[string]bool)
	seenKillSwitchAlert := make(map[string]bool)
	seenHostAlert := make(map[string]bool)
	configuredRepoNames := make(map[string]bool)

	repoViews := make([]RepoView, 0, len(discovered))
	for _, ctrl := range discovered {
		configuredRepoNames[ctrl.Repository] = true
		rv := RepoView{
			Name:       ctrl.Name,
			Repository: ctrl.Repository,
			GuestOS:    ctrl.GuestOS,
			Tiers:      make([]TierView, 0, len(ctrl.Tiers)),
		}
		for idx, tier := range ctrl.Tiers {
			pv := ensureProv(tier.Provider)
			if tier.Priority < pv.LowestPriority {
				pv.LowestPriority = tier.Priority
			}
			activeCount := 0
			for _, row := range activeRows {
				if row.Provider == tier.Provider && matchesControllerRepo(row, ctrl) {
					activeCount++
				}
			}
			tv := TierView{
				TierIndex:         idx + 1,
				Priority:          tier.Priority,
				Role:              tier.Role,
				Provider:          tier.Provider,
				ActiveVMs:         activeCount,
				MaxConcurrentVMs:  tier.MaxConcurrentVMs,
				ConfiguredSlots:   tier.ConfiguredSlots,
				AllowsHIL:         tier.AllowsHIL,
				ProjectLabel:      tier.ProjectLabel,
				Regions:           tier.Regions,
				MachineType:       tier.MachineType,
				ProvisioningModel: tier.ProvisioningModel,
				Budget:            tier.Budget,
				KillSwitch:        tier.KillSwitch,
			}
			if tier.MaxConcurrentVMs > 0 {
				provCapSum[tier.Provider] += tier.MaxConcurrentVMs
			}
			rv.ConfiguredCapacity += tier.MaxConcurrentVMs

			if pv.ProjectLabel == "" && tier.ProjectLabel != "" {
				pv.ProjectLabel = tier.ProjectLabel
			}
			if pv.ProvisioningModel == "" && tier.ProvisioningModel != "" {
				pv.ProvisioningModel = tier.ProvisioningModel
			}
			for _, reg := range tier.Regions {
				if seenProviderRegions[tier.Provider] == nil {
					seenProviderRegions[tier.Provider] = make(map[string]bool)
				}
				if !seenProviderRegions[tier.Provider][reg] {
					seenProviderRegions[tier.Provider][reg] = true
					pv.Regions = append(pv.Regions, reg)
				}
			}
			if tier.MachineType != "" {
				if seenProviderMachines[tier.Provider] == nil {
					seenProviderMachines[tier.Provider] = make(map[string]bool)
				}
				if !seenProviderMachines[tier.Provider][tier.MachineType] {
					seenProviderMachines[tier.Provider][tier.MachineType] = true
					if pv.MachineType == "" {
						pv.MachineType = tier.MachineType
					} else {
						pv.MachineType += ", " + tier.MachineType
					}
				}
			}

			if tier.KillSwitch != nil {
				pv.KillSwitch = mergeKillSwitch(pv.KillSwitch, tier.KillSwitch)
				billingDisabled := tier.KillSwitch.BillingEnabled != nil && !*tier.KillSwitch.BillingEnabled
				if (tier.KillSwitch.Triggered || billingDisabled) && !seenKillSwitchAlert[ctrl.Name+"|"+tier.Provider] {
					seenKillSwitchAlert[ctrl.Name+"|"+tier.Provider] = true
					msg := fmt.Sprintf("%s %s kill-switch triggered; provisioning halted", ctrl.Name, tier.Provider)
					if billingDisabled {
						msg = fmt.Sprintf("%s %s billing unlinked by kill-switch; provisioning halted", ctrl.Name, tier.Provider)
					}
					alerts = append(alerts, AlertItem{
						Severity:   "critical",
						Category:   "kill_switch",
						Provider:   tier.Provider,
						Repository: ctrl.Repository,
						Message:    msg,
					})
				}
			}

			if tier.Budget != nil {
				if pv.Budget == nil ||
					tier.Budget.EffectiveSpendUSD > pv.Budget.EffectiveSpendUSD ||
					(tier.Budget.EffectiveSpendUSD == pv.Budget.EffectiveSpendUSD && tier.Budget.DailySpendUSD > pv.Budget.DailySpendUSD) {
					prevStale := pv.Budget != nil && pv.Budget.Stale
					bCopy := *tier.Budget
					if prevStale {
						bCopy.Stale = true
					}
					pv.Budget = &bCopy
				} else if tier.Budget.Stale && pv.Budget != nil {
					pv.Budget.Stale = true
				}
				if tier.Budget.Stale && !seenBudgetStaleAlert[ctrl.Name+"|"+tier.Provider] {
					seenBudgetStaleAlert[ctrl.Name+"|"+tier.Provider] = true
					budgetLabel := tier.Budget.BudgetName
					if budgetLabel == "" {
						budgetLabel = "ledger"
					}
					msg := fmt.Sprintf("%s %s budget %s has no recorded refresh timestamp", ctrl.Name, tier.Provider, budgetLabel)
					if !tier.Budget.UpdatedAt.IsZero() {
						age := now.Sub(tier.Budget.UpdatedAt).Truncate(time.Minute)
						msg = fmt.Sprintf("%s %s budget %s refresh is stale (last updated %s ago)", ctrl.Name, tier.Provider, budgetLabel, age)
					}
					alerts = append(alerts, AlertItem{
						Severity:   "warning",
						Category:   "budget_stale",
						Provider:   tier.Provider,
						Repository: ctrl.Repository,
						Message:    msg,
					})
				}
				if tier.Budget.LimitReached && !seenBudgetAlert[ctrl.Name+"|"+tier.Provider] {
					seenBudgetAlert[ctrl.Name+"|"+tier.Provider] = true
					msg := fmt.Sprintf("%s %s budget limit reached ($%.2f daily / $%.2f total)", ctrl.Name, tier.Provider, tier.Budget.DailySpendUSD, tier.Budget.EffectiveSpendUSD)
					if tier.Budget.DailyLimitUSD <= 0 {
						if tier.Budget.BudgetLimitUSD > 0 {
							msg = fmt.Sprintf("%s %s total budget limit reached ($%.2f / $%.2f)", ctrl.Name, tier.Provider, tier.Budget.EffectiveSpendUSD, tier.Budget.BudgetLimitUSD)
						} else {
							msg = fmt.Sprintf("%s %s budget limit reached ($%.2f total)", ctrl.Name, tier.Provider, tier.Budget.EffectiveSpendUSD)
						}
					}
					alerts = append(alerts, AlertItem{
						Severity:   "warning",
						Category:   "budget_limit",
						Provider:   tier.Provider,
						Repository: ctrl.Repository,
						Message:    msg,
					})
				}
			}
			for _, ht := range tier.HostTargets {
				hKey := tier.Provider + "|" + ht.Name
				probeRes, cached := seenHostProbes[hKey]
				if !cached {
					if batchedHostResults != nil {
						if res, ok := batchedHostResults[hostProbeKey(ht)]; ok {
							probeRes = res
						} else {
							probeRes = baseHostProbeResult(ht)
						}
					} else {
						probeRes = baseHostProbeResult(ht)
					}
					if probeRes.DrainNote == "" && probeRes.Draining {
						probeRes.DrainNote = sanitizeDrainNote(probeRes.Draining, probeRes.Reasons)
					}
					seenHostProbes[hKey] = probeRes
				}
				tv.Hosts = append(tv.Hosts, probeRes)
				if seenProviderHosts[tier.Provider] == nil {
					seenProviderHosts[tier.Provider] = make(map[string]bool)
				}
				if !seenProviderHosts[tier.Provider][ht.Name] {
					seenProviderHosts[tier.Provider][ht.Name] = true
					pv.Hosts = append(pv.Hosts, probeRes)
				}
				if probeRes.Draining && !seenHostAlert[hKey] {
					seenHostAlert[hKey] = true
					note := probeRes.DrainNote
					if note == "" {
						note = sanitizeDrainNote(true, probeRes.Reasons)
					}
					alerts = append(alerts, AlertItem{
						Severity: "info",
						Category: "host_draining",
						Provider: tier.Provider,
						Message:  fmt.Sprintf("%s host %s is draining (%s)", tier.Provider, ht.Name, note),
					})
				}
			}
			rv.Tiers = append(rv.Tiers, tv)
		}
		for _, row := range activeRows {
			if matchesControllerRepo(row, ctrl) {
				rv.ActiveTotal++
			}
		}
		repoViews = append(repoViews, rv)
	}

	// Include any repository observed in DB that did not have a local controller JSON file.
	var extraRepos []string
	for repo := range seenRepos {
		short := shortRepoName(repo)
		if !configuredRepoNames[repo] && !configuredRepoNames[short] {
			extraRepos = append(extraRepos, repo)
		}
	}
	sort.Strings(extraRepos)
	for _, repo := range extraRepos {
		rv := RepoView{Name: shortRepoName(repo), Repository: repo}
		seenTierProv := make(map[string]int)
		for _, row := range activeRows {
			if row.Repository == repo {
				rv.ActiveTotal++
				seenTierProv[row.Provider]++
			}
		}
		var provNames []string
		for p := range seenTierProv {
			provNames = append(provNames, p)
		}
		sort.Strings(provNames)
		for i, p := range provNames {
			rv.Tiers = append(rv.Tiers, TierView{
				TierIndex: i + 1,
				Priority:  i * 10,
				Role:      "observed",
				Provider:  p,
				ActiveVMs: seenTierProv[p],
			})
		}
		repoViews = append(repoViews, rv)
	}

	providers := make([]ProviderView, 0, len(provMap))
	for _, pv := range provMap {
		capTotal := provCapSum[pv.Provider]
		if len(pv.Hosts) > 0 {
			hostPoolCap := 0
			for _, host := range pv.Hosts {
				if !host.Disabled && host.MaxConcurrent > 0 {
					hostPoolCap += host.MaxConcurrent
				}
			}
			if hostPoolCap > 0 {
				capTotal = hostPoolCap
			}
		}
		pv.ConfiguredCapacity = capTotal
		summary.TotalConfiguredCapacity += pv.ConfiguredCapacity
		if pv.LowestPriority == math.MaxInt {
			pv.LowestPriority = 999
		}
		providers = append(providers, *pv)
	}
	sort.Slice(providers, func(i, j int) bool {
		if providers[i].LowestPriority != providers[j].LowestPriority {
			return providers[i].LowestPriority < providers[j].LowestPriority
		}
		return providers[i].Provider < providers[j].Provider
	})

	summary.ActiveProviders = len(providers)
	summary.ConfiguredRepositories = len(repoViews)
	cacheOverview, cacheAlerts := h.collectCacheOverview(ctx, now)
	if scope.IsScoped() {
		cacheOverview = filterCacheOverviewForScope(cacheOverview, scope, h.githubOwner)
		if cacheOverview != nil {
			alerts = append(alerts, cacheAlerts...)
		}
	} else {
		alerts = append(alerts, cacheAlerts...)
	}
	cacheSavings := computeCacheSavings(cacheOverview, now)
	spotRecovery, spotAlerts := computeSpotRecovery(activeRows, recentRows, now)
	alerts = append(alerts, spotAlerts...)

	var mcpOverview *MCPHealthOverview
	if !scope.IsScoped() {
		var mcpAlerts []AlertItem
		mcpOverview, mcpAlerts = h.collectMCPHealth(ctx, now)
		alerts = append(alerts, mcpAlerts...)
	}
	pipelineHealth, pipelineAlerts := h.collectPipelineHealth(ctx, now, cacheOverview, mcpOverview, "")
	alerts = append(alerts, pipelineAlerts...)
	h.appendTelemetryAlerts(ctx, &alerts)

	var boardViews []BoardView
	if !scope.IsScoped() {
		if boardReader, ok := h.store.(boardStoreReader); ok {
			boardSnaps, bErr := boardReader.ListDashboardBoards(ctx)
			if bErr != nil {
				return Overview{}, bErr
			}
			boardViews, alerts = evaluateBoardViews(boardSnaps, now, h.boardHeartbeatInterval, alerts)
		}
	}

	if scope.IsScoped() {
		filteredAlerts := make([]AlertItem, 0, len(alerts))
		for _, a := range alerts {
			if strings.TrimSpace(a.Repository) != "" && !scope.AllowsRepo(a.Repository, h.githubOwner) {
				continue
			}
			filteredAlerts = append(filteredAlerts, a)
		}
		alerts = filteredAlerts
	}
	if alerts == nil {
		alerts = []AlertItem{}
	}

	return Overview{
		GeneratedAt:    now,
		Summary:        summary,
		Cache:          cacheOverview,
		CacheSavings:   &cacheSavings,
		SpotRecovery:   &spotRecovery,
		MCP:            mcpOverview,
		PipelineHealth: &pipelineHealth,
		Alerts:         alerts,
		Repositories:   repoViews,
		Providers:      providers,
		ActiveVMs:      activeViews,
		RecentVMs:      recentViews,
		Boards:         boardViews,
	}, nil
}

func mergeKillSwitch(existing, incoming *KillSwitchView) *KillSwitchView {
	if incoming == nil {
		return existing
	}
	copyIn := *incoming
	if incoming.BillingEnabled != nil {
		v := *incoming.BillingEnabled
		copyIn.BillingEnabled = &v
	}
	if existing == nil {
		return &copyIn
	}
	existingDisabled := existing.BillingEnabled != nil && !*existing.BillingEnabled
	incomingDisabled := copyIn.BillingEnabled != nil && !*copyIn.BillingEnabled
	if (copyIn.Triggered || incomingDisabled) && !(existing.Triggered || existingDisabled) {
		return &copyIn
	}
	return existing
}

func (h *Handler) toVMView(row store.DashboardVM, now time.Time) VMView {
	age := int64(math.Max(0, now.Sub(row.CreatedAt).Seconds()))
	var dur int64
	if row.EndedAt != nil {
		dur = int64(math.Max(0, row.EndedAt.Sub(row.CreatedAt).Seconds()))
	}
	unknownOutcome := isStaleUnknownOutcome(row, now)
	if row.State == "released" {
		unknownOutcome = row.UnknownOutcome
	}
	return VMView{
		ID:                 row.ID,
		Provider:           row.Provider,
		InstanceID:         row.InstanceID,
		VMName:             row.VMName,
		Repository:         row.Repository,
		ScaleSetID:         row.ScaleSetID,
		State:              row.State,
		Location:           row.Location,
		Scope:              row.Scope,
		JobID:              row.JobID,
		WorkflowRunID:      row.WorkflowRunID,
		WorkflowAttempt:    row.WorkflowAttempt,
		WorkflowRef:        row.WorkflowRef,
		CommitSHA:          row.CommitSHA,
		GitHubRunURL:       buildGitHubRunURL(h.githubOwner, row.Repository, row.WorkflowRunID),
		ExternalRunnerName: row.ExternalRunnerName,
		UnknownOutcome:     unknownOutcome,
		CleanupRequested:   row.CleanupRequested,
		Claimed:            row.Claimed,
		AgeSeconds:         age,
		DurationSeconds:    dur,
		EstimatedCostUSD:   row.EstimatedCostUSD,
		CreatedAt:          row.CreatedAt,
		UpdatedAt:          row.UpdatedAt,
		EndedAt:            row.EndedAt,
	}
}

func shortRepoName(repo string) string {
	if idx := strings.LastIndex(repo, "/"); idx >= 0 && idx+1 < len(repo) {
		return repo[idx+1:]
	}
	return repo
}

func matchesControllerRepo(row store.DashboardVM, ctrl discoveredController) bool {
	if row.Repository != ctrl.Repository && shortRepoName(row.Repository) != ctrl.Repository {
		return false
	}
	isWindowsVM := strings.Contains(strings.ToLower(row.VMName), "win") ||
		strings.Contains(strings.ToLower(row.Scope), "win")
	isWindowsCtrl := strings.EqualFold(ctrl.GuestOS, "windows") ||
		strings.Contains(strings.ToLower(ctrl.Name), "windows")
	if isWindowsCtrl {
		return isWindowsVM
	}
	return !isWindowsVM
}

func buildGitHubRunURL(defaultOwner, repo string, runID int64) string {
	if runID <= 0 || strings.TrimSpace(repo) == "" {
		return ""
	}
	slug := strings.TrimSpace(repo)
	if !strings.Contains(slug, "/") {
		if defaultOwner == "" {
			return ""
		}
		slug = defaultOwner + "/" + slug
	}
	parts := strings.Split(slug, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return "https://github.com/" + parts[0] + "/" + parts[1] + "/actions/runs/" + strconv.FormatInt(runID, 10)
}

const (
	staleUnknownOutcomeThreshold        = 5 * time.Minute
	staleUnknownOutcomeCloningThreshold = 15 * time.Minute
)

func isTransitionalVMState(state string) bool {
	switch state {
	case "cloning", "starting", "stopping", "deleting":
		return true
	default:
		return false
	}
}

// isStaleUnknownOutcome distinguishes normal in-flight provider mutations
// (which hold current_operation_id / unknown_outcome=true while executing)
// from operations that are genuinely stuck or unresolved.
func isStaleUnknownOutcome(row store.DashboardVM, now time.Time) bool {
	if !row.UnknownOutcome || row.State == "released" {
		return false
	}
	if !isTransitionalVMState(row.State) {
		return true
	}
	threshold := staleUnknownOutcomeThreshold
	if row.State == "cloning" {
		threshold = staleUnknownOutcomeCloningThreshold
	}
	return now.Sub(row.UpdatedAt) >= threshold
}

func evaluateBoardViews(snaps []board.Snapshot, now time.Time, hbInterval time.Duration, alerts []AlertItem) ([]BoardView, []AlertItem) {
	if len(snaps) == 0 {
		return nil, alerts
	}
	if hbInterval <= 0 || hbInterval > board.MaxHeartbeatInterval {
		hbInterval = time.Minute
	}
	views := make([]BoardView, 0, len(snaps))
	for _, snap := range snaps {
		bv := BoardView{
			BoardID:        snap.BoardID,
			Phase:          string(snap.Phase),
			Generation:     snap.Generation,
			AgentHighWater: snap.AgentHighWater,
		}
		if snap.Lease != nil {
			bv.LeaseID = snap.Lease.ID
			bv.Holder = snap.Lease.Holder
			exp := snap.Lease.ExpiresAt
			bv.ExpiresAt = &exp
		}
		liveness, err := board.ObserveHolderLiveness(snap, now, hbInterval)
		if err == nil && liveness.Held {
			bv.Overdue = liveness.Overdue
			bv.SilenceSeconds = int64(liveness.Silence.Seconds())
			if !liveness.LastSeenAt.IsZero() {
				seen := liveness.LastSeenAt
				bv.LastSeenAt = &seen
			}
			if liveness.Overdue {
				alerts = append(alerts, AlertItem{
					Severity:   "warning",
					Category:   "board_heartbeat_overdue",
					Provider:   "hil",
					InstanceID: snap.BoardID,
					Message:    fmt.Sprintf("HIL board %s holder %s heartbeat overdue (%s silent)", snap.BoardID, liveness.Holder, liveness.Silence.Truncate(time.Second)),
				})
			}
		}
		switch snap.Phase {
		case board.Quarantined:
			alerts = append(alerts, AlertItem{
				Severity:   "critical",
				Category:   "board_quarantined",
				Provider:   "hil",
				InstanceID: snap.BoardID,
				Message:    fmt.Sprintf("HIL board %s is quarantined (server generation %d, agent high-water %d)", snap.BoardID, snap.Generation, snap.AgentHighWater),
			})
		case board.RecoveryRequired, board.Recovering:
			alerts = append(alerts, AlertItem{
				Severity:   "warning",
				Category:   "board_recovery",
				Provider:   "hil",
				InstanceID: snap.BoardID,
				Message:    fmt.Sprintf("HIL board %s requires operator recovery (phase %s)", snap.BoardID, snap.Phase),
			})
		}
		views = append(views, bv)
	}
	return views, alerts
}
