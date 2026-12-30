(() => {
  "use strict";

  const TELEMETRY_TICK_INTERVAL = 6; // 6 x 5s = 30s

  function readInitialFiltersFromURL() {
    try {
      const params = new URLSearchParams(window.location.search || "");
      return {
        providerFilter: params.get("provider") || "all",
        repoFilter: params.get("repo") || "all",
        search: (params.get("q") || "").trim(),
      };
    } catch (_) {
      return { providerFilter: "all", repoFilter: "all", search: "" };
    }
  }

  const initialFilters = readInitialFiltersFromURL();

  const state = {
    data: null,
    autoRefresh: true,
    timerId: null,
    telemetryTickCount: 0,
    telemetryInitialized: false,
    providerFilter: initialFilters.providerFilter,
    repoFilter: initialFilters.repoFilter,
    search: initialFilters.search,
  };

  const els = {
    liveStatus: document.getElementById("live-status"),
    liveDot: document.getElementById("live-dot"),
    liveStatusText: document.getElementById("live-status-text"),
    repoCountBadge: document.getElementById("repo-count-badge"),
    lastUpdated: document.getElementById("last-updated"),
    toggleAuto: document.getElementById("toggle-auto"),
    refreshNow: document.getElementById("refresh-now"),
    alertsSection: document.getElementById("alerts-section"),
    kpiActive: document.getElementById("kpi-active"),
    kpiCapacity: document.getElementById("kpi-capacity"),
    kpiRunning: document.getElementById("kpi-running"),
    kpiProvisioning: document.getElementById("kpi-provisioning"),
    kpiRegistered: document.getElementById("kpi-registered"),
    kpiStopping: document.getElementById("kpi-stopping"),
    kpiCompleted: document.getElementById("kpi-completed"),
    kpiUnknown: document.getElementById("kpi-unknown"),
    providersGrid: document.getElementById("providers-grid"),
    cacheSection: document.getElementById("cache-section"),
    cacheStatusNote: document.getElementById("cache-status-note"),
    cacheCard: document.getElementById("cache-card"),
    cacheSavingsCard: document.getElementById("cache-savings-card"),
    opsHealthSection: document.getElementById("ops-health-section"),
    mcpCard: document.getElementById("mcp-card"),
    pipelineHealthCard: document.getElementById("pipeline-health-card"),
    spotRecoveryCard: document.getElementById("spot-recovery-card"),
    boardsSection: document.getElementById("boards-section"),
    boardsCountPill: document.getElementById("boards-count-pill"),
    boardsStatusNote: document.getElementById("boards-status-note"),
    boardsTbody: document.getElementById("boards-tbody"),
    reposGrid: document.getElementById("repos-grid"),
    providerFilters: document.getElementById("provider-filters"),
    repoFilters: document.getElementById("repo-filters"),
    searchInput: document.getElementById("search-input"),
    activeCountPill: document.getElementById("active-count-pill"),
    recentCountPill: document.getElementById("recent-count-pill"),
    activeTbody: document.getElementById("active-tbody"),
    recentTbody: document.getElementById("recent-tbody"),
  };

  if (els.searchInput && state.search) {
    els.searchInput.value = state.search;
  }

  function syncFiltersToURL() {
    try {
      const url = new URL(window.location.href);
      if (state.providerFilter && state.providerFilter !== "all") {
        url.searchParams.set("provider", state.providerFilter);
      } else {
        url.searchParams.delete("provider");
      }
      if (state.repoFilter && state.repoFilter !== "all") {
        url.searchParams.set("repo", state.repoFilter);
      } else {
        url.searchParams.delete("repo");
      }
      if (state.search) {
        url.searchParams.set("q", state.search);
      } else {
        url.searchParams.delete("q");
      }
      window.history.replaceState(null, "", url.pathname + url.search + url.hash);
    } catch (_) {
      // Ignore history API restrictions in embedded/file contexts.
    }
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function setLiveStatus(tone, label) {
    const safeTone = tone || "muted";
    if (els.liveDot) {
      els.liveDot.className = `status-dot dot-${safeTone}`;
    }
    if (els.liveStatus) {
      els.liveStatus.className = `status-badge status-${safeTone}`;
    }
    if (els.liveStatusText) {
      els.liveStatusText.textContent = label;
    }
  }

  function providerLabel(name) {
    const labels = {
      azure: "Azure",
      gcp: "GCP",
      proxmox: "Proxmox",
      hyperv: "Hyper-V",
      tart: "Tart",
      container: "Container",
    };
    const key = String(name || "").toLowerCase();
    return labels[key] || name || "Unknown";
  }

  function normalizeAlertSeverity(severity) {
    const s = String(severity || "").trim().toLowerCase();
    if (s === "critical" || s === "danger" || s === "error") return "critical";
    if (s === "warning" || s === "warn") return "warning";
    return "info";
  }

  function makeDot(tone) {
    const dot = el("span", `status-dot dot-${tone || "muted"}`);
    dot.setAttribute("aria-hidden", "true");
    return dot;
  }

  function makePill(text, tone) {
    const cls = tone ? `pill pill-${tone}` : "pill";
    return el("span", `${cls} mono`, text);
  }

  function stateTone(vmState, unknownOutcome) {
    if (unknownOutcome) return "danger";
    if (vmState === "running") return "ok";
    if (vmState === "registered" || vmState === "reserved" || vmState === "cloning" || vmState === "stopped" || vmState === "starting") return "info";
    if (vmState === "draining" || vmState === "stopping" || vmState === "deleting") return "warn";
    if (vmState === "evicted" || vmState === "preempted" || vmState === "failed" || vmState === "interrupted" || vmState === "abandoned") return "danger";
    return "muted";
  }

  function makeStateInline(vmState, unknownOutcome) {
    const wrap = el("span", `state-inline num${unknownOutcome ? " is-danger" : ""}`);
    wrap.appendChild(makeDot(stateTone(vmState, unknownOutcome)));
    const label = unknownOutcome ? `${vmState || "unknown"} (unresolved)` : (vmState || "unknown");
    wrap.appendChild(el("span", "", label));
    return wrap;
  }

  function formatDuration(seconds) {
    const s = Math.max(0, Math.floor(Number(seconds) || 0));
    if (s < 60) return `${s}s`;
    const m = Math.floor(s / 60);
    const rs = s % 60;
    if (m < 60) return `${m}m ${rs}s`;
    const h = Math.floor(m / 60);
    const rm = m % 60;
    return `${h}h ${rm}m`;
  }

  function formatDurationMs(ms) {
    const v = Number(ms) || 0;
    if (v <= 0) return "--";
    if (v < 1000) return `${Math.round(v)}ms`;
    if (v < 60000) return `${(v / 1000).toFixed(1)}s`;
    return `${(v / 60000).toFixed(1)}m`;
  }

  function formatUSD(v) {
    const n = Number(v) || 0;
    return `$${n.toFixed(2)}`;
  }

  function formatTimeShort(iso) {
    if (!iso) return "--";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "--";
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function shortRepo(repo) {
    if (!repo) return "--";
    const idx = repo.lastIndexOf("/");
    return idx >= 0 ? repo.slice(idx + 1) : repo;
  }

  function renderProgressBar(used, cap, warnThreshold, label) {
    const track = el("div", "bar-track");
    const fill = el("div", "bar-fill");
    const pct = cap > 0 ? Math.min(100, Math.round((used / cap) * 100)) : 0;
    track.setAttribute("role", "progressbar");
    track.setAttribute("aria-valuemin", "0");
    track.setAttribute("aria-valuemax", "100");
    track.setAttribute("aria-valuenow", String(pct));
    track.setAttribute("aria-label", label || "Utilization");
    track.setAttribute("aria-valuetext", `${pct}%`);
    fill.style.width = `${pct}%`;
    if (pct >= 95) fill.classList.add("danger");
    else if (pct >= (warnThreshold || 80)) fill.classList.add("warn");
    else if (used > 0) fill.classList.add("ok");
    track.appendChild(fill);
    return track;
  }

  function sanitizeDrainReasons(reasons) {
    if (!Array.isArray(reasons) || reasons.length === 0) return "Draining";
    const map = {
      drain_sentinel: "Maintenance drain active",
      apollo_streaming: "Host busy with local session",
      active_game: "Host busy with local session",
      active_games: "Host busy with local session",
      low_free_memory: "Low free memory",
      low_free_disk: "Low free disk space",
      memory_probe_failed: "Memory check failed",
      disk_probe_failed: "Disk check failed",
    };
    const seen = new Set();
    const out = [];
    for (const r of reasons) {
      const key = String(r || "").trim().toLowerCase();
      if (!key) continue;
      const label = map[key] || String(r).replace(/_/g, " ");
      if (!seen.has(label)) {
        seen.add(label);
        out.push(label);
      }
    }
    return out.length > 0 ? out.join("; ") : "Draining";
  }

  function hostStateMeta(h) {
    if (h.disabled) return { label: "Disabled", tone: "muted" };
    if (h.probe_error && !h.reachable) return { label: "Unreachable", tone: "danger" };
    if (h.draining) return { label: "Draining", tone: "warn" };
    if (h.reachable) return { label: "Ready", tone: "ok" };
    return { label: "Configured", tone: "muted" };
  }

  function renderHostCard(h) {
    const card = el("div", "host-card");
    const head = el("div", "host-head");
    head.appendChild(el("span", "host-name mono", h.host || "host"));

    const st = hostStateMeta(h);
    const stateEl = el("span", "host-state");
    stateEl.appendChild(makeDot(st.tone));
    stateEl.appendChild(el("span", "", st.label));
    head.appendChild(stateEl);
    card.appendChild(head);

    const metrics = el("div", "host-metrics");
    const addMetric = (label, value) => {
      const m = el("div", "host-metric");
      m.appendChild(el("span", "stat-k", label));
      m.appendChild(el("span", "stat-v num", value));
      metrics.appendChild(m);
    };

    const vmCountText = h.max_concurrent_vms > 0
      ? `${h.running_vm_count || 0} / ${h.max_concurrent_vms}`
      : (h.reachable ? String(h.running_vm_count || 0) : "--");
    const freeRamText = h.reachable && h.free_memory_mb > 0
      ? `${(h.free_memory_mb / 1024).toFixed(1)} GB`
      : "--";
    const freeDiskText = h.reachable && h.free_disk_gb > 0
      ? `${h.free_disk_gb} GB`
      : "--";

    addMetric("VMs Running", vmCountText);
    addMetric("Free RAM", freeRamText);
    addMetric("Free Disk", freeDiskText);
    card.appendChild(metrics);

    if (h.draining) {
      const noteText = h.drain_note || sanitizeDrainReasons(h.reasons);
      const drainRow = el("div", "host-drain-note");
      drainRow.appendChild(makeDot("warn"));
      drainRow.appendChild(el("span", "", noteText));
      card.appendChild(drainRow);
    }
    if (h.probe_error) {
      const errRow = el("div", "host-error-note");
      errRow.appendChild(makeDot("danger"));
      let errText = h.probe_error;
      if (h.stale_since) {
        errText += ` (stale since ${formatTimeShort(h.stale_since)})`;
      }
      errRow.appendChild(el("span", "", errText));
      card.appendChild(errRow);
    } else if (h.stale_since) {
      card.appendChild(el("div", "host-stale-note num", `Cached probe stale since ${formatTimeShort(h.stale_since)}`));
    }
    return card;
  }

  function providerStatusMeta(p) {
    if (p.kill_switch && (p.kill_switch.triggered || p.kill_switch.billing_enabled === false)) {
      return { tone: "danger", label: "Blocked" };
    }
    if (p.unknown_outcome > 0) {
      return { tone: "danger", label: "Unresolved" };
    }
    if (p.budget && p.budget.limit_reached) {
      return { tone: "warn", label: "Budget limit" };
    }
    if (p.hosts && p.hosts.length > 0) {
      const anyReachable = p.hosts.some((h) => h.reachable && !h.draining && !h.disabled);
      const anyDraining = p.hosts.some((h) => h.draining);
      const allUnreachable = p.hosts.every((h) => !h.disabled && h.probe_error && !h.reachable);
      if (allUnreachable) return { tone: "danger", label: "Unreachable" };
      if (anyDraining) return { tone: "warn", label: "Draining" };
      if (anyReachable) return { tone: "ok", label: "Ready" };
    }
    if (p.active_vms > 0) {
      return { tone: "ok", label: "Active" };
    }
    return { tone: "muted", label: "Idle" };
  }

  function addKVRow(list, key, valNodeOrText, valClass) {
    const row = el("div", "kv-row");
    row.appendChild(el("span", "kv-key", key));
    if (valNodeOrText instanceof Node) {
      row.appendChild(valNodeOrText);
    } else {
      row.appendChild(el("span", `kv-val ${valClass || ""}`.trim(), valNodeOrText));
    }
    list.appendChild(row);
  }

  function renderKillSwitchRow(list, ks) {
    const triggered = Boolean(ks.triggered || ks.billing_enabled === false);
    const wrap = el("span", `kv-val-inline num${triggered ? " kv-val-danger" : ""}`);
    let label = "Configured";
    let tone = "muted";
    if (ks.billing_enabled === false) {
      label = "Billing unlinked";
      tone = "danger";
    } else if (ks.triggered) {
      label = "Triggered";
      tone = "danger";
    } else if (ks.enabled) {
      label = ks.billing_enabled === true ? "Billing active \u00b7 Armed" : "Armed";
      tone = "ok";
    } else if (ks.billing_enabled === true) {
      label = "Billing active";
      tone = "ok";
    }
    if (!triggered && ks.threshold_usd > 0) {
      label += ` ($${ks.threshold_usd.toFixed(2)} cap)`;
    }
    wrap.appendChild(makeDot(tone));
    wrap.appendChild(el("span", "", label));
    addKVRow(list, "Kill-Switch", wrap);
  }

  function renderAlerts(alerts) {
    clear(els.alertsSection);
    if (!alerts || alerts.length === 0) {
      els.alertsSection.classList.add("hidden");
      return;
    }
    els.alertsSection.classList.remove("hidden");
    for (const a of alerts) {
      const sev = normalizeAlertSeverity(a.severity);
      const tone = sev === "critical" ? "danger" : (sev === "warning" ? "warn" : "info");
      const cls = sev === "critical" ? "alert-critical" : (sev === "warning" ? "alert-warning" : "alert-info");
      const item = el("div", `alert-item ${cls}`);
      item.setAttribute("role", sev === "info" ? "status" : "alert");
      item.appendChild(makeDot(tone));
      item.appendChild(makePill(sev.toUpperCase(), tone));
      item.appendChild(el("span", "alert-cat num", String(a.category || sev || "alert").replace(/_/g, " ")));
      item.appendChild(el("span", "alert-msg", a.message));
      els.alertsSection.appendChild(item);
    }
  }

  function renderKPIs(summary) {
    els.kpiActive.textContent = String(summary.active_total || 0);
    els.kpiCapacity.textContent = summary.total_configured_capacity > 0
      ? ` / ${summary.total_configured_capacity}`
      : "";
    els.kpiRunning.textContent = String(summary.running || 0);
    els.kpiProvisioning.textContent = String(summary.provisioning || 0);
    els.kpiRegistered.textContent = String(summary.registered || 0);
    els.kpiStopping.textContent = String(summary.stopping || 0);
    els.kpiCompleted.textContent = String(summary.completed_24h || 0);
    const unresolved = summary.unknown_outcome || 0;
    els.kpiUnknown.textContent = String(unresolved);
    els.kpiUnknown.classList.toggle("val-danger", unresolved > 0);
    els.repoCountBadge.textContent = `${summary.active_providers || 0} providers \u00b7 ${summary.configured_repositories || 0} controllers`;
  }

  function renderProviders(providers) {
    clear(els.providersGrid);
    if (!providers || providers.length === 0) {
      els.providersGrid.appendChild(el("div", "muted", "No providers discovered yet."));
      return;
    }
    for (const p of providers) {
      const card = el("div", "provider-card");
      const provName = providerLabel(p.provider);
      const status = providerStatusMeta(p);

      const head = el("div", "provider-head");
      const ident = el("div", "provider-identity");
      ident.appendChild(makeDot(status.tone));
      ident.appendChild(el("span", "provider-name", provName));
      ident.appendChild(makePill(status.label, status.tone));
      head.appendChild(ident);

      const capText = p.configured_capacity > 0
        ? `${p.active_vms} / ${p.configured_capacity}`
        : `${p.active_vms} active`;
      head.appendChild(el("span", "provider-cap num", capText));
      card.appendChild(head);

      if (p.configured_capacity > 0) {
        card.appendChild(renderProgressBar(p.active_vms, p.configured_capacity, 80, `${provName} VM capacity`));
      }

      const stats = el("div", `provider-stats${p.unknown_outcome > 0 ? " has-unresolved" : ""}`);
      const addStat = (k, v, danger) => {
        const cell = el("div", "stat-cell");
        cell.appendChild(el("span", "stat-k", k));
        cell.appendChild(el("span", `stat-v num${danger ? " val-danger" : ""}`, String(v || 0)));
        stats.appendChild(cell);
      };
      addStat("Run", p.running);
      addStat("Prov", p.provisioning);
      addStat("Reg", p.registered);
      addStat("Stop", p.stopping);
      addStat("24h", p.completed_24h);
      if (p.unknown_outcome > 0) {
        addStat("Unres", p.unknown_outcome, true);
      }
      card.appendChild(stats);

      const kv = el("div", "kv-list");
      if (p.project_label) {
        addKVRow(kv, "Project", p.project_label, "mono");
      }
      if (p.regions && p.regions.length > 0) {
        addKVRow(kv, p.regions.length === 1 ? "Region" : "Regions", p.regions.join(", "), "mono");
      }
      if (p.machine_type || p.provisioning_model) {
        const machineText = [p.machine_type, p.provisioning_model].filter(Boolean).join(" \u00b7 ");
        addKVRow(kv, "Compute", machineText, "mono");
      }
      if (p.kill_switch) {
        renderKillSwitchRow(kv, p.kill_switch);
      }
      if (p.budget) {
        const b = p.budget;
        if (b.daily_limit_usd > 0 || b.daily_spend_usd > 0) {
          const dailyTxt = b.daily_limit_usd > 0
            ? `${formatUSD(b.daily_spend_usd)} / ${formatUSD(b.daily_limit_usd)}`
            : formatUSD(b.daily_spend_usd);
          addKVRow(kv, "Today", dailyTxt, `mono${b.daily_limit_usd > 0 && b.daily_spend_usd >= b.daily_limit_usd ? " kv-val-warn" : ""}`);
        }
        if (b.budget_limit_usd > 0 || b.effective_spend_usd > 0) {
          const totalTxt = b.budget_limit_usd > 0
            ? `${formatUSD(b.effective_spend_usd)} / ${formatUSD(b.budget_limit_usd)}`
            : formatUSD(b.effective_spend_usd);
          addKVRow(kv, "Period Spend", totalTxt, `mono${b.limit_reached ? " kv-val-warn" : ""}`);
        }
      } else if (p.spend_24h_usd > 0 || p.spend_30d_usd > 0) {
        addKVRow(kv, "Est. Spend", `${formatUSD(p.spend_24h_usd)} 24h \u00b7 ${formatUSD(p.spend_30d_usd)} 30d`, "mono");
      }
      if (kv.childElementCount > 0) {
        card.appendChild(kv);
      }

      if (p.budget && (p.budget.daily_limit_usd > 0 || p.budget.budget_limit_usd > 0)) {
        if (p.budget.daily_limit_usd > 0) {
          card.appendChild(renderProgressBar(p.budget.daily_spend_usd, p.budget.daily_limit_usd, 85, `${provName} daily budget`));
        } else {
          card.appendChild(renderProgressBar(p.budget.effective_spend_usd, p.budget.budget_limit_usd, 85, `${provName} period budget`));
        }
      }

      if (p.hosts && p.hosts.length > 0) {
        for (const h of p.hosts) {
          card.appendChild(renderHostCard(h));
        }
      }

      els.providersGrid.appendChild(card);
    }
  }

  function renderRepos(repos) {
    clear(els.reposGrid);
    if (!repos || repos.length === 0) {
      els.reposGrid.appendChild(el("div", "muted", "No repositories discovered yet."));
      return;
    }
    for (const r of repos) {
      const row = el("div", "repo-row");
      const head = el("div", "repo-row-head");

      const titleGroup = el("div", "repo-title-group");
      titleGroup.appendChild(el("span", "repo-name mono", r.name || r.repository));
      if (r.guest_os) {
        titleGroup.appendChild(el("span", "repo-os mono", r.guest_os));
      }
      head.appendChild(titleGroup);

      const capLabel = r.configured_capacity > 0
        ? `${r.active_total} / ${r.configured_capacity} active`
        : `${r.active_total} active`;
      head.appendChild(el("span", "secondary num", capLabel));
      row.appendChild(head);

      const chain = el("div", "tier-chain");
      (r.tiers || []).forEach((t, idx) => {
        if (idx > 0) {
          const arrow = el("div", "tier-arrow", "\u2192");
          arrow.setAttribute("aria-hidden", "true");
          chain.appendChild(arrow);
        }
        const tb = el("div", "tier-box");
        const tHead = el("div", "tier-head");
        const left = el("div", "tier-label");
        left.appendChild(el("span", "tier-idx num", `T${t.tier_index}`));
        left.appendChild(el("span", "", providerLabel(t.provider)));
        tHead.appendChild(left);

        const slotTxt = t.max_concurrent_vms > 0 ? `${t.active_vms}/${t.max_concurrent_vms}` : String(t.active_vms);
        tHead.appendChild(el("span", "num secondary", slotTxt));
        tb.appendChild(tHead);

        if (t.max_concurrent_vms > 0) {
          tb.appendChild(renderProgressBar(
            t.active_vms,
            t.max_concurrent_vms,
            80,
            `${r.name || r.repository} Tier ${t.tier_index} ${providerLabel(t.provider)} capacity`
          ));
        }
        const meta = [];
        meta.push(t.role === "primary" ? "primary" : `prio ${t.priority}`);
        if (t.provisioning_model) meta.push(t.provisioning_model.toLowerCase());
        if (t.allows_hil) meta.push("HIL");
        if (t.regions && t.regions.length > 0) {
          meta.push(t.regions.length === 1 ? t.regions[0] : `${t.regions.length} regions`);
        }
        if (t.hosts && t.hosts.length > 0) {
          const draining = t.hosts.filter((h) => h.draining).length;
          meta.push(draining > 0 ? `${draining}/${t.hosts.length} draining` : `${t.hosts.length} host ready`);
        }
        tb.appendChild(el("div", "tier-meta num", meta.join(" \u00b7 ")));
        chain.appendChild(tb);
      });
      row.appendChild(chain);
      els.reposGrid.appendChild(row);
    }
  }

  function reconcileTabList(container, items, activeKey, baseClass, onSelect) {
    if (!container) return;
    const existingByKey = new Map();
    for (const child of Array.from(container.children)) {
      const k = child.dataset && child.dataset.filterKey;
      if (k !== undefined) existingByKey.set(k, child);
    }

    const validKeys = new Set(items.map((it) => it.key));
    let removedFocused = false;
    for (const [k, node] of existingByKey.entries()) {
      if (!validKeys.has(k)) {
        if (document.activeElement === node) removedFocused = true;
        container.removeChild(node);
        existingByKey.delete(k);
      }
    }

    items.forEach((item, idx) => {
      let btn = existingByKey.get(item.key);
      const isSelected = activeKey === item.key;
      const cls = `${baseClass}${isSelected ? " active" : ""}`;
      if (!btn) {
        btn = el("button", cls, item.label);
        btn.type = "button";
        btn.dataset.filterKey = item.key;
        btn.setAttribute("role", "tab");
        btn.addEventListener("click", () => onSelect(item.key));
      } else {
        if (btn.className !== cls) btn.className = cls;
        if (btn.textContent !== item.label) btn.textContent = item.label;
      }
      if (item.title) {
        if (btn.title !== item.title) btn.title = item.title;
      } else if (btn.title) {
        btn.removeAttribute("title");
      }
      const selStr = String(isSelected);
      if (btn.getAttribute("aria-selected") !== selStr) {
        btn.setAttribute("aria-selected", selStr);
      }
      const desiredTabIndex = isSelected ? 0 : -1;
      if (btn.tabIndex !== desiredTabIndex) {
        btn.tabIndex = desiredTabIndex;
      }

      const currentAtIdx = container.children[idx];
      if (currentAtIdx !== btn) {
        container.insertBefore(btn, currentAtIdx || null);
      }
    });

    if (removedFocused) {
      const activeBtn = container.querySelector('[role="tab"][aria-selected="true"]');
      if (activeBtn) activeBtn.focus();
    }
  }

  function attachTablistKeyboard(container, onSelect) {
    if (!container) return;
    container.addEventListener("keydown", (ev) => {
      const tabs = Array.from(container.querySelectorAll('[role="tab"]'));
      if (tabs.length === 0) return;
      const curIdx = tabs.indexOf(document.activeElement);
      if (curIdx < 0) return;

      let nextIdx = -1;
      if (ev.key === "ArrowRight" || ev.key === "ArrowDown") {
        nextIdx = (curIdx + 1) % tabs.length;
      } else if (ev.key === "ArrowLeft" || ev.key === "ArrowUp") {
        nextIdx = (curIdx - 1 + tabs.length) % tabs.length;
      } else if (ev.key === "Home") {
        nextIdx = 0;
      } else if (ev.key === "End") {
        nextIdx = tabs.length - 1;
      } else {
        return;
      }
      ev.preventDefault();
      const target = tabs[nextIdx];
      if (!target) return;
      const key = target.dataset.filterKey;
      onSelect(key);
      target.focus();
    });
  }

  function selectProviderFilter(key) {
    if (state.providerFilter === key) return;
    state.providerFilter = key;
    syncFiltersToURL();
    renderAll();
  }

  function selectRepoFilter(key) {
    if (state.repoFilter === key) return;
    state.repoFilter = key;
    syncFiltersToURL();
    renderAll();
  }

  attachTablistKeyboard(els.providerFilters, selectProviderFilter);
  attachTablistKeyboard(els.repoFilters, selectRepoFilter);

  function renderFilterPills(data) {
    let filterChanged = false;
    const provs = ["all", ...(data.providers || []).map((p) => p.provider)];
    if (state.providerFilter !== "all" && !provs.includes(state.providerFilter)) {
      state.providerFilter = "all";
      filterChanged = true;
    }

    const providerItems = provs.map((p) => ({
      key: p,
      label: p === "all" ? "All Providers" : providerLabel(p),
    }));
    reconcileTabList(els.providerFilters, providerItems, state.providerFilter, "filter-tab", selectProviderFilter);

    const repoSet = new Set();
    for (const r of (data.repositories || [])) {
      const slug = String(r.repository || r.name || "").trim();
      if (slug) repoSet.add(slug);
    }
    for (const vm of [...(data.active_vms || []), ...(data.recent_vms || [])]) {
      const slug = String(vm.repository || "").trim();
      if (slug) repoSet.add(slug);
    }
    const sortedRepos = Array.from(repoSet).sort();

    // Detect short-name collisions across distinct orgs (e.g. orgA/fw vs orgB/fw)
    // and display the full slug when colliding while always keying by full slug.
    const shortCounts = new Map();
    for (const slug of sortedRepos) {
      const sh = shortRepo(slug);
      shortCounts.set(sh, (shortCounts.get(sh) || 0) + 1);
    }

    const repos = ["all", ...sortedRepos];
    if (state.repoFilter !== "all" && !repos.includes(state.repoFilter)) {
      state.repoFilter = "all";
      filterChanged = true;
    }
    if (filterChanged) {
      syncFiltersToURL();
    }

    const repoItems = repos.map((slug) => {
      const sh = shortRepo(slug);
      const label = slug === "all" ? "All Repos" : ((shortCounts.get(sh) || 0) > 1 ? slug : sh);
      return {
        key: slug,
        label,
        title: slug !== "all" ? slug : "",
      };
    });
    reconcileTabList(els.repoFilters, repoItems, state.repoFilter, "filter-tab mono", selectRepoFilter);
  }

  function matchesFilters(vm) {
    if (state.providerFilter !== "all" && vm.provider !== state.providerFilter) return false;
    if (state.repoFilter !== "all" && String(vm.repository || "").trim() !== state.repoFilter) return false;
    if (state.search) {
      const q = state.search.toLowerCase();
      const hay = [
        vm.provider, vm.instance_id, vm.vm_name, vm.repository,
        vm.state, vm.location, vm.scope, vm.job_id, vm.workflow_ref,
        vm.commit_sha, String(vm.workflow_run_id || ""),
      ].join(" ").toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  }

  function makeRunJobCell(vm) {
    const td = el("td", "mono");
    if (vm.github_run_url) {
      const a = el("a", "link", `#${vm.workflow_run_id}`);
      a.href = vm.github_run_url;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      td.appendChild(a);
      if (vm.job_id) {
        const shortJob = vm.job_id.length > 22 ? vm.job_id.slice(0, 22) + "\u2026" : vm.job_id;
        td.appendChild(el("span", "muted", ` \u00b7 ${shortJob}`));
      }
    } else {
      td.textContent = vm.job_id || "--";
    }
    return td;
  }

  function renderActiveTable(vms) {
    const filtered = (vms || []).filter(matchesFilters);
    els.activeCountPill.textContent = String(filtered.length);
    clear(els.activeTbody);
    if (filtered.length === 0) {
      const tr = el("tr");
      const td = el("td", "empty-cell", "No active VMs match the current filter.");
      td.colSpan = 8;
      tr.appendChild(td);
      els.activeTbody.appendChild(tr);
      return;
    }
    for (const vm of filtered) {
      const tr = el("tr");
      tr.appendChild(el("td", "cell-primary", providerLabel(vm.provider)));

      const tdInst = el("td", "mono");
      tdInst.appendChild(el("div", "cell-primary", vm.instance_id));
      if (vm.vm_name && vm.vm_name !== vm.instance_id) {
        tdInst.appendChild(el("div", "cell-sub", vm.vm_name));
      }
      tr.appendChild(tdInst);

      const tdRepo = el("td", "mono", `${shortRepo(vm.repository)} (ss:${vm.scale_set_id})`);
      if (vm.repository) tdRepo.title = vm.repository;
      tr.appendChild(tdRepo);

      const tdState = el("td");
      tdState.appendChild(makeStateInline(vm.state, vm.unknown_outcome));
      tr.appendChild(tdState);

      const loc = vm.scope && vm.scope !== vm.location ? `${vm.location} / ${vm.scope}` : (vm.location || "--");
      tr.appendChild(el("td", "mono muted", loc));

      tr.appendChild(makeRunJobCell(vm));

      const tdClaim = el("td");
      const claimWrap = el("span", `state-inline${vm.claimed ? " is-ok" : ""}`);
      claimWrap.appendChild(makeDot(vm.claimed ? "ok" : "muted"));
      claimWrap.appendChild(el("span", "", vm.claimed ? "claimed" : "unclaimed"));
      tdClaim.appendChild(claimWrap);
      tr.appendChild(tdClaim);

      tr.appendChild(el("td", "col-num num", formatDuration(vm.age_seconds)));
      els.activeTbody.appendChild(tr);
    }
  }

  function recentOutcomeMeta(vm) {
    if (vm.unknown_outcome) {
      return { label: "unknown outcome", tone: "danger", cls: " is-danger" };
    }
    const st = String(vm.state || "").toLowerCase();
    if (st && st !== "released") {
      const tone = (st === "evicted" || st === "preempted" || st === "failed" || st === "interrupted" || st === "abandoned") ? "danger" : "warn";
      return { label: st, tone, cls: tone === "danger" ? " is-danger" : "" };
    }
    if (vm.claimed) {
      return { label: "ran job", tone: "ok", cls: " is-ok" };
    }
    if (vm.cleanup_requested) {
      return { label: "reaped (cleanup)", tone: "warn", cls: "" };
    }
    return { label: "reaped (unclaimed)", tone: "warn", cls: "" };
  }

  function renderRecentTable(vms) {
    const filtered = (vms || []).filter(matchesFilters);
    els.recentCountPill.textContent = String(filtered.length);
    clear(els.recentTbody);
    if (filtered.length === 0) {
      const tr = el("tr");
      const td = el("td", "empty-cell", "No recently completed VMs match the current filter.");
      td.colSpan = 9;
      tr.appendChild(td);
      els.recentTbody.appendChild(tr);
      return;
    }
    for (const vm of filtered) {
      const tr = el("tr");
      tr.appendChild(el("td", "cell-primary", providerLabel(vm.provider)));
      tr.appendChild(el("td", "mono cell-primary", vm.instance_id));

      const tdRepo = el("td", "mono", shortRepo(vm.repository));
      if (vm.repository) tdRepo.title = vm.repository;
      tr.appendChild(tdRepo);

      tr.appendChild(el("td", "mono muted", vm.location || "--"));
      tr.appendChild(makeRunJobCell(vm));

      const tdOutcome = el("td");
      const om = recentOutcomeMeta(vm);
      const outWrap = el("span", `state-inline${om.cls}`);
      outWrap.appendChild(makeDot(om.tone));
      outWrap.appendChild(el("span", "", om.label));
      tdOutcome.appendChild(outWrap);
      tr.appendChild(tdOutcome);

      tr.appendChild(el("td", "col-num num", formatDuration(vm.duration_seconds)));
      tr.appendChild(el("td", "col-num num muted", vm.estimated_cost_usd > 0 ? formatUSD(vm.estimated_cost_usd) : "--"));
      tr.appendChild(el("td", "col-num num muted", formatTimeShort(vm.ended_at || vm.updated_at)));
      els.recentTbody.appendChild(tr);
    }
  }

  function formatBytes(bytes) {
    const b = Number(bytes) || 0;
    if (b < 1024) return `${b} B`;
    if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KiB`;
    if (b < 1024 * 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MiB`;
    return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
  }

  function renderCache(cache, savings) {
    if (!els.cacheSection || !els.cacheCard) return;
    if (!cache || !cache.enabled) {
      els.cacheSection.classList.add("hidden");
      return;
    }
    els.cacheSection.classList.remove("hidden");
    clear(els.cacheCard);
    const tone = cache.status === "ok" ? "ok" : (cache.status === "offline" ? "danger" : "warn");
    const statusText = cache.status || "unknown";
    els.cacheStatusNote.textContent = `${cache.backend || "cache"} \u00b7 ${statusText}`;

    const head = el("div", "provider-head");
    const left = el("div", "provider-identity");
    left.appendChild(makeDot(tone));
    left.appendChild(el("span", "provider-name", "Remote Zig Cache"));
    left.appendChild(makePill(statusText, tone));
    left.appendChild(makePill(cache.backend || "local", "info"));
    head.appendChild(left);
    head.appendChild(el("span", "num secondary", `${(Number(cache.hit_rate_percent) || 0).toFixed(1)}% hit rate`));
    els.cacheCard.appendChild(head);

    const kvs = el("div", "kv-list");
    addKVRow(kvs, "Hits / Misses", `${cache.hits || 0} / ${cache.misses || 0}`, "num");
    addKVRow(kvs, "Bandwidth (Down / Up)", `${formatBytes(cache.bytes_downloaded)} / ${formatBytes(cache.bytes_uploaded)}`, "num");
    addKVRow(kvs, "Storage Used", `${formatBytes(cache.stored_bytes)} / ${formatBytes(cache.max_bytes)} (${(Number(cache.utilization_percent) || 0).toFixed(1)}%)`, "num");
    addKVRow(kvs, "Objects / Evictions / Corrupt", `${cache.object_count || 0} / ${cache.evictions || 0} / ${cache.corrupt_objects || 0}`, "num");
    els.cacheCard.appendChild(kvs);
    els.cacheCard.appendChild(renderProgressBar(cache.stored_bytes || 0, cache.max_bytes || 0, 85, "Remote Zig Cache storage utilization"));

    const repos = Array.isArray(cache.repositories) ? cache.repositories : [];
    if (repos.length > 0) {
      const sub = el("div", "cache-repos");
      for (const r of repos) {
        const row = el("div", "kv-row");
        row.appendChild(el("span", "mono", r.repository));
        row.appendChild(el("span", "num secondary", `${(Number(r.hit_rate_percent) || 0).toFixed(1)}% (${r.hits}/${r.hits + r.misses}) \u00b7 ${formatBytes(r.stored_bytes)}`));
        sub.appendChild(row);
      }
      els.cacheCard.appendChild(sub);
    }

    if (els.cacheSavingsCard) {
      clear(els.cacheSavingsCard);
      if (!savings || !savings.enabled) {
        els.cacheSavingsCard.classList.add("hidden");
      } else {
        els.cacheSavingsCard.classList.remove("hidden");
        const sHead = el("div", "provider-head");
        const sLeft = el("div", "provider-identity");
        sLeft.appendChild(makeDot(tone));
        sLeft.appendChild(el("span", "provider-name", "Cache Savings"));
        sLeft.appendChild(makePill(statusText, tone));
        sLeft.appendChild(makePill(`${(Number(savings.effective_compression_ratio) || 3.2).toFixed(1)}x zstd`, "info"));
        sHead.appendChild(sLeft);
        sHead.appendChild(el("span", "num secondary", `${(Number(savings.estimated_build_minutes_saved) || 0).toFixed(1)} min saved`));
        els.cacheSavingsCard.appendChild(sHead);

        const sKvs = el("div", "kv-list");
        addKVRow(sKvs, "Compressed Served", formatBytes(savings.compressed_bytes_served), "num");
        addKVRow(sKvs, "Est. Raw Bytes Saved", formatBytes(savings.estimated_raw_bytes_saved), "num");
        addKVRow(sKvs, "Hit Rate", `${(Number(savings.hit_rate_percent) || 0).toFixed(1)}% (${savings.total_hits || 0} hits)`, "num");
        els.cacheSavingsCard.appendChild(sKvs);

        const layers = Array.isArray(savings.layers) ? savings.layers : [];
        if (layers.length > 0) {
          const sub = el("div", "ops-sub-list");
          for (const layer of layers) {
            const row = el("div", "ops-sub-row");
            const rHead = el("div", "ops-sub-head");
            const lIdent = el("span", "state-inline");
            lIdent.appendChild(makeDot(layer.active ? "ok" : "muted"));
            lIdent.appendChild(el("span", "mono", layer.layer));
            lIdent.appendChild(el("span", "sr-only", layer.active ? " (active)" : " (inactive)"));
            rHead.appendChild(lIdent);
            const stat = layer.hits > 0 || layer.bytes_served > 0
              ? `${layer.hits} hits (${(Number(layer.share_pct) || 0).toFixed(0)}%) \u00b7 ${formatBytes(layer.bytes_served)}`
              : (layer.active ? "active" : "inactive");
            rHead.appendChild(el("span", "num secondary", stat));
            row.appendChild(rHead);
            if (layer.description) {
              row.appendChild(el("div", "ops-sub-meta", layer.description));
            }
            sub.appendChild(row);
          }
          els.cacheSavingsCard.appendChild(sub);
        }
      }
    }
  }

  function renderOpsHealth(data) {
    if (!els.opsHealthSection) return;
    let visibleCards = 0;

    // 1. Hosted MCP Health
    if (els.mcpCard) {
      clear(els.mcpCard);
      const mcp = data.mcp || (data.pipeline_health && data.pipeline_health.mcp);
      if (mcp && mcp.enabled) {
        els.mcpCard.classList.remove("hidden");
        visibleCards++;
        const tone = mcp.status === "healthy" ? "ok" : (mcp.status === "degraded" ? "warn" : "danger");
        const head = el("div", "provider-head");
        const ident = el("div", "provider-identity");
        ident.appendChild(makeDot(tone));
        ident.appendChild(el("span", "provider-name", "Hosted MCP"));
        ident.appendChild(makePill(mcp.status || "unknown", tone));
        head.appendChild(ident);
        head.appendChild(el("span", "num secondary", mcp.latency_ms > 0 ? `${mcp.latency_ms}ms` : "--"));
        els.mcpCard.appendChild(head);

        const kvs = el("div", "kv-list");
        if (mcp.base_url) addKVRow(kvs, "Endpoint", mcp.base_url, "mono");
        addKVRow(kvs, "OAuth Metadata", mcp.oauth_metadata_ok ? `OK (${mcp.auth_servers_count || 0} auth)` : "Failed", mcp.oauth_metadata_ok ? "num" : "kv-val-danger");
        addKVRow(kvs, "Auth Fail-Closed", mcp.mcp_auth_fail_closed ? "OK" : "Failed", mcp.mcp_auth_fail_closed ? "num" : "kv-val-danger");
        addKVRow(kvs, "ForwardAuth Intercept", mcp.forward_auth_detected ? "Detected" : "Clean", mcp.forward_auth_detected ? "kv-val-danger" : "num");
        addKVRow(kvs, "SSE Buffering Headers", mcp.sse_headers_ok ? "OK" : "Missing", mcp.sse_headers_ok ? "num" : "kv-val-warn");
        if (mcp.checked_at) addKVRow(kvs, "Checked", formatTimeShort(mcp.checked_at), "num");
        els.mcpCard.appendChild(kvs);

        const issues = Array.isArray(mcp.issues) ? mcp.issues : [];
        if (issues.length > 0 || mcp.probe_error) {
          const box = el("div", "ops-issues");
          for (const msg of issues) {
            box.appendChild(el("div", "", `\u2022 ${msg}`));
          }
          if (mcp.probe_error && !issues.includes(mcp.probe_error)) {
            box.appendChild(el("div", "", `\u2022 ${mcp.probe_error}`));
          }
          els.mcpCard.appendChild(box);
        }
      } else {
        els.mcpCard.classList.add("hidden");
      }
    }

    // 2. Pipeline Health (RFC 0002 EIL Harness & Emu CLI Canary)
    if (els.pipelineHealthCard) {
      clear(els.pipelineHealthCard);
      const ph = data.pipeline_health;
      if (ph && (ph.eil_harness_build || ph.emu_cli_canary)) {
        els.pipelineHealthCard.classList.remove("hidden");
        visibleCards++;
        const targets = [ph.eil_harness_build, ph.emu_cli_canary].filter(Boolean);
        const anyReg = targets.some((t) => t.status === "regression");
        const anyHealthy = targets.some((t) => t.status === "healthy");
        const cardTone = anyReg ? "danger" : (anyHealthy ? "ok" : "muted");

        const head = el("div", "provider-head");
        const ident = el("div", "provider-identity");
        ident.appendChild(makeDot(cardTone));
        ident.appendChild(el("span", "provider-name", "Pipeline Health"));
        ident.appendChild(makePill(anyReg ? "regression" : (anyHealthy ? "healthy" : "no data"), cardTone));
        head.appendChild(ident);
        head.appendChild(el("span", "num secondary", "14d window"));
        els.pipelineHealthCard.appendChild(head);

        const list = el("div", "ops-sub-list");
        for (const t of targets) {
          const tone = t.status === "healthy" ? "ok" : (t.status === "regression" ? "danger" : "muted");
          const row = el("div", "ops-sub-row");
          const rHead = el("div", "ops-sub-head");
          const tIdent = el("span", "state-inline");
          tIdent.appendChild(makeDot(tone));
          tIdent.appendChild(el("span", "mono cell-primary", t.target));
          rHead.appendChild(tIdent);
          rHead.appendChild(makePill(t.status || "no_data", tone));
          row.appendChild(rHead);

          const metaParts = [];
          metaParts.push(`${t.sample_count_14d || 0} samples`);
          if (t.latest_duration_ms > 0) metaParts.push(`last ${formatDurationMs(t.latest_duration_ms)}`);
          if (t.avg_duration_ms > 0) metaParts.push(`avg ${formatDurationMs(t.avg_duration_ms)}`);
          if (t.regression_count > 0) metaParts.push(`${t.regression_count} regression(s)`);
          if (typeof t.cache_hit_rate_pct === "number") metaParts.push(`cache ${t.cache_hit_rate_pct.toFixed(1)}%`);
          if (t.latest_commit) metaParts.push(t.latest_commit.slice(0, 8));
          if (t.latest_branch) metaParts.push(t.latest_branch);
          row.appendChild(el("div", "ops-sub-meta num", metaParts.join(" \u00b7 ")));
          list.appendChild(row);
        }
        els.pipelineHealthCard.appendChild(list);
      } else {
        els.pipelineHealthCard.classList.add("hidden");
      }
    }

    // 3. Azure Spot Recovery
    if (els.spotRecoveryCard) {
      clear(els.spotRecoveryCard);
      const sr = data.spot_recovery;
      if (sr) {
        els.spotRecoveryCard.classList.remove("hidden");
        visibleCards++;
        const tone = sr.status === "healthy" ? "ok" : (sr.status === "elevated" ? "warn" : "muted");
        const head = el("div", "provider-head");
        const ident = el("div", "provider-identity");
        ident.appendChild(makeDot(tone));
        ident.appendChild(el("span", "provider-name", "Azure Spot Recovery"));
        ident.appendChild(makePill(sr.status || "no_data", tone));
        head.appendChild(ident);
        head.appendChild(el("span", "num secondary", `${sr.azure_observed_vms || 0} VMs`));
        els.spotRecoveryCard.appendChild(head);

        const kvs = el("div", "kv-list");
        addKVRow(kvs, "Interrupted / Recovered", `${sr.interrupted_count || 0} / ${sr.recovered_count || 0}`, "num");
        addKVRow(kvs, "Unrecovered / Overflow", `${sr.unrecovered_count || 0} / ${sr.overflow_fallback_count || 0}`, sr.unrecovered_count > 0 ? "num kv-val-danger" : "num");
        addKVRow(kvs, "Interruption / Recovery %", `${(Number(sr.interruption_rate_pct) || 0).toFixed(1)}% / ${(Number(sr.recovery_rate_pct) || 0).toFixed(1)}%`, "num");
        const recTime = sr.recovered_count > 0
          ? `${formatDuration(sr.avg_recovery_seconds)} avg \u00b7 ${formatDuration(sr.max_recovery_seconds)} max`
          : "--";
        addKVRow(kvs, "Recovery Time", recTime, "num");
        els.spotRecoveryCard.appendChild(kvs);
      } else {
        els.spotRecoveryCard.classList.add("hidden");
      }
    }

    els.opsHealthSection.classList.toggle("hidden", visibleCards === 0);
  }

  function boardPhaseTone(phase, overdue) {
    const p = String(phase || "").toLowerCase();
    if (p === "quarantined") return "danger";
    if (p === "recovery_required" || p === "recovering" || overdue) return "warn";
    if (p === "active" || p === "leased") return "info";
    if (p === "idle" || p === "available") return "ok";
    return "muted";
  }

  function renderBoards(boards) {
    if (!els.boardsSection || !els.boardsTbody) return;
    const list = Array.isArray(boards) ? boards : [];
    if (list.length === 0) {
      els.boardsSection.classList.add("hidden");
      return;
    }
    els.boardsSection.classList.remove("hidden");
    els.boardsCountPill.textContent = String(list.length);
    const leased = list.filter((b) => Boolean(b.holder)).length;
    const quarantined = list.filter((b) => String(b.phase || "").toLowerCase() === "quarantined").length;
    els.boardsStatusNote.textContent = `${leased} leased \u00b7 ${quarantined} quarantined`;

    clear(els.boardsTbody);
    for (const b of list) {
      const tr = el("tr");
      tr.appendChild(el("td", "mono cell-primary", b.board_id));

      const tdPhase = el("td");
      const tone = boardPhaseTone(b.phase, b.overdue);
      const phaseWrap = el("span", `state-inline${tone === "danger" ? " is-danger" : ""}`);
      phaseWrap.appendChild(makeDot(tone));
      phaseWrap.appendChild(el("span", "mono", b.phase || "unknown"));
      tdPhase.appendChild(phaseWrap);
      tr.appendChild(tdPhase);

      const tdHolder = el("td", "mono");
      if (b.holder) {
        tdHolder.appendChild(el("div", "cell-primary", b.holder));
        if (b.lease_id) {
          tdHolder.appendChild(el("div", "cell-sub", b.lease_id));
        }
      } else {
        tdHolder.textContent = "--";
      }
      tr.appendChild(tdHolder);

      tr.appendChild(el("td", "mono muted", b.expires_at ? formatTimeShort(b.expires_at) : "--"));

      const tdHB = el("td", "num");
      if (b.holder) {
        const hbWrap = el("span", `state-inline${b.overdue ? " is-danger" : ""}`);
        hbWrap.appendChild(makeDot(b.overdue ? "warn" : "ok"));
        const silenceTxt = `${formatDuration(b.silence_seconds || 0)} silent${b.overdue ? " (overdue)" : ""}`;
        hbWrap.appendChild(el("span", "", silenceTxt));
        tdHB.appendChild(hbWrap);
      } else {
        tdHB.textContent = "--";
      }
      tr.appendChild(tdHB);

      tr.appendChild(el("td", "col-num num muted", `${b.generation || 0} / ${b.agent_high_water || 0}`));
      els.boardsTbody.appendChild(tr);
    }
  }

  function renderAll() {
    if (!state.data) return;
    renderAlerts(state.data.alerts);
    renderKPIs(state.data.summary || {});
    renderProviders(state.data.providers);
    renderCache(state.data.cache, state.data.cache_savings);
    renderOpsHealth(state.data);
    renderBoards(state.data.boards);
    renderRepos(state.data.repositories);
    renderFilterPills(state.data);
    renderActiveTable(state.data.active_vms);
    renderRecentTable(state.data.recent_vms);
  }

  async function refresh(opts) {
    const forceTelemetry = Boolean(opts && opts.forceTelemetry);
    const shouldRefreshTelemetry = forceTelemetry ||
      !state.telemetryInitialized ||
      (state.autoRefresh && state.telemetryTickCount % TELEMETRY_TICK_INTERVAL === 0);

    try {
      const resp = await fetch("./api/overview", { cache: "no-store", headers: { Accept: "application/json" } });
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      state.data = await resp.json();
      setLiveStatus(state.autoRefresh ? "ok" : "warn", state.autoRefresh ? "Live" : "Paused");
      els.lastUpdated.textContent = `Updated ${formatTimeShort(state.data.generated_at)}`;
      renderAll();
    } catch (err) {
      setLiveStatus("danger", "Error");
      els.lastUpdated.textContent = `Refresh error: ${err.message}`;
    } finally {
      if (forceTelemetry) {
        state.telemetryTickCount = 1;
      } else {
        state.telemetryTickCount = (state.telemetryTickCount + 1) % TELEMETRY_TICK_INTERVAL;
      }
      if (shouldRefreshTelemetry && typeof window.ra8TelemetryRefresh === "function") {
        state.telemetryInitialized = true;
        window.ra8TelemetryRefresh();
      }
    }
  }

  function schedule() {
    if (state.timerId) {
      clearInterval(state.timerId);
      state.timerId = null;
    }
    if (state.autoRefresh) {
      setLiveStatus("ok", "Live");
      state.timerId = setInterval(() => refresh({ forceTelemetry: false }), 5000);
    } else {
      setLiveStatus("warn", "Paused");
    }
  }

  els.refreshNow.addEventListener("click", () => refresh({ forceTelemetry: true }));
  els.toggleAuto.addEventListener("click", () => {
    state.autoRefresh = !state.autoRefresh;
    els.toggleAuto.textContent = state.autoRefresh ? "Auto 5s" : "Auto Paused";
    els.toggleAuto.setAttribute("aria-pressed", String(state.autoRefresh));
    schedule();
  });
  els.searchInput.addEventListener("input", (ev) => {
    state.search = ev.target.value.trim();
    syncFiltersToURL();
    renderAll();
  });

  window.ra8ProviderLabel = providerLabel;
  refresh({ forceTelemetry: true });
  schedule();
})();
