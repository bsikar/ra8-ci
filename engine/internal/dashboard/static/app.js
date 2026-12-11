(() => {
  "use strict";

  const state = {
    data: null,
    autoRefresh: true,
    timerId: null,
    providerFilter: "all",
    repoFilter: "all",
    search: "",
  };

  const els = {
    liveDot: document.getElementById("live-dot"),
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
    reposGrid: document.getElementById("repos-grid"),
    providerFilters: document.getElementById("provider-filters"),
    repoFilters: document.getElementById("repo-filters"),
    searchInput: document.getElementById("search-input"),
    activeCountPill: document.getElementById("active-count-pill"),
    recentCountPill: document.getElementById("recent-count-pill"),
    activeTbody: document.getElementById("active-tbody"),
    recentTbody: document.getElementById("recent-tbody"),
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function providerColors(name) {
    const known = {
      azure: { bg: "rgba(56, 189, 248, 0.14)", fg: "#38bdf8", border: "rgba(56, 189, 248, 0.38)" },
      proxmox: { bg: "rgba(251, 146, 60, 0.14)", fg: "#fb923c", border: "rgba(251, 146, 60, 0.38)" },
      hyperv: { bg: "rgba(192, 132, 252, 0.15)", fg: "#c084fc", border: "rgba(192, 132, 252, 0.4)" },
      tart: { bg: "rgba(52, 211, 153, 0.15)", fg: "#34d399", border: "rgba(52, 211, 153, 0.38)" },
      gcp: { bg: "rgba(250, 204, 21, 0.14)", fg: "#facc15", border: "rgba(250, 204, 21, 0.38)" },
    };
    const key = String(name || "unknown").toLowerCase();
    if (known[key]) return known[key];
    let hash = 0;
    for (let i = 0; i < key.length; i++) {
      hash = (hash * 31 + key.charCodeAt(i)) % 360;
    }
    return {
      bg: `hsla(${hash}, 70%, 55%, 0.15)`,
      fg: `hsl(${hash}, 80%, 72%)`,
      border: `hsla(${hash}, 70%, 55%, 0.4)`,
    };
  }

  function makeProviderBadge(name) {
    const c = providerColors(name);
    const badge = el("span", "badge mono", name || "unknown");
    badge.style.background = c.bg;
    badge.style.color = c.fg;
    badge.style.borderColor = c.border;
    return badge;
  }

  function makeStateBadge(vmState, unknownOutcome) {
    if (unknownOutcome) {
      return el("span", "badge mono state-danger", `${vmState} (unresolved)`);
    }
    let cls = "state-neutral";
    if (vmState === "running") cls = "state-running";
    else if (vmState === "registered") cls = "state-registered";
    else if (vmState === "reserved" || vmState === "cloning" || vmState === "stopped" || vmState === "starting") cls = "state-provisioning";
    else if (vmState === "draining" || vmState === "stopping" || vmState === "deleting") cls = "state-stopping";
    return el("span", `badge mono ${cls}`, vmState || "unknown");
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

  function renderProgressBar(used, cap, warnThreshold) {
    const track = el("div", "bar-track");
    const fill = el("div", "bar-fill");
    const pct = cap > 0 ? Math.min(100, Math.round((used / cap) * 100)) : 0;
    fill.style.width = `${pct}%`;
    if (pct >= 95) fill.classList.add("danger");
    else if (pct >= (warnThreshold || 80)) fill.classList.add("warn");
    else if (used > 0) fill.classList.add("ok");
    track.appendChild(fill);
    return track;
  }

  function renderHostBox(h) {
    const box = el("div", "host-box");
    const top = el("div", "provider-card-head");
    const title = el("span", "mono", `${h.host}${h.role ? ` (${h.role})` : ""}`);
    let statusBadge;
    if (h.disabled) {
      statusBadge = el("span", "badge state-neutral", "disabled");
    } else if (h.probe_error && !h.reachable) {
      statusBadge = el("span", "badge state-danger", "unreachable");
    } else if (h.draining) {
      const reasons = (h.reasons && h.reasons.length) ? h.reasons.join(", ") : "draining";
      statusBadge = el("span", "badge state-stopping", `draining: ${reasons}`);
    } else if (h.reachable) {
      statusBadge = el("span", "badge state-running", "ready");
    } else {
      statusBadge = el("span", "badge state-neutral", "configured");
    }
    top.appendChild(title);
    top.appendChild(statusBadge);
    box.appendChild(top);

    const details = [];
    if (h.max_concurrent_vms) details.push(`cap ${h.max_concurrent_vms} VMs`);
    if (h.max_vcpus) details.push(`${h.max_vcpus} vCPU`);
    if (h.max_memory_mb) details.push(`${Math.round(h.max_memory_mb / 1024)} GB cap`);
    if (h.vswitch) details.push(h.vswitch);
    if (h.reachable) {
      if (h.free_memory_mb) details.push(`${(h.free_memory_mb / 1024).toFixed(1)} GB free RAM`);
      if (h.free_disk_gb) details.push(`${h.free_disk_gb} GB free disk`);
    }
    if (!h.allow_privileged_hil) details.push("non-HIL");
    box.appendChild(el("div", "muted mono", details.join(" · ")));
    return box;
  }

  function renderAlerts(alerts) {
    clear(els.alertsSection);
    if (!alerts || alerts.length === 0) {
      els.alertsSection.classList.add("hidden");
      return;
    }
    els.alertsSection.classList.remove("hidden");
    for (const a of alerts) {
      const cls = a.severity === "critical" ? "alert-critical" : (a.severity === "warning" ? "alert-warning" : "alert-info");
      const item = el("div", `alert-item ${cls}`);
      item.appendChild(el("span", "badge mono " + (a.severity === "critical" ? "state-danger" : (a.severity === "warning" ? "state-stopping" : "state-provisioning")), a.category || a.severity));
      item.appendChild(el("span", "", a.message));
      els.alertsSection.appendChild(item);
    }
  }

  function renderKPIs(summary) {
    els.kpiActive.textContent = String(summary.active_total || 0);
    els.kpiCapacity.textContent = summary.total_configured_capacity > 0
      ? `of ${summary.total_configured_capacity} configured capacity`
      : `${summary.active_providers || 0} provider(s)`;
    els.kpiRunning.textContent = String(summary.running || 0);
    els.kpiProvisioning.textContent = String(summary.provisioning || 0);
    els.kpiRegistered.textContent = String(summary.registered || 0);
    els.kpiStopping.textContent = String(summary.stopping || 0);
    els.kpiCompleted.textContent = String(summary.completed_24h || 0);
    els.kpiUnknown.textContent = `${summary.unknown_outcome || 0} unresolved`;
    els.kpiUnknown.classList.toggle("accent-red", (summary.unknown_outcome || 0) > 0);
    els.repoCountBadge.textContent = `${summary.active_providers || 0} providers · ${summary.configured_repositories || 0} controllers`;
  }

  function renderProviders(providers) {
    clear(els.providersGrid);
    if (!providers || providers.length === 0) {
      els.providersGrid.appendChild(el("div", "muted", "No providers discovered yet."));
      return;
    }
    for (const p of providers) {
      const card = el("div", "provider-card");
      const head = el("div", "provider-card-head");
      head.appendChild(makeProviderBadge(p.provider));
      const capText = p.configured_capacity > 0
        ? `${p.active_vms} / ${p.configured_capacity} VMs`
        : `${p.active_vms} active VMs`;
      head.appendChild(el("span", "mono", capText));
      card.appendChild(head);

      if (p.configured_capacity > 0) {
        card.appendChild(renderProgressBar(p.active_vms, p.configured_capacity, 80));
      }

      const chips = el("div", "chip-row mono");
      chips.appendChild(el("span", "mini-chip", `run ${p.running}`));
      chips.appendChild(el("span", "mini-chip", `prov ${p.provisioning}`));
      chips.appendChild(el("span", "mini-chip", `reg ${p.registered}`));
      chips.appendChild(el("span", "mini-chip", `stop ${p.stopping}`));
      chips.appendChild(el("span", "mini-chip", `24h done ${p.completed_24h}`));
      if (p.unknown_outcome > 0) {
        chips.appendChild(el("span", "badge state-danger mono", `unresolved ${p.unknown_outcome}`));
      }
      card.appendChild(chips);

      if (p.budget) {
        const b = p.budget;
        const bLine = el("div", "provider-card-head mono");
        const dailyText = b.daily_limit_usd > 0
          ? `Daily ${formatUSD(b.daily_spend_usd)} / ${formatUSD(b.daily_limit_usd)}`
          : `Today ${formatUSD(b.daily_spend_usd)} (no daily cap)`;
        const totalText = b.budget_limit_usd > 0
          ? `Total ${formatUSD(b.effective_spend_usd)} / ${formatUSD(b.budget_limit_usd)}`
          : "";
        bLine.appendChild(el("span", "muted", dailyText));
        if (totalText) bLine.appendChild(el("span", "muted", totalText));
        card.appendChild(bLine);
        if (b.daily_limit_usd > 0) {
          card.appendChild(renderProgressBar(b.daily_spend_usd, b.daily_limit_usd, 85));
        } else if (b.budget_limit_usd > 0) {
          card.appendChild(renderProgressBar(b.effective_spend_usd, b.budget_limit_usd, 85));
        }
      } else if (p.spend_24h_usd > 0 || p.spend_30d_usd > 0) {
        card.appendChild(el("div", "muted mono", `24h est ${formatUSD(p.spend_24h_usd)} · 30d est ${formatUSD(p.spend_30d_usd)}`));
      }

      if (p.hosts && p.hosts.length > 0) {
        for (const h of p.hosts) {
          card.appendChild(renderHostBox(h));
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
      const left = el("div", "chip-row");
      left.appendChild(el("strong", "mono", r.name || r.repository));
      if (r.guest_os) left.appendChild(el("span", "mini-chip mono", r.guest_os));
      head.appendChild(left);
      const capLabel = r.configured_capacity > 0
        ? `${r.active_total} / ${r.configured_capacity} active`
        : `${r.active_total} active`;
      head.appendChild(el("span", "muted mono", capLabel));
      row.appendChild(head);

      const chain = el("div", "tier-chain");
      (r.tiers || []).forEach((t, idx) => {
        if (idx > 0) {
          chain.appendChild(el("div", "tier-arrow", "→"));
        }
        const tb = el("div", "tier-box");
        const tHead = el("div", "provider-card-head");
        const leftBadge = el("div", "chip-row");
        leftBadge.appendChild(el("span", "mini-chip mono", `T${t.tier_index}`));
        leftBadge.appendChild(makeProviderBadge(t.provider));
        tHead.appendChild(leftBadge);
        const slotTxt = t.max_concurrent_vms > 0 ? `${t.active_vms}/${t.max_concurrent_vms}` : `${t.active_vms}`;
        tHead.appendChild(el("span", "mono", slotTxt));
        tb.appendChild(tHead);

        if (t.max_concurrent_vms > 0) {
          tb.appendChild(renderProgressBar(t.active_vms, t.max_concurrent_vms, 80));
        }
        const meta = [];
        meta.push(t.role === "primary" ? "primary" : `prio ${t.priority}`);
        if (t.allows_hil) meta.push("HIL");
        if (t.regions && t.regions.length > 0) meta.push(`${t.regions.length} regions`);
        if (t.hosts && t.hosts.length > 0) {
          const draining = t.hosts.filter((h) => h.draining).length;
          meta.push(draining > 0 ? `${draining}/${t.hosts.length} draining` : `${t.hosts.length} host ready`);
        }
        tb.appendChild(el("div", "muted mono", meta.join(" · ")));
        chain.appendChild(tb);
      });
      row.appendChild(chain);
      els.reposGrid.appendChild(row);
    }
  }

  function renderFilterPills(data) {
    const provs = ["all", ...(data.providers || []).map((p) => p.provider)];
    clear(els.providerFilters);
    for (const p of provs) {
      const btn = el("button", `filter-pill mono${state.providerFilter === p ? " active" : ""}`, p);
      btn.type = "button";
      btn.addEventListener("click", () => {
        state.providerFilter = p;
        renderAll();
      });
      els.providerFilters.appendChild(btn);
    }

    const repoSet = new Set();
    for (const r of (data.repositories || [])) {
      repoSet.add(shortRepo(r.repository || r.name));
    }
    for (const vm of [...(data.active_vms || []), ...(data.recent_vms || [])]) {
      repoSet.add(shortRepo(vm.repository));
    }
    const repos = ["all", ...Array.from(repoSet).filter(Boolean).sort()];
    clear(els.repoFilters);
    for (const r of repos) {
      const btn = el("button", `filter-pill mono${state.repoFilter === r ? " active" : ""}`, r);
      btn.type = "button";
      btn.addEventListener("click", () => {
        state.repoFilter = r;
        renderAll();
      });
      els.repoFilters.appendChild(btn);
    }
  }

  function matchesFilters(vm) {
    if (state.providerFilter !== "all" && vm.provider !== state.providerFilter) return false;
    if (state.repoFilter !== "all" && shortRepo(vm.repository) !== state.repoFilter) return false;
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
        const shortJob = vm.job_id.length > 22 ? vm.job_id.slice(0, 22) + "…" : vm.job_id;
        td.appendChild(el("span", "muted", ` · ${shortJob}`));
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
      const tdProv = el("td");
      tdProv.appendChild(makeProviderBadge(vm.provider));
      tr.appendChild(tdProv);

      const tdInst = el("td", "mono");
      tdInst.appendChild(el("div", "", vm.instance_id));
      if (vm.vm_name && vm.vm_name !== vm.instance_id) {
        tdInst.appendChild(el("div", "muted", vm.vm_name));
      }
      tr.appendChild(tdInst);

      tr.appendChild(el("td", "mono", `${shortRepo(vm.repository)} (ss:${vm.scale_set_id})`));

      const tdState = el("td");
      tdState.appendChild(makeStateBadge(vm.state, vm.unknown_outcome));
      tr.appendChild(tdState);

      const loc = vm.scope && vm.scope !== vm.location ? `${vm.location} / ${vm.scope}` : (vm.location || "--");
      tr.appendChild(el("td", "mono muted", loc));

      tr.appendChild(makeRunJobCell(vm));

      const tdStatus = el("td");
      tdStatus.appendChild(el("span", `badge mono ${vm.claimed ? "state-running" : "state-neutral"}`, vm.claimed ? "claimed" : "unclaimed"));
      tr.appendChild(tdStatus);

      tr.appendChild(el("td", "mono", formatDuration(vm.age_seconds)));
      els.activeTbody.appendChild(tr);
    }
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
      const tdProv = el("td");
      tdProv.appendChild(makeProviderBadge(vm.provider));
      tr.appendChild(tdProv);

      tr.appendChild(el("td", "mono", vm.instance_id));
      tr.appendChild(el("td", "mono", shortRepo(vm.repository)));
      tr.appendChild(el("td", "mono muted", vm.location || "--"));
      tr.appendChild(makeRunJobCell(vm));

      const tdOutcome = el("td");
      tdOutcome.appendChild(el("span", `badge mono ${vm.claimed ? "state-running" : "state-stopping"}`, vm.claimed ? "ran job" : "reaped"));
      tr.appendChild(tdOutcome);

      tr.appendChild(el("td", "mono", formatDuration(vm.duration_seconds)));
      tr.appendChild(el("td", "mono muted", vm.estimated_cost_usd > 0 ? formatUSD(vm.estimated_cost_usd) : "-"));
      tr.appendChild(el("td", "mono muted", formatTimeShort(vm.ended_at || vm.updated_at)));
      els.recentTbody.appendChild(tr);
    }
  }

  function renderAll() {
    if (!state.data) return;
    renderAlerts(state.data.alerts);
    renderKPIs(state.data.summary || {});
    renderProviders(state.data.providers);
    renderRepos(state.data.repositories);
    renderFilterPills(state.data);
    renderActiveTable(state.data.active_vms);
    renderRecentTable(state.data.recent_vms);
  }

  async function refresh() {
    try {
      const resp = await fetch("./api/overview", { cache: "no-store", headers: { Accept: "application/json" } });
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      state.data = await resp.json();
      els.liveDot.classList.remove("error");
      els.lastUpdated.textContent = `Updated: ${formatTimeShort(state.data.generated_at)}`;
      renderAll();
    } catch (err) {
      els.liveDot.classList.add("error");
      els.lastUpdated.textContent = `Refresh error: ${err.message}`;
    }
  }

  function schedule() {
    if (state.timerId) {
      clearInterval(state.timerId);
      state.timerId = null;
    }
    if (state.autoRefresh) {
      els.liveDot.classList.remove("paused");
      state.timerId = setInterval(refresh, 5000);
    } else {
      els.liveDot.classList.add("paused");
    }
  }

  els.refreshNow.addEventListener("click", refresh);
  els.toggleAuto.addEventListener("click", () => {
    state.autoRefresh = !state.autoRefresh;
    els.toggleAuto.textContent = state.autoRefresh ? "Auto: 5s" : "Auto: Paused";
    els.toggleAuto.setAttribute("aria-pressed", String(state.autoRefresh));
    schedule();
  });
  els.searchInput.addEventListener("input", (ev) => {
    state.search = ev.target.value.trim();
    renderAll();
  });

  refresh();
  schedule();
})();
