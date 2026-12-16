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
    cacheSection: document.getElementById("cache-section"),
    cacheStatusNote: document.getElementById("cache-status-note"),
    cacheCard: document.getElementById("cache-card"),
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

  function providerLabel(name) {
    const labels = {
      azure: "Azure",
      gcp: "GCP",
      proxmox: "Proxmox",
      hyperv: "Hyper-V",
      tart: "Tart",
    };
    const key = String(name || "").toLowerCase();
    return labels[key] || name || "Unknown";
  }

  function makeDot(tone) {
    return el("span", `status-dot dot-${tone || "muted"}`);
  }

  function stateTone(vmState, unknownOutcome) {
    if (unknownOutcome) return "danger";
    if (vmState === "running") return "ok";
    if (vmState === "registered" || vmState === "reserved" || vmState === "cloning" || vmState === "stopped" || vmState === "starting") return "info";
    if (vmState === "draining" || vmState === "stopping" || vmState === "deleting") return "warn";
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
    return card;
  }

  function providerStatusTone(p) {
    if (p.kill_switch && (p.kill_switch.triggered || p.kill_switch.billing_enabled === false)) return "danger";
    if (p.unknown_outcome > 0) return "danger";
    if (p.budget && p.budget.limit_reached) return "warn";
    if (p.hosts && p.hosts.length > 0) {
      const anyReachable = p.hosts.some((h) => h.reachable && !h.draining && !h.disabled);
      const anyDraining = p.hosts.some((h) => h.draining);
      const allUnreachable = p.hosts.every((h) => !h.disabled && h.probe_error && !h.reachable);
      if (allUnreachable) return "danger";
      if (anyDraining) return "warn";
      if (anyReachable) return "ok";
    }
    if (p.active_vms > 0) return "ok";
    return "muted";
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
      label = ks.billing_enabled === true ? "Billing active · Armed" : "Armed";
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
      const tone = a.severity === "critical" ? "danger" : (a.severity === "warning" ? "warn" : "info");
      const cls = a.severity === "critical" ? "alert-critical" : (a.severity === "warning" ? "alert-warning" : "alert-info");
      const item = el("div", `alert-item ${cls}`);
      item.appendChild(makeDot(tone));
      item.appendChild(el("span", "alert-cat num", String(a.category || a.severity || "alert").replace(/_/g, " ")));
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

      const head = el("div", "provider-head");
      const ident = el("div", "provider-identity");
      ident.appendChild(makeDot(providerStatusTone(p)));
      ident.appendChild(el("span", "provider-name", providerLabel(p.provider)));
      head.appendChild(ident);

      const capText = p.configured_capacity > 0
        ? `${p.active_vms} / ${p.configured_capacity}`
        : `${p.active_vms} active`;
      head.appendChild(el("span", "provider-cap num", capText));
      card.appendChild(head);

      if (p.configured_capacity > 0) {
        card.appendChild(renderProgressBar(p.active_vms, p.configured_capacity, 80));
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
        const machineText = [p.machine_type, p.provisioning_model].filter(Boolean).join(" · ");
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
        addKVRow(kv, "Est. Spend", `${formatUSD(p.spend_24h_usd)} 24h · ${formatUSD(p.spend_30d_usd)} 30d`, "mono");
      }
      if (kv.childElementCount > 0) {
        card.appendChild(kv);
      }

      if (p.budget && (p.budget.daily_limit_usd > 0 || p.budget.budget_limit_usd > 0)) {
        if (p.budget.daily_limit_usd > 0) {
          card.appendChild(renderProgressBar(p.budget.daily_spend_usd, p.budget.daily_limit_usd, 85));
        } else {
          card.appendChild(renderProgressBar(p.budget.effective_spend_usd, p.budget.budget_limit_usd, 85));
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
          chain.appendChild(el("div", "tier-arrow", "→"));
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
          tb.appendChild(renderProgressBar(t.active_vms, t.max_concurrent_vms, 80));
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
        tb.appendChild(el("div", "tier-meta num", meta.join(" · ")));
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
      const label = p === "all" ? "All Providers" : providerLabel(p);
      const btn = el("button", `filter-tab${state.providerFilter === p ? " active" : ""}`, label);
      btn.type = "button";
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-selected", String(state.providerFilter === p));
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
      const label = r === "all" ? "All Repos" : r;
      const btn = el("button", `filter-tab mono${state.repoFilter === r ? " active" : ""}`, label);
      btn.type = "button";
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-selected", String(state.repoFilter === r));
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
      tr.appendChild(el("td", "cell-primary", providerLabel(vm.provider)));

      const tdInst = el("td", "mono");
      tdInst.appendChild(el("div", "cell-primary", vm.instance_id));
      if (vm.vm_name && vm.vm_name !== vm.instance_id) {
        tdInst.appendChild(el("div", "cell-sub", vm.vm_name));
      }
      tr.appendChild(tdInst);

      tr.appendChild(el("td", "mono", `${shortRepo(vm.repository)} (ss:${vm.scale_set_id})`));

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
      tr.appendChild(el("td", "mono", shortRepo(vm.repository)));
      tr.appendChild(el("td", "mono muted", vm.location || "--"));
      tr.appendChild(makeRunJobCell(vm));

      const tdOutcome = el("td");
      const outWrap = el("span", `state-inline${vm.claimed ? " is-ok" : ""}`);
      outWrap.appendChild(makeDot(vm.claimed ? "ok" : "warn"));
      outWrap.appendChild(el("span", "", vm.claimed ? "ran job" : "reaped"));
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

  function renderCache(cache) {
    if (!els.cacheSection || !els.cacheCard) return;
    if (!cache || !cache.enabled) {
      els.cacheSection.classList.add("hidden");
      return;
    }
    els.cacheSection.classList.remove("hidden");
    clear(els.cacheCard);
    const tone = cache.status === "ok" ? "ok" : (cache.status === "offline" ? "danger" : "warn");
    els.cacheStatusNote.textContent = `${cache.backend || "cache"} · ${cache.status || "unknown"}`;

    const head = el("div", "provider-head");
    const left = el("div", "provider-title");
    left.appendChild(makeDot(tone));
    left.appendChild(el("span", "provider-name", "Remote Zig Cache"));
    left.appendChild(el("span", "pill mono", cache.backend || "local"));
    head.appendChild(left);
    head.appendChild(el("span", "num secondary", `${(Number(cache.hit_rate_percent) || 0).toFixed(1)}% hit rate`));
    els.cacheCard.appendChild(head);

    const kvs = el("div", "kv-list");
    addKVRow(kvs, "Hits / Misses", `${cache.hits || 0} / ${cache.misses || 0}`, "num");
    addKVRow(kvs, "Bandwidth (Down / Up)", `${formatBytes(cache.bytes_downloaded)} / ${formatBytes(cache.bytes_uploaded)}`, "num");
    addKVRow(kvs, "Storage Used", `${formatBytes(cache.stored_bytes)} / ${formatBytes(cache.max_bytes)} (${(Number(cache.utilization_percent) || 0).toFixed(1)}%)`, "num");
    addKVRow(kvs, "Objects / Evictions / Corrupt", `${cache.object_count || 0} / ${cache.evictions || 0} / ${cache.corrupt_objects || 0}`, "num");
    els.cacheCard.appendChild(kvs);
    els.cacheCard.appendChild(renderProgressBar(cache.stored_bytes || 0, cache.max_bytes || 0, 85));

    const repos = Array.isArray(cache.repositories) ? cache.repositories : [];
    if (repos.length > 0) {
      const sub = el("div", "cache-repos");
      for (const r of repos) {
        const row = el("div", "kv-row");
        row.appendChild(el("span", "mono", r.repository));
        row.appendChild(el("span", "num secondary", `${(Number(r.hit_rate_percent) || 0).toFixed(1)}% (${r.hits}/${r.hits + r.misses}) · ${formatBytes(r.stored_bytes)}`));
        sub.appendChild(row);
      }
      els.cacheCard.appendChild(sub);
    }
  }

  function renderAll() {
    if (!state.data) return;
    renderAlerts(state.data.alerts);
    renderKPIs(state.data.summary || {});
    renderProviders(state.data.providers);
    renderCache(state.data.cache);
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
      els.liveDot.className = `status-dot ${state.autoRefresh ? "dot-ok" : "dot-warn"}`;
      els.lastUpdated.textContent = `Updated ${formatTimeShort(state.data.generated_at)}`;
      renderAll();
      if (typeof window.ra8TelemetryRefresh === "function") window.ra8TelemetryRefresh();
    } catch (err) {
      els.liveDot.className = "status-dot dot-danger";
      els.lastUpdated.textContent = `Refresh error: ${err.message}`;
    }
  }

  function schedule() {
    if (state.timerId) {
      clearInterval(state.timerId);
      state.timerId = null;
    }
    if (state.autoRefresh) {
      els.liveDot.className = "status-dot dot-ok";
      state.timerId = setInterval(refresh, 5000);
    } else {
      els.liveDot.className = "status-dot dot-warn";
    }
  }

  els.refreshNow.addEventListener("click", refresh);
  els.toggleAuto.addEventListener("click", () => {
    state.autoRefresh = !state.autoRefresh;
    els.toggleAuto.textContent = state.autoRefresh ? "Auto 5s" : "Auto Paused";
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
