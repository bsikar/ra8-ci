(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const GITHUB_SLUG_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;

  const els = {
    repoSelect: document.getElementById("telemetry-repo-select"),
    targetSelect: document.getElementById("telemetry-target-select"),
    daysSelect: document.getElementById("telemetry-days-select"),
    errorBox: document.getElementById("telemetry-error"),
    alertsBox: document.getElementById("telemetry-alerts-box"),
    kpiFlash: document.getElementById("tel-kpi-flash"),
    kpiMips: document.getElementById("tel-kpi-mips"),
    kpiCov: document.getElementById("tel-kpi-cov"),
    kpiAvgCost: document.getElementById("tel-kpi-avg-cost"),
    sizeSvg: document.getElementById("tel-chart-size"),
    mipsSvg: document.getElementById("tel-chart-mips"),
    durationSvg: document.getElementById("tel-chart-duration"),
    covSvg: document.getElementById("tel-chart-cov"),
    costSvg: document.getElementById("tel-chart-cost"),
    tierSubtitle: document.getElementById("tel-tier-subtitle"),
    tierBars: document.getElementById("tel-tier-bars"),
    prCostTbody: document.getElementById("tel-pr-cost-tbody"),
  };

  if (!els.sizeSvg) return;

  // Map of repository -> Set(target) reconciled dynamically without losing
  // other repositories when a single repository filter is active.
  const knownTargetsByRepo = new Map();
  let fetchSeq = 0;

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      node.setAttribute(k, String(v));
    }
    return node;
  }

  function providerLabel(name) {
    if (typeof window.ra8ProviderLabel === "function") {
      return window.ra8ProviderLabel(name);
    }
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

  function formatBytesKiB(bytes) {
    const b = Number(bytes) || 0;
    if (b < 1024) return `${Math.round(b)} B`;
    if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KiB`;
    return `${(b / (1024 * 1024)).toFixed(2)} MiB`;
  }

  function formatDurationMS(ms) {
    const v = Number(ms) || 0;
    if (v < 1000) return `${Math.round(v)}ms`;
    if (v < 60000) return `${(v / 1000).toFixed(1)}s`;
    return `${(v / 60000).toFixed(1)}m`;
  }

  function formatMIPS(v) {
    return `${(Number(v) || 0).toFixed(1)}`;
  }

  function formatPct(v) {
    return `${(Number(v) || 0).toFixed(1)}%`;
  }

  function formatPointTimestamp(pt) {
    const raw = (pt && (pt.commit_timestamp || pt.recorded_at)) || "";
    if (!raw) return "";
    const d = new Date(raw);
    if (Number.isNaN(d.getTime())) return String(raw);
    return d.toISOString().replace("T", " ").slice(0, 16) + "Z";
  }

  function formatXAxisTick(pt) {
    if (!pt) return "";
    const raw = pt.commit_timestamp || pt.recorded_at;
    let datePart = "";
    if (raw) {
      const d = new Date(raw);
      if (!Number.isNaN(d.getTime())) {
        const mm = String(d.getUTCMonth() + 1).padStart(2, "0");
        const dd = String(d.getUTCDate()).padStart(2, "0");
        datePart = `${mm}/${dd}`;
      }
    }
    const shaPart = pt.commit_sha ? String(pt.commit_sha).slice(0, 7) : "";
    if (datePart && shaPart) return `${datePart} ${shaPart}`;
    return datePart || shaPart;
  }

  function setTelemetryError(msg) {
    if (!els.errorBox) return;
    if (!msg) {
      els.errorBox.textContent = "";
      els.errorBox.classList.add("hidden");
      return;
    }
    els.errorBox.textContent = msg;
    els.errorBox.classList.remove("hidden");
  }

  function renderEmptySvg(svg, msg) {
    if (!svg) return;
    clearNode(svg);
    const txt = svgEl("text", {
      x: "50%",
      y: "50%",
      "text-anchor": "middle",
      "dominant-baseline": "middle",
      fill: "#6e7a8a",
      "font-size": "12",
    });
    txt.textContent = msg;
    svg.appendChild(txt);
  }

  function renderLineChart(svg, seriesList, options) {
    if (!svg) return;
    clearNode(svg);
    const opts = options || {};
    const formatY = typeof opts.formatY === "function" ? opts.formatY : (v) => v.toFixed(1);
    const formatTooltipVal = typeof opts.formatTooltipVal === "function" ? opts.formatTooltipVal : formatY;
    const points = Array.isArray(opts.points) ? opts.points : [];

    const nonEmpty = seriesList.filter((s) => s.values.length > 0 && s.values.some((v) => Number.isFinite(v)));
    if (nonEmpty.length === 0) {
      renderEmptySvg(svg, "No telemetry points in selected window");
      return;
    }

    const width = 560;
    const height = 180;
    const padL = 60;
    const padR = 16;
    const padT = 14;
    const padB = 28;
    const plotW = width - padL - padR;
    const plotH = height - padT - padB;
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);

    for (let i = 0; i <= 2; i++) {
      const y = padT + (plotH * i) / 2;
      svg.appendChild(svgEl("line", {
        x1: padL, y1: y, x2: width - padR, y2: y,
        stroke: "#1b222c", "stroke-width": 1,
      }));
    }

    const allVals = nonEmpty.flatMap((s) => s.values.filter((v) => Number.isFinite(v)));
    let minV = Math.min(...allVals);
    let maxV = Math.max(...allVals);
    if (minV === maxV) {
      minV = Math.max(0, minV * 0.9);
      maxV = maxV === 0 ? 1 : maxV * 1.1;
    }
    const midV = (minV + maxV) / 2;

    const addYLabel = (yPos, text) => {
      const lbl = svgEl("text", {
        x: padL - 6, y: yPos, "text-anchor": "end",
        fill: "#6e7a8a", "font-size": "10",
      });
      lbl.textContent = text;
      svg.appendChild(lbl);
    };
    addYLabel(padT + 4, formatY(maxV));
    addYLabel(padT + plotH / 2 + 3, formatY(midV));
    addYLabel(height - padB + 3, formatY(minV));

    // X-axis commit/date ticks (start, mid, end).
    const maxLen = Math.max(...nonEmpty.map((s) => s.values.length));
    if (points.length > 0 && maxLen > 0) {
      const tickIndices = maxLen === 1
        ? [0]
        : (maxLen === 2 ? [0, 1] : [0, Math.floor((maxLen - 1) / 2), maxLen - 1]);
      for (const idx of tickIndices) {
        const pt = points[idx];
        const label = formatXAxisTick(pt);
        if (!label) continue;
        const x = maxLen === 1 ? padL + plotW / 2 : padL + (plotW * idx) / (maxLen - 1);
        const anchor = idx === 0 && maxLen > 1 ? "start" : (idx === maxLen - 1 && maxLen > 1 ? "end" : "middle");
        const t = svgEl("text", {
          x: x.toFixed(1), y: height - 8, "text-anchor": anchor,
          fill: "#6e7a8a", "font-size": "10",
        });
        t.textContent = label;
        svg.appendChild(t);
      }
    }

    for (const series of nonEmpty) {
      const n = series.values.length;
      const coords = series.values.map((v, idx) => {
        const x = n === 1 ? padL + plotW / 2 : padL + (plotW * idx) / (n - 1);
        const y = padT + plotH - ((v - minV) / (maxV - minV)) * plotH;
        return [x, y, v, idx];
      });
      if (coords.length > 1) {
        const d = coords.map((p, idx) => `${idx === 0 ? "M" : "L"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
        svg.appendChild(svgEl("path", {
          d, fill: "none", stroke: series.color, "stroke-width": 2,
        }));
      }
      for (const [x, y, v, idx] of coords) {
        const circle = svgEl("circle", {
          cx: x.toFixed(1), cy: y.toFixed(1), r: 3.5, fill: series.color,
        });
        const pt = points[idx];
        const tipLines = [`${series.label}: ${formatTooltipVal(v)}`];
        if (pt) {
          if (pt.commit_sha) tipLines.push(`Commit: ${String(pt.commit_sha).slice(0, 12)}`);
          const ts = formatPointTimestamp(pt);
          if (ts) tipLines.push(`Time: ${ts}`);
          if (pt.repository || pt.target) {
            tipLines.push(`${pt.repository || ""}${pt.target ? " · " + pt.target : ""}`.trim());
          }
        }
        const titleNode = svgEl("title", {});
        titleNode.textContent = tipLines.join("\n");
        circle.appendChild(titleNode);
        svg.appendChild(circle);
      }
    }
  }

  function renderCostBarChart(svg, prCosts) {
    if (!svg) return;
    clearNode(svg);
    if (!Array.isArray(prCosts) || prCosts.length === 0) {
      renderEmptySvg(svg, "No PR cloud cost data in selected window");
      return;
    }
    const items = prCosts.slice(0, 12).reverse();
    const width = 560;
    const height = 180;
    const padL = 48;
    const padR = 14;
    const padT = 14;
    const padB = 26;
    const plotW = width - padL - padR;
    const plotH = height - padT - padB;
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);

    const maxCost = Math.max(0.01, ...items.map((p) => Number(p.total_cost_usd) || 0));
    const maxLbl = svgEl("text", { x: padL - 6, y: padT + 6, "text-anchor": "end", fill: "#6e7a8a", "font-size": "10" });
    maxLbl.textContent = `$${maxCost.toFixed(2)}`;
    svg.appendChild(maxLbl);

    const slotW = plotW / items.length;
    const barW = Math.max(10, Math.min(34, slotW * 0.65));
    items.forEach((item, idx) => {
      const val = Number(item.total_cost_usd) || 0;
      const barH = Math.max(2, (val / maxCost) * plotH);
      const x = padL + idx * slotW + (slotW - barW) / 2;
      const y = padT + plotH - barH;
      const rect = svgEl("rect", {
        x: x.toFixed(1), y: y.toFixed(1), width: barW.toFixed(1), height: barH.toFixed(1),
        rx: 2, fill: "#f78166",
      });
      const titleNode = svgEl("title", {});
      titleNode.textContent = `PR #${item.pr_number} (${item.repository || "unknown"})\nSpend: $${val.toFixed(2)}\nVMs: ${item.vm_runs || 0}`;
      rect.appendChild(titleNode);
      svg.appendChild(rect);

      const lbl = svgEl("text", {
        x: (x + barW / 2).toFixed(1), y: height - 8, "text-anchor": "middle",
        fill: "#9ba6b5", "font-size": "10",
      });
      lbl.textContent = `#${item.pr_number}`;
      svg.appendChild(lbl);
    });
  }

  function renderTelemetryAlerts(alerts) {
    clearNode(els.alertsBox);
    if (!Array.isArray(alerts) || alerts.length === 0) return;
    for (const a of alerts) {
      const sev = String(a.severity || "").toLowerCase();
      const isDanger = sev === "danger" || sev === "critical";
      const row = document.createElement("div");
      row.className = `telemetry-alert-row is-${isDanger ? "danger" : "warning"}`;
      const left = document.createElement("span");
      left.textContent = `${a.repository || ""}: ${a.message || ""}`;
      const right = document.createElement("span");
      right.className = "mono muted";
      right.textContent = a.commit_sha ? a.commit_sha.slice(0, 8) : "";
      row.appendChild(left);
      row.appendChild(right);
      els.alertsBox.appendChild(row);
    }
  }

  function renderTierUtilization(tiers) {
    clearNode(els.tierBars);
    const list = Array.isArray(tiers) ? tiers : [];
    if (els.tierSubtitle) {
      if (list.length === 0) {
        els.tierSubtitle.textContent = "No provider tiers recorded in window";
      } else {
        els.tierSubtitle.textContent = list
          .map((t) => `Tier ${t.tier} ${providerLabel(t.provider)}`)
          .join(" · ");
      }
    }
    if (list.length === 0) {
      const empty = document.createElement("div");
      empty.className = "muted";
      empty.textContent = "No tier utilization records yet.";
      els.tierBars.appendChild(empty);
      return;
    }
    for (const t of list) {
      const row = document.createElement("div");
      row.className = "tier-row";

      const meta = document.createElement("div");
      meta.className = "tier-row-meta";
      const name = document.createElement("span");
      name.textContent = `Tier ${t.tier} · ${providerLabel(t.provider)}`;
      const stats = document.createElement("span");
      stats.className = "num muted";
      stats.textContent = `${t.vm_runs || 0} runs (${(Number(t.utilization_pct) || 0).toFixed(1)}%) · $${(Number(t.total_cost_usd) || 0).toFixed(2)}`;
      meta.appendChild(name);
      meta.appendChild(stats);

      const track = document.createElement("div");
      track.className = "bar-track";
      const fill = document.createElement("div");
      fill.className = "bar-fill ok";
      fill.style.width = `${Math.min(100, Math.max(0, Number(t.utilization_pct) || 0))}%`;
      track.appendChild(fill);

      row.appendChild(meta);
      row.appendChild(track);
      els.tierBars.appendChild(row);
    }
  }

  function renderPRCostTable(prCosts) {
    clearNode(els.prCostTbody);
    const list = Array.isArray(prCosts) ? prCosts : [];
    if (list.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "empty-cell";
      td.textContent = "No PR cloud cost records in selected window.";
      tr.appendChild(td);
      els.prCostTbody.appendChild(tr);
      return;
    }
    for (const pr of list.slice(0, 15)) {
      const tr = document.createElement("tr");
      const breakdown = Object.entries(pr.provider_costs || {})
        .map(([k, v]) => `${providerLabel(k)}: $${Number(v).toFixed(2)}`)
        .join(", ") || "--";

      const tdPR = document.createElement("td");
      tdPR.className = "num";
      const repoSlug = String(pr.repository || "").trim();
      if (pr.pr_number > 0 && GITHUB_SLUG_RE.test(repoSlug)) {
        const link = document.createElement("a");
        link.className = "link";
        link.href = `https://github.com/${repoSlug}/pull/${pr.pr_number}`;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = `PR #${pr.pr_number}`;
        tdPR.appendChild(link);
      } else {
        tdPR.textContent = `PR #${pr.pr_number}`;
      }
      tr.appendChild(tdPR);

      const cells = [
        [repoSlug || "--", "mono"],
        [String(pr.vm_runs || 0), "col-num num"],
        [breakdown, "mono muted"],
        [`$${(Number(pr.total_cost_usd) || 0).toFixed(2)}`, "col-num num"],
      ];
      for (const [text, cls] of cells) {
        const td = document.createElement("td");
        if (cls) td.className = cls;
        td.textContent = text;
        tr.appendChild(td);
      }
      els.prCostTbody.appendChild(tr);
    }
  }

  function reconcileSelect(selectEl, defaultLabel, values, preferred) {
    clearNode(selectEl);
    const defOpt = document.createElement("option");
    defOpt.value = "";
    defOpt.textContent = defaultLabel;
    selectEl.appendChild(defOpt);
    for (const val of values) {
      const opt = document.createElement("option");
      opt.value = val;
      opt.textContent = val;
      selectEl.appendChild(opt);
    }
    if (preferred && values.includes(preferred)) {
      selectEl.value = preferred;
    } else {
      selectEl.value = "";
    }
  }

  function updateTargetDropdownForSelectedRepo() {
    const selectedRepo = els.repoSelect.value;
    const prevTarget = els.targetSelect.value;
    const targetSet = new Set();
    if (selectedRepo && knownTargetsByRepo.has(selectedRepo)) {
      for (const t of knownTargetsByRepo.get(selectedRepo)) {
        targetSet.add(t);
      }
    } else {
      for (const set of knownTargetsByRepo.values()) {
        for (const t of set) targetSet.add(t);
      }
    }
    reconcileSelect(els.targetSelect, "All Targets", Array.from(targetSet).sort(), prevTarget);
  }

  function populateSelectors(targets, activeRepoFilter) {
    const list = Array.isArray(targets) ? targets : [];
    if (!activeRepoFilter) {
      knownTargetsByRepo.clear();
    } else {
      knownTargetsByRepo.set(activeRepoFilter, new Set());
    }
    for (const item of list) {
      const repo = String(item.repository || "").trim();
      const target = String(item.target || "").trim();
      if (!repo) continue;
      if (!knownTargetsByRepo.has(repo)) {
        knownTargetsByRepo.set(repo, new Set());
      }
      if (target) {
        knownTargetsByRepo.get(repo).add(target);
      }
    }
    const prevRepo = els.repoSelect.value;
    const repos = Array.from(knownTargetsByRepo.keys()).sort();
    reconcileSelect(els.repoSelect, "All Repositories", repos, prevRepo);
    updateTargetDropdownForSelectedRepo();
  }

  async function refreshTelemetry() {
    const mySeq = ++fetchSeq;
    const selectedRepo = els.repoSelect.value;
    const params = new URLSearchParams();
    if (selectedRepo) params.set("repository", selectedRepo);
    if (els.targetSelect.value) params.set("target", els.targetSelect.value);
    params.set("days", els.daysSelect.value || "30");

    try {
      const [trResp, coResp] = await Promise.all([
        fetch(`./api/telemetry/trends?${params.toString()}`, { cache: "no-store" }),
        fetch(`./api/telemetry/costs?${params.toString()}`, { cache: "no-store" }),
      ]);
      if (mySeq !== fetchSeq) return;

      const errors = [];
      if (trResp.ok) {
        const trends = await trResp.json();
        populateSelectors(trends.targets || [], selectedRepo);
        const pts = trends.points || [];
        renderTelemetryAlerts(trends.alerts || []);
        const last = pts[pts.length - 1];
        if (last && last.elf_sections && last.elf_sections.flash_bytes > 0) {
          els.kpiFlash.textContent = formatBytesKiB(last.elf_sections.flash_bytes);
          els.kpiFlash.title = `${Number(last.elf_sections.flash_bytes).toLocaleString()} B`;
        } else {
          els.kpiFlash.textContent = "--";
          els.kpiFlash.title = "";
        }
        els.kpiMips.textContent = last && Number(last.emulator_mips) > 0
          ? `${Number(last.emulator_mips).toFixed(1)}`
          : "--";
        els.kpiCov.textContent = last && typeof last.mcdc_coverage_pct === "number" && last.mcdc_coverage_pct > 0
          ? `${last.mcdc_coverage_pct.toFixed(1)}%`
          : "--";

        renderLineChart(els.sizeSvg, [
          { label: "Flash", color: "#58a6ff", values: pts.map((p) => (p.elf_sections ? Number(p.elf_sections.flash_bytes) || 0 : 0)) },
          { label: "RAM", color: "#3fb950", values: pts.map((p) => (p.elf_sections ? Number(p.elf_sections.ram_bytes) || 0 : 0)) },
        ], {
          points: pts,
          formatY: formatBytesKiB,
          formatTooltipVal: (v) => `${formatBytesKiB(v)} (${Math.round(v).toLocaleString()} B)`,
        });

        renderLineChart(els.mipsSvg, [
          { label: "Emulator MIPS", color: "#d29922", values: pts.map((p) => Number(p.emulator_mips) || 0) },
        ], {
          points: pts,
          formatY: formatMIPS,
          formatTooltipVal: (v) => `${formatMIPS(v)} MIPS`,
        });

        renderLineChart(els.durationSvg, [
          { label: "Test Duration", color: "#a371f7", values: pts.map((p) => Number(p.test_duration_ms) || 0) },
        ], {
          points: pts,
          formatY: formatDurationMS,
          formatTooltipVal: (v) => `${formatDurationMS(v)} (${Math.round(v).toLocaleString()} ms)`,
        });

        renderLineChart(els.covSvg, [
          { label: "MC/DC Coverage", color: "#39d353", values: pts.map((p) => Number(p.mcdc_coverage_pct) || 0) },
        ], {
          points: pts,
          formatY: formatPct,
          formatTooltipVal: formatPct,
        });
      } else {
        errors.push(`trends HTTP ${trResp.status}`);
      }

      if (coResp.ok) {
        const costs = await coResp.json();
        els.kpiAvgCost.textContent = `$${(Number(costs.avg_cost_per_pr_usd) || 0).toFixed(2)}`;
        renderCostBarChart(els.costSvg, costs.pr_costs || []);
        renderTierUtilization(costs.tier_utilization || []);
        renderPRCostTable(costs.pr_costs || []);
      } else {
        errors.push(`costs HTTP ${coResp.status}`);
      }

      if (errors.length > 0) {
        setTelemetryError(`Telemetry fetch error: ${errors.join(", ")}`);
      } else {
        setTelemetryError("");
      }
    } catch (err) {
      if (mySeq !== fetchSeq) return;
      setTelemetryError(`Telemetry fetch error: ${(err && err.message) || "network error"}`);
    }
  }

  window.ra8TelemetryRefresh = refreshTelemetry;
  els.repoSelect.addEventListener("change", () => {
    updateTargetDropdownForSelectedRepo();
    refreshTelemetry();
  });
  els.targetSelect.addEventListener("change", refreshTelemetry);
  els.daysSelect.addEventListener("change", refreshTelemetry);
})();
