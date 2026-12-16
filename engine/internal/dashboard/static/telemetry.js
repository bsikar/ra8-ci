(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const els = {
    repoSelect: document.getElementById("telemetry-repo-select"),
    targetSelect: document.getElementById("telemetry-target-select"),
    daysSelect: document.getElementById("telemetry-days-select"),
    alertsBox: document.getElementById("telemetry-alerts-box"),
    kpiFlash: document.getElementById("tel-kpi-flash"),
    kpiMips: document.getElementById("tel-kpi-mips"),
    kpiCov: document.getElementById("tel-kpi-cov"),
    kpiAvgCost: document.getElementById("tel-kpi-avg-cost"),
    sizeSvg: document.getElementById("tel-chart-size"),
    perfSvg: document.getElementById("tel-chart-perf"),
    covSvg: document.getElementById("tel-chart-cov"),
    costSvg: document.getElementById("tel-chart-cost"),
    tierBars: document.getElementById("tel-tier-bars"),
    prCostTbody: document.getElementById("tel-pr-cost-tbody"),
  };

  if (!els.sizeSvg) return;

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

  function renderEmptySvg(svg, msg) {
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

  function renderLineChart(svg, seriesList) {
    clearNode(svg);
    const nonEmpty = seriesList.filter((s) => s.values.length > 0);
    if (nonEmpty.length === 0) {
      renderEmptySvg(svg, "No telemetry points in selected window");
      return;
    }

    const width = 560;
    const height = 180;
    const padL = 44;
    const padR = 14;
    const padT = 14;
    const padB = 22;
    const plotW = width - padL - padR;
    const plotH = height - padT - padB;
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);

    for (let i = 0; i <= 3; i++) {
      const y = padT + (plotH * i) / 3;
      svg.appendChild(svgEl("line", {
        x1: padL, y1: y, x2: width - padR, y2: y,
        stroke: "#1b222c", "stroke-width": 1,
      }));
    }

    const allVals = nonEmpty.flatMap((s) => s.values);
    let minV = Math.min(...allVals);
    let maxV = Math.max(...allVals);
    if (minV === maxV) {
      minV = Math.max(0, minV * 0.9);
      maxV = maxV === 0 ? 1 : maxV * 1.1;
    }

    const maxLabel = svgEl("text", { x: 4, y: padT + 8, fill: "#6e7a8a", "font-size": "10" });
    maxLabel.textContent = maxV >= 1000 ? `${(maxV / 1024).toFixed(1)}K` : maxV.toFixed(1);
    svg.appendChild(maxLabel);

    const minLabel = svgEl("text", { x: 4, y: height - padB, fill: "#6e7a8a", "font-size": "10" });
    minLabel.textContent = minV >= 1000 ? `${(minV / 1024).toFixed(1)}K` : minV.toFixed(1);
    svg.appendChild(minLabel);

    for (const series of nonEmpty) {
      const n = series.values.length;
      const coords = series.values.map((v, idx) => {
        const x = n === 1 ? padL + plotW / 2 : padL + (plotW * idx) / (n - 1);
        const y = padT + plotH - ((v - minV) / (maxV - minV)) * plotH;
        return [x, y];
      });
      if (coords.length > 1) {
        const d = coords.map((p, idx) => `${idx === 0 ? "M" : "L"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
        svg.appendChild(svgEl("path", {
          d, fill: "none", stroke: series.color, "stroke-width": 2,
        }));
      }
      for (const [x, y] of coords) {
        svg.appendChild(svgEl("circle", {
          cx: x.toFixed(1), cy: y.toFixed(1), r: 3, fill: series.color,
        }));
      }
    }
  }

  function renderCostBarChart(svg, prCosts) {
    clearNode(svg);
    if (!Array.isArray(prCosts) || prCosts.length === 0) {
      renderEmptySvg(svg, "No PR cloud cost data in selected window");
      return;
    }
    const items = prCosts.slice(0, 12).reverse();
    const width = 560;
    const height = 180;
    const padL = 40;
    const padR = 14;
    const padT = 14;
    const padB = 26;
    const plotW = width - padL - padR;
    const plotH = height - padT - padB;
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);

    const maxCost = Math.max(0.01, ...items.map((p) => Number(p.total_cost_usd) || 0));
    const maxLbl = svgEl("text", { x: 4, y: padT + 8, fill: "#6e7a8a", "font-size": "10" });
    maxLbl.textContent = `$${maxCost.toFixed(2)}`;
    svg.appendChild(maxLbl);

    const slotW = plotW / items.length;
    const barW = Math.max(10, Math.min(34, slotW * 0.65));
    items.forEach((item, idx) => {
      const val = Number(item.total_cost_usd) || 0;
      const barH = Math.max(2, (val / maxCost) * plotH);
      const x = padL + idx * slotW + (slotW - barW) / 2;
      const y = padT + plotH - barH;
      svg.appendChild(svgEl("rect", {
        x: x.toFixed(1), y: y.toFixed(1), width: barW.toFixed(1), height: barH.toFixed(1),
        rx: 2, fill: "#f78166",
      }));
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
      const row = document.createElement("div");
      row.className = `telemetry-alert-row is-${a.severity === "danger" ? "danger" : "warning"}`;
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
      name.textContent = `Tier ${t.tier} · ${t.provider}`;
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
        .map(([k, v]) => `${k}: $${Number(v).toFixed(2)}`)
        .join(", ") || "--";
      const cells = [
        [`PR #${pr.pr_number}`, "num"],
        [pr.repository || "--", ""],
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

  function populateSelectors(targets) {
    const prevRepo = els.repoSelect.value;
    const prevTarget = els.targetSelect.value;
    const repos = Array.from(new Set((targets || []).map((t) => t.repository))).sort();
    const targetNames = Array.from(new Set((targets || []).map((t) => t.target))).sort();

    if (els.repoSelect.options.length <= 1 && repos.length > 0) {
      for (const r of repos) {
        const opt = document.createElement("option");
        opt.value = r;
        opt.textContent = r;
        els.repoSelect.appendChild(opt);
      }
      if (prevRepo) els.repoSelect.value = prevRepo;
    }
    if (els.targetSelect.options.length <= 1 && targetNames.length > 0) {
      for (const tgt of targetNames) {
        const opt = document.createElement("option");
        opt.value = tgt;
        opt.textContent = tgt;
        els.targetSelect.appendChild(opt);
      }
      if (prevTarget) els.targetSelect.value = prevTarget;
    }
  }

  async function refreshTelemetry() {
    const params = new URLSearchParams();
    if (els.repoSelect.value) params.set("repository", els.repoSelect.value);
    if (els.targetSelect.value) params.set("target", els.targetSelect.value);
    params.set("days", els.daysSelect.value || "30");

    try {
      const [trResp, coResp] = await Promise.all([
        fetch(`./api/telemetry/trends?${params.toString()}`, { cache: "no-store" }),
        fetch(`./api/telemetry/costs?${params.toString()}`, { cache: "no-store" }),
      ]);
      if (trResp.ok) {
        const trends = await trResp.json();
        populateSelectors(trends.targets || []);
        const pts = trends.points || [];
        renderTelemetryAlerts(trends.alerts || []);
        const last = pts[pts.length - 1];
        els.kpiFlash.textContent = last && last.elf_sections ? `${last.elf_sections.flash_bytes} B` : "--";
        els.kpiMips.textContent = last && last.emulator_mips ? `${Number(last.emulator_mips).toFixed(1)}` : "--";
        els.kpiCov.textContent = last ? `${Number(last.mcdc_coverage_pct || 0).toFixed(1)}%` : "--";

        renderLineChart(els.sizeSvg, [
          { label: "Flash", color: "#58a6ff", values: pts.map((p) => (p.elf_sections ? p.elf_sections.flash_bytes : 0)) },
          { label: "RAM", color: "#3fb950", values: pts.map((p) => (p.elf_sections ? p.elf_sections.ram_bytes : 0)) },
        ]);
        renderLineChart(els.perfSvg, [
          { label: "MIPS", color: "#d29922", values: pts.map((p) => Number(p.emulator_mips) || 0) },
          { label: "Duration (ms)", color: "#a371f7", values: pts.map((p) => Number(p.test_duration_ms) || 0) },
        ]);
        renderLineChart(els.covSvg, [
          { label: "MC/DC %", color: "#39d353", values: pts.map((p) => Number(p.mcdc_coverage_pct) || 0) },
        ]);
      }
      if (coResp.ok) {
        const costs = await coResp.json();
        els.kpiAvgCost.textContent = `$${(Number(costs.avg_cost_per_pr_usd) || 0).toFixed(2)}`;
        renderCostBarChart(els.costSvg, costs.pr_costs || []);
        renderTierUtilization(costs.tier_utilization || []);
        renderPRCostTable(costs.pr_costs || []);
      }
    } catch (_) {
      // Keep dashboard operational if telemetry endpoints temporarily error.
    }
  }

  window.ra8TelemetryRefresh = refreshTelemetry;
  const refreshBtn = document.getElementById("refresh-now");
  if (refreshBtn) refreshBtn.addEventListener("click", refreshTelemetry);
  els.repoSelect.addEventListener("change", refreshTelemetry);
  els.targetSelect.addEventListener("change", refreshTelemetry);
  els.daysSelect.addEventListener("change", refreshTelemetry);

  refreshTelemetry();
  setInterval(refreshTelemetry, 30000);
})();
