"use strict";

const SVG_NS = "http://www.w3.org/2000/svg";
let currentConfText = "";
let currentConfName = "peer.conf";

function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return n + " B";
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let val = n;
  for (const unit of units) {
    val /= 1024;
    if (val < 1024 || unit === "TiB") {
      return val.toFixed(2) + " " + unit;
    }
  }
  return val.toFixed(2) + " TiB";
}

function setStatus(msg) {
  document.getElementById("status-msg").textContent = msg;
}

function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function makeCell(text) {
  const td = document.createElement("td");
  td.textContent = text;
  return td;
}

async function apiJSON(path, opts) {
  const headers = opts && opts.body ? { "Content-Type": "application/json" } : {};
  const resp = await fetch(path, {
    method: (opts && opts.method) || "GET",
    headers,
    body: opts && opts.body ? JSON.stringify(opts.body) : undefined,
    credentials: "same-origin",
  });
  let data = null;
  try {
    data = await resp.json();
  } catch (_) {
    data = null;
  }
  if (resp.status === 401) {
    document.getElementById("auth-banner").classList.remove("hidden");
    document.getElementById("dashboard").classList.add("hidden");
    throw new Error("unauthorized");
  }
  if (!resp.ok) {
    throw new Error((data && data.error) || ("HTTP " + resp.status));
  }
  return data;
}

function renderQuota(status) {
  const q = status.quota || {};
  const used = Number(q.used_bytes) || 0;
  const limit = Number(q.limit_bytes) || 0;
  const pct = limit > 0 ? Math.min(100, (used * 100) / limit) : 0;

  document.getElementById("period-label").textContent =
    status.period_start + " .. " + status.period_end + " (UTC)";
  document.getElementById("quota-summary").textContent =
    limit > 0 ? formatBytes(used) + " / " + formatBytes(limit) : formatBytes(used) + " (no limit)";

  const pctEl = document.getElementById("quota-pct");
  const bar = document.getElementById("quota-bar");
  pctEl.textContent = limit > 0 ? pct.toFixed(1) + "%" : "unlimited";
  pctEl.className = "pill";
  bar.className = "quota-bar";
  bar.value = limit > 0 ? pct : 0;

  if (limit > 0 && pct >= 95) {
    pctEl.classList.add("pill-crit");
    bar.classList.add("bar-crit");
  } else if (limit > 0 && pct >= 80) {
    pctEl.classList.add("pill-warn");
    bar.classList.add("bar-warn");
  } else {
    pctEl.classList.add("pill-ok");
    bar.classList.add("bar-ok");
  }

  const td = status.today_direct || {};
  const tu = status.today_upstream || {};
  const pd = status.direct || {};
  document.getElementById("today-direct").textContent = formatBytes((td.rx_bytes || 0) + (td.tx_bytes || 0));
  document.getElementById("today-upstream").textContent = formatBytes((tu.rx_bytes || 0) + (tu.tx_bytes || 0));
  document.getElementById("period-direct").textContent = formatBytes((pd.rx_bytes || 0) + (pd.tx_bytes || 0));
  document.getElementById("period-blocked").textContent = String(status.blocked_requests || 0);

  const badge = document.getElementById("wg-badge");
  badge.textContent = status.wg_enabled ? "WG active" : "WG off";
  badge.className = status.wg_enabled ? "badge badge-on" : "badge";
}

function renderDailySeries(series) {
  const chart = document.getElementById("daily-chart");
  const tbody = document.getElementById("daily-tbody");
  clearNode(chart);
  clearNode(tbody);

  const rows = Array.isArray(series) ? series : [];
  if (rows.length === 0) {
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = "No daily traffic recorded in this period yet.";
    chart.appendChild(p);
    return;
  }

  let maxVal = 1;
  for (const pt of rows) {
    const d = (pt.direct.rx_bytes || 0) + (pt.direct.tx_bytes || 0);
    const u = (pt.upstream.rx_bytes || 0) + (pt.upstream.tx_bytes || 0);
    if (d + u > maxVal) maxVal = d + u;
  }

  const width = Math.max(600, rows.length * 36 + 40);
  const height = 160;
  const baseLine = 132;
  const barArea = 112;
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 " + width + " " + height);
  svg.setAttribute("class", "chart-svg");

  const axis = document.createElementNS(SVG_NS, "line");
  axis.setAttribute("x1", "10");
  axis.setAttribute("y1", String(baseLine));
  axis.setAttribute("x2", String(width - 10));
  axis.setAttribute("y2", String(baseLine));
  axis.setAttribute("class", "chart-axis");
  svg.appendChild(axis);

  const step = (width - 30) / rows.length;
  const barW = Math.max(6, Math.min(20, step * 0.6));

  rows.forEach((pt, idx) => {
    const dBytes = (pt.direct.rx_bytes || 0) + (pt.direct.tx_bytes || 0);
    const uBytes = (pt.upstream.rx_bytes || 0) + (pt.upstream.tx_bytes || 0);
    const dH = (dBytes / maxVal) * barArea;
    const uH = (uBytes / maxVal) * barArea;
    const x = 15 + idx * step + (step - barW) / 2;

    if (dH > 0) {
      const rectD = document.createElementNS(SVG_NS, "rect");
      rectD.setAttribute("x", x.toFixed(1));
      rectD.setAttribute("y", (baseLine - dH).toFixed(1));
      rectD.setAttribute("width", barW.toFixed(1));
      rectD.setAttribute("height", dH.toFixed(1));
      rectD.setAttribute("class", "bar-direct");
      const title = document.createElementNS(SVG_NS, "title");
      title.textContent = pt.day + " direct: " + formatBytes(dBytes);
      rectD.appendChild(title);
      svg.appendChild(rectD);
    }

    if (uH > 0) {
      const rectU = document.createElementNS(SVG_NS, "rect");
      rectU.setAttribute("x", x.toFixed(1));
      rectU.setAttribute("y", (baseLine - dH - uH).toFixed(1));
      rectU.setAttribute("width", barW.toFixed(1));
      rectU.setAttribute("height", uH.toFixed(1));
      rectU.setAttribute("class", "bar-upstream");
      const title = document.createElementNS(SVG_NS, "title");
      title.textContent = pt.day + " upstream: " + formatBytes(uBytes);
      rectU.appendChild(title);
      svg.appendChild(rectU);
    }

    if (rows.length <= 16 || idx % 2 === 0 || idx === rows.length - 1) {
      const lbl = document.createElementNS(SVG_NS, "text");
      lbl.setAttribute("x", (x + barW / 2).toFixed(1));
      lbl.setAttribute("y", String(baseLine + 16));
      lbl.setAttribute("text-anchor", "middle");
      lbl.setAttribute("class", "chart-label");
      lbl.textContent = pt.day.slice(5);
      svg.appendChild(lbl);
    }

    const tr = document.createElement("tr");
    tr.appendChild(makeCell(pt.day));
    tr.appendChild(makeCell(formatBytes(dBytes)));
    tr.appendChild(makeCell(formatBytes(uBytes)));
    tr.appendChild(makeCell(String(pt.blocked_requests || 0)));
    tbody.appendChild(tr);
  });

  chart.appendChild(svg);
}

async function setRule(pattern, action) {
  try {
    await apiJSON("/api/rules/set", {
      method: "POST",
      body: { pattern, action },
    });
    setStatus("Rule updated: " + action + " " + pattern);
    await refreshAll();
  } catch (err) {
    setStatus("Error: " + err.message);
  }
}

function renderDomains(status) {
  const privacy = status.privacy || {};
  const label = document.getElementById("privacy-label");
  const tbody = document.getElementById("domains-tbody");
  clearNode(tbody);

  if (privacy.aggregate_only) {
    label.textContent = "aggregate_only=true (domains hidden)";
    return;
  }
  label.textContent = "retention: " + (privacy.retention_days || 0) + "d";

  const list = Array.isArray(status.top_domains) ? status.top_domains : [];
  if (list.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 4;
    td.className = "muted";
    td.textContent = "No domain traffic recorded yet.";
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const item of list) {
    const tr = document.createElement("tr");
    tr.appendChild(makeCell(item.domain));
    tr.appendChild(makeCell(item.route));
    tr.appendChild(makeCell(formatBytes((item.rx_bytes || 0) + (item.tx_bytes || 0))));

    const actionTd = document.createElement("td");
    const grp = document.createElement("div");
    grp.className = "btn-group";
    for (const act of ["direct", "upstream", "block"]) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn-sm";
      btn.textContent = act;
      btn.addEventListener("click", () => {
        void setRule(item.domain, act);
      });
      grp.appendChild(btn);
    }
    actionTd.appendChild(grp);
    tr.appendChild(actionTd);
    tbody.appendChild(tr);
  }
}

function renderPeers(peersResp, status) {
  const meta = document.getElementById("peers-meta");
  meta.textContent = peersResp.tunnel_cidr || "";
  const tbody = document.getElementById("peers-tbody");
  clearNode(tbody);

  const trafficMap = new Map();
  for (const ps of Array.isArray(status.peers) ? status.peers : []) {
    const total =
      (ps.direct.rx_bytes || 0) +
      (ps.direct.tx_bytes || 0) +
      (ps.upstream.rx_bytes || 0) +
      (ps.upstream.tx_bytes || 0);
    trafficMap.set(ps.peer, total);
  }

  const list = Array.isArray(peersResp.peers) ? peersResp.peers : [];
  if (list.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 5;
    td.className = "muted";
    td.textContent = "No WireGuard peers configured.";
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const p of list) {
    const tr = document.createElement("tr");
    tr.appendChild(makeCell(p.name));
    tr.appendChild(makeCell(p.ip));
    tr.appendChild(makeCell(p.revoked ? "revoked" : "active"));
    tr.appendChild(makeCell(formatBytes(trafficMap.get(p.name) || 0)));

    const actTd = document.createElement("td");
    if (!p.revoked) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn-sm btn-danger";
      btn.textContent = "Revoke";
      btn.addEventListener("click", async () => {
        try {
          await apiJSON("/api/peers/revoke", {
            method: "POST",
            body: { name: p.name },
          });
          setStatus("Revoked peer " + p.name);
          await refreshAll();
        } catch (err) {
          setStatus("Error: " + err.message);
        }
      });
      actTd.appendChild(btn);
    } else {
      actTd.textContent = "-";
    }
    tr.appendChild(actTd);
    tbody.appendChild(tr);
  }
}

async function refreshAll() {
  try {
    const [status, peersResp] = await Promise.all([
      apiJSON("/api/status"),
      apiJSON("/api/peers"),
    ]);
    document.getElementById("auth-banner").classList.add("hidden");
    document.getElementById("dashboard").classList.remove("hidden");
    renderQuota(status);
    renderDailySeries(status.daily_series);
    renderDomains(status);
    renderPeers(peersResp, status);
  } catch (err) {
    if (err.message !== "unauthorized") {
      setStatus("Error: " + err.message);
    }
  }
}

function showPeerModal(resp) {
  currentConfText = resp.config || "";
  currentConfName = ((resp.peer && resp.peer.name) || "peer") + ".conf";
  document.getElementById("modal-title").textContent = "Peer: " + ((resp.peer && resp.peer.name) || "");
  document.getElementById("modal-notice").textContent = resp.notice || "";
  document.getElementById("modal-conf").textContent = currentConfText;
  document.getElementById("modal-qr").setAttribute("src", resp.qr_data_url || "");
  document.getElementById("peer-modal").showModal();
}

function closePeerModal() {
  currentConfText = "";
  document.getElementById("modal-conf").textContent = "";
  document.getElementById("modal-qr").removeAttribute("src");
  document.getElementById("peer-modal").close();
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("refresh-btn").addEventListener("click", () => {
    void refreshAll();
  });

  document.getElementById("rule-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const pattern = document.getElementById("rule-pattern").value.trim();
    const action = document.getElementById("rule-action").value;
    if (!pattern) return;
    await setRule(pattern, action);
    document.getElementById("rule-pattern").value = "";
  });

  document.getElementById("peer-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = document.getElementById("peer-name").value.trim();
    const endpoint = document.getElementById("peer-endpoint").value.trim();
    const dns = document.getElementById("peer-dns").value.trim();
    const psk = document.getElementById("peer-psk").checked;
    try {
      const resp = await apiJSON("/api/peers", {
        method: "POST",
        body: { name, endpoint, dns, psk },
      });
      document.getElementById("peer-name").value = "";
      showPeerModal(resp);
      await refreshAll();
    } catch (err) {
      setStatus("Error: " + err.message);
    }
  });

  document.getElementById("modal-close").addEventListener("click", closePeerModal);
  document.getElementById("peer-modal").addEventListener("cancel", (e) => {
    e.preventDefault();
    closePeerModal();
  });
  document.getElementById("modal-download").addEventListener("click", () => {
    if (!currentConfText) return;
    const blob = new Blob([currentConfText], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = currentConfName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  void refreshAll();
});
