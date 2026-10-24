"use strict";

// ------------------------------------------------------------------ utilities
const $view = document.getElementById("view");
const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { v == null ? localStorage.removeItem(k) : localStorage.setItem(k, v); } catch { /* storage unavailable */ } },
};
const state = { days: Number(store.get("taa-days")) || 30 };
const INDICATOR_TYPES = ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email", "cve"];

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const safeUrl = (u) => (/^https?:\/\//i.test(u || "") ? u : null);
const fmt = (n) => (n ?? 0).toLocaleString();
const day = (iso) => (iso ? iso.slice(0, 10) : "—");
function ago(iso) {
  if (!iso) return "—";
  const s = (Date.now() - Date.parse(iso)) / 1000;
  const d = Math.abs(s);
  const txt = d < 60 ? `${Math.round(d)}s` : d < 3600 ? `${Math.round(d / 60)}m` : d < 86400 ? `${Math.round(d / 3600)}h` : `${Math.round(d / 86400)}d`;
  return s < 0 ? `in ${txt}` : `${txt} ago`;
}
function debounce(fn, ms = 300) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }
function setQuery(page, params) {
  const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== "" && v != null && v !== 0)).toString();
  history.replaceState(null, "", `#/${page}${qs ? "?" + qs : ""}`);
}

async function api(path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  const key = store.get("taa-api-key");
  if (key) headers["X-API-Key"] = key;
  if (opts.json !== undefined) {
    headers["Content-Type"] = "application/json";
    opts = { ...opts, body: JSON.stringify(opts.json) };
  }
  const res = await fetch(path, { ...opts, headers });
  if (res.status === 401) {
    askKey("This action requires the application API key (APP_API_KEY).");
    throw new Error("Unauthorized: set the API key and retry");
  }
  const body = (res.headers.get("content-type") || "").includes("json") ? await res.json() : await res.text();
  if (!res.ok) {
    const detail = typeof body === "object" ? body.detail : body;
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return body;
}

function toast(msg, ms = 3500) {
  const t = document.createElement("div");
  t.className = "toast";
  t.setAttribute("role", "status");
  t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), ms);
}

function askKey(reason) {
  const v = prompt(`${reason ? reason + "\n\n" : ""}Enter the X-API-Key (leave empty to clear):`, store.get("taa-api-key") || "");
  if (v === null) return;
  store.set("taa-api-key", v.trim() || null);
  toast(v.trim() ? "API key saved in this browser" : "API key cleared");
}

// ----------------------------------------------------------------- components
const kpi = (label, value, hint = "") =>
  `<div class="card kpi"><div class="label">${esc(label)}</div><div class="value">${value}</div>${hint ? `<div class="hint">${hint}</div>` : ""}</div>`;

const card = (title, body, { sub = "", head = "", cls = "" } = {}) =>
  `<section class="card ${cls}"><div class="card-head"><h2>${esc(title)}</h2>${sub ? `<span class="sub">${sub}</span>` : ""}${head}</div>${body}</section>`;

const empty = (msg = "No data yet") => `<div class="empty">${esc(msg)}</div>`;

function bars(items, { label, value, href, sub } = {}) {
  if (!items || !items.length) return empty();
  const max = Math.max(...items.map(value), 1);
  return `<div class="bars">${items.map((it) => {
    const v = value(it), l = label(it), link = href ? href(it) : null;
    const tag = link ? "a" : "div";
    return `<${tag} class="bar-row" ${link ? `href="${esc(link)}"` : ""} title="${esc(l)}: ${fmt(v)}">
      <span class="bar-label">${sub ? `<small>${esc(sub(it))}</small>` : ""}${esc(l)}</span>
      <span class="bar-track"><span class="bar-fill" style="width:${((v / max) * 100).toFixed(1)}%"></span></span>
      <span class="bar-value">${fmt(v)}</span></${tag}>`;
  }).join("")}</div>`;
}

const chips = (list, cls = "") => (list && list.length ? list.map((x) => `<span class="chip ${cls}">${esc(x)}</span>`).join("") : `<span class="muted">—</span>`);

function statusBadge(status) {
  if (!status) return `<span class="badge">Never run</span>`;
  const map = { success: ["good", "✓ Success"], error: ["bad", "✕ Error"], running: ["warn", "⟳ Running"], skipped: ["", "Skipped"] };
  const [cls, text] = map[status] || ["", status];
  return `<span class="badge ${cls}">${text}</span>`;
}

/** Integer tick step so that 4 steps cover v (1, 2, 5, 10, 20, 25, 50, ...). */
function niceStep(v) {
  const raw = Math.max(v / 4, 1);
  const p = 10 ** Math.floor(Math.log10(raw));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= raw && Number.isInteger(m * p)) return m * p;
  return 10 * p;
}

/** Single-series area chart with crosshair tooltip, keyboard support and a table twin. */
function timelineChart(el, data, label = "Indicators observed") {
  if (!data.some((d) => d.count)) { el.innerHTML = empty("No observations in this period"); return; }
  el.classList.add("chart");
  let active = null;

  const draw = () => {
    const W = Math.max(el.clientWidth, 240), H = 220;
    const pad = { l: 44, r: 14, t: 10, b: 26 };
    const iw = W - pad.l - pad.r, ih = H - pad.t - pad.b;
    const max = 4 * niceStep(Math.max(...data.map((d) => d.count)));
    const x = (i) => pad.l + (data.length < 2 ? iw / 2 : (i * iw) / (data.length - 1));
    const y = (v) => pad.t + ih - (v / max) * ih;

    let grid = "";
    for (let t = 0; t <= 4; t++) {
      const v = (max / 4) * t, yy = y(v).toFixed(1);
      grid += `<line class="gridline" x1="${pad.l}" x2="${W - pad.r}" y1="${yy}" y2="${yy}"/>
        <text class="axis-label" x="${pad.l - 8}" y="${yy}" dy="0.32em" text-anchor="end">${fmt(Math.round(v))}</text>`;
    }
    const nLabels = Math.min(data.length, Math.max(2, Math.floor(iw / 90)));
    const step = (data.length - 1) / (nLabels - 1 || 1);
    for (let k = 0; k < nLabels; k++) {
      const i = Math.round(k * step);
      const anchor = k === 0 ? "start" : k === nLabels - 1 ? "end" : "middle";
      grid += `<text class="axis-label" x="${x(i).toFixed(1)}" y="${H - 6}" text-anchor="${anchor}">${data[i].date.slice(5)}</text>`;
    }
    const pts = data.map((d, i) => `${x(i).toFixed(1)},${y(d.count).toFixed(1)}`);
    const base = y(0).toFixed(1);
    el.innerHTML = `
      <svg viewBox="0 0 ${W} ${H}" height="${H}" tabindex="0" role="img"
           aria-label="${esc(label)} per day. Use left and right arrow keys to read values.">
        ${grid}
        <path class="area" d="M${pts[0].split(",")[0]},${base} L${pts.join(" L")} L${pts[pts.length - 1].split(",")[0]},${base} Z"/>
        <path class="line" d="M${pts.join(" L")}"/>
        <line class="crosshair" y1="${pad.t}" y2="${pad.t + ih}" visibility="hidden"/>
        <circle class="dot" r="5" visibility="hidden"/>
        <rect x="${pad.l}" y="0" width="${iw}" height="${H}" fill="transparent"/>
      </svg><div class="tooltip" hidden></div>`;

    const svg = el.querySelector("svg"), tip = el.querySelector(".tooltip");
    const cross = svg.querySelector(".crosshair"), dot = svg.querySelector(".dot");
    const show = (i) => {
      active = i;
      const px = x(i), py = y(data[i].count);
      cross.setAttribute("x1", px); cross.setAttribute("x2", px); cross.setAttribute("visibility", "visible");
      dot.setAttribute("cx", px); dot.setAttribute("cy", py); dot.setAttribute("visibility", "visible");
      tip.hidden = false;
      tip.innerHTML = `<div class="t-label">${esc(data[i].date)}</div><div><span class="t-value">${fmt(data[i].count)}</span> ${esc(label.toLowerCase())}</div>`;
      const scale = el.clientWidth / W;
      const left = px * scale, tw = tip.offsetWidth;
      tip.style.left = `${Math.min(Math.max(left - tw / 2, 0), el.clientWidth - tw)}px`;
      tip.style.top = `${Math.max(py * scale - 58, 0)}px`;
    };
    const hide = () => { active = null; tip.hidden = true; cross.setAttribute("visibility", "hidden"); dot.setAttribute("visibility", "hidden"); };
    svg.addEventListener("pointermove", (e) => {
      const r = svg.getBoundingClientRect();
      const mx = ((e.clientX - r.left) / r.width) * W;
      show(Math.max(0, Math.min(data.length - 1, Math.round(((mx - pad.l) / iw) * (data.length - 1)))));
    });
    svg.addEventListener("pointerleave", hide);
    svg.addEventListener("blur", hide);
    svg.addEventListener("focus", () => show(active ?? data.length - 1));
    svg.addEventListener("keydown", (e) => {
      if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
        e.preventDefault();
        show(Math.max(0, Math.min(data.length - 1, (active ?? data.length - 1) + (e.key === "ArrowLeft" ? -1 : 1))));
      }
    });
  };
  draw();
  new ResizeObserver(debounce(draw, 100)).observe(el);
}

const timelineTable = (data) => `<details class="table-view"><summary>View as table</summary><div class="table-wrap"><table>
  <thead><tr><th>Date</th><th class="num">Indicators</th></tr></thead>
  <tbody>${data.slice().reverse().map((d) => `<tr><td>${esc(d.date)}</td><td class="num">${fmt(d.count)}</td></tr>`).join("")}</tbody></table></div></details>`;

function pager(total, offset, limit, onPage) {
  const id = "pg" + Math.random().toString(36).slice(2, 8);
  setTimeout(() => {
    document.getElementById(id + "p")?.addEventListener("click", () => onPage(Math.max(0, offset - limit)));
    document.getElementById(id + "n")?.addEventListener("click", () => onPage(offset + limit));
  });
  const end = Math.min(offset + limit, total);
  return `<div class="pager"><span>${total ? `${fmt(offset + 1)}–${fmt(end)} of ${fmt(total)}` : "No results"}</span>
    <span><button class="small" id="${id}p" ${offset <= 0 ? "disabled" : ""}>Previous</button>
    <button class="small" id="${id}n" ${end >= total ? "disabled" : ""}>Next</button></span></div>`;
}

async function sourceOptions(selected) {
  const sources = await api("/api/sources").catch(() => []);
  return `<option value="">All sources</option>` + sources.map((s) => `<option ${s === selected ? "selected" : ""}>${esc(s)}</option>`).join("");
}

// ------------------------------------------------------------------- overview
async function renderOverview() {
  $view.innerHTML = `
    <div class="page-head">
      <div><h1>Threat landscape</h1><p>Actors, indicators and attribution aggregated from every connected source.</p></div>
      <div class="filters"><span class="muted">Period</span><div class="seg" id="range">
        ${[7, 30, 90, 180].map((d) => `<button data-days="${d}" class="${d === state.days ? "on" : ""}">${d}d</button>`).join("")}
      </div></div>
    </div>
    <div id="dash"></div>`;
  const dash = document.getElementById("dash");

  const load = async () => {
    dash.classList.add("loading");
    const d = await api(`/api/stats/dashboard?days=${state.days}`);
    const o = d.overview;
    const pct = o.indicators ? Math.round((o.attributed_indicators / o.indicators) * 100) : 0;
    const onboarding = o.actors === 0 ? card("Get started", `<p class="prose">No intelligence has been ingested yet. Open <a href="#/sources">Sources</a> to sync MITRE ATT&amp;CK (no key needed) and any providers you've configured with API keys.</p>`, { cls: "mb" }) : "";
    dash.innerHTML = `
      ${onboarding}
      <div class="grid kpis">
        ${kpi("Threat actors tracked", fmt(o.actors))}
        ${kpi("Indicators", fmt(o.indicators), `${fmt(o.new_indicators_7d)} new in 7 days`)}
        ${kpi("Attributed indicators", `${pct}%`, `${fmt(o.attributed_indicators)} linked to an actor`)}
        ${kpi("Active actors (30d)", fmt(o.active_actors_30d), "with indicators seen in 30 days")}
        ${kpi("New indicators (24h)", fmt(o.new_indicators_24h))}
        ${kpi("Sources", fmt(o.sources), o.last_run ? `last sync ${ago(o.last_run.started_at)}` : "never synced")}
      </div>
      ${card("Indicator activity", `<div id="tl"></div>${timelineTable(d.timeline)}`, { sub: `Unique indicators observed per day, last ${state.days} days`, cls: "mb" })}
      <div class="grid two mb">
        ${card("Most active actors", bars(d.top_actors, { label: (r) => r.name, value: (r) => r.indicators, href: (r) => `#/actor/${r.id}` }), { sub: `Attributed indicators, last ${state.days} days` })}
        ${card("Trending actors", trendingTable(d.trending_actors), { sub: "Last 7 days vs. the 7 before" })}
      </div>
      <div class="grid three mb">
        ${card("Indicator types", bars(d.indicator_types, { label: (r) => r.type, value: (r) => r.count, href: (r) => `#/indicators?type=${r.type}` }))}
        ${card("Indicators by source", bars(d.sources, { label: (r) => r.source, value: (r) => r.count, href: (r) => `#/indicators?source=${encodeURIComponent(r.source)}` }))}
        ${card("Top malware families", bars(d.malware, { label: (r) => r.malware, value: (r) => r.count, href: (r) => `#/indicators?malware=${encodeURIComponent(r.malware)}` }), { sub: "in indicator feeds" })}
      </div>
      <div class="grid two mb">
        ${card("Most common ATT&CK techniques", bars(d.techniques.slice(0, 12), { label: (r) => r.name, sub: (r) => r.id, value: (r) => r.actors }), { sub: "Number of actors using each" })}
        ${card("Attribution evidence", bars(d.attribution.sort((a, b) => b.count - a.count), { label: (r) => methodLabel(r.method), value: (r) => r.count }) +
          `<p class="muted" style="font-size:12.5px;margin:12px 0 0">Reported = the provider attributed it. Tag = a provider tag matched an actor name or alias. Malware = the malware family is used by only a few known actors (inferred).</p>`, { sub: "How indicators were linked to actors" })}
      </div>
      <div class="grid two">
        ${card("Targeted sectors", bars(d.targeting.sectors, { label: (r) => r.name, value: (r) => r.actors }), { sub: "Number of actors targeting each" })}
        ${card("Targeted countries", bars(d.targeting.countries, { label: (r) => r.name, value: (r) => r.actors }), { sub: "Number of actors targeting each" })}
      </div>`;
    timelineChart(document.getElementById("tl"), d.timeline);
    dash.classList.remove("loading");
  };

  document.getElementById("range").addEventListener("click", (e) => {
    const b = e.target.closest("button[data-days]");
    if (!b) return;
    state.days = Number(b.dataset.days);
    store.set("taa-days", String(state.days));
    document.querySelectorAll("#range button").forEach((x) => x.classList.toggle("on", x === b));
    load().catch((err) => toast(err.message));
  });
  await load();
}

const methodLabel = (m) => ({ reported: "Reported by provider", tag: "Tag match", malware: "Malware association" }[m] || m);

function trendingTable(rows) {
  if (!rows.length) return empty("No actor activity in the last 14 days");
  return `<div class="table-wrap"><table><thead><tr><th>Actor</th><th class="num">Last 7d</th><th class="num">Prior 7d</th><th class="num">Change</th></tr></thead><tbody>
    ${rows.map((r) => {
      const cls = r.change > 0 ? "delta-up" : r.change < 0 ? "delta-down" : "muted";
      const sign = r.change > 0 ? `▲ +${fmt(r.change)}` : r.change < 0 ? `▼ ${fmt(r.change)}` : "0";
      return `<tr><td><a href="#/actor/${r.id}">${esc(r.name)}</a></td><td class="num">${fmt(r.current)}</td><td class="num">${fmt(r.previous)}</td><td class="num ${cls}">${sign}</td></tr>`;
    }).join("")}</tbody></table></div>`;
}

// --------------------------------------------------------------------- actors
async function renderActors(_, params) {
  const f = { q: params.get("q") || "", source: params.get("source") || "", sort: params.get("sort") || "indicators", offset: Number(params.get("offset")) || 0 };
  const limit = 50;
  $view.innerHTML = `
    <div class="page-head"><div><h1>Threat actors</h1><p>Profiles merged across providers by name and alias.</p></div></div>
    <div class="card">
      <div class="filters mb">
        <input type="search" id="q" placeholder="Search name, alias or malware…" value="${esc(f.q)}" aria-label="Search actors">
        <select id="source" aria-label="Source">${await sourceOptions(f.source)}</select>
        <select id="sort" aria-label="Sort by">
          ${[["indicators", "Most indicators"], ["last_seen", "Recently seen"], ["techniques", "Most techniques"], ["name", "Name"]]
            .map(([v, l]) => `<option value="${v}" ${v === f.sort ? "selected" : ""}>${l}</option>`).join("")}
        </select>
      </div>
      <div id="results"></div>
    </div>`;
  const results = document.getElementById("results");

  const load = async () => {
    setQuery("actors", f);
    results.classList.add("loading");
    const qs = new URLSearchParams({ q: f.q, source: f.source, sort: f.sort, limit, offset: f.offset });
    const data = await api(`/api/actors?${qs}`);
    results.innerHTML = data.items.length ? `<div class="table-wrap"><table>
      <thead><tr><th>Actor</th><th>Sources</th><th class="num">Indicators</th><th class="num">Techniques</th><th class="num">Malware</th><th>Last seen</th></tr></thead>
      <tbody>${data.items.map((a) => `<tr>
        <td><a href="#/actor/${a.id}"><strong>${esc(a.name)}</strong></a>
          ${a.aliases.length ? `<div class="muted" style="font-size:12.5px">${esc(a.aliases.slice(0, 5).join(", "))}${a.aliases.length > 5 ? ` +${a.aliases.length - 5}` : ""}</div>` : ""}</td>
        <td>${chips(a.sources)}</td>
        <td class="num">${fmt(a.indicators)}</td><td class="num">${fmt(a.techniques)}</td><td class="num">${fmt(a.malware)}</td>
        <td>${day(a.last_seen)}</td></tr>`).join("")}</tbody></table></div>${pager(data.total, f.offset, limit, (o) => { f.offset = o; load(); })}`
      : empty("No actors match these filters");
    results.classList.remove("loading");
  };

  document.getElementById("q").addEventListener("input", debounce((e) => { f.q = e.target.value.trim(); f.offset = 0; load(); }));
  document.getElementById("source").addEventListener("change", (e) => { f.source = e.target.value; f.offset = 0; load(); });
  document.getElementById("sort").addEventListener("change", (e) => { f.sort = e.target.value; f.offset = 0; load(); });
  await load();
}

async function renderActor(id) {
  const a = await api(`/api/actors/${encodeURIComponent(id)}`);
  const inds = await api(`/api/indicators?actor_id=${a.id}&limit=25`);
  const description = (a.description || "").replace(/\[([^\]]+)\]\((https?:[^)]+)\)/g, "$1");
  const techUrl = (t) => (/^T\d{4}(\.\d{3})?$/.test(t) ? `https://attack.mitre.org/techniques/${t.replace(".", "/")}/` : null);
  const facts = [
    ["Country", a.country], ["Motivation", a.motivation], ["First seen", day(a.first_seen)], ["Last seen", day(a.last_seen)],
  ];

  $view.innerHTML = `
    <div class="page-head"><div>
      <p><a href="#/actors">← All actors</a></p>
      <h1>${esc(a.name)}</h1>
      <div style="margin-top:6px">${a.aliases.map((x) => `<span class="chip">${esc(x)}</span>`).join("")}</div>
    </div><div>${chips(a.sources, "accent")}</div></div>

    <div class="grid kpis">
      ${kpi("Attributed indicators", fmt(a.indicators))}
      ${kpi("ATT&CK techniques", fmt(a.techniques.length))}
      ${kpi("Malware & tools", fmt(a.malware.length))}
      ${kpi("Sources", fmt(a.sources.length))}
    </div>

    <div class="grid two mb">
      ${card("Profile", `<dl class="kv mb">${facts.map(([k, v]) => `<dt>${k}</dt><dd>${esc(v || "—")}</dd>`).join("")}
        <dt>Target sectors</dt><dd>${chips(a.target_sectors)}</dd><dt>Target countries</dt><dd>${chips(a.target_countries)}</dd></dl>
        <div class="prose">${esc(description || "No description available.")}</div>`)}
      <div class="grid">
        ${card("Indicator activity", `<div id="tl"></div>${timelineTable(a.timeline)}`, { sub: "Last 90 days" })}
        ${card("Similar actors", a.similar.length ? `<div class="table-wrap"><table><thead><tr><th>Actor</th><th class="num">Shared techniques</th><th>Shared malware/tools</th></tr></thead><tbody>
          ${a.similar.map((s) => `<tr><td><a href="#/actor/${s.id}">${esc(s.name)}</a></td><td class="num">${fmt(s.shared_techniques)}</td><td>${s.shared_malware.length ? esc(s.shared_malware.join(", ")) : `<span class="muted">—</span>`}</td></tr>`).join("")}
          </tbody></table></div>` : empty("Not enough TTP data to compare"), { sub: "By ATT&CK technique overlap (Jaccard) and shared malware" })}
      </div>
    </div>

    <div class="grid three mb">
      ${card("Indicator types", bars(a.indicator_types, { label: (r) => r.type, value: (r) => r.count, href: (r) => `#/indicators?actor_id=${a.id}&type=${r.type}` }))}
      ${card("Attribution evidence", bars(a.attribution, { label: (r) => methodLabel(r.method), value: (r) => r.count }))}
      ${card("Malware & tools", `<div>${chips(a.malware)}</div>`)}
    </div>

    ${card("Recent indicators", indicatorTable(inds.items, { compact: true }), {
      sub: `${fmt(inds.total)} total`,
      head: `<span><a href="#/indicators?actor_id=${a.id}">View all</a> · <a href="/api/indicators/export?actor_id=${a.id}">Export CSV</a></span>`,
      cls: "mb",
    })}

    <div class="grid two">
      ${card("ATT&CK techniques", a.techniques.length ? `<div class="table-wrap" style="max-height:420px;overflow:auto"><table><thead><tr><th>ID</th><th>Technique</th></tr></thead><tbody>
        ${a.techniques.map((t) => { const u = techUrl(t.id); return `<tr><td class="mono">${u ? `<a href="${u}" target="_blank" rel="noopener">${esc(t.id)}</a>` : esc(t.id)}</td><td>${esc(t.name)}</td></tr>`; }).join("")}
        </tbody></table></div>` : empty("No techniques recorded"))}
      ${card("References", a.references.length ? `<ul style="margin:0;padding-left:18px">${a.references.map((r) => { const u = safeUrl(r); return `<li style="word-break:break-all">${u ? `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(r)}</a>` : esc(r)}</li>`; }).join("")}</ul>` : empty("No references"))}
    </div>`;
  timelineChart(document.getElementById("tl"), a.timeline);
  bindIndicatorTable($view, inds.items);
}

// ----------------------------------------------------------------- indicators
function indicatorTable(items, { compact = false } = {}) {
  if (!items.length) return empty("No indicators match these filters");
  return `<div class="table-wrap"><table>
    <thead><tr><th>Type</th><th>Value</th><th>Actors</th><th>Malware</th>${compact ? "" : `<th class="num">Conf.</th><th>Sources</th>`}<th>Last seen</th><th></th></tr></thead>
    <tbody>${items.map((i) => indicatorRow(i, compact)).join("")}</tbody></table></div>`;
}

function indicatorRow(i, compact) {
  const actors = i.actors.length
    ? i.actors.map((a) => `<a href="#/actor/${a.id}">${esc(a.name)}</a><span class="method" title="${esc(methodLabel(a.method))}">(${esc(a.method)})</span>`).join(", ")
    : `<span class="muted">—</span>`;
  const enriched = Object.keys(i.enrichment || {}).length;
  return `<tr data-id="${i.id}">
    <td><span class="chip">${esc(i.type)}</span></td>
    <td class="value">${esc(i.value)}</td>
    <td>${actors}</td>
    <td>${i.malware ? `<a href="#/indicators?malware=${encodeURIComponent(i.malware)}">${esc(i.malware)}</a>` : `<span class="muted">—</span>`}</td>
    ${compact ? "" : `<td class="num">${i.confidence ?? "—"}</td><td>${chips(i.sources)}</td>`}
    <td>${day(i.last_seen || i.first_seen)}</td>
    <td style="white-space:nowrap"><button class="small" data-act="details">${enriched ? "Details ✓" : "Details"}</button></td>
  </tr>`;
}

function enrichmentHtml(i) {
  const providers = Object.entries(i.enrichment || {});
  const body = providers.length ? `<div class="enrich-grid">${providers.map(([name, res]) => `<div><h3>${esc(name)}</h3><dl class="kv">
    ${Object.entries(res).map(([k, v]) => {
      let val = Array.isArray(v) ? v.join(", ") : v && typeof v === "object" ? JSON.stringify(v) : String(v ?? "—");
      const u = k === "link" ? safeUrl(v) : null;
      return `<dt>${esc(k)}</dt><dd>${u ? `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">open ↗</a>` : esc(val || "—")}</dd>`;
    }).join("")}</dl></div>`).join("")}</div>` : `<p class="muted" style="margin:0 0 8px">Not enriched yet.</p>`;
  return `<dl class="kv mb"><dt>First seen</dt><dd>${esc(i.first_seen || "—")}</dd><dt>Last seen</dt><dd>${esc(i.last_seen || "—")}</dd>
    <dt>Sources</dt><dd>${chips(i.sources)}</dd><dt>Tags</dt><dd>${chips(i.tags)}</dd></dl>
    ${body}<div style="margin-top:12px"><button class="small primary" data-act="enrich">Enrich with configured providers</button></div>`;
}

function bindIndicatorTable(root, items) {
  const byId = new Map(items.map((i) => [String(i.id), i]));

  const fillDetails = (ex, tr) => {
    const id = tr.dataset.id;
    ex.firstElementChild.innerHTML = enrichmentHtml(byId.get(id));
    const btn = ex.querySelector("[data-act=enrich]");
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      btn.textContent = "Enriching…";
      try {
        const updated = await api(`/api/indicators/${id}/enrich`, { method: "POST" });
        byId.set(id, updated);
        tr.querySelector("[data-act=details]").textContent = "Details ✓";
        fillDetails(ex, tr);
        toast(`Enriched via ${Object.keys(updated.enrichment).join(", ")}`);
      } catch (err) {
        toast(err.message, 6000);
        btn.disabled = false;
        btn.textContent = "Enrich with configured providers";
      }
    });
  };

  root.querySelectorAll("tr[data-id]").forEach((tr) => {
    tr.querySelector("[data-act=details]").addEventListener("click", () => {
      const next = tr.nextElementSibling;
      if (next && next.classList.contains("expand")) { next.remove(); return; }
      const ex = document.createElement("tr");
      ex.className = "expand";
      ex.innerHTML = `<td colspan="${tr.children.length}"></td>`;
      tr.after(ex);
      fillDetails(ex, tr);
    });
  });
}

async function renderIndicators(_, params) {
  const f = {
    q: params.get("q") || "", type: params.get("type") || "", source: params.get("source") || "",
    attributed: params.get("attributed") || "", actor_id: params.get("actor_id") || "", malware: params.get("malware") || "",
    offset: Number(params.get("offset")) || 0,
  };
  const limit = 50;
  let actorName = "";
  if (f.actor_id) actorName = (await api(`/api/actors/${encodeURIComponent(f.actor_id)}`).catch(() => ({ name: `#${f.actor_id}` }))).name;

  $view.innerHTML = `
    <div class="page-head"><div><h1>Indicators</h1><p>De-duplicated IOCs from every source, with actor attribution.</p></div>
      <div class="filters"><button id="exp-csv">Export CSV</button><button id="exp-txt" title="One value per line, for firewalls and blocklists">Export blocklist</button></div></div>
    <div class="card">
      <div class="filters mb">
        <input type="search" id="q" placeholder="Search value…" value="${esc(f.q)}" aria-label="Search indicators">
        <select id="type" aria-label="Type"><option value="">All types</option>${INDICATOR_TYPES.map((t) => `<option ${t === f.type ? "selected" : ""}>${t}</option>`).join("")}</select>
        <select id="source" aria-label="Source">${await sourceOptions(f.source)}</select>
        <select id="attributed" aria-label="Attribution">
          <option value="">Attributed or not</option>
          <option value="true" ${f.attributed === "true" ? "selected" : ""}>Attributed only</option>
          <option value="false" ${f.attributed === "false" ? "selected" : ""}>Unattributed only</option>
        </select>
        <span id="pins"></span>
      </div>
      <div id="results"></div>
    </div>`;
  const results = document.getElementById("results");
  const pins = document.getElementById("pins");
  const qs = (extra = {}) => new URLSearchParams(Object.entries({ ...f, ...extra }).filter(([k, v]) => v !== "" && k !== "offset" || (k === "offset" && v))).toString();

  const renderPins = () => {
    pins.innerHTML = [
      f.actor_id ? `<span class="chip accent">Actor: ${esc(actorName)} <a href="#" data-clear="actor_id" aria-label="Clear actor filter">✕</a></span>` : "",
      f.malware ? `<span class="chip accent">Malware: ${esc(f.malware)} <a href="#" data-clear="malware" aria-label="Clear malware filter">✕</a></span>` : "",
    ].join("");
  };
  pins.addEventListener("click", (e) => {
    const a = e.target.closest("[data-clear]");
    if (!a) return;
    e.preventDefault();
    f[a.dataset.clear] = "";
    f.offset = 0;
    renderPins();
    load();
  });

  const load = async () => {
    setQuery("indicators", f);
    results.classList.add("loading");
    const data = await api(`/api/indicators?${qs({ limit })}`);
    results.innerHTML = indicatorTable(data.items) + pager(data.total, f.offset, limit, (o) => { f.offset = o; load(); });
    bindIndicatorTable(results, data.items);
    results.classList.remove("loading");
  };

  document.getElementById("q").addEventListener("input", debounce((e) => { f.q = e.target.value.trim(); f.offset = 0; load(); }));
  for (const k of ["type", "source", "attributed"]) {
    document.getElementById(k).addEventListener("change", (e) => { f[k] = e.target.value; f.offset = 0; load(); });
  }
  document.getElementById("exp-csv").addEventListener("click", () => { location.href = `/api/indicators/export?${qs({ offset: 0, format: "csv" })}`; });
  document.getElementById("exp-txt").addEventListener("click", () => { location.href = `/api/indicators/export?${qs({ offset: 0, format: "txt" })}`; });
  renderPins();
  await load();
}

// -------------------------------------------------------------------- sources
let sourcesTimer = null;

async function renderSources() {
  $view.innerHTML = `
    <div class="page-head"><div><h1>Sources &amp; ingestion</h1><p>Built-in provider connectors, push APIs and ingestion history.</p></div>
      <button id="sync-all" class="primary">Sync all enabled</button></div>
    <div id="connectors" class="grid three mb"></div>
    <div class="grid two mb">
      ${card("Import a file", `
        <p class="prose" style="margin-top:0">Upload a STIX 2.1 bundle, or a JSON file in the native records format, from any other intelligence provider or internal tool.</p>
        <div class="filters">
          <input type="text" id="imp-source" placeholder="Source name, e.g. partner_isac" pattern="[a-z0-9_\\-]{2,64}" aria-label="Source name">
          <input type="file" id="imp-file" accept=".json,application/json" aria-label="JSON file">
          <button id="imp-btn" class="primary">Import</button>
        </div>`)}
      ${card("Push API", `
        <p class="prose" style="margin-top:0">Send data from scripts, SOAR playbooks or other platforms. Full schema at <a href="/docs" target="_blank" rel="noopener">/docs</a>.</p>
        <pre class="code">curl -X POST ${esc(location.origin)}/api/ingest/records \\
  -H "X-API-Key: $APP_API_KEY" -H "Content-Type: application/json" \\
  -d '{"source":"internal_soc",
       "actors":[{"name":"APT28","target_sectors":["Government"]}],
       "indicators":[{"type":"ipv4","value":"203.0.113.10",
                      "actors":["APT28"],"confidence":80}]}'

curl -X POST "${esc(location.origin)}/api/ingest/stix?source=partner_isac" \\
  -H "X-API-Key: $APP_API_KEY" -H "Content-Type: application/json" \\
  -d @bundle.json</pre>`)}
    </div>
    ${card("Ingestion history", `<div id="runs"></div>`)}`;

  const load = async () => {
    const [connectors, runs] = await Promise.all([api("/api/connectors"), api("/api/runs?limit=30")]);
    document.getElementById("connectors").innerHTML = connectors.map(connectorCard).join("");
    document.getElementById("runs").innerHTML = runs.length ? `<div class="table-wrap"><table>
      <thead><tr><th>Source</th><th>Status</th><th>Started</th><th class="num">Actors</th><th class="num">Indicators</th><th>Message</th></tr></thead>
      <tbody>${runs.map((r) => `<tr><td>${esc(r.connector)}</td><td>${statusBadge(r.status)}</td><td title="${esc(r.started_at)}">${ago(r.started_at)}</td>
        <td class="num">${fmt(r.actors)}</td><td class="num">${fmt(r.indicators)}</td><td class="muted" style="max-width:520px;word-break:break-word">${esc(r.message)}</td></tr>`).join("")}</tbody></table></div>`
      : empty("No ingestion runs yet");
    const running = runs.some((r) => r.status === "running");
    clearTimeout(sourcesTimer);
    if (running && location.hash.startsWith("#/sources")) sourcesTimer = setTimeout(() => load().catch(() => {}), 3000);
    return connectors;
  };

  const sync = async (name) => {
    try {
      await api(`/api/connectors/${name}/sync`, { method: "POST" });
      toast(`Sync queued: ${name}`);
      setTimeout(() => load().catch(() => {}), 800);
    } catch (err) { toast(err.message, 6000); }
  };

  document.getElementById("connectors").addEventListener("click", (e) => {
    const b = e.target.closest("button[data-sync]");
    if (b) sync(b.dataset.sync);
  });
  document.getElementById("sync-all").addEventListener("click", async () => {
    const connectors = await load();
    const feeds = connectors.filter((c) => c.enabled && c.supports_feed);
    // ATT&CK first so its actor profiles exist for attribution of later feeds
    feeds.sort((a, b) => (a.name === "mitre_attack" ? -1 : b.name === "mitre_attack" ? 1 : 0));
    for (const c of feeds) await sync(c.name);
  });
  document.getElementById("imp-btn").addEventListener("click", importFile);
  await load();
}

function connectorCard(c) {
  const caps = [c.supports_feed ? "Feed" : null, c.enrich_types.length ? `Enrichment (${c.enrich_types.join(", ")})` : null].filter(Boolean);
  const r = c.last_run;
  const status = c.enabled ? `<span class="badge good">✓ Enabled</span>` : `<span class="badge">Not configured</span>`;
  return `<section class="card connector">
    <div class="card-head"><h2>${esc(c.title)}</h2>${status}</div>
    <p>${esc(c.description)}</p>
    <div class="meta">${caps.map((x) => `<span class="chip">${esc(x)}</span>`).join("")}</div>
    ${!c.enabled && c.required_env.length ? `<p class="muted" style="font-size:12.5px">Set <code>${c.required_env.map(esc).join("</code>, <code>")}</code> in <code>.env</code> and restart.</p>` : ""}
    ${c.supports_feed ? `<div class="run">${r ? `${statusBadge(r.status)} · ${ago(r.started_at)} · ${fmt(r.indicators)} indicators, ${fmt(r.actors)} actors
      ${r.status === "error" ? `<div style="color:var(--critical-text);word-break:break-word;margin-top:4px">${esc(r.message)}</div>` : ""}` : "Never run"}
      ${c.next_run ? `<div class="muted">Next scheduled sync ${ago(c.next_run)}</div>` : ""}</div>` : ""}
    <div class="actions">
      ${c.supports_feed ? `<button class="small" data-sync="${esc(c.name)}" ${c.enabled ? "" : "disabled"}>Sync now</button>` : ""}
      ${safeUrl(c.homepage) ? `<a href="${esc(c.homepage)}" target="_blank" rel="noopener" style="font-size:12.5px">Provider site ↗</a>` : ""}
    </div></section>`;
}

async function importFile() {
  const file = document.getElementById("imp-file").files[0];
  const source = document.getElementById("imp-source").value.trim();
  if (!file) return toast("Choose a JSON file first");
  let data;
  try { data = JSON.parse(await file.text()); } catch { return toast("File is not valid JSON"); }
  try {
    let res;
    if (data.type === "bundle") {
      res = await api(`/api/ingest/stix?source=${encodeURIComponent(source || "stix_upload")}`, { method: "POST", json: data });
    } else {
      if (source) data.source = source;
      if (!data.source) return toast("Enter a source name (or include \"source\" in the file)");
      res = await api("/api/ingest/records", { method: "POST", json: data });
    }
    toast(res.status === "success" ? `Imported ${fmt(res.indicators)} indicators and ${fmt(res.actors)} actors` : `Import ${res.status}: ${res.message}`, 6000);
    renderSources();
  } catch (err) { toast(err.message, 6000); }
}

// --------------------------------------------------------------------- router
const routes = { overview: renderOverview, actors: renderActors, actor: renderActor, indicators: renderIndicators, sources: renderSources };

async function route() {
  const [path, qs = ""] = location.hash.replace(/^#\/?/, "").split("?");
  const [name, arg] = path.split("/");
  const page = routes[name] ? name : "overview";
  document.querySelectorAll("nav a[data-nav]").forEach((a) => a.classList.toggle("active", a.dataset.nav === (page === "actor" ? "actors" : page)));
  clearTimeout(sourcesTimer);
  try {
    await routes[page](arg, new URLSearchParams(qs));
  } catch (err) {
    $view.innerHTML = `<div class="card empty">Could not load this page: ${esc(err.message)}</div>`;
  }
  if (!qs) window.scrollTo(0, 0);
}

function initTheme() {
  const saved = store.get("taa-theme");
  if (saved) document.documentElement.dataset.theme = saved;
  document.getElementById("theme-btn").addEventListener("click", () => {
    const current = document.documentElement.dataset.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    const next = current === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    store.set("taa-theme", next);
  });
}

initTheme();
document.getElementById("api-key-btn").addEventListener("click", () => askKey(""));
window.addEventListener("hashchange", route);
route();
