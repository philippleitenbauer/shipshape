/* Shipshape portal - vanilla JS single page app (no build step, CSP-safe: no inline handlers). */
"use strict";
(() => {
  // =================================================================== utilities
  class Raw { constructor(s) { this.s = s; } toString() { return this.s; } }
  const raw = (s) => new Raw(s);
  const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ESC[c]);
  const rnd = (v) => (v instanceof Raw ? v.s : Array.isArray(v) ? v.map(rnd).join("") : v === null || v === undefined || v === false ? "" : esc(v));
  const html = (strings, ...vals) => { let o = strings[0]; vals.forEach((v, i) => { o += rnd(v) + strings[i + 1]; }); return raw(o); };
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => Array.from(el.querySelectorAll(s));
  const setHTML = (el, content) => { if (el) el.innerHTML = rnd(content); };

  const ICONS = {
    dashboard: '<rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/>',
    layers: '<path d="m12 2 9 5-9 5-9-5 9-5z"/><path d="m3 12 9 5 9-5"/><path d="m3 17 9 5 9-5"/>',
    shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
    server: '<rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/><path d="M6 7h.01M6 17h.01"/>',
    activity: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
    refresh: '<path d="M21 12a9 9 0 1 1-2.6-6.4L21 8"/><path d="M21 3v5h-5"/>',
    download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/><path d="M12 15V3"/>',
    chevron: '<path d="m9 18 6-6-6-6"/>',
    x: '<path d="M18 6 6 18M6 6l12 12"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/>',
    logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
    menu: '<path d="M3 6h18M3 12h18M3 18h18"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    file: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8M8 17h6"/>',
    copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
    scan: '<path d="M3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2"/><path d="M7 12h10"/>',
    check: '<path d="M20 6 9 17l-5-5"/>',
    alert: '<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>',
    ext: '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><path d="M15 3h6v6M10 14 21 3"/>',
    box: '<path d="M21 16V8a2 2 0 0 0-1-1.7l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.7l7 4a2 2 0 0 0 2 0l7-4a2 2 0 0 0 1-1.7z"/><path d="m3.3 7 8.7 5 8.7-5M12 22V12"/>',
  };
  const icon = (n, cls = "") => raw(`<svg class="${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[n] || ""}</svg>`);
  const LOGO = raw('<svg viewBox="0 0 32 32" aria-hidden="true"><rect width="32" height="32" rx="8" fill="#2563eb"/><path d="M6 19h20l-3 6H9z" fill="#fff"/><rect x="9" y="12" width="5" height="5" rx="1" fill="#bfdbfe"/><rect x="15" y="12" width="5" height="5" rx="1" fill="#fff"/><rect x="15" y="6" width="5" height="5" rx="1" fill="#93c5fd"/><rect x="21" y="12" width="3" height="5" rx="1" fill="#bfdbfe"/></svg>');

  // =================================================================== API
  class ApiError extends Error { constructor(msg, status) { super(msg); this.status = status; } }
  async function api(method, path, body) {
    const opts = { method, headers: { "X-Requested-With": "shipshape" }, credentials: "same-origin" };
    if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    let res;
    try { res = await fetch(path, opts); } catch (e) { throw new ApiError("Server not reachable", 0); }
    let data = null;
    const text = await res.text();
    try { data = text ? JSON.parse(text) : null; } catch (e) { data = { error: text }; }
    if (res.status === 401 && !path.startsWith("/api/auth/") && path !== "/api/session") { S.session = null; boot(); throw new ApiError("Session expired", 401); }
    if (!res.ok) throw new ApiError((data && (data.error || data.detail)) || `HTTP ${res.status}`, res.status);
    return data;
  }
  const GET = (p) => api("GET", p), POST = (p, b) => api("POST", p, b ?? {}), PUT = (p, b) => api("PUT", p, b), DEL = (p) => api("DELETE", p), PATCH = (p, b) => api("PATCH", p, b);
  const qs = (o) => Object.entries(o).filter(([, v]) => v !== undefined && v !== null && v !== "").map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&");

  // =================================================================== formatting
  const nowS = () => Date.now() / 1000;
  function ago(ts) {
    if (!ts) return "never";
    const d = nowS() - ts, a = Math.abs(d);
    const f = a < 60 ? `${Math.round(a)}s` : a < 3600 ? `${Math.round(a / 60)} min` : a < 86400 ? `${Math.round(a / 3600)} h` : `${Math.round(a / 86400)} d`;
    return d >= 0 ? `${f} ago` : `in ${f}`;
  }
  const fmtTime = (ts) => (ts ? new Date(ts * 1000).toLocaleString() : "—");
  const fmtDur = (s) => { s = Math.max(0, Math.round(s)); return s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${Math.floor(s / 3600)}h ${Math.round((s % 3600) / 60)}m`; };
  const sd = (d) => (d ? d.split(":").pop().slice(0, 12) : "");
  const plural = (n, w, p) => `${n} ${n === 1 ? w : p || w + "s"}`;
  const cvssCls = (s) => (s >= 9 ? "crit" : s >= 7 ? "high" : s >= 4 ? "med" : s > 0 ? "low" : "none");
  const sevCls = { CRITICAL: "crit", HIGH: "high", MEDIUM: "med", LOW: "low", UNKNOWN: "" };
  const cvss = (s, title) => html`<span class="cvss ${cvssCls(s || 0)}" title="${title || ""}">${s ? Number(s).toFixed(1) : "—"}</span>`;
  function chips(counts, opts = {}) {
    counts = counts || {};
    const keys = [["CRITICAL", "crit", "C"], ["HIGH", "high", "H"], ["MEDIUM", "med", "M"], ["LOW", "low", "L"]];
    return html`<span class="chips" title="critical / high / medium / low">${keys.map(([k, c, l]) => html`<span class="chip ${counts[k] ? c : "zero"}">${opts.letters ? l : ""}${counts[k] || 0}</span>`)}</span>`;
  }
  const prio = (p) => html`<span class="prio ${p || "none"}"><i></i>${p === "none" || !p ? "OK" : p}</span>`;
  const UPD = {
    update_available: ["accent", "Update available"], recreate_pending: ["purple", "Pulled - needs recreate"], up_to_date: ["ok", "Up to date"],
    pinned: ["outline", "Pinned digest"], pinned_outdated: ["high", "Pinned - newer exists"], local: ["outline", "Local build"],
    ignored: ["outline", "Ignored"], error: ["crit", "Check failed"], unknown: ["outline", "Unknown"], unchecked: ["outline", "Not checked"],
  };
  const updBadge = (u) => { const [c, l] = UPD[u.status] || ["outline", u.status]; return html`<span class="badge ${c}" title="${u.error || ""}">${l}</span>`; };
  const JOBNAMES = { check: "Full check", refresh: "Refresh", scan: "Vulnerability scan", update: "Update", scan_candidate: "Scan new version", self_update: "Self-update" };
  const JOBSTATUS = { queued: ["outline", "Queued"], dispatched: ["outline", "Sent to host"], running: ["accent", "Running"], success: ["ok", "Success"],
    warning: ["med", "Warnings"], failed: ["crit", "Failed"], cancelled: ["outline", "Cancelled"], lost: ["crit", "Lost"] };
  const jobBadge = (s) => { const [c, l] = JOBSTATUS[s] || ["outline", s]; return html`<span class="badge ${c}">${s === "running" ? raw('<span class="spinner"></span>') : ""}${l}</span>`; };
  const jobTarget = (j) => { const p = j.params || {}; if (p.env) return p.env.replace(/^(project|container):/, "") + (p.services && p.services.length ? ` (${p.services.join(", ")})` : ""); if (p.ref) return p.ref; return j.type === "self_update" ? "Shipshape" : "all"; };
  const isActive = (s) => ["queued", "dispatched", "running"].includes(s);
  const hostName = (id) => ((S.hostsMap || {})[id] || {}).name || id;
  function toast(msg, kind = "") {
    const el = document.createElement("div");
    el.className = `toast ${kind}`; el.textContent = msg;
    $("#toasts").appendChild(el);
    setTimeout(() => el.remove(), kind === "err" ? 7000 : 4000);
  }
  const fail = (e) => toast(e.message || String(e), "err");

  // =================================================================== state
  const S = {
    session: null, route: "dashboard", version: -1, ov: null, envs: null, vulns: null, hosts: null, jobs: null, settings: null,
    serverInfo: null, hostsMap: {}, active: [], open: new Set(),
    envFilter: { q: "", host: "", status: "all" },
    vulnFilter: { q: "", host: "", sev: new Set(["CRITICAL", "HIGH"]), fixable: false, kev: false, ignored: false, limit: 200 },
    vulnSort: { key: "score", dir: -1 },
    jobFilter: { host: "", type: "", status: "" },
    drawer: null, jobModal: null, settingsTab: "schedule",
  };

  // =================================================================== boot / auth screens
  async function boot() {
    try { S.session = await GET("/api/session"); } catch (e) { setHTML($("#root"), html`<div class="auth-wrap"><div class="panel auth-card"><div class="brand">${LOGO} Shipshape</div><p class="err-text">${e.message}</p><button data-action="reload">Retry</button></div></div>`); return; }
    if (S.session.setup_required) return renderSetup();
    if (!S.session.authenticated) return renderLogin();
    renderShell();
    route();
    startPolling();
  }

  function renderLogin() {
    setHTML($("#root"), html`<div class="auth-wrap"><div class="panel auth-card">
      <div class="brand">${LOGO}<div>Shipshape<small>Container security &amp; updates</small></div></div>
      <form id="login-form" autocomplete="on">
        <label class="field"><span>Username</span><input name="username" autocomplete="username" required autofocus></label>
        <label class="field"><span>Password</span><input name="password" type="password" autocomplete="current-password" required></label>
        <div class="err-text" id="auth-err"></div>
        <button class="primary" type="submit">Sign in</button>
      </form></div></div>`);
  }

  function renderSetup() {
    setHTML($("#root"), html`<div class="auth-wrap"><div class="panel auth-card">
      <div class="brand">${LOGO}<div>Welcome to Shipshape<small>Create the administrator account</small></div></div>
      <p class="muted small">The one-time setup token is printed in the container log (<span class="kbd">docker logs shipshape</span>) and stored in <span class="kbd">setup-token.txt</span> in the data volume.</p>
      <form id="setup-form">
        <label class="field"><span>Setup token</span><input name="token" required autocomplete="off" autofocus></label>
        <label class="field"><span>Username</span><input name="username" value="admin" required autocomplete="username"></label>
        <label class="field"><span>Password</span><input name="password" type="password" minlength="10" required autocomplete="new-password"><small>At least 10 characters.</small></label>
        <label class="field"><span>Repeat password</span><input name="password2" type="password" minlength="10" required autocomplete="new-password"></label>
        <div class="err-text" id="auth-err"></div>
        <button class="primary" type="submit">Create account</button>
      </form></div></div>`);
  }

  // =================================================================== shell
  const NAV = [
    ["dashboard", "Dashboard", "dashboard"], ["environments", "Environments", "layers"], ["vulnerabilities", "Vulnerabilities", "shield"],
    ["hosts", "Hosts", "server"], ["activity", "Activity", "activity"], ["settings", "Settings", "settings"],
  ];
  function renderShell() {
    const s = S.session;
    setHTML($("#root"), html`<div class="app">
      <aside class="sidebar" id="sidebar">
        <div class="brand">${LOGO}<div>Shipshape<small>${s.mode === "server" ? "Central server" : "Standalone"}${s.demo ? " · demo" : ""}</small></div></div>
        <nav class="nav">${NAV.map(([id, label, ic]) => html`<a href="#/${id}" data-nav="${id}">${icon(ic)}<span>${label}</span><span class="count hidden" id="nav-count-${id}"></span></a>`)}</nav>
        <div class="sidebar-foot">
          <button class="ghost sm" data-action="theme">${icon("sun")} Toggle theme</button>
          ${s.auth_disabled ? "" : html`<button class="ghost sm" data-action="logout">${icon("logout")} Sign out (${s.user})</button>`}
          <span>v${s.version}</span>
        </div>
      </aside>
      <div class="main">
        <div id="banners"></div>
        <header class="topbar">
          <button class="ghost icon menu-btn" data-action="menu" aria-label="Menu">${icon("menu")}</button>
          <div class="title" id="page-title"></div>
          <div class="right row">
            <div class="job-indicator" id="job-indicator"></div>
            <button data-action="summary" title="Text summary of all issues, to paste into an AI assistant, a ticket or a chat">${icon("file")}<span class="hide-sm">Summary</span></button>
            <button class="primary" data-action="check-all" title="Check all hosts for updates and vulnerabilities now">${icon("refresh")}<span class="hide-sm">Check now</span></button>
          </div>
        </header>
        <main class="content" id="page"></main>
      </div></div>`);
    const banners = [];
    if (s.auth_disabled) banners.push(html`<div class="banner warn">${icon("alert")} Authentication is disabled (AUTH=off). Make sure an authenticating reverse proxy protects this portal.</div>`);
    if (s.demo) banners.push(html`<div class="banner info">${icon("box")} Demo mode - synthetic data, no Docker host is touched.</div>`);
    setHTML($("#banners"), banners);
  }

  // =================================================================== routing
  const PAGES = {};
  function route() {
    const r = (location.hash.replace(/^#\/?/, "").split("?")[0] || "dashboard");
    S.route = PAGES[r] ? r : "dashboard";
    $$(".nav a").forEach((a) => a.classList.toggle("active", a.dataset.nav === S.route));
    $("#sidebar") && $("#sidebar").classList.remove("open");
    const title = (NAV.find((n) => n[0] === S.route) || [])[1] || "";
    setHTML($("#page-title"), title);
    document.title = `${title} · Shipshape`;
    PAGES[S.route].enter();
  }
  window.addEventListener("hashchange", () => { if (S.session && S.session.authenticated) route(); });

  async function loadPage(force) {
    const p = PAGES[S.route];
    if (!p || !p.load) return;
    try { await p.load(force); p.render(); } catch (e) { if (e.status !== 401) setHTML($("#page-body") || $("#page"), html`<div class="callout err">${e.message}</div>`); }
  }

  // =================================================================== polling
  let pollTimer = null;
  function startPolling() { if (!pollTimer) { poll(); pollTimer = setInterval(poll, 3000); } }
  async function poll() {
    if (!S.session || !S.session.authenticated || document.hidden) return;
    try {
      const r = await GET("/api/jobs?active=1&limit=30");
      S.active = r.jobs;
      renderJobIndicator();
      if (r.version !== S.version) {
        const first = S.version === -1;
        S.version = r.version;
        if (!first) { const p = PAGES[S.route]; if (p && p.live) loadPage(); if (S.drawer) refreshDrawer(); }
      }
      if (S.jobModal) refreshJobModal();
    } catch (e) { /* offline - keep trying */ }
  }
  function renderJobIndicator() {
    const el = $("#job-indicator");
    if (!el) return;
    const running = S.active.filter((j) => j.status === "running");
    const queued = S.active.length - running.length;
    if (!S.active.length) { el.innerHTML = ""; return; }
    const j = running[0] || S.active[0];
    setHTML(el, html`<a href="#/activity" class="row" title="Open activity"><span class="spinner"></span><span class="progress-text">${JOBNAMES[j.type] || j.type}${S.hostsCount > 1 ? ` · ${hostName(j.host_id)}` : ""}: ${j.progress || j.status}</span>${queued ? html`<span class="badge">+${queued}</span>` : ""}</a>`);
  }

  // =================================================================== dashboard
  PAGES.dashboard = {
    live: true,
    enter() { setHTML($("#page"), html`<div id="page-body"><div class="empty"><div class="spinner"></div></div></div>`); loadPage(true); },
    async load() { S.ov = await GET("/api/overview"); indexHosts(S.ov.hosts); },
    render() {
      const o = S.ov, k = o.kpi;
      const multi = o.hosts.length > 1 || o.mode === "server";
      const selfUpd = o.self && o.self.update && o.self.update.actionable;
      setHTML($("#page-body"), html`
        ${selfUpd ? html`<div class="callout warn mb row wrap">${icon("download")}<div class="grow"><b>A new Shipshape image is available.</b> <span class="muted">Keep the tool that holds your Docker socket patched.</span></div><button class="primary sm" data-action="self-update" data-host="${o.self.host_id}">Update Shipshape</button></div>` : ""}
        ${o.hosts.filter((h) => !h.docker_ok && h.online).map((h) => html`<div class="callout err mb">${icon("alert")} <b>${h.name}:</b> ${h.docker_error || "Docker not reachable"}</div>`)}
        <div class="grid kpis">
          ${kpiCard("Containers", k.containers, `${k.running} running · ${k.environments} environments`, "", "#/environments")}
          ${kpiCard("Updates available", k.updates, k.updates ? "click to review" : "everything current", k.updates ? "accent" : "ok", "#/environments?status=updates")}
          ${kpiCard("Critical CVEs", k.critical, `${k.unique_cves} unique CVEs total`, k.critical ? "crit" : "ok", "#/vulnerabilities")}
          ${kpiCard("High CVEs", k.high, "unique per image", k.high ? "high" : "ok", "#/vulnerabilities")}
          ${kpiCard("Actively exploited", k.kev, "listed in CISA KEV", k.kev ? "crit" : "ok", "#/vulnerabilities?kev=1")}
          ${kpiCard("Risky settings", k.audit_high, "high-severity config findings", k.audit_high ? "high" : "ok", "#/environments?status=issues")}
          ${multi ? kpiCard("Hosts online", `${k.hosts_online}/${k.hosts}`, "Docker hosts & NAS", k.hosts_online < k.hosts ? "high" : "ok", "#/hosts") : ""}
          ${k.eol || k.eol_soon ? kpiCard("End-of-life software", k.eol, k.eol_soon ? `containers · ${k.eol_soon} more within 6 months` : "containers with an unmaintained OS, runtime or app", k.eol ? "crit" : "high", "#/environments?status=eol") : ""}
        </div>
        <div class="grid two mt-lg">
          <div class="panel"><div class="panel-h"><h2>Needs attention</h2><a class="right small" href="#/environments">All environments</a></div>
            ${o.attention.length ? html`<ul class="list-plain panel-b">${o.attention.map((e) => html`<li>
              ${prio(e.priority)}
              <div class="grow"><a href="#" data-action="open-env" data-host="${e.host_id}" data-env="${e.id}"><b>${e.name}</b></a>
                ${multi ? html` <span class="tag">${e.host_name}</span>` : ""}
                <div class="small muted ellipsis">${e.reasons.join(" · ")}</div></div>
              ${chips(e.vulns.counts)}
              ${e.update_count ? html`<span class="badge accent">${plural(e.update_count, "update")}</span>` : ""}
            </li>`)}</ul>` : html`<div class="empty">${icon("check")}<div>Nothing urgent. Shipshape is keeping watch.</div></div>`}
          </div>
          <div class="col gap-lg">
            <div class="panel"><div class="panel-h"><h2>Schedule</h2><a class="right small" href="#/settings">Configure</a></div>
              <div class="panel-b kv"><div>Last check</div><div>${o.last_check ? html`${ago(o.last_check)} <span class="faint small">(${fmtTime(o.last_check)})</span>` : "not yet"}</div>
              <div>Next check</div><div>${o.next_check ? html`${ago(o.next_check)} <span class="faint small">(${fmtTime(o.next_check)})</span>` : "manual only"}</div></div></div>
            <div class="panel"><div class="panel-h"><h2>Hosts</h2><a class="right small" href="#/hosts">Manage</a></div>
              <ul class="list-plain panel-b">${o.hosts.map((h) => html`<li><span class="status-dot ${h.online ? (h.docker_ok ? "on" : "warn") : "off"}"></span>
                <div class="grow"><b>${h.name}</b><div class="small faint">${h.os || h.kind} · ${plural(h.containers, "container")}</div></div>
                ${h.updates ? html`<span class="badge accent">${h.updates}</span>` : ""}${chips({ CRITICAL: h.critical, HIGH: h.high })}</li>`)}</ul></div>
            <div class="panel"><div class="panel-h"><h2>Recent activity</h2><a class="right small" href="#/activity">All</a></div>
              <ul class="list-plain panel-b">${o.recent_jobs.slice(0, 6).map((j) => html`<li class="click" data-action="open-job" data-id="${j.id}">${jobBadge(j.status)}
                <div class="grow ellipsis"><b>${JOBNAMES[j.type] || j.type}</b> <span class="muted">${jobTarget(j)}</span></div><span class="small faint nowrap">${ago(j.created_at)}</span></li>`)}
              ${o.recent_jobs.length ? "" : html`<li class="muted">No jobs yet.</li>`}</ul></div>
          </div>
        </div>`);
    },
  };
  const kpiCard = (label, value, sub, cls, href) => html`<div class="panel kpi ${cls}">${href ? html`<a class="stretch" href="${href}" aria-label="${label}"></a>` : ""}<span class="label">${label}</span><span class="value">${value}</span><span class="sub">${sub}</span></div>`;
  function indexHosts(hosts) { S.hostsMap = {}; (hosts || []).forEach((h) => { S.hostsMap[h.id] = h; }); S.hostsCount = (hosts || []).length; }

  // =================================================================== environments
  PAGES.environments = {
    live: true,
    enter() {
      const params = new URLSearchParams(location.hash.split("?")[1] || "");
      if (params.get("status")) S.envFilter.status = params.get("status");
      const f = S.envFilter;
      setHTML($("#page"), html`
        <div class="row wrap mb">
          <div class="search">${icon("search")}<input id="env-q" placeholder="Search environments, containers, images…" value="${f.q}"></div>
          <select id="env-host" class="hidden"></select>
          <div class="seg" id="env-status">${[["all", "All"], ["updates", "Updates"], ["vulnerable", "Vulnerable"], ["eol", "End-of-life"], ["issues", "Config issues"]].map(([v, l]) => html`<button data-action="env-status" data-value="${v}" class="${f.status === v ? "on" : ""}">${l}</button>`)}</div>
          <div class="right row"><button id="bulk-btn" class="hidden" data-action="bulk-update">${icon("download")} Update all…</button></div>
        </div>
        <div id="page-body"><div class="empty"><div class="spinner"></div></div></div>`);
      loadPage(true);
    },
    async load() { const r = await GET("/api/environments"); S.envs = r.environments; indexHosts(r.hosts); },
    filtered() {
      const f = S.envFilter, q = f.q.trim().toLowerCase();
      return (S.envs || []).filter((e) => {
        if (f.host && e.host_id !== f.host) return false;
        if (f.status === "updates" && !e.update_count) return false;
        if (f.status === "vulnerable" && !(e.vulns.counts.CRITICAL || e.vulns.counts.HIGH || e.containers.some((c) => c.scan.eosl))) return false;
        if (f.status === "issues" && !(e.audit.high || e.audit.medium)) return false;
        if (f.status === "eol" && !e.containers.some((c) => c.scan.eosl || c.eol.length)) return false;
        if (q) {
          const hay = [e.name, e.host_name, ...e.containers.flatMap((c) => [c.name, c.image_ref, c.service || ""])].join(" ").toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
    },
    render() {
      const sel = $("#env-host");
      if (sel && S.hostsCount > 1) {
        sel.classList.remove("hidden");
        setHTML(sel, html`<option value="">All hosts</option>${Object.values(S.hostsMap).map((h) => html`<option value="${h.id}" ${S.envFilter.host === h.id ? raw("selected") : ""}>${h.name}</option>`)}`);
      }
      const list = this.filtered();
      const withUpdates = (S.envs || []).filter((e) => e.update_count && e.host_online && !e.is_self);
      const bulk = $("#bulk-btn");
      if (bulk) { bulk.classList.toggle("hidden", !withUpdates.length); setHTML(bulk, html`${icon("download")} Update all (${withUpdates.length})…`); }
      if (!S.envs.length) { setHTML($("#page-body"), html`<div class="panel empty">${icon("layers")}<div>No containers found yet. Run a check or verify the Docker socket is mounted.</div></div>`); return; }
      setHTML($("#page-body"), list.length ? html`<div class="env-list">${list.map(envCard)}</div>` : html`<div class="panel empty">No environment matches the filter.</div>`);
    },
  };

  function policySelect(hostId, target, override, effective, sm = true) {
    const opts = [["", `Inherit (${effective})`], ["auto", "Auto-update"], ["notify", "Notify only"], ["ignore", "Ignore"]];
    return html`<select class="${sm ? "sm" : ""}" data-change="policy" data-host="${hostId}" data-target="${target}" title="Update policy" aria-label="Update policy">${opts.map(([v, l]) => html`<option value="${v}" ${(override || "") === v ? raw("selected") : ""}>${l}</option>`)}</select>`;
  }
  function envEffectivePolicy(e) { const ps = new Set(e.containers.map((c) => c.policy)); return ps.size === 1 ? [...ps][0] : "mixed"; }

  function envCard(e) {
    const open = S.open.has(e.uid);
    const running = e.containers.filter((c) => c.state === "running").length;
    const updates = e.containers.filter((c) => c.update.actionable);
    const errors = e.containers.filter((c) => c.update.status === "error").length;
    const frozen = e.containers.filter((c) => c.update.frozen).length;
    const newer = e.containers.find((c) => c.update.newer);
    const newerTag = newer ? (newer.update.line || newer.update.newer).tag : "";
    const target = e.kind === "compose" ? `project:${e.name}` : `container:${e.name}`;
    const multi = S.hostsCount > 1;
    return html`<div class="env prio-${e.priority} ${open ? "open" : ""}" data-uid="${e.uid}">
      <div class="env-head" data-action="toggle-env" data-uid="${e.uid}">
        ${icon("chevron", "chev")}
        <div class="grow"><div class="row"><span class="name ellipsis">${e.name}</span>${e.is_self ? html`<span class="badge accent">Shipshape</span>` : ""}</div>
          <div class="env-meta"><span class="tag">${e.kind === "compose" ? "compose" : "container"}</span>${multi ? html`<span>${e.host_name}</span>` : ""}${!e.host_online ? html`<span class="badge crit">host offline</span>` : ""}
          ${e.compose && !e.compose.reachable && e.compose.mode !== undefined ? html`<span class="badge outline" title="${e.compose.error || ""}">files not reachable</span>` : ""}</div></div>
        <div class="hide-md small"><b>${running}</b><span class="faint">/${e.containers.length} up</span></div>
        <div class="hide-md">${updates.length ? html`<span class="badge accent">${plural(updates.length, "update")}</span>` : errors ? html`<span class="badge crit">check failed</span>` : frozen ? html`<span class="badge high" title="A container uses a fixed version tag that no longer gets new images - change the tag in the compose file">${frozen === 1 ? "old tag" : `${frozen} old tags`}</span>` : html`<span class="badge ok">up to date</span>`}
          ${newer ? html`<div class="small faint" title="A newer version tag exists - change the tag in your compose file to move to it">newer tag: ${newerTag}</div>` : ""}</div>
        <div class="hide-md row">${chips(e.vulns.counts)} ${cvss(e.vulns.max_cvss, "highest CVSS")} ${e.vulns.kev ? html`<span class="badge crit" title="known exploited (CISA KEV)">KEV ${e.vulns.kev}</span>` : ""}</div>
        <div class="hide-md">${prio(e.priority)}</div>
        <div class="hide-md" data-stop="1">${policySelect(e.host_id, target, e.policy_override, envEffectivePolicy(e))}</div>
        <div class="row" data-stop="1">
          ${updates.length ? html`<button class="sm primary" data-action="update-env" data-host="${e.host_id}" data-env="${e.id}" ${e.host_online ? "" : raw("disabled")}>${icon("download")}Update</button>` : ""}
          <button class="sm" data-action="open-env" data-host="${e.host_id}" data-env="${e.id}">Details</button>
        </div>
      </div>
      ${open ? html`<div class="env-body">${containerTable(e)}${e.reasons.length ? html`<div class="small muted reasons"><b>Why ${e.priority}:</b> ${e.reasons.slice(0, 4).join(" · ")}</div>` : ""}</div>` : ""}
    </div>`;
  }

  function updateCell(c) {
    const u = c.update;
    const bits = [u.frozen ? html`<span class="badge high" title="No new image was pushed to this tag, but newer tags exist. A fixed version tag is usually never rebuilt.">Tag not rebuilt</span>` : updBadge(u)];
    if (u.status === "update_available" && u.remote_digest) bits.push(html`<div class="small faint mono" title="new digest">→ ${sd(u.remote_digest)}</div>`);
    if (u.cooldown_remaining) bits.push(html`<div class="small faint" title="Auto-update waits until a new image has been public for the configured cooldown">auto in ${fmtDur(u.cooldown_remaining)}</div>`);
    if (u.blocked) bits.push(html`<div class="small c-high" title="An earlier update to this digest failed and was rolled back; auto-update skips it">blocked after rollback</div>`);
    if (u.candidate) bits.push(html`<div class="small" title="Scan of the new image in the registry">new image: <span class="c-ok">fixes ${u.candidate.fixed ?? "?"}</span>${u.candidate.introduced ? html`, <span class="c-high">adds ${u.candidate.introduced}</span>` : ""}</div>`);
    if (u.frozen) bits.push(html`<div class="small c-high" title="${u.frozen.text}">tag ${u.frozen.tag} is behind ${u.frozen.line}${u.frozen.age_days >= 90 ? ` · built ${u.frozen.age_days} days ago` : ""}</div>`);
    if (u.newer && u.newer.line && !u.frozen) bits.push(html`<div class="small faint" title="Newest tag with the same major version - usually a safe move">tag ${u.newer.line.tag} <span class="badge outline">same line</span></div>`);
    if (u.newer) bits.push(html`<div class="small faint" title="${u.newer.kind === "major" ? "A new major version - it may need migration steps, read the project's upgrade notes first. " : ""}Shipshape never changes tags automatically">tag ${u.newer.tag} <span class="badge outline">${u.newer.kind}</span></div>`);
    return bits;
  }

  const EOL_TEXT = { eol: "end-of-life", eol_soon: "end-of-life soon", supported: "supported", unknown: "unknown" };
  function eolBadge(x) {
    const when = x.status === "eol" ? (x.eol_date ? `since ${x.eol_date}` : "") : `on ${x.eol_date} (${x.days_left} days)`;
    const tip = `${x.label} ${x.cycle || x.version} ${EOL_TEXT[x.status]} ${when}. Detected from ${x.source}.${x.recommended ? ` Supported release: ${x.recommended}.` : ""}`;
    return html` <span class="badge ${x.status === "eol" ? "crit" : "high"}" title="${tip}">${x.label} ${x.cycle || x.version} ${x.status === "eol" ? "EOL" : "EOL soon"}</span>`;
  }
  function softwareTable(e) {
    const rows = e.containers.flatMap((c) => (c.software || []).map((x) => ({ c, x })));
    if (!rows.length) return "";
    const cls = { eol: "crit", eol_soon: "high", supported: "ok", unknown: "outline" };
    return html`<h3 class="section-title">Software lifecycle</h3>
      <div class="table-wrap"><table><thead><tr><th>Container</th><th>Software</th><th>Version</th><th>Status</th><th>End of life</th><th>Supported release</th></tr></thead><tbody>
      ${rows.map(({ c, x }) => html`<tr><td>${c.service || c.name}</td><td>${x.label}</td>
        <td><span class="mono">${x.version}</span><div class="small faint">${x.source}</div></td>
        <td><span class="badge ${cls[x.status]}">${EOL_TEXT[x.status]}</span>${x.note ? html`<div class="small faint">${x.note}</div>` : ""}</td>
        <td class="small">${x.eol_date || (x.status === "supported" ? "not announced" : "—")}</td>
        <td class="small">${x.recommended ? `${x.recommended}${x.recommended_latest ? ` (${x.recommended_latest})` : ""}` : "—"}</td></tr>`)}
      </tbody></table></div>
      <div class="small faint mt">Lifecycle data: endoflife.date. Versions come from image variables and tags.</div>`;
  }

  function containerTable(e) {
    return html`<div class="table-wrap"><table class="ctable"><thead><tr><th>Container</th><th>Image</th><th>State</th><th>Update</th><th>Vulnerabilities</th><th class="num">CVSS</th><th>Policy</th><th></th></tr></thead><tbody>
      ${e.containers.map((c) => html`<tr>
        <td><div class="row"><b class="ellipsis">${c.service || c.name}</b>${c.is_self ? html`<span class="badge accent">self</span>` : ""}</div>
          <div class="small faint">${c.service ? c.name : ""} ${(c.ports || []).slice(0, 3).map((p) => `${p.ip && p.ip !== "0.0.0.0" ? p.ip + ":" : ""}${p.host_port}→${p.container_port}`).join(", ")}${c.network_mode === "host" ? " host network" : ""}</div></td>
        <td><div class="img-ref">${c.image_ref}</div><div class="small faint">${c.image_created ? `built ${ago(c.image_created)}` : ""}${c.scan.os && c.scan.os.family ? ` · ${c.scan.os.family} ${c.scan.os.name || ""}` : ""}${c.scan.eosl ? "" : ""}</div>
          ${c.scan.eosl ? html`<span class="badge crit" title="The base OS no longer receives security updates">OS end-of-life</span>` : ""}
          ${c.eol.map((x) => eolBadge(x))}</td>
        <td class="nowrap"><span class="status-dot ${c.state === "running" ? (c.health === "unhealthy" ? "warn" : "on") : "off"}"></span> ${c.state}${c.health ? html` <span class="small faint">(${c.health})</span>` : ""}</td>
        <td>${updateCell(c)}</td>
        <td>${c.scan.scanned_at ? html`<a href="#" data-action="show-vulns" data-host="${e.host_id}" data-image="${c.image_id}" data-name="${c.name}" title="Show vulnerabilities">${chips(c.vulns.counts)}</a>
              ${c.vulns.kev ? html` <span class="badge crit">KEV</span>` : ""}<div class="small faint">${c.vulns.fixable ? `${c.vulns.fixable} fixable · ` : ""}scanned ${ago(c.scan.scanned_at)}</div>`
            : c.scan.status === "error" ? html`<span class="badge crit" title="${c.scan.error || ""}">scan failed</span>` : html`<span class="small faint">not scanned yet</span>`}</td>
        <td class="num">${cvss(c.vulns.max_cvss)}</td>
        <td>${policySelect(e.host_id, `container:${c.name}`, c.policy_override, c.policy)}<div class="small faint">${c.policy_source !== "container" ? `from ${c.policy_source}` : ""}</div></td>
        <td class="nowrap">${c.update.actionable && !c.is_self ? html`<button class="sm" data-action="update-env" data-host="${e.host_id}" data-env="${e.id}" data-services="${c.service || ""}" title="Update only this container">${icon("download")}</button>` : ""}
          ${c.is_self && c.update.actionable ? html`<button class="sm primary" data-action="self-update" data-host="${e.host_id}">Self-update</button>` : ""}
          <button class="sm ghost" data-action="scan-image" data-host="${e.host_id}" data-image="${c.image_id}" title="Scan now">${icon("scan")}</button></td>
      </tr>`)}</tbody></table></div>`;
  }

  // =================================================================== environment drawer
  async function openEnv(hostId, envId, tab = "overview") {
    S.drawer = { hostId, envId, tab, data: null, vulns: {}, image: null };
    renderDrawer();
    await refreshDrawer();
  }
  async function refreshDrawer() {
    const d = S.drawer;
    if (!d) return;
    try {
      d.data = await GET(`/api/environment?${qs({ host: d.hostId, env: d.envId })}`);
      if (!d.image && d.data.environment) d.image = d.data.environment.containers[0] && d.data.environment.containers[0].image_id;
      if (d.tab === "vulns" && d.image) await loadDrawerVulns(true);
      renderDrawer();
    } catch (e) { if (e.status === 404) { closeOverlay(); toast("Environment no longer exists", "err"); } }
  }
  async function loadDrawerVulns(force) {
    const d = S.drawer;
    if (!d || !d.image) return;
    if (!force && d.vulns[d.image]) return;
    d.vulns[d.image] = await GET(`/api/image-vulns?${qs({ host: d.hostId, image: d.image })}`);
  }
  function renderDrawer() {
    const d = S.drawer;
    if (!d) return;
    const e = d.data && d.data.environment;
    const tabs = [["overview", "Overview"], ["containers", "Containers"], ["vulns", "Vulnerabilities"], ["config", "Security config"], ["compose", "Compose files"], ["history", "History"]];
    let body = html`<div class="empty"><div class="spinner"></div></div>`;
    if (e) body = DRAWER_TABS[d.tab](e, d);
    const scrollTop = $(".drawer-b") ? $(".drawer-b").scrollTop : 0;
    setHTML($("#overlay-root"), html`<div class="overlay" data-action="overlay-bg"><div class="drawer" role="dialog" aria-modal="true">
      <div class="drawer-h"><div class="grow">
        <div class="row"><h1 class="ellipsis">${e ? e.name : "…"}</h1>${e ? prio(e.priority) : ""}</div>
        ${e ? html`<div class="env-meta"><span class="tag">${e.kind}</span><span>${e.host_name}</span><span>${plural(e.containers.length, "container")}</span>${e.vulns.total ? html`<span>${plural(e.vulns.total, "vulnerability", "vulnerabilities")}</span>` : ""}</div>` : ""}</div>
        ${e ? html`<div class="row wrap">
          ${e.update_count ? html`<button class="primary" data-action="${e.is_self ? "self-update" : "update-env"}" data-host="${e.host_id}" data-env="${e.id}" ${e.host_online ? "" : raw("disabled")}>${icon("download")}Update…</button>` : ""}
          ${e.kind === "compose" && e.compose && Object.values(e.compose.services || {}).some((s) => s.build) ? html`<button data-action="rebuild-env" data-host="${e.host_id}" data-env="${e.id}" title="Rebuild locally built images with fresh base images">Rebuild</button>` : ""}
          <button data-action="summary" data-host="${e.host_id}" data-env="${e.id}" title="Text summary of this environment, to paste into an AI assistant, a ticket or a chat">${icon("file")}Summary</button>
          <button data-action="refresh-host" data-host="${e.host_id}" title="Re-check registries and compose files">${icon("refresh")}</button>
        </div>` : ""}
        <button class="ghost icon" data-action="close-overlay" aria-label="Close">${icon("x")}</button>
      </div>
      <div class="tabs">${tabs.map(([id, l]) => html`<button class="${d.tab === id ? "on" : ""}" data-action="drawer-tab" data-tab="${id}">${l}</button>`)}</div>
      <div class="drawer-b">${body}</div></div></div>`);
    if ($(".drawer-b")) $(".drawer-b").scrollTop = scrollTop;
  }
  const DRAWER_TABS = {
    overview(e) {
      const cp = e.compose;
      return html`
        ${e.reasons.length ? html`<div class="callout ${e.priority === "critical" ? "err" : e.priority === "high" ? "warn" : ""} mb"><b>Priority: ${e.priority}</b><ul class="reasons">${e.reasons.map((r) => html`<li>${r}</li>`)}</ul></div>` : html`<div class="callout ok mb">No open security or update issues.</div>`}
        <div class="grid kpis">
          ${kpiCard("Updates", e.update_count, "containers with a newer image", e.update_count ? "accent" : "ok")}
          ${kpiCard("Highest CVSS", e.vulns.max_cvss || "—", `${e.vulns.fixable} with a fix available`, e.vulns.max_cvss >= 9 ? "crit" : e.vulns.max_cvss >= 7 ? "high" : "")}
          ${kpiCard("Vulnerabilities", e.vulns.total, raw(rnd(chips(e.vulns.counts, { letters: true }))), "")}
          ${kpiCard("Config findings", e.audit.high + e.audit.medium, `${e.audit.high} high · ${e.audit.medium} medium`, e.audit.high ? "high" : "")}
        </div>
        <h3 class="section-title">Details</h3>
        <div class="kv">
          <div>Type</div><div>${e.kind === "compose" ? "Docker Compose project" : "Standalone container"}</div>
          <div>Host</div><div>${e.host_name}</div>
          <div>Update policy</div><div>${policySelect(e.host_id, e.kind === "compose" ? `project:${e.name}` : `container:${e.name}`, e.policy_override, envEffectivePolicy(e), false)}</div>
          ${cp ? html`<div>Working directory</div><div class="mono">${cp.working_dir || "—"}</div>
            <div>Compose files</div><div class="mono">${(cp.config_files || []).join(", ") || "—"}</div>
            <div>Access mode</div><div>${cp.reachable ? (cp.mode === "local" ? "mounted at the same path" : "via helper container (only the docker socket needed)") : html`<span class="c-high">${cp.error || "not reachable"}</span> - updates fall back to recreating containers individually`}</div>
            ${cp.config_error ? html`<div>Compose warning</div><div class="small c-high">${cp.config_error}</div>` : ""}
            <div>Read</div><div>${ago(cp.probed_at)}</div>` : ""}
        </div>
        ${softwareTable(e)}`;
    },
    containers(e) { return containerTable(e); },
    vulns(e, d) {
      const imgs = [];
      e.containers.forEach((c) => { if (!imgs.find((x) => x.id === c.image_id)) imgs.push({ id: c.image_id, ref: c.image_ref, name: c.name, counts: c.vulns.counts }); });
      const data = d.vulns[d.image];
      if (!data) { loadDrawerVulns().then(renderDrawer).catch(fail); }
      return html`<div class="row wrap mb">${imgs.length > 1 ? html`<select data-change="drawer-image">${imgs.map((i) => html`<option value="${i.id}" ${d.image === i.id ? raw("selected") : ""}>${i.ref}</option>`)}</select>` : html`<span class="img-ref">${imgs[0] ? imgs[0].ref : ""}</span>`}
        <button class="sm right" data-action="scan-image" data-host="${e.host_id}" data-image="${d.image}">${icon("scan")} Re-scan</button></div>
        ${data ? vulnTable(data.vulns, { repo: data.repo, scan: data.scan }) : html`<div class="empty"><div class="spinner"></div></div>`}`;
    },
    config(e) {
      const order = { high: 0, medium: 1, low: 2, info: 3 };
      return html`${e.containers.map((c) => html`<div class="panel mb"><div class="panel-h"><b>${c.service || c.name}</b><span class="img-ref">${c.image_ref}</span></div><div class="panel-b">
        ${(c.audit || []).length ? [...c.audit].sort((a, b) => order[a.severity] - order[b.severity]).map((f) => html`<div class="finding">
          <div><span class="badge ${{ high: "crit", medium: "high", low: "low", info: "" }[f.severity]}">${f.severity}</span></div>
          <div><div class="t">${f.title}</div>${f.detail ? html`<div class="d mono">${f.detail}</div>` : ""}${f.fix ? html`<div class="f">${f.fix}</div>` : ""}</div></div>`) : html`<span class="muted">No findings.</span>`}
      </div></div>`)}`;
    },
    compose(e, d) {
      const files = (d.data && d.data.compose_files) || [];
      if (e.kind !== "compose") return html`<div class="empty">Standalone container - no compose file.</div>`;
      if (!files.length) return html`<div class="callout warn">${(e.compose && e.compose.error) || "Compose files have not been read yet."}</div>`;
      return html`<p class="small muted">Values of secret-looking keys are masked.</p>${files.map((f) => html`<h3 class="section-title mono">${f.path}</h3><pre class="code">${f.content}</pre>`)}`;
    },
    history(e, d) {
      const jobs = (d.data && d.data.jobs) || [];
      return jobs.length ? jobsTable(jobs, false) : html`<div class="empty">No update jobs for this environment yet.</div>`;
    },
  };

  // =================================================================== vulnerability table (per image)
  function vulnTable(vulns, opts = {}) {
    if (!vulns.length) return html`<div class="callout ok">${opts.scan && opts.scan.status === "error" ? `Scan failed: ${opts.scan.error}` : "No known vulnerabilities in this image."}</div>`;
    const active = vulns.filter((v) => !v.ignored);
    return html`${opts.scan ? html`<p class="small muted">Scanned ${ago(opts.scan.scanned_at)} with Trivy ${opts.scan.scanner || ""} · ${active.length} active, ${vulns.length - active.length} accepted</p>` : ""}
      <div class="table-wrap"><table><thead><tr><th>Vulnerability</th><th>Severity</th><th class="num">CVSS</th><th class="num">EPSS</th><th>Package</th><th>Fixed in</th><th></th></tr></thead><tbody>
      ${vulns.slice(0, 600).map((v) => html`<tr class="${v.ignored ? "dimmed" : ""}">
        <td><div class="row"><a href="${v.url || `https://nvd.nist.gov/vuln/detail/${v.id}`}" target="_blank" rel="noopener noreferrer" class="mono">${v.id}</a>${v.kev ? html`<span class="badge crit" title="Known exploited (CISA KEV)${v.kev_ransomware ? " - used by ransomware" : ""}">KEV</span>` : ""}</div>
          <div class="small muted ellipsis mw-380" title="${v.title}">${v.title}</div>${v.ignored ? html`<div class="small faint">accepted: ${v.ignored.reason || "no reason"}</div>` : ""}</td>
        <td><span class="badge ${sevCls[v.sev]}">${v.sev}</span></td>
        <td class="num">${cvss(v.cvss, v.vec ? `${v.vec} (${v.src})` : "")}</td>
        <td class="num small">${v.epss != null ? `${(v.epss * 100).toFixed(v.epss < 0.1 ? 2 : 0)}%` : "—"}</td>
        <td><span class="mono small">${v.pkg}</span><div class="small faint mono">${v.ver}</div></td>
        <td class="mono small">${v.fix || html`<span class="faint">no fix</span>`}</td>
        <td>${v.ignored ? html`<button class="sm ghost" data-action="unignore" data-id="${v.ignored.id}">Restore</button>` : html`<button class="sm ghost" data-action="ignore-vuln" data-vuln="${v.id}" data-repo="${opts.repo || ""}">Accept…</button>`}</td>
      </tr>`)}</tbody></table></div>${vulns.length > 600 ? html`<p class="small muted">Showing 600 of ${vulns.length}.</p>` : ""}`;
  }

  async function showImageVulns(hostId, imageId, name) {
    openModal(html`<div class="modal-h"><h2>Vulnerabilities · ${name}</h2><button class="ghost icon right" data-action="close-overlay">${icon("x")}</button></div><div class="modal-b" id="iv-body"><div class="empty"><div class="spinner"></div></div></div>`, "wide");
    try { const r = await GET(`/api/image-vulns?${qs({ host: hostId, image: imageId })}`); setHTML($("#iv-body"), html`<div class="img-ref mb">${r.image_ref}</div>${vulnTable(r.vulns, { repo: r.repo, scan: r.scan })}`); } catch (e) { fail(e); }
  }

  // =================================================================== vulnerabilities page
  PAGES.vulnerabilities = {
    live: true,
    enter() {
      const params = new URLSearchParams(location.hash.split("?")[1] || "");
      if (params.get("kev")) { S.vulnFilter.kev = true; S.vulnFilter.sev = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]); }
      const f = S.vulnFilter;
      setHTML($("#page"), html`<div class="row wrap mb">
          <div class="search">${icon("search")}<input id="vuln-q" placeholder="CVE, package, container…" value="${f.q}"></div>
          <div class="seg">${["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => html`<button data-action="vuln-sev" data-value="${s}" class="${f.sev.has(s) ? "on" : ""}">${s[0] + s.slice(1).toLowerCase()}</button>`)}</div>
          <label class="check"><input type="checkbox" data-change="vuln-flag" data-flag="fixable" ${f.fixable ? raw("checked") : ""}> Fix available</label>
          <label class="check"><input type="checkbox" data-change="vuln-flag" data-flag="kev" ${f.kev ? raw("checked") : ""}> Exploited (KEV)</label>
          <label class="check"><input type="checkbox" data-change="vuln-flag" data-flag="ignored" ${f.ignored ? raw("checked") : ""}> Show accepted</label>
          <select id="vuln-host" class="hidden"></select>
        </div><div id="page-body"><div class="empty"><div class="spinner"></div></div></div>`);
      loadPage(true);
    },
    async load() {
      const [v, h] = await Promise.all([GET("/api/vulns"), S.hostsCount ? Promise.resolve(null) : GET("/api/hosts")]);
      S.vulns = v.vulns; if (h) indexHosts(h.hosts);
    },
    render() {
      const f = S.vulnFilter, q = f.q.trim().toLowerCase();
      const sel = $("#vuln-host");
      if (sel && S.hostsCount > 1) { sel.classList.remove("hidden"); setHTML(sel, html`<option value="">All hosts</option>${Object.values(S.hostsMap).map((h) => html`<option value="${h.id}" ${f.host === h.id ? raw("selected") : ""}>${h.name}</option>`)}`); }
      let list = S.vulns.filter((v) => {
        if (!f.sev.has(v.sev || "UNKNOWN") && !(f.kev && v.kev)) return false;
        if (f.fixable && !v.fixable) return false;
        if (f.kev && !v.kev) return false;
        if (!f.ignored && v.ignored && !v.partially_ignored) return false;
        if (f.host && !v.affected.some((a) => a.host_id === f.host)) return false;
        if (q && ![v.id, v.title, ...v.pkgs, ...v.affected.map((a) => a.container + " " + a.image_ref)].join(" ").toLowerCase().includes(q)) return false;
        return true;
      });
      const { key, dir } = S.vulnSort;
      const score = (v) => v.cvss ?? ({ CRITICAL: 9, HIGH: 7, MEDIUM: 4, LOW: 1 }[v.sev] || 0);
      const keyf = { score, epss: (v) => v.epss ?? -1, affected: (v) => v.affected.length, id: (v) => v.id, pub: (v) => v.pub || "" }[key] || score;
      const kevFirst = key === "score" || key === "epss";
      list = list.sort((a, b) => { const x = keyf(a), y = keyf(b); const c = (x > y ? 1 : x < y ? -1 : 0) * dir; return kevFirst ? (b.kev - a.kev) || c : c || (b.kev - a.kev); });
      const shown = list.slice(0, f.limit);
      const th = (k, label, cls = "") => html`<th class="sortable ${cls}" data-action="vuln-sort" data-key="${k}">${label}${key === k ? (dir < 0 ? " ↓" : " ↑") : ""}</th>`;
      setHTML($("#page-body"), html`<div class="panel"><div class="panel-h"><b>${list.length}</b><span class="muted">CVEs match</span>
          <span class="right small faint">${kevFirst ? `Known-exploited first, then ${key === "score" ? "CVSS" : "EPSS"}` : `Sorted by ${key}`}</span></div>
        ${shown.length ? html`<div class="table-wrap"><table><thead><tr>${th("id", "Vulnerability")}<th>Severity</th>${th("score", "CVSS", "num")}${th("epss", "EPSS", "num")}<th>Packages</th><th>Fix</th>${th("affected", "Affected")}<th></th></tr></thead><tbody>
          ${shown.map((v) => html`<tr class="${v.ignored && !v.partially_ignored ? "dimmed" : ""}">
            <td><div class="row"><a class="mono" href="${v.url || `https://nvd.nist.gov/vuln/detail/${v.id}`}" target="_blank" rel="noopener noreferrer">${v.id}</a>${v.kev ? html`<span class="badge crit" title="Known exploited vulnerability (CISA)${v.kev_ransomware ? " - known ransomware use" : ""}">KEV${v.kev_ransomware ? " · ransomware" : ""}</span>` : ""}</div>
              <div class="small muted ellipsis mw-360" title="${v.title}">${v.title}</div></td>
            <td><span class="badge ${sevCls[v.sev]}">${v.sev}</span></td>
            <td class="num">${cvss(v.cvss, v.vec ? `${v.vec} (source: ${v.src}, CVSS ${v.cv})` : "")}</td>
            <td class="num small" title="${v.epss_pct != null ? `percentile ${(v.epss_pct * 100).toFixed(0)}` : ""}">${v.epss != null ? `${(v.epss * 100).toFixed(v.epss < 0.1 ? 2 : 0)}%` : "—"}</td>
            <td class="small mono">${v.pkgs.slice(0, 2).join(", ")}${v.pkgs.length > 2 ? ` +${v.pkgs.length - 2}` : ""}</td>
            <td class="small">${v.fixable ? html`<span class="badge ok" title="${v.fixes.join(", ")}">fix available</span>` : html`<span class="faint">none</span>`}</td>
            <td class="small" title="${v.affected.map((a) => `${a.host_name}/${a.container}`).join("\n")}"><b>${v.affected.length}</b> <span class="muted">${v.affected.slice(0, 2).map((a) => a.container).join(", ")}${v.affected.length > 2 ? "…" : ""}</span></td>
            <td>${v.ignored ? html`<button class="sm ghost" data-action="unignore" data-id="${v.ignored.id}">Restore</button>` : html`<button class="sm ghost" data-action="ignore-vuln" data-vuln="${v.id}" data-repo="">Accept…</button>`}</td>
          </tr>`)}</tbody></table></div>
          ${list.length > shown.length ? html`<div class="panel-b center"><button data-action="vuln-more">Show more (${list.length - shown.length} remaining)</button></div>` : ""}`
        : html`<div class="empty">${icon("shield")}<div>No vulnerabilities match these filters.</div></div>`}</div>`);
    },
  };

  // =================================================================== hosts
  PAGES.hosts = {
    live: true,
    enter() { setHTML($("#page"), html`<div id="page-body"><div class="empty"><div class="spinner"></div></div></div>`); loadPage(true); },
    async load() {
      const [ov, info] = await Promise.all([GET("/api/overview"), S.serverInfo ? Promise.resolve(S.serverInfo) : GET("/api/server-info")]);
      S.ov = ov; S.serverInfo = info; indexHosts(ov.hosts);
    },
    render() {
      const info = S.serverInfo, hosts = S.ov.hosts;
      setHTML($("#page-body"), html`
        <div class="row mb"><div class="grow muted">${info.agents_enabled ? "Agents connect outbound to this server - no ports need to be opened on the hosts." : "Standalone mode manages the local Docker host."}</div>
          ${info.agents_enabled ? html`<button class="primary" data-action="add-host">${icon("plus")} Add host</button>` : ""}</div>
        ${!info.agents_enabled ? html`<div class="callout mb">To manage several Docker hosts or NAS devices from one portal, start this instance with <span class="kbd">MODE=server</span> and run <span class="kbd">MODE=agent</span> on each host (see README).</div>` : ""}
        <div class="host-grid">${hosts.map((h) => html`<div class="panel host-card">
          <div class="row"><span class="status-dot ${h.online ? (h.docker_ok ? "on" : "warn") : "off"}"></span><h2 class="grow ellipsis">${h.name}</h2>
            <span class="tag">${h.kind === "agent" ? "agent" : h.kind === "demo" ? "demo" : "local"}</span></div>
          <div class="small muted">${[h.os, h.arch, h.docker_version ? `Docker ${h.docker_version}` : null].filter(Boolean).join(" · ") || (h.docker_ok ? "no report yet" : "no Docker details")}</div>
          ${!h.online ? html`<div class="callout err small">Offline - last contact ${ago(h.last_seen)}</div>` : !h.docker_ok ? html`<div class="callout warn small">${h.docker_error || "Docker not reachable"}</div>` : ""}
          <div class="stat-row"><div><b>${h.containers}</b><span>containers</span></div><div><b class="c-accent">${h.updates}</b><span>updates</span></div>
            <div><b class="c-crit">${h.critical}</b><span>critical</span></div><div><b class="c-high">${h.high}</b><span>high</span></div><div>${prio(h.priority)}<span>priority</span></div></div>
          <div class="kv small"><div>Last check</div><div>${h.last_check && h.last_check.finished ? ago(h.last_check.finished) : "—"}</div>
            <div>Next check</div><div>${h.next_check ? ago(h.next_check) : "manual"}</div>
            <div>Version</div><div>${h.agent_version || "—"}${h.readonly ? " (read-only)" : ""}</div>
            <div>Scanner</div><div>${h.trivy_version ? `Trivy ${h.trivy_version}` : "—"}${h.trivy_db && h.trivy_db.updated_at ? `, DB ${ago(h.trivy_db.updated_at)}` : ""}</div>
            <div>Compose access</div><div>${h.helper_available ? "helper containers" : "local paths only"}</div>
            ${h.current_job ? html`<div>Running</div><div><span class="spinner"></span> ${JOBNAMES[h.current_job.type] || h.current_job.type}</div>` : ""}</div>
          <div class="row wrap">
            <button class="sm" data-action="check-host" data-host="${h.id}" ${h.online ? "" : raw("disabled")}>${icon("refresh")} Check</button>
            <a class="btn sm" href="#/environments" data-action="filter-host" data-host="${h.id}">Environments</a>
            ${h.kind === "agent" ? html`<button class="sm ghost" data-action="rename-host" data-host="${h.id}" data-name="${h.name}">Rename</button>
              <button class="sm ghost" data-action="rotate-token" data-host="${h.id}">New token</button>
              <button class="sm ghost danger" data-action="delete-host" data-host="${h.id}" data-name="${h.name}">Remove</button>` : ""}
          </div></div>`)}</div>
        ${info.tls ? html`<div class="panel mt-lg"><div class="panel-h"><h2>Agent endpoint</h2></div><div class="panel-b kv">
          <div>HTTPS port</div><div>${info.tls.port}</div><div>Certificate</div><div>${info.tls.self_signed ? "self-signed (pinned by agents)" : "custom"}</div>
          <div>SHA-256 fingerprint</div><div class="mono small break">${info.tls.fingerprint}</div></div></div>` : ""}`);
    },
  };

  // =================================================================== activity
  PAGES.activity = {
    live: true,
    enter() { setHTML($("#page"), html`<div id="page-body"><div class="empty"><div class="spinner"></div></div></div>`); loadPage(true); },
    async load() { const r = await GET("/api/jobs?limit=300"); S.jobs = r.jobs; if (!S.hostsCount) { const h = await GET("/api/hosts"); indexHosts(h.hosts); } },
    render() {
      const f = S.jobFilter;
      const list = S.jobs.filter((j) => (!f.host || j.host_id === f.host) && (!f.type || j.type === f.type) && (!f.status || j.status === f.status));
      setHTML($("#page-body"), html`<div class="row wrap mb">
          ${S.hostsCount > 1 ? html`<select data-change="job-filter" data-key="host"><option value="">All hosts</option>${Object.values(S.hostsMap).map((h) => html`<option value="${h.id}" ${f.host === h.id ? raw("selected") : ""}>${h.name}</option>`)}</select>` : ""}
          <select data-change="job-filter" data-key="type"><option value="">All types</option>${Object.entries(JOBNAMES).map(([k, l]) => html`<option value="${k}" ${f.type === k ? raw("selected") : ""}>${l}</option>`)}</select>
          <select data-change="job-filter" data-key="status"><option value="">Any status</option>${Object.entries(JOBSTATUS).map(([k, [, l]]) => html`<option value="${k}" ${f.status === k ? raw("selected") : ""}>${l}</option>`)}</select>
        </div><div class="panel">${list.length ? jobsTable(list, true) : html`<div class="empty">No jobs.</div>`}</div>`);
    },
  };
  function jobsTable(jobs, showHost) {
    return html`<div class="table-wrap"><table><thead><tr><th>Status</th><th>Job</th><th>Target</th>${showHost && S.hostsCount > 1 ? html`<th>Host</th>` : ""}<th>Origin</th><th>Started</th><th class="num">Duration</th></tr></thead><tbody>
      ${jobs.map((j) => html`<tr class="click" data-action="open-job" data-id="${j.id}">
        <td>${jobBadge(j.status)}</td><td><b>${JOBNAMES[j.type] || j.type}</b><div class="small faint ellipsis mw-340">${j.progress || ""}</div></td>
        <td class="small">${jobTarget(j)}</td>${showHost && S.hostsCount > 1 ? html`<td class="small">${hostName(j.host_id)}</td>` : ""}
        <td class="small">${j.origin === "user" ? j.requested_by || "user" : j.origin}</td><td class="small nowrap" title="${fmtTime(j.created_at)}">${ago(j.created_at)}</td>
        <td class="num small">${j.started_at ? fmtDur((j.finished_at || nowS()) - j.started_at) : "—"}</td></tr>`)}</tbody></table></div>`;
  }

  async function openJob(id) {
    S.jobModal = { id, job: null, follow: true };
    openModal(html`<div class="modal-h"><h2 id="jm-title">Job</h2><span id="jm-status"></span><button class="ghost icon right" data-action="close-overlay">${icon("x")}</button></div>
      <div class="modal-b"><div id="jm-meta" class="small muted mb"></div><pre class="code log" id="jm-log">loading…</pre></div>
      <div class="modal-f" id="jm-foot"><button data-action="close-overlay">Close</button></div>`, "wide");
    await refreshJobModal();
  }
  async function refreshJobModal() {
    const m = S.jobModal;
    if (!m) return;
    try {
      const j = await GET(`/api/jobs/${encodeURIComponent(m.id)}`);
      m.job = j;
      if (!$("#jm-log")) return;
      setHTML($("#jm-title"), html`${JOBNAMES[j.type] || j.type} · ${jobTarget(j)}`);
      setHTML($("#jm-status"), jobBadge(j.status));
      setHTML($("#jm-meta"), html`${hostName(j.host_id)} · requested by ${j.origin === "user" ? j.requested_by || "user" : j.origin} · ${fmtTime(j.created_at)}${j.started_at ? ` · ${fmtDur((j.finished_at || nowS()) - j.started_at)}` : ""}${j.progress ? html`<div class="mt"><b>${j.progress}</b></div>` : ""}`);
      const pre = $("#jm-log");
      const atBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 40;
      pre.textContent = j.log || (isActive(j.status) ? "waiting for output…" : "(no output)");
      if (atBottom) pre.scrollTop = pre.scrollHeight;
      setHTML($("#jm-foot"), html`${j.status === "queued" ? html`<button class="danger" data-action="cancel-job" data-id="${j.id}">Cancel</button>` : ""}<button data-action="close-overlay">Close</button>`);
      if (!isActive(j.status) && m.timer) { clearInterval(m.timer); m.timer = null; }
      if (isActive(j.status) && !m.timer) m.timer = setInterval(refreshJobModal, 1500);
    } catch (e) { fail(e); }
  }

  // =================================================================== settings
  PAGES.settings = {
    live: false,
    enter() { setHTML($("#page"), html`<div id="page-body"><div class="empty"><div class="spinner"></div></div></div>`); loadPage(true); },
    async load() {
      const [s, info, sess] = await Promise.all([GET("/api/settings"), GET("/api/server-info"), GET("/api/sessions")]);
      S.settings = s; S.serverInfo = info; S.sessions = sess.sessions;
    },
    render() {
      const tabs = [["schedule", "Schedule"], ["updates", "Updates"], ["scanner", "Scanning"], ["notifications", "Notifications"], ["registries", "Registries"], ["account", "Account"], ["about", "About"]];
      setHTML($("#page-body"), html`<div class="settings-nav seg">${tabs.map(([id, l]) => html`<button class="${S.settingsTab === id ? "on" : ""}" data-action="settings-tab" data-tab="${id}">${l}</button>`)}</div>
        <div id="settings-body">${SETTINGS[S.settingsTab]()}</div>`);
    },
  };
  const gp = (o, path) => path.split(".").reduce((a, k) => (a == null ? undefined : a[k]), o);
  const F = {
    text: (p, label, opts = {}) => html`<label class="field"><span>${label}</span><input data-path="${p}" type="${opts.type || "text"}" value="${gp(S.settings, p) ?? ""}" placeholder="${opts.ph || ""}" ${opts.ac ? raw(`autocomplete="${opts.ac}"`) : ""}>${opts.help ? html`<small>${opts.help}</small>` : ""}</label>`,
    num: (p, label, opts = {}) => html`<label class="field"><span>${label}</span><input data-path="${p}" data-num="1" type="number" step="${opts.step || 1}" min="${opts.min ?? 0}" value="${gp(S.settings, p) ?? ""}">${opts.help ? html`<small>${opts.help}</small>` : ""}</label>`,
    secret: (p, label, opts = {}) => { const v = gp(S.settings, p); return html`<label class="field"><span>${label}</span><input data-path="${p}" type="password" autocomplete="new-password" value="${v === "__unchanged__" ? "__unchanged__" : v || ""}" placeholder="${opts.ph || ""}">${html`<small>${v === "__unchanged__" ? "stored encrypted - leave as is to keep" : opts.help || ""}</small>`}</label>`; },
    select: (p, label, options, opts = {}) => html`<label class="field"><span>${label}</span><select data-path="${p}">${options.map(([v, l]) => html`<option value="${v}" ${String(gp(S.settings, p)) === String(v) ? raw("selected") : ""}>${l}</option>`)}</select>${opts.help ? html`<small>${opts.help}</small>` : ""}</label>`,
    check: (p, label, help) => html`<div class="field"><label class="check"><input type="checkbox" data-path="${p}" ${gp(S.settings, p) ? raw("checked") : ""}> ${label}</label>${help ? html`<small>${help}</small>` : ""}</div>`,
    days: (p, label) => { const v = gp(S.settings, p) || []; return html`<div class="field"><span>${label}</span><div class="days">${["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].map((d, i) => html`<label><input type="checkbox" data-days="${p}" value="${i}" ${v.includes(i) ? raw("checked") : ""}>${d}</label>`)}</div></div>`; },
  };
  const saveBar = (section) => html`<div class="row mt-lg"><button class="primary" data-action="save-settings" data-section="${section}">Save</button></div>`;
  const SETTINGS = {
    schedule: () => html`<div class="panel" data-section="schedule"><div class="panel-h"><h2>Check schedule</h2></div><div class="panel-b">
      <p class="muted">How often every host checks its containers: registry digests, newer tags, vulnerability scans and configuration audit. Auto-updates run after a check, inside the maintenance window.</p>
      <div class="form-grid mt">
        ${F.select("schedule.mode", "Mode", [["interval", "Every N minutes"], ["daily", "Daily at a fixed time"], ["manual", "Manual only"]])}
        ${(() => { const presets = [[60, "every hour"], [180, "every 3 hours"], [360, "every 6 hours"], [720, "every 12 hours"], [1440, "every 24 hours"]]; const cur = gp(S.settings, "schedule.interval_minutes"); if (!presets.some(([v]) => v === cur)) presets.push([cur, `custom (${cur} min)`]); return F.select("schedule.interval_minutes", "Interval", presets, { help: "used in interval mode" }); })()}
        ${F.num("schedule.interval_minutes", "Custom interval (minutes)", { min: 5, help: "minimum 5 minutes" })}
        ${F.text("schedule.time", "Daily time", { type: "time", help: "used in daily mode (host time zone, TZ variable)" })}
        ${F.days("schedule.days", "Days (daily mode)")}
        ${F.num("hosts.offline_minutes", "Host offline alert after (minutes)", { min: 2 })}
      </div>${saveBar("schedule,hosts")}</div></div>`,
    updates: () => html`<div class="panel" data-section="updates"><div class="panel-h"><h2>Update policy</h2></div><div class="panel-b">
      <div class="form-grid">
        ${F.select("updates.default_policy", "Default policy", [["notify", "Notify only (manual updates)"], ["auto", "Auto-update"], ["ignore", "Ignore"]], { help: "per project/container overrides on the Environments page; label shipshape.policy also works" })}
        ${F.num("updates.min_age_hours", "Cooldown before auto-update (hours)", { step: 0.5, help: "only auto-apply images that have been public this long - protects against broken or malicious releases" })}
        ${F.select("updates.self_update", "Shipshape self-update", [["notify", "Notify, update manually"], ["auto", "Automatic (in maintenance window)"], ["off", "Off"]], { help: "updates Shipshape itself via a short-lived helper container" })}
      </div>
      <h3 class="section-title">Maintenance window for automatic updates</h3>
      <div class="form-grid">${F.check("updates.window.enabled", "Only auto-update inside the window", "manual updates are always possible")}
        ${F.text("updates.window.start", "From", { type: "time" })}${F.text("updates.window.end", "To", { type: "time" })}${F.days("updates.window.days", "Days")}</div>
      <h3 class="section-title">Safety</h3>
      <div class="form-grid">
        ${F.check("updates.rollback", "Roll back automatically when the new container fails", "health check / crash loop / exit detection")}
        ${F.num("updates.verify_timeout", "Verification timeout (seconds)", { min: 15 })}
        ${F.num("updates.stable_seconds", "Must run stable for (seconds)", { min: 3, help: "for containers without a healthcheck" })}
        ${F.check("updates.prune", "Remove the previous image after a verified update")}
        ${F.check("updates.newer_tags", "Detect newer version tags (e.g. 1.25 → 1.27)", "informational - tags are never changed automatically")}
        ${F.check("scanner.scan_candidates", "Scan new images in the registry before updating", "shows how many CVEs an update fixes or introduces (downloads the image layers)")}
        ${F.check("updates.block_if_worse", "Skip auto-update if the new image has more critical/high CVEs", "requires the option above")}
      </div>${saveBar("updates,scanner")}</div></div>`,
    scanner: () => html`<div class="panel" data-section="scanner"><div class="panel-h"><h2>Vulnerability scanning</h2></div><div class="panel-b">
      <div class="form-grid">
        ${F.check("scanner.enabled", "Scan images with Trivy")}
        ${F.num("scanner.rescan_hours", "Re-scan unchanged images every (hours)", { min: 1, help: "new CVEs are published daily - 24h is a good default" })}
        ${F.check("scanner.scan_stopped", "Also scan images of stopped containers")}
        ${F.check("scanner.java_db", "Scan Java dependencies (JAR files)", "downloads the additional Java index database")}
        ${F.num("scanner.timeout_minutes", "Timeout per image (minutes)", { min: 1 })}
        ${F.text("scanner.db_repository", "Vulnerability DB mirror (optional)", { ph: "mirror.gcr.io/aquasec/trivy-db:2", help: "OCI repository for air-gapped or rate-limited setups" })}
      </div>
      <h3 class="section-title">Exploit intelligence</h3>
      <div class="form-grid">
        ${F.check("enrichment.kev", "Flag CISA Known Exploited Vulnerabilities", "vulnerabilities attackers are using right now")}
        ${F.check("enrichment.epss", "Fetch EPSS exploit probability scores", "FIRST.org - probability of exploitation in the next 30 days")}
        ${F.check("enrichment.eol", "Check runtimes and apps for end-of-life", "Node.js, Python, PHP, Java, PostgreSQL, MySQL, Redis, nginx, Nextcloud ... (endoflife.date)")}
      </div>${saveBar("scanner,enrichment")}</div></div>`,
    notifications: () => html`<div data-section="notifications">
      <div class="panel"><div class="panel-h"><h2>What to notify</h2></div><div class="panel-b">
        <p class="muted">Shipshape remembers what it reported - each finding is sent once, not on every scan.</p>
        <div class="form-grid mt">
          ${F.check("notifications.events.vulns", "New vulnerabilities")}
          ${F.select("notifications.events.min_severity", "Minimum severity", [["CRITICAL", "Critical"], ["HIGH", "High and above"], ["MEDIUM", "Medium and above"], ["LOW", "All"]])}
          ${F.num("notifications.events.min_cvss", "Minimum CVSS score", { step: 0.1, help: "0 = use severity only" })}
          ${F.check("notifications.events.only_fixable", "Only vulnerabilities with a fix available")}
          ${F.check("notifications.events.kev_always", "Always notify actively exploited (KEV) vulnerabilities")}
          ${F.check("notifications.events.eol", "Software reaching end-of-life (runtimes, databases, apps)")}
          ${F.check("notifications.events.updates", "New image updates available")}
          ${F.check("notifications.events.newer_tags", "Newer version tags")}
          ${F.check("notifications.events.update_results", "Update results (success, failure, rollback)")}
          ${F.check("notifications.events.host_offline", "Host offline / back online")}
          ${F.check("notifications.events.errors", "Errors (Docker unreachable, failed checks)")}
          ${F.text("notifications.portal_url", "Portal URL for links", { ph: "https://shipshape.example.lan", help: "added to messages so you can jump straight into the portal" })}
        </div></div></div>
      <div class="panel"><div class="panel-h"><h2>E-mail (SMTP)</h2><button class="sm right" data-action="test-notify" data-channel="email">Send test</button></div><div class="panel-b form-grid">
        ${F.check("notifications.email.enabled", "Enabled")}
        ${F.text("notifications.email.host", "SMTP server", { ph: "smtp.example.com" })}
        ${F.num("notifications.email.port", "Port", { min: 1 })}
        ${F.select("notifications.email.security", "Security", [["starttls", "STARTTLS (587)"], ["ssl", "SSL/TLS (465)"], ["none", "None (25, trusted networks only)"]])}
        ${F.text("notifications.email.username", "Username", { ac: "off" })}
        ${F.secret("notifications.email.password", "Password")}
        ${F.text("notifications.email.from", "From", { ph: "shipshape@example.com" })}
        ${F.text("notifications.email.to", "To", { ph: "you@example.com, ops@example.com" })}
      </div></div>
      <div class="panel"><div class="panel-h"><h2>Telegram</h2><button class="sm right" data-action="test-notify" data-channel="telegram">Send test</button></div><div class="panel-b form-grid">
        ${F.check("notifications.telegram.enabled", "Enabled")}
        ${F.secret("notifications.telegram.bot_token", "Bot token", { help: "create a bot with @BotFather" })}
        ${F.text("notifications.telegram.chat_id", "Chat ID", { help: "your user/group id; send /start to the bot first" })}
        ${F.text("notifications.telegram.thread_id", "Topic (thread) ID", { help: "optional, for forum groups" })}
      </div></div>
      <div class="panel"><div class="panel-h"><h2>Webhook</h2><button class="sm right" data-action="test-notify" data-channel="webhook">Send test</button></div><div class="panel-b form-grid">
        ${F.check("notifications.webhook.enabled", "Enabled")}
        ${F.select("notifications.webhook.format", "Format", [["json", "Generic JSON"], ["discord", "Discord"], ["slack", "Slack / Mattermost"], ["ntfy", "ntfy"], ["gotify", "Gotify"]])}
        ${F.secret("notifications.webhook.url", "URL", { help: "e.g. https://ntfy.sh/my-topic or https://gotify.lan/message" })}
        ${F.secret("notifications.webhook.token", "Token", { help: "optional bearer token / Gotify app token" })}
      </div></div>${saveBar("notifications")}<p class="small faint">Save before sending a test - tests use the stored settings.</p></div>`,
    registries: () => html`<div class="panel" data-section="registries"><div class="panel-h"><h2>Registry credentials</h2><button class="sm right" data-action="add-registry">${icon("plus")} Add</button></div><div class="panel-b">
      <p class="muted">Needed for private images, and recommended for Docker Hub to avoid anonymous rate limits. Used for digest checks, pulls and candidate scans; passwords are stored encrypted and sent only to your own agents.</p>
      <div id="reg-rows" class="col mt">${(S.settings.registries || []).map((r, i) => regRow(r, i))}</div>
      ${(S.settings.registries || []).length ? "" : html`<p class="faint small" id="reg-empty">No credentials configured.</p>`}
      ${saveBar("registries")}</div></div>`,
    account: () => html`<div class="panel"><div class="panel-h"><h2>Change password</h2></div><div class="panel-b">
      ${S.session.auth_disabled ? html`<p class="muted">Authentication is disabled.</p>` : html`<form id="pw-form" class="form-grid">
        <label class="field"><span>Current password</span><input name="current" type="password" autocomplete="current-password" required></label>
        <label class="field"><span>New password</span><input name="new" type="password" minlength="10" autocomplete="new-password" required></label>
        <label class="field"><span>Repeat</span><input name="new2" type="password" minlength="10" autocomplete="new-password" required></label>
        <div class="field"><span>&nbsp;</span><button class="primary" type="submit">Change password</button></div></form><p class="small faint mt">Changing the password signs out all other sessions.</p>`}</div></div>
      <div class="panel"><div class="panel-h"><h2>Active sessions</h2></div><div class="panel-b">${(S.sessions || []).length ? html`<table><thead><tr><th>Address</th><th>Browser</th><th>Last seen</th><th>Created</th></tr></thead><tbody>${S.sessions.map((s) => html`<tr><td class="mono small">${s.ip}</td><td class="small ellipsis mw-380">${s.user_agent}</td><td class="small">${ago(s.last_seen)}</td><td class="small">${fmtTime(s.created_at)}</td></tr>`)}</tbody></table>` : html`<span class="muted">—</span>`}</div></div>`,
    about: () => { const i = S.serverInfo; return html`<div class="panel"><div class="panel-h"><h2>About Shipshape</h2></div><div class="panel-b kv">
      <div>Version</div><div>${i.version}</div><div>Mode</div><div>${i.mode}</div><div>Agents</div><div>${i.agents_enabled ? "enabled" : "disabled (standalone)"}</div>
      ${i.tls ? html`<div>Agent TLS fingerprint</div><div class="mono small break">${i.tls.fingerprint}</div>` : ""}
      <div>Vulnerability data</div><div>Trivy (Aqua Security), CISA KEV, FIRST EPSS</div></div></div>
      <div class="panel"><div class="panel-h"><h2>Container labels</h2></div><div class="panel-b"><p class="muted">Configure containers directly in your compose files:</p>
        <pre class="code">labels:\n  shipshape.policy: auto     # auto | notify | ignore\n  shipshape.scan: "false"    # exclude from vulnerability scanning</pre></div></div>`; },
  };
  const regRow = (r, i) => html`<div class="row wrap" data-reg-row="${i}">
    <input data-reg="registry" placeholder="registry (docker.io, ghcr.io, registry.lan:5000)" value="${r.registry || ""}" class="f-220">
    <input data-reg="username" placeholder="username" value="${r.username || ""}" autocomplete="off" class="f-160">
    <input data-reg="password" type="password" placeholder="password / token" value="${r.password || ""}" autocomplete="new-password" class="f-180">
    <button class="sm ghost danger" data-action="remove-registry">${icon("x")}</button></div>`;

  function collectSection(root) {
    const out = {};
    const setp = (path, value) => { const ks = path.split("."); let o = out; ks.slice(0, -1).forEach((k) => { o = o[k] = o[k] || {}; }); o[ks[ks.length - 1]] = value; };
    $$("[data-path]", root).forEach((el) => {
      let v;
      if (el.type === "checkbox") v = el.checked;
      else if (el.dataset.num) { if (el.value === "") return; v = Number(el.value); }
      else v = el.value;
      setp(el.dataset.path, v);
    });
    const dayPaths = new Set($$("[data-days]", root).map((el) => el.dataset.days));
    dayPaths.forEach((p) => setp(p, $$(`[data-days="${p}"]`, root).filter((el) => el.checked).map((el) => Number(el.value))));
    if ($("[data-reg-row]", root) || root.dataset.section === "registries") {
      out.registries = $$("[data-reg-row]", root).map((row) => ({ registry: $('[data-reg="registry"]', row).value.trim(), username: $('[data-reg="username"]', row).value.trim(), password: $('[data-reg="password"]', row).value }))
        .filter((r) => r.registry);
    }
    return out;
  }

  // =================================================================== modals
  function openModal(content, cls = "") {
    setHTML($("#overlay-root"), html`<div class="overlay" data-action="overlay-bg"><div class="modal-wrap"><div class="modal ${cls}" role="dialog" aria-modal="true">${content}</div></div></div>`);
    const first = $("#overlay-root input:not([type=hidden]), #overlay-root select, #overlay-root textarea");
    if (first) first.focus();
  }
  function closeOverlay() {
    if (S.jobModal && S.jobModal.timer) clearInterval(S.jobModal.timer);
    S.jobModal = null; S.drawer = null; S.summary = null;
    setHTML($("#overlay-root"), "");
  }
  function confirmModal(title, body, okLabel, danger = false) {
    return new Promise((resolve) => {
      openModal(html`<div class="modal-h"><h2>${title}</h2></div><div class="modal-b">${body}</div>
        <div class="modal-f"><button data-action="modal-cancel">Cancel</button><button class="${danger ? "danger solid" : "primary"}" data-action="modal-ok">${okLabel}</button></div>`);
      S.modalResolve = resolve;
    });
  }
  function promptModal(title, label, value = "") {
    return new Promise((resolve) => {
      openModal(html`<div class="modal-h"><h2>${title}</h2></div><div class="modal-b"><label class="field"><span>${label}</span><input id="prompt-input" value="${value}"></label></div>
        <div class="modal-f"><button data-action="modal-cancel">Cancel</button><button class="primary" data-action="modal-ok">OK</button></div>`);
      S.modalResolve = (ok) => resolve(ok ? $("#prompt-input").value : null);
    });
  }

  function findEnv(hostId, envId) {
    const pools = [S.envs || [], (S.drawer && S.drawer.data && S.drawer.data.environment) ? [S.drawer.data.environment] : []];
    for (const p of pools) { const e = p.find((x) => x.host_id === hostId && x.id === envId); if (e) return e; }
    return null;
  }

  async function updateEnvFlow(hostId, envId, onlyService, rebuild = false) {
    let e = findEnv(hostId, envId);
    if (!e) { try { e = (await GET(`/api/environment?${qs({ host: hostId, env: envId })}`)).environment; } catch (err) { return fail(err); } }
    const candidates = e.containers.filter((c) => (onlyService ? c.service === onlyService || c.name === onlyService : true));
    const actionable = candidates.filter((c) => c.update.actionable || rebuild);
    const blocked = actionable.some((c) => c.update.blocked);
    const compose = e.kind === "compose";
    openModal(html`<div class="modal-h"><h2>${rebuild ? "Rebuild" : "Update"} ${e.name}</h2><span class="tag">${e.host_name}</span></div><div class="modal-b">
      ${compose ? html`<p class="muted">Selected services are pulled and recreated with <span class="kbd">docker compose up -d --no-deps</span>. Other services keep running.</p>`
        : html`<p class="muted">The container is recreated from the new image with identical settings (volumes, networks, ports, labels).</p>`}
      <div class="col mt">${candidates.map((c) => html`<label class="check panel pad-tight"><input type="checkbox" data-svc="${c.service || c.name}" ${actionable.includes(c) ? raw("checked") : ""} ${compose ? "" : raw("disabled")}>
        <div class="grow"><b>${c.service || c.name}</b> <span class="img-ref">${c.image_ref}</span>
          <div class="small">${updBadge(c.update)} ${c.update.candidate ? html`<span class="muted">new image fixes ${c.update.candidate.fixed ?? "?"} / adds ${c.update.candidate.introduced ?? "?"} CVEs</span>` : ""} ${chips(c.vulns.counts)}</div></div></label>`)}</div>
      <div class="callout mt small">${icon("shield")} Health is verified after the update${(S.settings && S.settings.updates && !S.settings.updates.rollback) ? "" : "; on failure the previous container/image is restored automatically"}.</div>
      ${blocked ? html`<label class="check mt"><input type="checkbox" id="upd-force"> Retry a digest that was rolled back before</label>` : ""}
      ${actionable.some((c) => c.update.candidate == null) && !rebuild ? html`<p class="small faint mt">Tip: "Scan new version" shows the CVE delta before updating.</p>` : ""}
    </div><div class="modal-f">
      ${!rebuild && actionable[0] && !actionable[0].update.candidate ? html`<button class="ghost" data-action="scan-candidate" data-host="${hostId}" data-ref="${actionable[0].image_ref}">${icon("scan")} Scan new version</button>` : ""}
      <button data-action="modal-cancel">Cancel</button><button class="primary" data-action="modal-ok">${icon("download")} ${rebuild ? "Rebuild" : "Update"}</button></div>`);
    S.modalResolve = async (ok) => {
      if (!ok) return;
      const services = compose ? $$("[data-svc]").filter((x) => x.checked).map((x) => x.dataset.svc) : undefined;
      if (compose && !services.length) { toast("Select at least one service", "err"); return; }
      const params = { env: envId, force: !!($("#upd-force") && $("#upd-force").checked) };
      if (compose) params.services = services;
      if (rebuild) params.rebuild = true;
      try { const r = await POST("/api/jobs", { host: hostId, type: "update", params }); closeOverlay(); openJob(r.jobs[0].id); } catch (err) { fail(err); }
    };
  }

  async function bulkUpdateFlow() {
    const envs = (S.envs || []).filter((e) => e.update_count && e.host_online && !e.is_self);
    openModal(html`<div class="modal-h"><h2>Update ${plural(envs.length, "environment")}</h2></div><div class="modal-b">
      <p class="muted">Each environment becomes its own job, processed one at a time per host with health verification and rollback.</p>
      <div class="col mt">${envs.map((e) => html`<label class="check"><input type="checkbox" data-bulk="${e.host_id}|${e.id}" checked> <b>${e.name}</b> <span class="muted small">${S.hostsCount > 1 ? e.host_name + " · " : ""}${plural(e.update_count, "update")}</span></label>`)}</div>
    </div><div class="modal-f"><button data-action="modal-cancel">Cancel</button><button class="primary" data-action="modal-ok">Start updates</button></div>`);
    S.modalResolve = async (ok) => {
      if (!ok) return;
      const picks = $$("[data-bulk]").filter((x) => x.checked).map((x) => x.dataset.bulk.split("|"));
      closeOverlay();
      let n = 0;
      for (const [host, env] of picks) {
        const e = envs.find((x) => x.host_id === host && x.id === env);
        const params = { env };
        if (e && e.kind === "compose") params.services = e.containers.filter((c) => c.update.actionable).map((c) => c.service).filter(Boolean);
        try { await POST("/api/jobs", { host, type: "update", params }); n++; } catch (err) { fail(err); }
      }
      toast(`${n} update job(s) queued`, "ok");
      location.hash = "#/activity";
    };
  }

  function ignoreFlow(vulnId, repo) {
    openModal(html`<div class="modal-h"><h2>Accept risk · <span class="mono">${vulnId}</span></h2></div><div class="modal-b col gap-lg">
      <p class="muted">Accepted vulnerabilities are hidden from counts and notifications. Use an expiry so the decision gets revisited.</p>
      <label class="field"><span>Scope</span><select id="ig-scope"><option value="*">All images</option>${repo ? html`<option value="${repo}" selected>Only ${repo}</option>` : ""}</select></label>
      <label class="field"><span>Reason</span><input id="ig-reason" placeholder="e.g. not reachable - feature disabled"></label>
      <label class="field"><span>Expires</span><select id="ig-days"><option value="30">in 30 days</option><option value="90" selected>in 90 days</option><option value="365">in 1 year</option><option value="">never</option></select></label>
    </div><div class="modal-f"><button data-action="modal-cancel">Cancel</button><button class="primary" data-action="modal-ok">Accept risk</button></div>`);
    S.modalResolve = async (ok) => {
      if (!ok) return;
      try {
        await POST("/api/ignores", { vuln_id: vulnId, scope: $("#ig-scope").value, reason: $("#ig-reason").value, days: $("#ig-days").value || null });
        toast("Marked as accepted", "ok"); closeOverlay(); loadPage();
      } catch (e) { fail(e); }
    };
  }

  async function addHostFlow() {
    const name = await promptModal("Add host", "Name of the Docker host / NAS", "");
    if (!name) { closeOverlay(); return; }
    try { const r = await POST("/api/hosts", { name }); showTokenModal(`Connect ${name}`, r); loadPage(); } catch (e) { fail(e); }
  }
  // =================================================================== text summary
  const SUMMARY_SEV = [["HIGH", "Critical and high"], ["CRITICAL", "Critical only"], ["MEDIUM", "Medium and up"], ["LOW", "All severities"]];
  function summaryFlow(hostId, envId) {
    S.drawer = null; // the modal replaces the drawer; stop it from re-rendering on top
    S.summary = { host: hostId || "", env: envId || "", min_severity: "HIGH", prompt: true, text: "", loading: true, error: null };
    const m = S.summary;
    const e = envId ? findEnv(hostId, envId) : null;
    const hosts = Object.values(S.hostsMap || {});
    const scope = envId
      ? html`<span class="tag">${e ? `${e.name} · ${e.host_name}` : envId}</span>`
      : hosts.length > 1
        ? html`<label class="field"><span>Scope</span><select data-change="summary-opt" data-key="host"><option value="">All hosts</option>${hosts.map((h) => html`<option value="${h.id}">${h.name}</option>`)}</select></label>`
        : "";
    openModal(html`<div class="modal-h"><h2>Summary${envId ? "" : " of all issues"}</h2>${envId ? scope : ""}</div><div class="modal-b">
      <p class="small muted">Plain text (Markdown) to paste into an AI assistant, a ticket or a chat. It holds host, container and image names, versions, CVEs, end-of-life software and configuration findings - no labels, environment values, compose file contents or secrets.</p>
      <div class="row wrap mb">
        ${envId ? "" : scope}
        <label class="field"><span>CVEs to list</span><select data-change="summary-opt" data-key="min_severity">${SUMMARY_SEV.map(([v, l]) => html`<option value="${v}" ${m.min_severity === v ? raw("selected") : ""}>${l}</option>`)}</select></label>
        <label class="check self-end"><input type="checkbox" data-change="summary-opt" data-key="prompt" ${m.prompt ? raw("checked") : ""}> Start with instructions for an AI assistant</label>
      </div>
      <textarea id="summary-text" class="summary-text" readonly rows="18" spellcheck="false" aria-label="Summary text"></textarea>
      <div class="small muted mt" id="summary-meta"></div>
    </div><div class="modal-f"><button data-action="close-overlay">Close</button><button data-action="summary-download">${icon("download")}Download .md</button><button class="primary" data-action="summary-copy">${icon("copy")}Copy</button></div>`, "wide");
    loadSummary();
  }
  const summaryQuery = (m, extra = {}) => qs({ host: m.host, env: m.env, min_severity: m.min_severity, prompt: m.prompt ? "true" : "", ...extra });
  async function loadSummary() {
    const m = S.summary;
    if (!m) return;
    const ta = $("#summary-text"), meta = $("#summary-meta");
    if (ta) ta.value = "Loading…";
    try {
      const r = await GET(`/api/summary?${summaryQuery(m)}`);
      if (S.summary !== m) return;
      m.text = r.text; m.error = null;
    } catch (e) { m.text = ""; m.error = e.message; }
    if (!$("#summary-text")) return;
    $("#summary-text").value = m.error ? `Could not build the summary: ${m.error}` : m.text;
    if (meta) meta.textContent = m.error ? "" : `${m.text.length.toLocaleString()} characters, about ${Math.ceil(m.text.length / 4).toLocaleString()} tokens`;
  }
  async function copyText(text, fallbackEl) {
    try {
      if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(text); return true; }
    } catch (e) { /* fall through */ }
    // plain HTTP (the usual NAS setup) has no clipboard API: copy from a selected textarea instead
    let ta = fallbackEl && fallbackEl.tagName === "TEXTAREA" ? fallbackEl : null, tmp = null;
    if (!ta) { tmp = ta = document.createElement("textarea"); ta.value = text; ta.className = "offscreen"; document.body.appendChild(ta); }
    ta.focus(); ta.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    if (tmp) tmp.remove();
    return ok;
  }

  function showTokenModal(title, r) {
    openModal(html`<div class="modal-h"><h2>${title}</h2></div><div class="modal-b">
      <div class="callout warn mb small">The token is shown only once. Store it like a password.</div>
      <p>Run this on the host (e.g. as a project in Synology Container Manager or QNAP Container Station):</p>
      <div class="copy-box"><pre class="code" id="snippet">${r.compose}</pre><button class="sm" data-action="copy" data-target="snippet">${icon("copy")} Copy</button></div>
      <p class="small muted mt">The agent connects out to <span class="mono">${r.server_url}</span> - adjust the address if the host reaches the server under another name. No port needs to be opened on the host.</p>
    </div><div class="modal-f"><button class="primary" data-action="close-overlay">Done</button></div>`, "wide");
  }

  // =================================================================== actions
  const ACTIONS = {
    reload: () => location.reload(),
    menu: () => $("#sidebar").classList.toggle("open"),
    theme: () => { const t = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light"; document.documentElement.setAttribute("data-theme", t); try { localStorage.setItem("shipshape-theme", t); } catch (e) { /* */ } },
    logout: async () => { try { await POST("/api/auth/logout"); } catch (e) { /* */ } S.session = null; location.hash = ""; boot(); },
    "check-all": async () => { try { const r = await POST("/api/jobs", { host: "all", type: "check" }); toast(`Check started on ${plural(r.jobs.length, "host")}`, "ok"); poll(); } catch (e) { fail(e); } },
    "check-host": async (el) => { try { await POST("/api/jobs", { host: el.dataset.host, type: "check" }); toast("Check queued", "ok"); poll(); } catch (e) { fail(e); } },
    "refresh-host": async (el) => { try { await POST("/api/jobs", { host: el.dataset.host, type: "refresh" }); toast("Refresh queued", "ok"); poll(); } catch (e) { fail(e); } },
    "toggle-env": (el, ev) => { if (ev.target.closest("[data-stop]")) return; const uid = el.dataset.uid; S.open.has(uid) ? S.open.delete(uid) : S.open.add(uid); PAGES.environments.render(); },
    "open-env": (el, ev) => { ev.preventDefault(); openEnv(el.dataset.host, el.dataset.env); },
    "update-env": (el) => updateEnvFlow(el.dataset.host, el.dataset.env, el.dataset.services || null),
    "rebuild-env": (el) => updateEnvFlow(el.dataset.host, el.dataset.env, null, true),
    "bulk-update": () => bulkUpdateFlow(),
    "self-update": async (el) => {
      const ok = await confirmModal("Update Shipshape", html`<p>Shipshape pulls its new image and starts a short-lived helper container that recreates the Shipshape container. The portal is unavailable for a few seconds and the result appears in Activity afterwards.</p><p class="muted small">If the new version does not start, the helper restores the previous container.</p>`, "Update now");
      if (!ok) return;
      try { const r = await POST("/api/jobs", { host: el.dataset.host, type: "self_update" }); closeOverlay(); openJob(r.jobs[0].id); } catch (e) { fail(e); }
    },
    "scan-image": async (el) => { try { await POST("/api/jobs", { host: el.dataset.host, type: "scan", params: { image_ids: [el.dataset.image], force: true } }); toast("Scan queued", "ok"); poll(); } catch (e) { fail(e); } },
    "scan-candidate": async (el) => { try { const r = await POST("/api/jobs", { host: el.dataset.host, type: "scan_candidate", params: { ref: el.dataset.ref } }); closeOverlay(); openJob(r.jobs[0].id); } catch (e) { fail(e); } },
    "show-vulns": (el, ev) => { ev.preventDefault(); showImageVulns(el.dataset.host, el.dataset.image, el.dataset.name); },
    "open-job": (el) => openJob(el.dataset.id),
    "cancel-job": async (el) => { try { await POST(`/api/jobs/${encodeURIComponent(el.dataset.id)}/cancel`); refreshJobModal(); } catch (e) { fail(e); } },
    "close-overlay": () => closeOverlay(),
    "overlay-bg": (el, ev) => { if (ev.target === el || ev.target.classList.contains("modal-wrap")) { if (S.modalResolve) { const r = S.modalResolve; S.modalResolve = null; r(false); } closeOverlay(); } },
    "modal-ok": () => { const r = S.modalResolve; S.modalResolve = null; if (r) r(true); },
    "modal-cancel": () => { const r = S.modalResolve; S.modalResolve = null; if (r) r(false); closeOverlay(); },
    "drawer-tab": (el) => { S.drawer.tab = el.dataset.tab; renderDrawer(); },
    "ignore-vuln": (el) => ignoreFlow(el.dataset.vuln, el.dataset.repo),
    unignore: async (el) => { try { await DEL(`/api/ignores/${el.dataset.id}`); toast("Restored", "ok"); if (S.drawer) { S.drawer.vulns = {}; refreshDrawer(); } else { closeOverlay(); loadPage(); } } catch (e) { fail(e); } },
    "env-status": (el) => { S.envFilter.status = el.dataset.value; $$("#env-status button").forEach((b) => b.classList.toggle("on", b === el)); PAGES.environments.render(); },
    "vuln-sev": (el) => { const s = S.vulnFilter.sev, v = el.dataset.value; s.has(v) ? s.delete(v) : s.add(v); el.classList.toggle("on", s.has(v)); PAGES.vulnerabilities.render(); },
    "vuln-sort": (el) => { const k = el.dataset.key; S.vulnSort = { key: k, dir: S.vulnSort.key === k ? -S.vulnSort.dir : -1 }; PAGES.vulnerabilities.render(); },
    "vuln-more": () => { S.vulnFilter.limit += 300; PAGES.vulnerabilities.render(); },
    "filter-host": (el) => { S.envFilter.host = el.dataset.host; },
    "add-host": () => addHostFlow(),
    "rename-host": async (el) => { const n = await promptModal("Rename host", "Name", el.dataset.name); closeOverlay(); if (n) { try { await PATCH(`/api/hosts/${el.dataset.host}`, { name: n }); loadPage(); } catch (e) { fail(e); } } },
    "rotate-token": async (el) => {
      const ok = await confirmModal("Issue a new token", html`<p>The current token stops working immediately; update <span class="kbd">AGENT_TOKEN</span> on the host afterwards.</p>`, "Issue token", true);
      if (!ok) return;
      try { const r = await POST(`/api/hosts/${el.dataset.host}/token`); showTokenModal("New agent token", r); } catch (e) { fail(e); }
    },
    "delete-host": async (el) => {
      const ok = await confirmModal(`Remove ${el.dataset.name}?`, html`<p>The host, its policies and queued jobs are removed and its token is revoked. Containers on the host are not touched.</p>`, "Remove", true);
      closeOverlay();
      if (ok) { try { await DEL(`/api/hosts/${el.dataset.host}`); toast("Host removed", "ok"); loadPage(); } catch (e) { fail(e); } }
    },
    "settings-tab": (el) => { S.settingsTab = el.dataset.tab; PAGES.settings.render(); },
    "save-settings": async (el) => {
      const root = el.closest("[data-section]");
      const data = collectSection(root);
      const allowed = el.dataset.section.split(",");
      const body = {};
      allowed.forEach((k) => { if (data[k] !== undefined) body[k] = data[k]; });
      if (body.schedule && $('[data-path="schedule.interval_minutes"][data-num]', root)) {
        const custom = $('[data-path="schedule.interval_minutes"][data-num]', root).value, sel = $('select[data-path="schedule.interval_minutes"]', root).value;
        body.schedule.interval_minutes = Number(custom !== String(gp(S.settings, "schedule.interval_minutes")) ? custom : sel);
      }
      try { S.settings = await PUT("/api/settings", body); toast("Settings saved", "ok"); PAGES.settings.render(); } catch (e) { fail(e); }
    },
    "test-notify": async (el) => { el.disabled = true; try { await POST("/api/settings/test", { channel: el.dataset.channel }); toast(`Test message sent via ${el.dataset.channel}`, "ok"); } catch (e) { fail(e); } finally { el.disabled = false; } },
    "add-registry": () => { const box = $("#reg-rows"); const i = $$("[data-reg-row]").length; box.insertAdjacentHTML("beforeend", rnd(regRow({}, i))); const empty = $("#reg-empty"); if (empty) empty.remove(); },
    "remove-registry": (el) => el.closest("[data-reg-row]").remove(),
    copy: async (el) => { const t = $(`#${el.dataset.target}`).textContent; (await copyText(t)) ? toast("Copied", "ok") : toast("Copy failed - select the text manually", "err"); },
    summary: (el) => summaryFlow(el.dataset.host, el.dataset.env),
    "summary-copy": async () => { const m = S.summary; if (!m || !m.text) return; (await copyText(m.text, $("#summary-text"))) ? toast("Summary copied", "ok") : toast("Copy failed - select the text and press Ctrl+C", "err"); },
    "summary-download": () => { const m = S.summary; if (m) window.location.href = `/api/summary?${summaryQuery(m, { download: "true" })}`; },
  };

  document.addEventListener("click", (ev) => {
    const el = ev.target.closest("[data-action]");
    if (!el) return;
    const fn = ACTIONS[el.dataset.action];
    if (!fn) return;
    if (el.tagName === "A" && el.getAttribute("href") === "#") ev.preventDefault();
    fn(el, ev);
  });

  const CHANGES = {
    policy: async (el) => {
      try { await PUT("/api/policy", { host: el.dataset.host, target: el.dataset.target, policy: el.value || null }); toast(`Policy for ${el.dataset.target.split(":")[1]}: ${el.value || "inherit"}`, "ok"); } catch (e) { fail(e); }
    },
    "drawer-image": async (el) => { S.drawer.image = el.value; renderDrawer(); },
    "summary-opt": (el) => { const m = S.summary; if (!m) return; m[el.dataset.key] = el.type === "checkbox" ? el.checked : el.value; loadSummary(); },
    "vuln-flag": (el) => { S.vulnFilter[el.dataset.flag] = el.checked; PAGES.vulnerabilities.render(); },
    "job-filter": (el) => { S.jobFilter[el.dataset.key] = el.value; PAGES.activity.render(); },
  };
  document.addEventListener("change", (ev) => {
    const el = ev.target;
    if (el.dataset && el.dataset.change && CHANGES[el.dataset.change]) { CHANGES[el.dataset.change](el, ev); return; }
    if (el.id === "env-host") { S.envFilter.host = el.value; PAGES.environments.render(); }
    if (el.id === "vuln-host") { S.vulnFilter.host = el.value; PAGES.vulnerabilities.render(); }
  });
  let inputTimer = null;
  document.addEventListener("input", (ev) => {
    const el = ev.target;
    if (el.id !== "env-q" && el.id !== "vuln-q") return;
    clearTimeout(inputTimer);
    inputTimer = setTimeout(() => {
      if (el.id === "env-q") { S.envFilter.q = el.value; PAGES.environments.render(); }
      else { S.vulnFilter.q = el.value; S.vulnFilter.limit = 200; PAGES.vulnerabilities.render(); }
    }, 150);
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && ev.target.tagName === "INPUT" && ev.target.closest(".modal") && S.modalResolve) {
      ev.preventDefault(); const r = S.modalResolve; S.modalResolve = null; r(true); return;
    }
    if (ev.key === "Escape" && $("#overlay-root").innerHTML) { if (S.modalResolve) { const r = S.modalResolve; S.modalResolve = null; r(false); } closeOverlay(); }
  });

  document.addEventListener("submit", async (ev) => {
    const form = ev.target;
    ev.preventDefault();
    const data = Object.fromEntries(new FormData(form).entries());
    const errEl = $("#auth-err");
    try {
      if (form.id === "login-form") { await POST("/api/auth/login", data); boot(); }
      else if (form.id === "setup-form") {
        if (data.password !== data.password2) throw new Error("Passwords do not match");
        await POST("/api/auth/setup", { token: data.token, username: data.username, password: data.password }); boot();
      } else if (form.id === "pw-form") {
        if (data.new !== data.new2) throw new Error("Passwords do not match");
        await POST("/api/auth/password", { current: data.current, new: data.new }); toast("Password changed", "ok"); form.reset();
      }
    } catch (e) { if (errEl) errEl.textContent = e.message; else fail(e); }
  });
  document.addEventListener("visibilitychange", () => { if (!document.hidden) poll(); });

  boot();
})();
