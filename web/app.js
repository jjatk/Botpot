// Botpot dashboard: plain JS, no build step. Settings come from config.js (written by Terraform).
// Everything shown here can come from an attacker (commands, usernames, passwords...), so all
// data goes through the html`` template, which escapes it.
"use strict";

const cfg = window.BOTPOT_CONFIG;
const app = document.getElementById("app");
const REFRESH_MS = 10000;
let refreshTimer = null;
let signInError = "";

// ---------- safe HTML ----------

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}
class Safe { constructor(s) { this.s = s; } toString() { return this.s; } }
function html(strings, ...values) {
  let out = strings[0];
  values.forEach((v, i) => {
    const part = Array.isArray(v) ? v.map((x) => (x instanceof Safe ? x.s : esc(x))).join("") : v instanceof Safe ? v.s : esc(v);
    out += part + strings[i + 1];
  });
  return new Safe(out);
}

// ---------- sign-in: Cognito managed login, authorization code flow + PKCE ----------

const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const randomString = (n) => b64url(crypto.getRandomValues(new Uint8Array(n)));

function getTokens() {
  try { return JSON.parse(sessionStorage.getItem("botpot_tokens")) || null; } catch { return null; }
}
function saveTokens(t, refreshToken) {
  const tokens = { access: t.access_token, id: t.id_token, refresh: t.refresh_token || refreshToken, expires: Date.now() + (t.expires_in - 60) * 1000 };
  sessionStorage.setItem("botpot_tokens", JSON.stringify(tokens));
  return tokens;
}

async function signIn() {
  const verifier = randomString(48);
  const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  const state = randomString(16);
  sessionStorage.setItem("botpot_pkce", JSON.stringify({ verifier, state, returnTo: location.hash }));
  location.assign(`${cfg.cognitoDomain}/oauth2/authorize?` + new URLSearchParams({
    response_type: "code", client_id: cfg.clientId, redirect_uri: cfg.redirectUri,
    scope: "openid email profile", code_challenge_method: "S256", code_challenge: challenge, state,
  }));
}

function signOut() {
  sessionStorage.removeItem("botpot_tokens");
  location.assign(`${cfg.cognitoDomain}/logout?` + new URLSearchParams({ client_id: cfg.clientId, logout_uri: cfg.redirectUri }));
}

async function tokenRequest(body) {
  const res = await fetch(`${cfg.cognitoDomain}/oauth2/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: cfg.clientId, ...body }),
  });
  if (!res.ok) throw new Error(`Cognito token request failed (${res.status})`);
  return res.json();
}

async function finishSignIn() {
  const params = new URLSearchParams(location.search);
  if (!params.has("code")) return;
  const saved = JSON.parse(sessionStorage.getItem("botpot_pkce") || "{}");
  sessionStorage.removeItem("botpot_pkce");
  history.replaceState(null, "", location.pathname + (saved.returnTo || "#/"));
  if (!saved.verifier || params.get("state") !== saved.state) throw new Error("Sign-in state mismatch; please try again.");
  saveTokens(await tokenRequest({ grant_type: "authorization_code", code: params.get("code"), redirect_uri: cfg.redirectUri, code_verifier: saved.verifier }));
}

async function accessToken() {
  let tokens = getTokens();
  if (!tokens) return null;
  if (Date.now() > tokens.expires) {
    if (!tokens.refresh) { sessionStorage.removeItem("botpot_tokens"); return null; }
    try {
      tokens = saveTokens(await tokenRequest({ grant_type: "refresh_token", refresh_token: tokens.refresh }), tokens.refresh);
    } catch { sessionStorage.removeItem("botpot_tokens"); return null; }
  }
  return tokens.access;
}

function userEmail() {
  const tokens = getTokens();
  if (!tokens?.id) return "";
  try { return JSON.parse(atob(tokens.id.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"))).email || ""; } catch { return ""; }
}

// ---------- API ----------

async function api(path, { auth = true } = {}) {
  const headers = {};
  if (auth) {
    const token = await accessToken();
    if (!token) throw Object.assign(new Error("Please sign in."), { needsSignIn: true });
    headers.Authorization = `Bearer ${token}`;
  }
  const res = await fetch(cfg.apiUrl + path, { headers });
  if (res.status === 401) {
    sessionStorage.removeItem("botpot_tokens");
    throw Object.assign(new Error("Your session expired. Please sign in again."), { needsSignIn: true });
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok && !(path === "/v1/health" && res.status === 503)) throw new Error(body.error || `API error ${res.status}`);
  return body;
}

// ---------- formatting ----------

function ago(iso) {
  if (!iso) return "";
  const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return `${Math.max(s, 0)}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}
const when = (iso) => (iso ? new Date(iso).toLocaleString() : "");
const place = (s) => [s.city, s.country].filter(Boolean).join(", ") || "Unknown";

function loginText(s) {
  if (s.login_success) return html`<span class="mono">${s.username} / ${s.password}</span>`;
  return html`<span class="muted">${s.login_attempts || 0} failed</span>`;
}

// Sessions that ran commands or transferred files get an AI summary when they end.
const didSomething = (s) => Boolean(s.command_count || s.downloads?.length);

function summaryCell(s) {
  switch (s.summary_status) {
    case "done": return html`<span class="clip" title="${s.summary}">${s.summary}</span>`;
    case "pending": return html`<span class="muted">Summarizing…</span>`;
    case undefined: case null: return html`<span class="muted">${didSomething(s) ? (s.closed ? "" : "In progress") : "No commands"}</span>`;
    default: return html`<span class="muted">${s.summary_status.replace("_", " ")}</span>`;
  }
}

// ---------- pages ----------

async function renderHealth() {
  const el = document.getElementById("health");
  try {
    const h = await api("/v1/health", { auth: false });
    const up = h.sensors.filter((s) => s.healthy).length;
    el.innerHTML = html`<span class="status ${h.status === "healthy" ? "good" : "bad"}">${up}/${h.sensors.length} sensors up</span>`;
  } catch {
    el.innerHTML = html`<span class="status bad">API unreachable</span>`;
  }
}

async function pageLive() {
  const [{ sensors }, { sessions }] = await Promise.all([api("/v1/sensors"), api("/v1/sessions?limit=50")]);
  sensors.sort((a, b) => a.region.localeCompare(b.region));
  app.innerHTML = html`
    <section class="card">
      <h2>Sensors</h2>
      <div class="sensors">${sensors.length ? sensors.map((s) => html`
        <div class="sensor">
          <div><strong>${s.region}</strong> <span class="status ${s.healthy ? "good" : "bad"}">${s.healthy ? "up" : "down"}</span></div>
          <div class="muted">last batch ${ago(s.last_seen)} · lag ${s.lag_seconds ?? "?"}s</div>
          <div class="attack mono">ssh -p 2222 root@${s.public_ip}</div>
          <div class="mono">telnet ${s.public_ip} 2223</div>
        </div>`) : html`<p class="muted">No sensor has reported yet. A new sensor needs ~3 minutes to boot.</p>`}
      </div>
    </section>
    <section class="card">
      <h2>Latest sessions <span class="muted">· refreshes every 10 s</span></h2>
      <table>
        <thead><tr><th>Started</th><th>Sensor</th><th>Attacker</th><th>Location</th><th>Proto</th><th>Login</th><th class="num">Cmds</th><th>AI summary</th></tr></thead>
        <tbody>${sessions.map((s) => html`
          <tr class="clickable" data-session="${s.session_id}">
            <td class="nowrap" title="${when(s.start_time)}">${ago(s.start_time)}</td>
            <td class="nowrap">${s.sensor_region}</td>
            <td class="mono nowrap">${s.src_ip}</td>
            <td>${place(s)}</td>
            <td>${s.protocol || ""}</td>
            <td class="nowrap">${loginText(s)}</td>
            <td class="num">${s.command_count || 0}</td>
            <td>${summaryCell(s)}</td>
          </tr>`)}
        </tbody>
      </table>
      ${sessions.length ? "" : html`<p class="muted">No attacks yet. Bots usually find a new sensor within minutes to hours; you can also attack it yourself with the commands above.</p>`}
    </section>`;
  app.querySelectorAll("tr[data-session]").forEach((row) =>
    row.addEventListener("click", () => { location.hash = `#/session/${encodeURIComponent(row.dataset.session)}`; }));
}

function eventText(e) {
  switch (e.kind) {
    case "connect": return html`New ${e.protocol || ""} connection from ${e.src_ip}:${e.src_port}`;
    case "client_version": return html`Client: ${e.version}`;
    case "login_failed": return html`Login failed: ${e.username} / ${e.password}`;
    case "login_success": return html`Login OK: ${e.username} / ${e.password}`;
    case "command": return html`<span class="cmd">$ ${e.input}</span>`;
    case "download": return html`Downloaded ${e.url} (sha256 ${e.shasum})`;
    case "download_failed": return html`Download failed: ${e.url}`;
    case "upload": return html`Uploaded ${e.filename} (sha256 ${e.shasum})`;
    case "tcpip_request": return html`Tried to use the server as a proxy`;
    case "closed": return html`Disconnected`;
    default: return html`${e.kind}`;
  }
}

async function pageSession(id) {
  const s = await api(`/v1/sessions/${encodeURIComponent(id)}`);
  const summary = {
    done: html`<p class="summary">${s.summary}</p><p class="muted">${s.summary_cached ? "Cached: another session ran the same commands and files." : s.summary_model || ""}</p>`,
    pending: html`<p class="muted">Summarizing this session…</p>`,
    quota_exceeded: html`<p class="muted">Today's AI summary limit is used up; this session was not summarized.</p>`,
    error: html`<p class="error">Summary failed: ${s.summary_error}</p>`,
  }[s.summary_status] || html`<p class="muted">${didSomething(s) ? "Summarized when the session ends." : "No commands were run and no files were transferred, so there is nothing to summarize."}</p>`;

  app.innerHTML = html`
    <p><a href="#/">← Live</a></p>
    <section class="card">
      <h2>Session <span class="mono">${s.session_id}</span></h2>
      <dl class="facts">
        <div><dt>Attacker IP</dt><dd class="mono">${s.src_ip}</dd></div>
        <div><dt>Location</dt><dd>${place(s)}</dd></div>
        <div><dt>Sensor</dt><dd>${s.sensor_region} · ${s.protocol || "?"} port ${s.dst_port ?? "?"}</dd></div>
        <div><dt>Client</dt><dd class="mono">${s.client_version || "unknown"}</dd></div>
        <div><dt>Started</dt><dd>${when(s.start_time)}</dd></div>
        <div><dt>Duration</dt><dd>${s.closed ? `${s.duration ?? "?"} s` : "still connected"}</dd></div>
        <div><dt>Login</dt><dd>${loginText(s)} <span class="muted">(${s.login_attempts || 0} attempts)</span></dd></div>
        <div><dt>Commands</dt><dd>${s.command_count || 0}</dd></div>
        <div><dt>Files transferred</dt><dd>${s.downloads?.length || 0}</dd></div>
      </dl>
    </section>
    <section class="card"><h2>AI summary</h2>${summary}</section>
    <section class="card">
      <h2>Transcript</h2>
      <table class="transcript"><tbody>${s.events.map((e) => html`
        <tr><td>${new Date(e.ts).toLocaleTimeString()}</td><td><span class="kind">${e.kind.replace("_", " ")}</span></td><td>${eventText(e)}</td></tr>`)}
      </tbody></table>
    </section>`;
}

const STATS = [
  ["passwords", "Top passwords"],
  ["usernames", "Top usernames"],
  ["commands", "Top commands"],
  ["regions", "Sessions by sensor region"],
  ["countries", "Sessions by attacker country"],
];

async function pageStats() {
  const results = await Promise.all(STATS.map(([name]) => api(`/v1/stats/${name}?days=7`)));
  app.innerHTML = html`
    <h2 style="margin:0">Last 7 days</h2>
    <div class="stats-grid">${results.map((r, i) => {
      const max = Math.max(1, ...r.top.map((t) => t.count));
      return html`
        <section class="card">
          <h2>${STATS[i][1]} <span class="muted">· ${r.total} total</span></h2>
          ${r.top.length ? html`<div class="bars">${r.top.map((t) => html`
            <div class="bar-row" title="${t.value}: ${t.count}">
              <span class="bar-label">${t.value}</span>
              <span class="bar-track"><span class="bar" style="width:${(t.count / max) * 85}%"></span><span class="bar-value">${t.count}</span></span>
            </div>`)}</div>` : html`<p class="muted">No data yet.</p>`}
        </section>`;
    })}</div>`;
}

// ---------- router ----------

async function route() {
  clearTimeout(refreshTimer);
  const hash = location.hash || "#/";
  document.querySelectorAll("[data-nav]").forEach((a) =>
    a.classList.toggle("active", (a.dataset.nav === "stats") === hash.startsWith("#/stats")));
  renderHealth();

  if (!getTokens()) {
    app.innerHTML = html`<section class="card signin"><h2>Sign in to see attack data</h2>
      ${signInError ? html`<p class="error">${signInError}</p>` : ""}
      <button type="button" id="signin-big">Sign in</button></section>`;
    document.getElementById("signin-big").onclick = signIn;
    return;
  }
  try {
    if (hash.startsWith("#/session/")) await pageSession(decodeURIComponent(hash.slice("#/session/".length)));
    else if (hash.startsWith("#/stats")) await pageStats();
    else { await pageLive(); refreshTimer = setTimeout(route, REFRESH_MS); }
  } catch (err) {
    if (err.needsSignIn) return route();
    app.innerHTML = html`<section class="card"><p class="error">${err.message}</p></section>`;
  }
}

async function main() {
  if (!cfg) {
    app.innerHTML = html`<section class="card"><p class="error">web/config.js is missing. Run <span class="mono">terraform apply</span> in infrastructure/ first.</p></section>`;
    return;
  }
  const button = document.getElementById("auth-button");
  try { await finishSignIn(); } catch (err) { signInError = err.message; }
  if (getTokens()) {
    document.getElementById("user").textContent = userEmail();
    button.textContent = "Sign out";
    button.onclick = signOut;
  } else {
    button.onclick = signIn;
  }
  window.addEventListener("hashchange", route);
  route();
}

main();
