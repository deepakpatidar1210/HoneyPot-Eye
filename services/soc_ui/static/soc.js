const API = document.body.dataset.apiUrl;
const esc = (v) => String(v ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");

let token = localStorage.getItem("snv2_token") || "";
let currentUser = null;
let es = null;
let replayEvents = [];
let replayIdx = 0;
let replayTimer = null;

const getSource = () => document.getElementById("source-filter").value;

async function apiFetch(path, opts = {}) {
  const headers = { ...(opts.headers || {}), ...(token ? { Authorization: `Bearer ${token}` } : {}) };
  if (opts.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
  const res = await fetch(`${API}${path}`, { ...opts, headers });
  if (res.status === 401) { logout(); throw new Error("Unauthorized"); }
  return res;
}

// ---------- Auth ----------
async function doLogin(email, password) {
  const errEl = document.getElementById("login-error");
  errEl.classList.add("hidden");
  const res = await fetch(`${API}/api/auth/login`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  const data = await res.json();
  if (!res.ok) {
    errEl.textContent = data.error || "Login failed";
    errEl.classList.remove("hidden");
    return;
  }
  token = data.access_token;
  currentUser = data.user;
  localStorage.setItem("snv2_token", token);
  enterSOC();
}

function logout() {
  token = "";
  currentUser = null;
  localStorage.removeItem("snv2_token");
  if (es) { es.close(); es = null; }
  document.getElementById("soc-app").classList.add("hidden");
  document.getElementById("login-screen").classList.remove("hidden");
}

document.getElementById("login-form").addEventListener("submit", (e) => {
  e.preventDefault();
  doLogin(document.getElementById("login-email").value, document.getElementById("login-password").value);
});

const QUICK = {
  admin: ["admin@sentinelnet.local", "Admin@123!"],
  analyst: ["analyst@sentinelnet.local", "Analyst@123!"],
  viewer: ["viewer@sentinelnet.local", "Viewer@123!"],
};
document.querySelectorAll("[data-quick]").forEach((b) =>
  b.addEventListener("click", () => doLogin(...QUICK[b.dataset.quick]))
);
document.getElementById("btn-logout").addEventListener("click", logout);

async function enterSOC() {
  document.getElementById("login-screen").classList.add("hidden");
  document.getElementById("soc-app").classList.remove("hidden");
  if (!currentUser) {
    const r = await apiFetch("/api/auth/me");
    currentUser = (await r.json()).user;
  }
  document.getElementById("user-pill").textContent = `${currentUser.name} (${currentUser.role})`;
  await refreshAll();
  connectSSE();
}

// ---------- Tabs & Source Filter ----------
document.querySelectorAll(".tab").forEach((t) => {
  t.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((x) => x.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    t.classList.add("active");
    document.getElementById(`tab-${t.dataset.tab}`).classList.add("active");
    if (t.dataset.tab === "alerts") loadAlerts();
    if (t.dataset.tab === "cases") loadCases();
    if (t.dataset.tab === "replay") loadSessions();
    if (t.dataset.tab === "rules") loadRules();
  });
});
document.getElementById("source-filter").addEventListener("change", refreshAll);

async function refreshAll() {
  const src = encodeURIComponent(getSource());
  const ov = await (await apiFetch(`/api/overview?source=${src}`)).json();
  document.getElementById("backend-meta").textContent =
    `DB: ${ov.db_backend} · Queue: ${ov.queue_backend} · Collector: ${API}`;
  const t = ov.totals;
  document.getElementById("k-events").textContent = t.events;
  document.getElementById("k-live").textContent = t.live_events;
  document.getElementById("k-lab").textContent = t.lab_events;
  document.getElementById("k-ips").textContent = t.unique_ips;
  document.getElementById("k-alerts").textContent = t.open_alerts;
  document.getElementById("nav-alert-badge").textContent = t.open_alerts;
  document.getElementById("k-cases").textContent = t.open_cases;

  const svcMap = Object.fromEntries((ov.services || []).map((s) => [s.service, s.count]));
  const all = ["ssh", "http", "ftp", "smb", "mysql", "redis"];
  const maxS = Math.max(1, ...all.map((s) => svcMap[s] || 0));
  document.getElementById("service-bars").innerHTML = all.map((s) => {
    const c = svcMap[s] || 0;
    return `<div class="bar-r"><strong class="mono">${s.toUpperCase()}</strong><div class="bar-t"><div class="bar-f" style="width:${Math.round(c/maxS*100)}%"></div></div><span class="mono">${c}</span></div>`;
  }).join("");

  document.getElementById("sev-row").innerHTML = ["critical", "high", "medium", "low"]
    .map((k) => `<div class="sev-b"><strong>${ov.severities[k] || 0}</strong><span>${k}</span></div>`).join("");

  document.getElementById("profiles-list").innerHTML = (ov.profiles || []).slice(0, 6).map((p) => `
    <div class="item sev-${p.risk_score >= 70 ? "critical" : p.risk_score >= 45 ? "high" : "low"}">
      <div style="display:flex;justify-content:space-between"><strong class="mono">${esc(p.src_ip)}</strong><span>${esc(p.classification)} · ${p.risk_score}/100</span></div>
      <div class="tiny muted">${esc(p.city)}, ${esc(p.country)} · ${p.services.join(", ").toUpperCase()} · ${esc(p.kill_chain_stage)}</div>
    </div>`).join("") || `<div class="muted">No profiles for selected source.</div>`;

  const heat = ov.mitre.heatmap || [];
  const maxH = Math.max(1, ...heat.map((h) => h.count));
  document.getElementById("mitre-grid").innerHTML = heat.map((h) => {
    const op = 0.16 + (h.count / maxH) * 0.55;
    const bg = h.severity === "critical" ? `rgba(239,68,68,${op})` : h.severity === "high" ? `rgba(249,115,22,${op})` : `rgba(56,189,248,${op})`;
    return `<div class="hcell" style="background:${bg}"><strong class="mono">${esc(h.id)} (${h.count})</strong><div>${esc(h.name)}</div><div class="tiny muted">${esc(h.tactic)}</div></div>`;
  }).join("");

  const evs = await (await apiFetch(`/api/events?limit=25&source=${src}`)).json();
  document.getElementById("live-feed").innerHTML = "";
  (evs.events || []).forEach((e) => prependFeed(e, false));
}

function prependFeed(ev, top = true) {
  const f = document.getElementById("live-feed");
  const d = document.createElement("div");
  d.className = `item sev-${ev.severity}`;
  d.innerHTML = `
    <div style="display:flex;justify-content:space-between;gap:8px">
      <span><span class="src-tag src-${esc(ev.source)}">${ev.source === "live_sensor" ? "LIVE" : "LAB"}</span> <strong class="mono">${esc(ev.service.toUpperCase())}</strong> ${esc(ev.src_ip)}</span>
      <span class="tiny muted">${esc((ev.timestamp||"").slice(11,19))} · ${esc((ev.mitre_techniques||[]).join(","))}</span>
    </div>
    <div class="mono tiny" style="margin-top:3px">${esc((ev.payload||"").slice(0,115))}</div>`;
  if (top) f.prepend(d); else f.appendChild(d);
  while (f.children.length > 35) f.removeChild(f.lastChild);
}

function connectSSE() {
  if (es) es.close();
  es = new EventSource(`${API}/api/stream?token=${encodeURIComponent(token)}`);
  es.addEventListener("telemetry", (m) => {
    const ev = JSON.parse(m.data);
    const f = getSource();
    if (f === "all" || f === ev.source) prependFeed(ev, true);
    clearTimeout(window._rf);
    window._rf = setTimeout(refreshAll, 500);
  });
}

// ---------- Alerts ----------
async function loadAlerts() {
  const data = await (await apiFetch(`/api/alerts?source=${encodeURIComponent(getSource())}`)).json();
  document.getElementById("alerts-list").innerHTML = (data.alerts || []).map((a) => `
    <div class="item sev-${esc(a.severity)}" style="display:flex;justify-content:space-between;align-items:center;gap:10px">
      <div>
        <span class="src-tag src-${esc(a.source)}">${a.source === "live_sensor" ? "LIVE" : "LAB"}</span>
        <strong class="mono"> ${esc(a.alert_id)}</strong> · ${esc(a.summary)}
        <div class="tiny muted">MITRE: ${(a.mitre_techniques||[]).join(", ")}</div>
      </div>
      ${a.acknowledged ? `<span class="tiny ok">Ack'd</span>` : `<button class="btn btn-ghost btn-sm" onclick="ackAlert('${esc(a.alert_id)}')">Acknowledge</button>`}
    </div>`).join("") || `<div class="muted">No alerts.</div>`;
}
window.ackAlert = async (id) => {
  const r = await apiFetch(`/api/alerts/${id}/ack`, { method: "POST" });
  if (!r.ok) return alert((await r.json()).error || "Forbidden");
  loadAlerts(); refreshAll();
};

// ---------- Cases ----------
async function loadCases() {
  const data = await (await apiFetch("/api/cases")).json();
  document.getElementById("cases-list").innerHTML = (data.cases || []).map((c) => `
    <div class="item sev-${esc(c.severity)}">
      <div style="display:flex;justify-content:space-between">
        <strong>${esc(c.case_id)} · ${esc(c.title)}</strong>
        <span class="badge">${esc(c.status)}</span>
      </div>
      <div class="tiny muted">IP: ${esc(c.src_ip)} · By: ${esc(c.created_by)} · ${esc(c.summary)}</div>
      <div class="btn-row" style="margin-top:8px">
        <button class="btn btn-ghost btn-sm" onclick="updateCase('${esc(c.case_id)}','investigating')">Investigating</button>
        <button class="btn btn-ghost btn-sm" onclick="updateCase('${esc(c.case_id)}','mitigated')">Mitigated</button>
        <button class="btn btn-ghost btn-sm" onclick="updateCase('${esc(c.case_id)}','closed')">Close</button>
      </div>
    </div>`).join("") || `<div class="muted">No incident cases yet.</div>`;
}
window.updateCase = async (id, status) => {
  const r = await apiFetch(`/api/cases/${id}`, { method: "PATCH", body: JSON.stringify({ status, note: `Status updated to ${status}` }) });
  if (!r.ok) return alert((await r.json()).error || "Requires analyst role");
  loadCases(); refreshAll();
};
document.getElementById("case-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const r = await apiFetch("/api/cases", {
    method: "POST",
    body: JSON.stringify({
      title: document.getElementById("case-title").value,
      src_ip: document.getElementById("case-ip").value,
      severity: document.getElementById("case-severity").value,
      source: getSource() === "lab_simulation" ? "lab_simulation" : "live_sensor",
      summary: document.getElementById("case-summary").value,
    }),
  });
  if (!r.ok) return alert((await r.json()).error || "Requires analyst role");
  e.target.reset(); loadCases(); refreshAll();
});

// ---------- Replay ----------
async function loadSessions() {
  const data = await (await apiFetch(`/api/sessions?source=${encodeURIComponent(getSource())}&limit=30`)).json();
  const list = document.getElementById("sessions-list");
  const sessions = data.sessions || [];
  list.innerHTML = sessions.map((s) => `
    <button class="item item-btn" data-sid="${esc(s.session_id)}">
      <div style="display:flex;justify-content:space-between"><strong class="mono">${esc(s.src_ip)}</strong><span class="src-tag src-${esc(s.source)}">${s.source === "live_sensor" ? "LIVE" : "LAB"}</span></div>
      <div class="tiny muted">${esc(s.service.toUpperCase())} · ${s.event_count} events · ${esc(s.kill_chain_stage)}</div>
    </button>`).join("") || `<div class="muted">No sessions.</div>`;
  list.querySelectorAll(".item-btn").forEach((btn) =>
    btn.addEventListener("click", () => {
      list.querySelectorAll(".item-btn").forEach((x) => x.classList.remove("active"));
      btn.classList.add("active");
      selectSession(btn.dataset.sid);
    })
  );
  if (sessions.length) selectSession(sessions[0].session_id);
}
async function selectSession(sid) {
  clearInterval(replayTimer);
  const d = await (await apiFetch(`/api/sessions/${encodeURIComponent(sid)}`)).json();
  replayEvents = d.events || [];
  replayIdx = 0;
  document.getElementById("replay-meta").textContent = `${sid} · ${d.src_ip} (${d.source})`;
  document.getElementById("replay-term").innerHTML = "";
  stepReplay();
}
function stepReplay() {
  if (replayIdx >= replayEvents.length) { clearInterval(replayTimer); return; }
  const ev = replayEvents[replayIdx++];
  const line = `[${(ev.timestamp||"").slice(11,19)}] [${ev.service.toUpperCase()}] ${ev.payload}  [${(ev.mitre_techniques||[]).join(",")}]${ev.metadata?.response ? "\n  " + ev.metadata.response : ""}\n`;
  document.getElementById("replay-term").textContent += line;
}
document.getElementById("r-play").addEventListener("click", () => { clearInterval(replayTimer); replayTimer = setInterval(stepReplay, 650); });
document.getElementById("r-pause").addEventListener("click", () => clearInterval(replayTimer));
document.getElementById("r-step").addEventListener("click", stepReplay);
document.getElementById("r-reset").addEventListener("click", () => { clearInterval(replayTimer); replayIdx = 0; document.getElementById("replay-term").textContent = ""; });

// ---------- Rules ----------
async function loadRules() {
  const data = await (await apiFetch("/api/rules")).json();
  document.getElementById("rules-tbody").innerHTML = (data.rules || []).map((r) => `
    <tr><td class="mono">${esc(r.id)}</td><td>${esc(r.title)}</td><td class="mono">${esc(r.mitre_id)}</td><td>${esc(r.tactic)}</td><td>${esc(r.severity)}</td><td class="mono muted">${esc(r.source_file)}</td></tr>`).join("");
}
document.getElementById("btn-reload-rules").addEventListener("click", async () => {
  const r = await apiFetch("/api/rules/reload", { method: "POST" });
  const d = await r.json();
  if (!r.ok) return alert(d.error || "Requires admin role");
  loadRules();
});

// ---------- Exports ----------
document.querySelectorAll("[data-exp]").forEach((btn) =>
  btn.addEventListener("click", async () => {
    const src = encodeURIComponent(getSource());
    const r = await apiFetch(`/api/export/${btn.dataset.exp}?source=${src}`);
    document.getElementById("exp-preview").textContent = await r.text();
  })
);

if (token) enterSOC().catch(logout);
