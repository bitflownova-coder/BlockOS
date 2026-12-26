// BlockOS presenter (scripts/present_server.py). Display and control only: the server runs the certified demo steps
// and the project's own check tools, and reads the blockchain; this page shows what happens.
"use strict";

const $ = (id) => document.getElementById(id);
const TOKEN = window.PRESENTER_TOKEN;
const STATUS_LABEL = { idle: "Ready. Nothing is running.", finished: "Finished.", stopped: "Stopped." };
let story = null;
let plan = [];
let sceneState = [];
let current = -1;
let logFilter = "all";
let page = "demo";
let chainTimer = null;
let regTab = "publishers";
let registry = null;
let checks = [];
let checkResults = {};
let checkQueue = [];
let checkShown = null;

function arrows(s) {
  return String(s ?? "").replace(/->/g, "→");
}
function esc(s) {
  return arrows(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}
function short(v) {
  const s = String(v ?? "");
  return /^0x[0-9a-fA-F]{24,}$/.test(s) ? `<span class="mono" title="${esc(s)}">${esc(s.slice(0, 10))}…${esc(s.slice(-6))}</span>` : esc(s);
}
function pill(value) {
  const good = ["ACTIVE", "APPROVED", "TRUSTED", "success", "pass"];
  const bad = ["REVOKED", "UNENROLLED", "reverted", "fail", "COMPROMISED"];
  const warn = ["PENDING", "SUSPENDED", "running", "stopped"];
  const cls = good.includes(value) ? "ok" : bad.includes(value) ? "bad" : warn.includes(value) ? "warn" : "";
  return `<span class="pill ${cls}">${esc(value)}</span>`;
}

async function post(path, body = {}) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Presenter-Token": TOKEN },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) alert(data.error || `request failed (${res.status})`);
  return res.ok;
}
async function getJson(path) {
  const res = await fetch(path);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

// ================================================================ navigation and status
function go(to) {
  page = to;
  document.querySelectorAll(".page").forEach((p) => p.classList.toggle("hidden", p.dataset.page !== to));
  document.querySelectorAll(".navbtn").forEach((b) => b.classList.toggle("active", b.dataset.page === to));
  clearInterval(chainTimer);
  if (to === "chain") {
    loadChain();
    chainTimer = setInterval(() => $("chainAuto").checked && loadChain(true), 5000);
  }
  if (to === "checks") loadChecks();
  window.scrollTo(0, 0);
}

async function refreshStatus() {
  try {
    const s = await getJson("/api/status");
    const chips = [["Blockchain", s.chain], ["Backend", s.backend], ["Dashboard", s.dashboard], ["Agent", s.agent]];
    $("chips").innerHTML =
      chips.map(([l, on]) => `<span class="chip ${on ? "on" : "off"}" title="${on ? "running" : "not running"}">${on ? "●" : "○"} ${l}</span>`).join("") +
      (s.check ? `<span class="chip">⚙ check: ${esc(s.check)}</span>` : "");
  } catch {
    $("chips").innerHTML = `<span class="chip off">presenter server unreachable</span>`;
  }
}

// ================================================================ DEMO page
function renderList() {
  const scenes = plan.length ? plan : story.scenes;
  $("sceneList").innerHTML = scenes
    .map((s, i) => {
      const st = plan.length ? sceneState[i]?.status || "pending" : "pending";
      return `<li class="${st}${i === current ? " current" : ""}" data-i="${i}">
        <span class="num">${st === "pass" ? "✓" : st === "fail" ? "✕" : i + 1}</span>
        <span>${esc(s.title)}</span><span class="muted small">${s.minutes}′</span></li>`;
    })
    .join("");
  const done = plan.length ? sceneState.filter((x) => x && (x.status === "pass" || x.status === "fail")).length : 0;
  $("progressText").textContent = plan.length ? `${done} of ${plan.length} done` : `${story.scenes.length} scenes`;
  $("barFill").style.width = plan.length ? `${(100 * done) / plan.length}%` : "0";
  document.querySelectorAll("#sceneList li").forEach((li) => li.addEventListener("click", () => show(Number(li.dataset.i))));
}

function show(i) {
  const scenes = plan.length ? plan : story.scenes;
  if (i < 0 || i >= scenes.length) return;
  current = i;
  const s = scenes[i];
  const st = (plan.length && sceneState[i]) || { status: "pending" };
  $("welcome").classList.add("hidden");
  $("sceneCard").classList.remove("hidden");
  $("sceneKicker").textContent = `Scene ${i + 1} of ${scenes.length} · DEMO-${s.demo.replace(/[AB]$/, "")} · about ${s.minutes} min`;
  $("sceneBadge").className = `badge ${st.status}`;
  $("sceneBadge").textContent =
    { pending: "not run", ready: "ready to run", running: "running…", pass: "✓ all checks passed", fail: "✕ a check failed" }[st.status] || st.status;
  $("sceneTitle").textContent = s.title;
  $("sceneSay").textContent = arrows(s.say);
  $("sceneWhy").textContent = arrows(s.why);
  $("sceneWatch").textContent = arrows(s.watch);
  $("openScreen").href = s.url;
  $("loginAs").textContent = `dashboard: signed in as ${s.login_as}`;
  $("sceneHood").innerHTML = s.under_the_hood.map((x) => `<li>${esc(x)}</li>`).join("") || "<li class='muted'>—</li>";
  $("scenePoints").innerHTML = s.talking_points.map((x) => `<li>${esc(x)}</li>`).join("") || "<li class='muted'>—</li>";
  if (st.rows) {
    $("resultMeta").textContent = `${st.rows.filter((r) => r.result === "PASS").length} of ${st.rows.length} checks passed · ${st.seconds} s`;
    $("resultBody").className = "";
    $("resultBody").innerHTML = st.rows
      .map((r) => `<div class="row ${esc(r.result)}"><span class="mark">${r.result === "PASS" ? "✓" : r.result === "FAIL" ? "✕" : "•"}</span>
        <span>${esc(r.check)}${r.detail ? `<span class="detail">${esc(r.detail)}</span>` : ""}</span></div>`)
      .join("");
  } else {
    $("resultMeta").textContent = "";
    $("resultBody").className = "placeholder";
    $("resultBody").textContent = st.status === "running" ? "Running… watch the live activity below." : "Not run yet.";
  }
  renderList();
}

function setState(state, text) {
  $("stateLine").className = `state ${state}`;
  $("stateText").textContent = text || STATUS_LABEL[state] || state;
  const active = !["idle", "finished", "stopped", "failed"].includes(state);
  $("startBtn").disabled = active;
  $("stopBtn").disabled = !active || state === "stopping";
  $("goBtn").disabled = state !== "waiting";
  $("fromSel").disabled = active;
  refreshStatus();
}

function appendLog(el, source, text, at, filter) {
  const time = new Date((at || Date.now() / 1000) * 1000).toLocaleTimeString();
  const cls = source === "agent" ? "agent" : /FAIL|ERROR|Traceback|failed/.test(text) ? "err" : /\bPASS\b|passed/.test(text) ? "pass" : "";
  const line = document.createElement("div");
  line.dataset.src = source;
  line.innerHTML = `<span class="ts">${time}</span> <span class="${cls}">${source === "agent" ? "[agent] " : ""}${esc(text)}</span>`;
  if (filter && filter !== "all" && filter !== source) line.classList.add("hidden");
  const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
  el.appendChild(line);
  while (el.childElementCount > 3000) el.removeChild(el.firstChild);
  if (atBottom) el.scrollTop = el.scrollHeight;
}

// ================================================================ BLOCKCHAIN page
async function loadChain(quiet = false) {
  try {
    const [summary, contracts] = await Promise.all([getJson("/api/chain/summary"), quiet ? null : getJson("/api/chain/contracts")]);
    $("chainError").classList.add("hidden");
    const stats = [
      ["Network", `${summary.network}`], ["Chain ID", summary.chainId], ["Latest block", summary.latestBlock],
      ["Publishers", summary.publishers], ["Software products", summary.software], ["Releases", summary.releases],
      ["Devices enrolled", summary.devices], ["Audit batches anchored", summary.batches],
      ["Events covered by anchors", summary.eventsAnchored], ["Installations recorded", summary.installations],
    ];
    $("chainStats").innerHTML = stats.map(([k, v]) => `<div class="stat"><b>${esc(v)}</b><span>${esc(k)}</span></div>`).join("");
    $("chainUpdated").textContent = `updated ${new Date().toLocaleTimeString()} · block time ${summary.latestBlockTime}`;
    if (contracts) renderContracts(contracts);
    registry = await getJson("/api/chain/registry");
    renderRegistry();
    renderBlocks(await getJson("/api/chain/blocks"));
  } catch (e) {
    $("chainError").textContent = `${e.message}. Start the environment (scripts/bootstrap_dev.ps1 or a demo reset) and refresh.`;
    $("chainError").classList.remove("hidden");
  }
}

function renderContracts(list) {
  $("chainContracts").innerHTML = list
    .map((c) => `<div class="contract">
      <h3>${esc(c.name)}</h3>
      <div class="addr">${esc(c.address)} · deployed in block ${esc(c.deployBlock)}</div>
      <p>${esc(c.purpose)}</p>
      <div class="tblwrap"><table class="tbl"><tr><th>Function</th><th>Type</th><th>Who may call it</th><th>What it does</th></tr>
      ${c.functions.map((f) => `<tr><td class="mono">${esc(f.name)}(${esc(f.args.join(", "))})</td>
        <td><span class="pill ${f.kind}">${f.kind}</span></td><td>${esc(f.who)}</td><td>${esc(f.what)}</td></tr>`).join("")}
      </table></div>
      <details><summary>Events (${c.events.length}) and custom errors (${c.errors.length})</summary>
        <div class="pills">${c.events.map((e) => `<span class="pill">${esc(e)}</span>`).join("")}</div>
        <div class="pills">${c.errors.map((e) => `<span class="pill bad">${esc(e)}</span>`).join("")}</div>
        <p class="muted small">Every custom error maps to one BLK code (docs/25 section 4); the dashboard and CLI show that code.</p>
      </details></div>`)
    .join("");
}

function renderRegistry() {
  if (!registry) return;
  const r = registry;
  let html = "";
  if (regTab === "publishers") {
    html = `<div class="tblwrap"><table class="tbl"><tr><th>Publisher</th><th>Name</th><th>Status</th><th>Registered</th><th>Signing keys</th></tr>
      ${r.publishers.map((p) => `<tr><td><b>${esc(p.publisherId)}</b></td><td>${esc(p.name)}</td><td>${pill(p.status)}</td>
        <td>${esc(p.registeredAt)}</td><td>${p.keys.map((k) => `<div>${short(k.key)} ${pill(k.status)}
        ${k.status === "REVOKED" ? `<span class="muted small">${esc(k.reason)} → ${short(k.replacement)}</span>` : ""}</div>`).join("")}</td></tr>`).join("")}
      </table></div>`;
  } else if (regTab === "software") {
    html = r.software.map((s) => `<h3>${esc(s.softwareId)} · ${esc(s.name)} <span class="muted small">by ${esc(s.publisherId)}</span></h3>
      <div class="tblwrap"><table class="tbl sub"><tr><th>#</th><th>Version</th><th>Status</th><th>File hash (SHA-256)</th><th>Release key</th><th>Signer(s)</th><th>Approved</th></tr>
      ${s.releases.map((x) => `<tr><td>${esc(x.releaseSequence)}</td><td>${esc(x.version)}</td>
        <td>${pill(x.status)}${x.status === "REVOKED" ? ` <span class="muted small">${esc(x.revokeReason)}</span>` : ""}</td>
        <td>${short(x.fileHash)}</td><td>${short(x.releaseKey)}</td><td>${x.signerHistory.map(short).join("<br>")}</td>
        <td>${esc(x.approvedAt || "—")}</td></tr>`).join("")}</table></div>`).join("") || "<p class='muted'>No software registered yet.</p>";
  } else if (regTab === "devices") {
    html = r.devices.map((d) => `<h3>${esc(d.deviceId)} ${pill(d.status)} <span class="muted small">epoch ${esc(d.epoch)} ·
      agent ${short(d.agent)} · ${esc(d.batchCount)} batches · last anchored seq ${esc(d.lastSeq)}</span></h3>
      ${d.batches.length ? `<div class="tblwrap"><table class="tbl sub"><tr><th>Seq range</th><th>Events</th><th>Merkle root</th><th>Previous root (link)</th><th>Anchored</th></tr>
      ${d.batches.map((b) => `<tr><td>${esc(b.firstSeq)}–${esc(b.lastSeq)}</td><td>${esc(b.eventCount)}</td><td>${short(b.merkleRoot)}</td>
        <td>${short(b.previousBatchRoot)}</td><td>${esc(b.anchoredAt)}</td></tr>`).join("")}</table></div>` : "<p class='muted small sub'>No audit batches anchored yet.</p>"}`).join("")
      || "<p class='muted'>No devices enrolled yet.</p>";
  } else {
    html = r.installations.length
      ? `<div class="tblwrap"><table class="tbl"><tr><th>Block</th><th>Device</th><th>Release key</th><th>Verdict</th><th>Epoch</th></tr>
        ${r.installations.map((x) => `<tr><td>${esc(x.block)}</td><td>${esc(x.deviceId)}</td><td>${short(x.releaseKey)}</td>
        <td>${pill(x.code)}</td><td>${esc(x.epoch)}</td></tr>`).join("")}</table></div>`
      : "<p class='muted'>No installations recorded yet.</p>";
  }
  $("chainRegistry").innerHTML = html;
}

function renderBlocks(blocks) {
  const open = new Set([...document.querySelectorAll(".tx.open")].map((t) => t.dataset.hash));
  $("chainBlocks").innerHTML = blocks
    .map((b) => `<div class="block"><div class="block-head"><b>Block ${esc(b.number)}</b><span class="muted">${esc(b.time)}</span>
      <span class="muted">${b.txs.length} transaction(s) · gas ${esc(b.gasUsed)}</span><span class="mono muted">${short(b.hash)}</span></div>
      ${b.txs.map((t) => `<div class="tx${open.has(t.hash) ? " open" : ""}" data-hash="${esc(t.hash)}">
        ${pill(t.status)} <b>${esc(t.function || "(no call data)")}</b>
        <span class="muted">from</span> ${esc(t.fromLabel || "")} ${short(t.from)} <span class="muted">→</span> ${esc(t.toLabel || "")}
        ${t.events.length ? `<span class="muted small">· ${t.events.map((e) => esc(e.event)).join(", ")}</span>` : ""}
        ${t.error ? `<span class="pill bad">${esc(t.error.error)} · ${esc(t.error.code)}</span>` : ""}
        <div class="detail">
          <dl class="kv"><dt>tx hash</dt><dd>${esc(t.hash)}</dd><dt>gas used</dt><dd>${esc(t.gasUsed)}</dd>
          ${Object.entries(t.args).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(JSON.stringify(v))}</dd>`).join("")}</dl>
          ${t.events.map((e) => `<p class="small"><b>${esc(e.contract)}.${esc(e.event)}</b></p><dl class="kv">
            ${Object.entries(e.args).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(JSON.stringify(v))}</dd>`).join("")}</dl>`).join("")}
        </div></div>`).join("") || "<div class='tx muted'>empty block</div>"}</div>`)
    .join("");
  document.querySelectorAll(".tx[data-hash]").forEach((t) => (t.onclick = () => t.classList.toggle("open")));
}

async function loadExplain() {
  const x = await getJson("/api/chain/explain");
  $("chainFlow").innerHTML = x.flow.map(([k, v]) => `<li><b>${esc(k)}</b>${esc(v)}</li>`).join("");
  $("verdictOrder").textContent = x.verdictOrder.join(" → ");
  $("chainRoles").innerHTML = `<tr><th>Role</th><th>Who holds it</th></tr>` + x.roles.map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td>${esc(v)}</td></tr>`).join("");
  $("chainCrypto").innerHTML = `<tr><th>Used for</th><th>Algorithm</th><th>How</th></tr>` +
    x.crypto.map(([a, b, c]) => `<tr><td><b>${esc(a)}</b></td><td>${esc(b)}</td><td>${esc(c)}</td></tr>`).join("");
}

// ================================================================ CHECKS page
async function loadChecks() {
  const data = await getJson("/api/checks");
  checks = data.checks;
  checkResults = data.results;
  renderChecks();
}

function renderChecks() {
  const running = Object.values(checkResults).some((r) => r.status === "running");
  $("checkGrid").innerHTML = checks
    .map((c) => {
      const r = checkResults[c.id] || { status: "not run" };
      const label = r.status === "pass" ? "✓ passed" : r.status === "fail" ? "✕ failed" : r.status;
      return `<section class="card checkcard"><h3>${esc(c.title)}</h3><p>${esc(c.what)}</p>
        <div class="pills"><span class="pill">≈ ${c.minutes} min</span>${c.resets ? '<span class="pill warn">resets demo</span>' : ""}
          <span class="pill ${r.status === "pass" ? "ok" : r.status === "fail" ? "bad" : r.status === "running" ? "warn" : ""}">${esc(label)}${r.seconds ? ` · ${r.seconds} s` : ""}</span></div>
        <div class="foot"><button type="button" class="${r.status === "running" ? "danger" : "primary"}" data-run="${esc(c.id)}"
          ${running && r.status !== "running" ? "disabled" : ""}>${r.status === "running" ? "■ Stop" : "▶ Run"}</button>
          <button type="button" class="ghost" data-show="${esc(c.id)}">Show output</button></div></section>`;
    })
    .join("");
  document.querySelectorAll("[data-run]").forEach((b) => (b.onclick = () => {
    const id = b.dataset.run;
    if ((checkResults[id] || {}).status === "running") post("/api/checks/stop");
    else runCheck(id);
  }));
  document.querySelectorAll("[data-show]").forEach((b) => (b.onclick = () => showCheck(b.dataset.show)));
  $("checkStop").disabled = !running;
  $("quickChecks").disabled = running;
}

async function runCheck(id) {
  const c = checks.find((x) => x.id === id);
  if (c.resets && !confirm(`"${c.title}" resets the demo to its starting state and takes about ${c.minutes} min. Continue?`)) return;
  checkLogs[id] = [];
  showCheck(id);
  if (!(await post("/api/checks/run", { id }))) checkQueue = [];
}

const checkLogs = {};
function showCheck(id) {
  checkShown = id;
  const c = checks.find((x) => x.id === id);
  $("checkOutTitle").textContent = c ? `· ${c.title}` : "";
  const el = $("checkLog");
  el.innerHTML = "";
  (checkLogs[id] || []).forEach(([t, at]) => appendLog(el, "demo", t, at));
}

// ================================================================ events from the server
function handle(ev) {
  if (ev.kind === "plan") {
    plan = ev.scenes;
    sceneState = plan.map(() => ({ status: "pending" }));
    $("log").innerHTML = "";
    renderList();
  } else if (ev.kind === "state") {
    setState(ev.state, ev.text);
    appendLog($("log"), "demo", `— ${ev.text}`, ev.at, logFilter);
  } else if (ev.kind === "scene") {
    sceneState[ev.index] = { ...sceneState[ev.index], status: ev.status, rows: ev.rows, seconds: ev.seconds };
    if (ev.status === "ready" || ev.status === "running" || ev.index === current) show(ev.index);
    else renderList();
  } else if (ev.kind === "log") {
    appendLog($("log"), ev.source, ev.text, ev.at, logFilter);
  } else if (ev.kind === "check") {
    checkResults[ev.id] = ev;
    if (checks.length) renderChecks();
    refreshStatus();
    if (ev.status !== "running" && checkQueue.length) {
      const next = checkQueue.shift();
      if (ev.status === "pass") setTimeout(() => runCheck(next), 300);
      else checkQueue = [];
    }
  } else if (ev.kind === "check-log") {
    (checkLogs[ev.id] = checkLogs[ev.id] || []).push([ev.text, ev.at]);
    if (checkShown === ev.id) appendLog($("checkLog"), "demo", ev.text, ev.at);
  }
}

function connect() {
  const source = new EventSource("/api/events");
  source.onmessage = (m) => handle(JSON.parse(m.data));
  source.onerror = () => setTimeout(refreshStatus, 1000);
}

// ================================================================ boot
function dl(pairs) {
  return pairs.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("");
}

async function boot() {
  try {
    if (localStorage.getItem("presenter-theme")) document.documentElement.dataset.theme = localStorage.getItem("presenter-theme");
  } catch { /* storage unavailable: default theme */ }
  story = await getJson("/api/story");
  const o = story.overview;
  $("thesis").textContent = arrows(o.thesis);
  $("aThesis").textContent = arrows(o.thesis);
  $("aIdea").textContent = o.idea;
  $("aComponents").innerHTML = dl(o.components);
  $("aDimensions").innerHTML = dl(o.dimensions);
  $("aGlossary").innerHTML = dl(o.glossary);
  $("aLimits").textContent = o.limits;
  const seen = new Set();
  $("fromSel").innerHTML = story.scenes
    .map((s, i) => {
      if (seen.has(s.demo)) return "";
      seen.add(s.demo);
      return `<option value="${esc(s.demo)}">Scene ${i + 1} · DEMO-${esc(s.demo)} · ${esc(s.title)}</option>`;
    })
    .join("");
  renderList();
  loadExplain().catch(() => {});
  document.querySelectorAll(".navbtn").forEach((b) => (b.onclick = () => go(b.dataset.page)));
  $("startBtn").onclick = () => {
    if (!$("reset").checked && $("fromSel").selectedIndex === 0 &&
        !confirm("Starting at scene 1 without a reset fails: the publisher and releases from the last run are " +
                 "already on the chain. Start anyway?")) return;
    post("/api/start", {
      from: $("fromSel").value, mode: document.querySelector("input[name=mode]:checked").value,
      delay: Number($("delay").value) || 10, reset: $("reset").checked,
    });
  };
  $("goBtn").onclick = () => post("/api/go");
  $("stopBtn").onclick = () => post("/api/stop");
  $("openChain").onclick = () => go("chain");
  $("chainRefresh").onclick = () => loadChain();
  document.querySelectorAll("#regTabs .tab").forEach((t) => (t.onclick = () => {
    regTab = t.dataset.reg;
    document.querySelectorAll("#regTabs .tab").forEach((x) => x.classList.toggle("active", x === t));
    renderRegistry();
  }));
  $("quickChecks").onclick = () => {
    checkQueue = ["interfaces", "secrets", "contracts"];
    runCheck("env");
  };
  $("checkStop").onclick = () => { checkQueue = []; post("/api/checks/stop"); };
  $("themeBtn").onclick = () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("presenter-theme", next); } catch { /* ignore */ }
  };
  document.querySelectorAll(".logcard .tabs .tab[data-src]").forEach((t) => (t.onclick = () => {
    logFilter = t.dataset.src;
    document.querySelectorAll(".tab[data-src]").forEach((x) => x.classList.toggle("active", x === t));
    document.querySelectorAll("#log > div").forEach((d) => d.classList.toggle("hidden", logFilter !== "all" && d.dataset.src !== logFilter));
  }));
  document.addEventListener("keydown", (e) => {
    if (page !== "demo" || e.target.tagName === "INPUT" || e.target.tagName === "SELECT") return;
    if (e.code === "Space" && !$("goBtn").disabled) { e.preventDefault(); post("/api/go"); }
    if (e.code === "Escape" && !$("stopBtn").disabled) post("/api/stop");
  });
  setState("idle");
  connect();
  refreshStatus();
  setInterval(refreshStatus, 5000);
  const hash = location.hash.replace("#", "");
  if (["chain", "checks", "about"].includes(hash)) go(hash);
}

boot();
