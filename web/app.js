/* Skein OSINT — front-end controller.
 * Talks to the Rust API, renders the investigation graph with Cytoscape, and
 * lets the user expand entities by running transforms. */

"use strict";

// ---- Entity kind presentation (colors / shapes / labels / seed options) ----
const KINDS = {
  domain:       { color: "#4f8cff", shape: "ellipse",         label: "Domain" },
  ip:           { color: "#2ecc71", shape: "round-rectangle", label: "IP address" },
  netblock:     { color: "#16a085", shape: "rectangle",       label: "Netblock" },
  asn:          { color: "#9b59b6", shape: "diamond",         label: "ASN" },
  organization: { color: "#e67e22", shape: "hexagon",         label: "Organization" },
  person:       { color: "#e84393", shape: "star",            label: "Person" },
  email:        { color: "#e74c3c", shape: "round-tag",       label: "Email" },
  url:          { color: "#00bcd4", shape: "round-rectangle", label: "URL / website" },
  certificate:  { color: "#95a5a6", shape: "rectangle",       label: "Certificate" },
  username:       { color: "#f6b93b", shape: "round-tag",     label: "Username" },
  social_profile: { color: "#fd79a8", shape: "tag",           label: "Social profile" },
  phone:          { color: "#00b894", shape: "round-rectangle", label: "Phone" },
};
// Kinds worth *starting* an investigation from (each has at least one transform).
const SEED_KINDS = ["domain", "ip", "email", "username", "person", "phone", "url"];
// Kinds you can manually attach to a selected node (any kind).
const LINK_KINDS = Object.keys(KINDS);

// ---- State ----
let cy;
let currentGraph = { entities: [], relationships: [] };
let selectedId = null;
let transformCache = {}; // entityId -> transforms[]
const POS_KEY = "skein_positions_v1";
let positions = loadPositions();

// ---- Boot ----
window.addEventListener("DOMContentLoaded", init);

function init() {
  buildSeedOptions();
  buildLinkOptions();
  buildLegend();
  initCy();
  wireUi();
  refresh().catch(err => setStatus("Failed to load: " + err.message));
}

function buildSeedOptions() {
  const sel = document.getElementById("seed-kind");
  sel.innerHTML = SEED_KINDS.map(k => `<option value="${k}">${KINDS[k].label}</option>`).join("");
}

function buildLinkOptions() {
  const sel = document.getElementById("link-kind");
  if (sel) sel.innerHTML = LINK_KINDS.map(k => `<option value="${k}">${KINDS[k].label}</option>`).join("");
}

function buildLegend() {
  const el = document.getElementById("legend");
  el.innerHTML = Object.entries(KINDS)
    .map(([k, v]) => `<div class="row"><span class="dot" style="background:${v.color}"></span>${v.label}</div>`)
    .join("");
}

function initCy() {
  const kindStyles = Object.entries(KINDS).flatMap(([k, v]) => [{
    selector: `node[kind="${k}"]`,
    style: { "background-color": v.color, "shape": v.shape },
  }]);

  cy = cytoscape({
    container: document.getElementById("cy"),
    wheelSensitivity: 0.25,
    style: [
      {
        selector: "node",
        style: {
          "background-color": "#888",
          "label": "data(label)",
          "color": "#e6edf3",
          "font-size": "10px",
          "text-valign": "bottom",
          "text-halign": "center",
          "text-margin-y": 4,
          "text-max-width": "130px",
          "text-wrap": "ellipsis",
          "width": 26,
          "height": 26,
          "border-width": 2,
          "border-color": "#0e1117",
        },
      },
      ...kindStyles,
      {
        selector: "node.sel",
        style: { "border-color": "#ffffff", "border-width": 3, "width": 32, "height": 32 },
      },
      {
        selector: "edge",
        style: {
          "width": 1.4,
          "line-color": "#3a475a",
          "target-arrow-color": "#3a475a",
          "target-arrow-shape": "triangle",
          "arrow-scale": 0.8,
          "curve-style": "bezier",
          "label": "data(label)",
          "font-size": "8px",
          "color": "#8a97a4",
          "text-background-color": "#0e1117",
          "text-background-opacity": 0.85,
          "text-background-padding": 2,
          "text-rotation": "autorotate",
        },
      },
      { selector: "edge.sel", style: { "line-color": "#4f8cff", "target-arrow-color": "#4f8cff", "width": 2 } },
    ],
  });

  cy.on("tap", "node", e => selectNode(e.target.id()));
  cy.on("tap", e => { if (e.target === cy) clearSelection(); });
  cy.on("cxttap", "node", e => { runAll(e.target.id()); });
  cy.on("layoutstop", syncPositions);
  cy.on("dragfree", "node", e => { const p = e.target.position(); positions[e.target.id()] = { x: p.x, y: p.y }; savePositions(); });
}

function wireUi() {
  document.getElementById("seed-form").addEventListener("submit", onSeed);
  document.getElementById("btn-fit").addEventListener("click", () => fitGraph());
  document.getElementById("btn-relayout").addEventListener("click", () => runLayout(true));
  document.getElementById("btn-clear").addEventListener("click", onClear);
  document.getElementById("btn-delete").addEventListener("click", onDelete);
  document.getElementById("btn-run-all").addEventListener("click", () => selectedId && runAll(selectedId));
  document.getElementById("link-form").addEventListener("submit", onLinkAdd);
  document.getElementById("btn-settings").addEventListener("click", openSettings);
  document.getElementById("settings-close").addEventListener("click", closeSettings);
  document.getElementById("settings-backdrop").addEventListener("click", closeSettings);
  document.addEventListener("keydown", e => { if (e.key === "Escape") closeSettings(); });
}

function fitGraph() {
  if (cy.nodes().length) cy.animate({ fit: { padding: 60 }, duration: 300 });
}

// ---- API helpers ----
async function api(path, method = "GET", body) {
  const opts = { method, headers: {} };
  if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
  const res = await fetch(path, opts);
  const text = await res.text();
  let data; try { data = text ? JSON.parse(text) : {}; } catch { data = { message: text }; }
  if (!res.ok) throw new Error(data.message || data || `HTTP ${res.status}`);
  return data;
}

function getEntity(id) { return currentGraph.entities.find(e => e.id === id); }

// A safe http(s) URL to open for this entity, or null.
function urlForEntity(e) {
  const cand = (e.props && typeof e.props.url === "string") ? e.props.url : e.value;
  return (typeof cand === "string" && /^https?:\/\//i.test(cand)) ? cand : null;
}

// ---- Graph rendering ----
async function refresh() {
  currentGraph = await api("/api/graph");
  render(currentGraph);
  if (selectedId && getEntity(selectedId)) {
    cy.$id(selectedId).addClass("sel");
    renderDetail(selectedId);
  } else {
    clearSelection();
  }
  setStatus(`${currentGraph.entities.length} entities · ${currentGraph.relationships.length} links`);
}

function render(graph) {
  const hadNodes = cy.nodes().length > 0;
  const elements = [];
  for (const e of graph.entities) {
    elements.push({ group: "nodes", data: { id: e.id, kind: e.kind, label: e.label || e.value } });
  }
  for (const r of graph.relationships) {
    elements.push({ group: "edges", data: { id: r.id, source: r.source, target: r.target, label: r.label } });
  }
  cy.json({ elements });

  const newNodes = [];
  cy.nodes().forEach(n => {
    if (positions[n.id()]) n.position(positions[n.id()]);
    else newNodes.push(n);
  });

  if (!hadNodes && cy.nodes().length > 0) {
    runLayout(true);
  } else if (newNodes.length) {
    placeNewNodes(newNodes);
  }
}

// Place freshly-discovered nodes around the neighbor they were expanded from,
// so the existing layout stays put (important for keeping orientation while
// investigating). A global re-layout is only on first paint or the button.
function placeNewNodes(newNodes) {
  const byAnchor = new Map();
  const orphans = [];
  newNodes.forEach(n => {
    let anchor = null;
    n.neighborhood("node").forEach(m => { if (!anchor && positions[m.id()]) anchor = m.id(); });
    if (anchor) { (byAnchor.get(anchor) || byAnchor.set(anchor, []).get(anchor)).push(n); }
    else orphans.push(n);
  });

  byAnchor.forEach((nodes, anchorId) => {
    const c = positions[anchorId];
    const R = 120 + Math.min(nodes.length * 5, 160);
    nodes.forEach((n, i) => {
      const a = (2 * Math.PI * i) / nodes.length - Math.PI / 2;
      const pos = { x: c.x + R * Math.cos(a), y: c.y + R * Math.sin(a) };
      n.position(pos);
      positions[n.id()] = pos;
    });
  });

  if (orphans.length) {
    const ext = cy.extent();
    const cx = (ext.x1 + ext.x2) / 2, cyc = (ext.y1 + ext.y2) / 2;
    orphans.forEach(n => {
      const pos = { x: cx + (Math.random() * 220 - 110), y: cyc + (Math.random() * 220 - 110) };
      n.position(pos);
      positions[n.id()] = pos;
    });
  }
  savePositions();
}

function runLayout(fit) {
  if (cy.nodes().length === 0) return;
  cy.layout({
    name: "cose",
    animate: true,
    animationDuration: 500,
    nodeRepulsion: 9000,
    idealEdgeLength: 115,
    edgeElasticity: 100,
    gravity: 0.3,
    numIter: 1200,
    randomize: false,
    fit: !!fit,
    padding: 60,
  }).run();
}

// ---- Selection + detail panel ----
async function selectNode(id) {
  selectedId = id;
  cy.nodes().removeClass("sel");
  cy.edges().removeClass("sel");
  const node = cy.$id(id);
  node.addClass("sel");
  node.connectedEdges().addClass("sel");

  document.getElementById("panel").classList.remove("empty");
  document.getElementById("panel-empty").hidden = true;
  document.getElementById("panel-detail").hidden = false;

  renderDetail(id);
  await loadTransforms(id);
}

function clearSelection() {
  selectedId = null;
  cy.nodes().removeClass("sel");
  cy.edges().removeClass("sel");
  document.getElementById("panel").classList.add("empty");
  document.getElementById("panel-empty").hidden = false;
  document.getElementById("panel-detail").hidden = true;
}

function renderDetail(id) {
  const e = getEntity(id);
  if (!e) { clearSelection(); return; }
  const meta = KINDS[e.kind] || { color: "#888", label: e.kind };

  const chip = document.getElementById("detail-kind");
  chip.textContent = meta.label;
  chip.style.background = meta.color;

  document.getElementById("detail-label").textContent = e.label || e.value;
  document.getElementById("detail-value").textContent = e.value;

  // "Open ↗" link for URLs and social profiles.
  const openEl = document.getElementById("detail-open");
  openEl.innerHTML = "";
  const openUrl = urlForEntity(e);
  if (openUrl) {
    const a = document.createElement("a");
    a.className = "open-link";
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = "Open ↗";
    a.href = openUrl;
    openEl.appendChild(a);
  }

  // Properties
  const propEl = document.getElementById("detail-props");
  const props = e.props || {};
  const keys = Object.keys(props);
  if (!keys.length) {
    propEl.innerHTML = `<div class="muted">No properties yet. Run a transform.</div>`;
  } else {
    propEl.innerHTML = "<table>" + keys.map(k =>
      `<tr><td class="k">${escapeHtml(k)}</td><td class="v">${escapeHtml(fmtVal(props[k]))}</td></tr>`
    ).join("") + "</table>";
  }

  // Neighbors
  const nEl = document.getElementById("detail-neighbors");
  const rels = currentGraph.relationships.filter(r => r.source === id || r.target === id);
  if (!rels.length) {
    nEl.innerHTML = `<div class="muted">No connections yet.</div>`;
  } else {
    nEl.innerHTML = "<table>" + rels.map(r => {
      const outgoing = r.source === id;
      const otherId = outgoing ? r.target : r.source;
      const other = getEntity(otherId);
      if (!other) return "";
      const arrow = outgoing ? "→" : "←";
      return `<tr><td class="k">${arrow} ${escapeHtml(r.label)}</td>` +
        `<td class="v"><span class="neighbor-link" data-id="${otherId}">${escapeHtml(other.label || other.value)}</span></td></tr>`;
    }).join("") + "</table>";
    nEl.querySelectorAll(".neighbor-link").forEach(el =>
      el.addEventListener("click", () => selectNode(el.dataset.id)));
  }
}

async function loadTransforms(id) {
  const listEl = document.getElementById("transform-list");
  listEl.innerHTML = `<div class="muted">Loading…</div>`;
  let transforms = transformCache[id];
  if (!transforms) {
    try {
      const data = await api(`/api/entities/${id}/transforms`);
      transforms = data.transforms || [];
      transformCache[id] = transforms;
    } catch (err) { listEl.innerHTML = `<div class="muted">${escapeHtml(err.message)}</div>`; return; }
  }
  if (!transforms.length) { listEl.innerHTML = `<div class="muted">No transforms for this entity type.</div>`; return; }
  listEl.innerHTML = "";
  transforms.forEach(t => {
    const locked = t.available === false;
    const btn = document.createElement("button");
    btn.className = "btn tf" + (locked ? " locked" : "");
    let name = escapeHtml(t.name) + (locked ? ' <span class="lock">🔒</span>' : "");
    let desc = escapeHtml(t.description);
    if (locked && t.requires) desc += ` — set ${escapeHtml(t.requires)} to enable`;
    btn.innerHTML = `<span class="tf-name">${name}</span><span class="tf-desc">${desc}</span>`;
    if (locked) {
      btn.disabled = true;
      btn.title = `Requires ${t.requires || "an API key"}`;
    } else {
      btn.addEventListener("click", () => runTransform(id, t.id, btn, t.name));
    }
    listEl.appendChild(btn);
  });
}

// ---- Actions ----
async function onSeed(ev) {
  ev.preventDefault();
  const kind = document.getElementById("seed-kind").value;
  const valueEl = document.getElementById("seed-value");
  const value = valueEl.value.trim();
  if (!value) return;
  try {
    const res = await api("/api/entities", "POST", { kind, value });
    valueEl.value = "";
    await refresh();
    if (res.id) selectNode(res.id);
    toast(res.is_new ? `Added ${kind}: ${value}` : `${value} is already in the graph`);
  } catch (err) { toast(err.message, true); }
}

async function onLinkAdd(ev) {
  ev.preventDefault();
  if (!selectedId) return;
  const kind = document.getElementById("link-kind").value;
  const valueEl = document.getElementById("link-value");
  const labelEl = document.getElementById("link-label");
  const value = valueEl.value.trim();
  if (!value) return;
  const label = labelEl.value.trim();
  try {
    const res = await api(`/api/entities/${selectedId}/link`, "POST", { kind, value, label: label || undefined });
    valueEl.value = "";
    labelEl.value = "";
    currentGraph = res.graph;
    render(currentGraph);
    if (getEntity(selectedId)) { cy.$id(selectedId).addClass("sel"); renderDetail(selectedId); }
    fitGraph();
    setStatus(`${currentGraph.entities.length} entities · ${currentGraph.relationships.length} links`);
    toast(res.is_new ? `Linked new ${kind}: ${value}` : `Linked existing ${kind}: ${value}`);
  } catch (err) { toast(err.message, true); }
}

async function runTransform(id, tid, btn, name) {
  if (btn) { btn.disabled = true; btn.classList.add("running"); }
  setStatus(`Running ${name || tid}…`, true);
  try {
    const res = await api(`/api/entities/${id}/run/${tid}`, "POST");
    currentGraph = res.graph;
    render(currentGraph);
    if (selectedId && getEntity(selectedId)) { cy.$id(selectedId).addClass("sel"); renderDetail(selectedId); }
    fitGraph(); // auto-fit so newly discovered nodes are always in view
    const s = res.summary || {};
    let msg = `${name || tid}: +${s.new_entities || 0} entities, +${s.new_relationships || 0} links`;
    if (s.notes && s.notes.length) msg += " · " + s.notes.join(" · ");
    toast(msg);
    setStatus(`${currentGraph.entities.length} entities · ${currentGraph.relationships.length} links`);
  } catch (err) {
    toast((name || tid) + ": " + err.message, true);
    setStatus("Ready");
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove("running"); }
  }
}

async function runAll(id) {
  if (!getEntity(id)) return;
  if (selectedId !== id) await selectNode(id);
  const transforms = transformCache[id] || (await api(`/api/entities/${id}/transforms`)).transforms || [];
  transformCache[id] = transforms;
  for (const t of transforms) {
    if (t.available === false) continue; // skip key-gated sources that aren't configured
    await runTransform(id, t.id, null, t.name);
  }
}

async function onDelete() {
  if (!selectedId) return;
  const e = getEntity(selectedId);
  if (!e) return;
  if (!confirm(`Delete "${e.label || e.value}" and its connections?`)) return;
  try {
    await api(`/api/entities/${selectedId}`, "DELETE");
    delete positions[selectedId];
    delete transformCache[selectedId];
    savePositions();
    selectedId = null;
    await refresh();
    toast("Deleted");
  } catch (err) { toast(err.message, true); }
}

async function onClear() {
  if (!confirm("Delete the entire graph? This cannot be undone.")) return;
  try {
    await api("/api/graph/clear", "POST");
    positions = {}; transformCache = {}; savePositions();
    selectedId = null;
    await refresh();
    toast("Graph cleared");
  } catch (err) { toast(err.message, true); }
}

// ---- Settings (API keys) ----
async function openSettings() {
  try {
    const res = await api("/api/settings");
    renderSettings(res.keys || []);
    document.getElementById("settings-modal").hidden = false;
  } catch (err) { toast(err.message, true); }
}

function closeSettings() {
  document.getElementById("settings-modal").hidden = true;
}

function renderSettings(keys) {
  const el = document.getElementById("settings-keys");
  el.innerHTML = keys.map(k => {
    const status = k.set
      ? `<span class="key-status on">configured ${escapeHtml(k.preview || "")}</span>`
      : `<span class="key-status off">not set</span>`;
    const clear = k.set
      ? `<button class="btn danger small" data-clear="${escapeHtml(k.env)}">Clear</button>`
      : "";
    return `<div class="key-row">
      <div class="key-head"><span class="key-label">${escapeHtml(k.label)}</span>${status}</div>
      <div class="key-input">
        <input type="password" data-env="${escapeHtml(k.env)}" placeholder="Paste ${escapeHtml(k.label)} API key" autocomplete="off" spellcheck="false" />
        <button class="btn primary small" data-save="${escapeHtml(k.env)}">Save</button>
        ${clear}
      </div>
      <div class="key-env muted">env: ${escapeHtml(k.env)}</div>
    </div>`;
  }).join("");
  el.querySelectorAll("[data-save]").forEach(b => b.addEventListener("click", () => saveKey(b.dataset.save)));
  el.querySelectorAll("[data-clear]").forEach(b => b.addEventListener("click", () => setKey(b.dataset.clear, "", "Removed")));
  el.querySelectorAll("input[data-env]").forEach(inp =>
    inp.addEventListener("keydown", e => { if (e.key === "Enter") saveKey(inp.dataset.env); }));
}

function saveKey(env) {
  const input = document.querySelector(`#settings-keys input[data-env="${env}"]`);
  const value = input ? input.value.trim() : "";
  if (!value) { toast("Enter a key, or use Clear to remove it.", true); return; }
  setKey(env, value, "Saved");
}

async function setKey(env, value, verb) {
  try {
    const res = await api("/api/settings", "POST", { env, value });
    renderSettings(res.keys || []);
    transformCache = {}; // availability may have changed
    if (selectedId && getEntity(selectedId)) loadTransforms(selectedId);
    toast(`${verb} ${env}`);
  } catch (err) { toast(err.message, true); }
}

// ---- Utilities ----
function syncPositions() {
  cy.nodes().forEach(n => { const p = n.position(); positions[n.id()] = { x: p.x, y: p.y }; });
  savePositions();
}
function loadPositions() { try { return JSON.parse(localStorage.getItem(POS_KEY)) || {}; } catch { return {}; } }
function savePositions() { try { localStorage.setItem(POS_KEY, JSON.stringify(positions)); } catch {} }

function fmtVal(v) {
  if (v === null || v === undefined) return "";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

let toastTimer;
function toast(msg, isErr) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.className = "toast" + (isErr ? " err" : "");
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, isErr ? 6000 : 3500);
}
function setStatus(msg, busy) {
  const el = document.getElementById("status");
  el.innerHTML = (busy ? '<span class="spinner"></span>' : "") + escapeHtml(msg);
}
