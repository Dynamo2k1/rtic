// Workbench shell: navigation, engagement switcher, routing, status bar, palette, shortcuts.
import { api, startSession, onConnection, connection } from "./api.mjs";
import { h, clear, fmtTime, errorBox } from "./dom.mjs";
import { toast } from "./ui.mjs";
import { state, VIEWS, parseHash, href, go, setParams } from "./state.mjs";
import { renderInspector, onChanged } from "./inspector.mjs";
import { results } from "./views-results.mjs";
import * as work from "./views-work.mjs";
import { graph } from "./graph.mjs";
import { coverage } from "./views-coverage.mjs";
import * as admin from "./views-admin.mjs";

const RENDERERS = {
  overview: work.overview,
  inventory: work.inventory,
  graph,
  coverage,
  matrix: work.matrix,
  evidence: work.evidence,
  results: results,
  findings: work.findings,
  scope: admin.scope,
  timeline: admin.timeline,
  review: admin.review,
  import: admin.importView,
  export: admin.exportView,
  settings: admin.settings,
  engagements: admin.engagements,
};

const $ = (id) => document.getElementById(id);
let lastViewKey = "";

// ------------------------------------------------------------------ live updates
// The page polls a cheap pulse (newest audit event) and refreshes itself when the engagement changes:
// new imports, results recorded elsewhere, AI proposals over MCP, task claims. Nothing is pushed
// from targets: RTIC only learns what is imported or recorded.
const LIVE_MS = 5000;
const live = { seq: null, eid: null, pending: null, auto: true, timer: null };
try {
  live.auto = localStorage.getItem("rtic.live.auto") !== "off";
} catch {
  live.auto = true;
}

function busy() {
  return document.querySelector("dialog[open]") !== null || typing(document.activeElement || document.body);
}

async function pollPulse() {
  if (document.visibilityState !== "visible" || !state.eid || connection === "unauthenticated") return;
  let p;
  try {
    p = await api.get(`/e/${encodeURIComponent(state.eid)}/pulse`);
  } catch {
    return; // the status bar already shows connection problems
  }
  if (live.eid !== state.eid || live.seq === null) {
    live.eid = state.eid;
    live.seq = p.seq;
    return;
  }
  if (p.seq <= live.seq) return;
  live.seq = p.seq;
  live.pending = p.latest;
  const who = p.latest?.actor || "";
  if (who && who !== state.session?.actor) toast(`New activity: ${p.latest.action} by ${who}`);
  if (live.auto && !busy()) refreshNow();
  else renderStatus();
}

function refreshNow() {
  live.pending = null;
  const main = $("main");
  const top = main.scrollTop;
  lastViewKey = "";
  route().then(() => setTimeout(() => (main.scrollTop = top), 400));
}

function startLive() {
  clearInterval(live.timer);
  live.timer = setInterval(pollPulse, LIVE_MS);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") pollPulse();
  });
}

// ------------------------------------------------------------------ theme

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  const btn = $("theme");
  btn.textContent = theme === "dark" ? "Light theme" : "Dark theme";
  btn.setAttribute("aria-pressed", theme === "light" ? "true" : "false");
}

function initTheme() {
  let theme = null;
  try {
    theme = localStorage.getItem("rtic.theme");
  } catch {
    theme = null;
  }
  if (!theme) theme = matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  applyTheme(theme);
  $("theme").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    applyTheme(next);
    try {
      localStorage.setItem("rtic.theme", next);
    } catch {
      /* not persisted */
    }
  });
  try {
    const w = localStorage.getItem("rtic.inspector.width");
    if (w) document.documentElement.style.setProperty("--insp-w", `${parseInt(w, 10)}px`);
  } catch {
    /* default width */
  }
}

// ------------------------------------------------------------------ navigation

function renderNav() {
  const nav = $("nav");
  clear(nav);
  const ul = h("ul");
  const cur = state.route.view;
  if (state.eid) {
    ul.append(h("li", { class: "group", "aria-hidden": "true" }, "Engagement"));
    for (const [id, label, key] of VIEWS) {
      ul.append(h("li", {}, h("a", { href: href(id, {}), "aria-current": cur === id ? "page" : null, "aria-keyshortcuts": `g ${key}` }, h("span", {}, label), h("span", { class: "key", "aria-hidden": "true" }, `g ${key}`))));
    }
  }
  ul.append(h("li", { class: "group", "aria-hidden": "true" }, "Workspace"));
  ul.append(h("li", {}, h("a", { href: href("engagements"), "aria-current": cur === "engagements" ? "page" : null }, h("span", {}, "All engagements"))));
  ul.append(h("li", {}, h("a", { href: href("settings", {}, null), "aria-current": cur === "settings" ? "page" : null, "aria-keyshortcuts": "g ," }, h("span", {}, "Settings"), h("span", { class: "key", "aria-hidden": "true" }, "g ,"))));
  nav.append(ul);
}

function renderSwitcher() {
  const sel = $("engagement");
  clear(sel);
  sel.append(h("option", { value: "" }, state.engagements.length ? "Choose an engagement" : "No engagements"));
  for (const e of state.engagements) sel.append(h("option", { value: e.id, selected: e.id === state.eid }, `${e.name} (${e.status})`));
}

let statusRun = 0;
async function renderStatus() {
  const run = ++statusRun;
  const bar = $("status");
  clear(bar);
  const conn = {
    ok: h("span", {}, "Connected · local workspace"),
    connecting: h("span", {}, "Connecting"),
    disconnected: h("span", { class: "bad" }, "Disconnected: the workbench server is not running. Restart rtic ui, then reload."),
    unauthenticated: h("span", { class: "bad" }, "Session expired: open the login link printed by rtic ui."),
  }[connection];
  bar.append(conn);
  if (state.eid && connection === "ok") {
    const toggle = h(
      "button",
      { type: "button", class: "ghost", "aria-pressed": live.auto ? "true" : "false", title: "Refresh views automatically when the engagement changes" },
      live.auto ? "Live updates: on" : "Live updates: off",
    );
    toggle.addEventListener("click", () => {
      live.auto = !live.auto;
      try {
        localStorage.setItem("rtic.live.auto", live.auto ? "on" : "off");
      } catch {
        /* not persisted */
      }
      renderStatus();
    });
    bar.append(toggle);
    if (live.pending) {
      bar.append(
        h("span", {}, `New: ${live.pending.action} by ${live.pending.actor} at ${fmtTime(live.pending.created_at)}`),
        h("button", { type: "button", class: "primary", onclick: refreshNow }, "Refresh view"),
      );
    }
  }
  if (state.session) bar.append(h("span", {}, `${state.session.actor} · workspace ${state.session.workspace} · schema v${state.session.schema_version} · rtic ${state.session.rtic_version}`));
  if (state.eid && connection === "ok") {
    try {
      const b = await api.get(`/e/${encodeURIComponent(state.eid)}/brief`);
      if (run !== statusRun) return; // a newer refresh has rebuilt the bar
      bar.append(
        h("span", {}, b.scope ? `Scope v${b.scope.version_no}${b.scope_draft_pending ? " (draft pending)" : ""}` : "No approved scope"),
        h("span", {}, b.latest_imports[0] ? `Last import ${fmtTime(b.latest_imports[0].created_at)}` : "No imports"),
      );
    } catch {
      /* the main view shows the error */
    }
  }
}

// ------------------------------------------------------------------ routing

async function route() {
  state.route = parseHash();
  const { view, eid, params } = state.route;
  if (eid && eid !== state.eid) state.eid = eid;
  if (!eid && view !== "settings") state.eid = null;
  renderSwitcher();
  renderNav();
  const main = $("main");
  const key = `${view}|${eid}|${JSON.stringify({ ...params, sel: undefined })}`;
  const render = RENDERERS[view] || RENDERERS.engagements;
  if (eid && !state.engagements.some((e) => e.id === eid)) {
    clear(main);
    main.append(errorBox({ code: "not_found", message: "This engagement does not exist in this workspace." }));
  } else if (key !== lastViewKey || !params.sel) {
    lastViewKey = key;
    render(main);
    document.title = `${VIEWS.find((v) => v[0] === view)?.[1] || (view === "settings" ? "Settings" : "Engagements")} · RTIC`;
  } else {
    // Only the selection changed: keep the list, update the highlighted row.
    for (const tr of main.querySelectorAll("tbody tr[data-id]")) tr.setAttribute("aria-selected", tr.dataset.id === params.sel ? "true" : "false");
  }
  main.removeAttribute("aria-busy");
  await renderInspector($("inspector"), params.sel);
  renderStatus();
}

onChanged(() => {
  lastViewKey = "";
  const { view } = state.route;
  (RENDERERS[view] || RENDERERS.engagements)($("main"));
});

// ------------------------------------------------------------------ command palette

function commands() {
  const out = [];
  if (state.eid) for (const [id, label, key] of VIEWS) out.push({ label: `Go to ${label}`, hint: `g ${key}`, run: () => go(id) });
  out.push({ label: "Go to Settings", hint: "g ,", run: () => go("settings", {}, null) });
  out.push({ label: "Go to all engagements", hint: "", run: () => go("engagements") });
  for (const e of state.engagements) out.push({ label: `Switch to ${e.name}`, hint: e.id, run: () => go("overview", {}, e.id) });
  out.push({ label: "Toggle theme", hint: "", run: () => $("theme").click() });
  out.push({ label: "Keyboard shortcuts", hint: "?", run: showHelp });
  return out;
}

const ID_RE = /^(obl|opr|ast|ifc|ent|prm|evd|src|imp|fnd|chg|tsk|res)_[0-9A-Z]{26}$/;

function openPalette() {
  const dlg = $("palette");
  clear(dlg);
  const input = h("input", { type: "text", "aria-label": "Command, record ID or search text", placeholder: "Type a command, paste an ID, or search inventory text", autocomplete: "off", role: "combobox", "aria-expanded": "true", "aria-controls": "palette-list" });
  const list = h("ul", { id: "palette-list", role: "listbox", "aria-label": "Results" });
  dlg.append(input, list);
  let items = [];
  let idx = 0;
  const paint = () => {
    clear(list);
    items.forEach((it, i) => {
      const li = h("li", { role: "option", id: `pal-${i}`, "aria-selected": i === idx ? "true" : "false" }, h("span", {}, it.label), h("span", { class: "muted mono" }, it.hint || ""));
      li.addEventListener("click", () => choose(i));
      list.append(li);
    });
    if (items.length) input.setAttribute("aria-activedescendant", `pal-${idx}`);
    else list.append(h("li", { class: "muted" }, "No matches"));
  };
  const choose = (i) => {
    const it = items[i];
    if (!it) return;
    dlg.close();
    it.run();
  };
  let timer = null;
  const update = () => {
    const q = input.value.trim();
    const lower = q.toLowerCase();
    items = commands().filter((c) => !lower || c.label.toLowerCase().includes(lower) || (c.hint || "").toLowerCase().includes(lower));
    if (ID_RE.test(q) && state.eid) items.unshift({ label: `Open record ${q}`, hint: "inspector", run: () => setParams({ sel: q }) });
    idx = 0;
    paint();
    clearTimeout(timer);
    if (state.eid && q.length >= 2 && !ID_RE.test(q)) {
      timer = setTimeout(async () => {
        try {
          const r = await api.get(`/e/${encodeURIComponent(state.eid)}/search`, { q, limit: 8 });
          if (input.value.trim() !== q) return;
          for (const m of r.items) items.push({ label: `${m.subject_type}: ${m.snippet}`, hint: m.subject_id, run: () => setParams({ sel: m.subject_id }) });
          paint();
        } catch {
          /* no searchable terms: commands only */
        }
      }, 180);
    }
  };
  input.addEventListener("input", update);
  input.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown") idx = Math.min(items.length - 1, idx + 1);
    else if (ev.key === "ArrowUp") idx = Math.max(0, idx - 1);
    else if (ev.key === "Enter") {
      ev.preventDefault();
      choose(idx);
      return;
    } else return;
    ev.preventDefault();
    paint();
    list.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: "nearest" });
  });
  update();
  dlg.showModal();
  input.focus();
}

function showHelp() {
  const dlg = $("dialog");
  clear(dlg);
  const rows = [
    ["Ctrl+K", "Command palette: jump, search text, or paste an ID"],
    ["g then o s i l c m e f t r u x", "Go to a section (see the navigation)"],
    ["g then ,", "Settings"],
    ["/", "Focus the first filter or search field"],
    ["↑ ↓ or j k", "Move between table rows"],
    ["Enter", "Open the focused row in the inspector"],
    ["Esc", "Close the dialog, palette or inspector"],
    ["Alt+[ and Alt+]", "Widen or narrow the inspector"],
    ["?", "This help"],
  ];
  const single = h("input", { type: "checkbox", name: "single_keys", checked: singleKeys });
  single.addEventListener("change", () => setSingleKeys(single.checked));
  dlg.append(
    h("div", { class: "dlg-head" }, h("h2", { id: "help-title" }, "Keyboard shortcuts")),
    h("div", { class: "dlg-body" }, h("table", { class: "grid" }, h("tbody", {}, rows.map(([k, d]) => h("tr", {}, h("td", {}, h("kbd", {}, k)), h("td", {}, d))))), h("label", { class: "row" }, single, "Single-key shortcuts (g, / and ?). Turn off if you use speech input.")),
    h("div", { class: "dlg-foot" }, h("button", { type: "button", class: "primary", onclick: () => dlg.close() }, "Close")),
  );
  dlg.setAttribute("aria-labelledby", "help-title");
  dlg.showModal();
  dlg.querySelector("button").focus();
}

// ------------------------------------------------------------------ keyboard

let pendingG = 0;
let singleKeys = true;
try {
  singleKeys = localStorage.getItem("rtic.keys.single") !== "off";
} catch {
  /* default: on */
}

function setSingleKeys(on) {
  singleKeys = on;
  try {
    localStorage.setItem("rtic.keys.single", on ? "on" : "off");
  } catch {
    /* not persisted */
  }
}

function typing(target) {
  return target instanceof Element && target.closest("input, textarea, select, [contenteditable]") !== null;
}

function onKey(ev) {
  if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
    ev.preventDefault();
    openPalette();
    return;
  }
  if (document.querySelector("dialog[open]")) return; // dialogs handle their own keys
  if (ev.altKey && (ev.key === "[" || ev.key === "]")) {
    const root = document.documentElement;
    const cur = parseInt(getComputedStyle(root).getPropertyValue("--insp-w"), 10) || 420;
    const next = Math.max(280, Math.min(window.innerWidth * 0.7, cur + (ev.key === "[" ? 40 : -40)));
    root.style.setProperty("--insp-w", `${next}px`);
    ev.preventDefault();
    return;
  }
  if (typing(ev.target) || ev.ctrlKey || ev.metaKey || ev.altKey) return;
  if (ev.key === "Escape" && state.route.params.sel) {
    setParams({ sel: null });
    $("main").focus();
    return;
  }
  if (!singleKeys) return; // WCAG 2.1.4: character-key shortcuts can be turned off
  if (ev.key === "?") {
    showHelp();
    return;
  }
  if (ev.key === "/") {
    const field = $("main").querySelector("[data-filter-input], input[type=search], input[type=text]");
    if (field) {
      ev.preventDefault();
      field.focus();
    }
    return;
  }
  if (ev.key === "g") {
    pendingG = Date.now();
    return;
  }
  if (pendingG && Date.now() - pendingG < 1500) {
    pendingG = 0;
    if (ev.key === ",") return go("settings", {}, null);
    const target = VIEWS.find((v) => v[2] === ev.key);
    if (target && state.eid) {
      ev.preventDefault();
      go(target[0]);
      setTimeout(() => $("main").focus(), 0);
    }
  }
}

// ------------------------------------------------------------------ start

async function start() {
  initTheme();
  onConnection(() => renderStatus());
  $("palette-open").addEventListener("click", openPalette);
  $("help").addEventListener("click", showHelp);
  $("engagement").addEventListener("change", (ev) => {
    const id = ev.target.value;
    if (id) go(["engagements", "settings"].includes(state.route.view) ? "overview" : state.route.view, {}, id);
    else go("engagements");
  });
  document.addEventListener("keydown", onKey);
  window.addEventListener("hashchange", route);
  window.addEventListener("rtic:refresh", () => {
    lastViewKey = "";
    route();
  });
  startLive();
  try {
    state.session = await startSession();
    const [actors, engagements] = await Promise.all([api.get("/actors"), api.get("/engagements")]);
    state.actors = actors;
    state.engagements = engagements;
  } catch (e) {
    const main = $("main");
    clear(main);
    main.append(errorBox(e, () => location.reload()));
    main.removeAttribute("aria-busy");
    renderStatus();
    return;
  }
  if (!location.hash && state.engagements.length === 1) {
    history.replaceState(null, "", href("overview", {}, state.engagements[0].id));
  }
  await route();
}

start();
