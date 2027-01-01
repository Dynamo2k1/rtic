// Surface map: one tree from the engagement down to findings and evidence. The server decides what
// is drawn and what stays a number (application/surface_map.py); this file places and draws it.
// Everything that shapes the picture is in the URL, so Back and a copied link restore it.
import { api, saveBlob } from "./api.mjs";
import { h, s, clear, append, errorBox, fmtTime, plural, sev } from "./dom.mjs";
import { table, toast } from "./ui.mjs";
import { state, href, setParams } from "./state.mjs";
import { covBar, covRatio, covLabel, COV_STATES } from "./charts.mjs";

const E = () => `/e/${encodeURIComponent(state.eid)}`;
const LAYOUTS = [
  ["right", "Left to right"],
  ["down", "Top to bottom"],
  ["radial", "Radial"],
  ["table", "Table"],
];
const NAMES = {
  engagement: ["engagement", "engagements"],
  asset: ["asset", "assets"],
  interface: ["service", "services"],
  operation: ["operation", "operations"],
  entity: ["object", "objects"],
  parameter: ["parameter", "parameters"],
  finding: ["finding", "findings"],
  evidence: ["evidence record", "evidence records"],
};
// A type is told by its shape; color is kept for the state of the work and for severity.
const SHAPES = {
  engagement: "M0-7L7 0L0 7L-7 0Z",
  asset: "M-6-6H6V6H-6Z",
  interface: "M-7 0L-3.5-6H3.5L7 0L3.5 6H-3.5Z",
  operation: "M-5.5 0A5.5 5.5 0 1 1 5.5 0A5.5 5.5 0 1 1-5.5 0",
  entity: "M-6 6V2A6 6 0 0 1 6 2V6Z",
  parameter: "M-5 0H5M0-5V5",
  finding: "M0-7L7 6H-7Z",
  evidence: "M-5-7H2L5-4V7H-5Z",
};
const CARD = { w: 220, tall: 40, low: 26 };
const ZOOMS = [0.4, 0.5, 0.65, 0.8, 1, 1.25, 1.5];

let view = null; // the page on screen: its elements, data, zoom and keyboard position
const scrolls = new Map(); // picture (URL without the selection) -> scroll position, for Back
const aliases = new Map(); // record -> name to show while names are hidden

const list = (text) => (text || "").split(",").filter(Boolean);
const picture = () => JSON.stringify({ ...state.route.params, sel: undefined, eid: state.eid });

// ------------------------------------------------------------------ names

function alias(n) {
  if (!aliases.has(n.id)) {
    const kind = (NAMES[n.type] || ["record"])[0];
    const number = 1 + [...aliases.values()].filter((x) => x.startsWith(`${kind} `)).length;
    aliases.set(n.id, `${kind} ${number}`);
  }
  return aliases.get(n.id);
}

function fullName(n) {
  if (n.type === "group") return `${n.members} ${n.rest ? "more " : ""}${NAMES[n.of][n.members === 1 ? 0 : 1]}`;
  return state.route.params.names === "0" ? alias(n) : n.label;
}

/** Inside the tree the parent already names the host, so a service is told by its port. */
function shortName(n) {
  const name = fullName(n);
  if (state.route.params.names === "0" || n.level === 0) return name;
  const m = n.type === "interface" && /^(\w+):\/\/.*:(\d+|\*)$/.exec(name);
  if (m) return ["http", "https"].includes(m[1]) ? `${m[1]} :${m[2]}` : `${m[2]}/${m[1]} ${n.service || "not identified"}`;
  return n.type === "entity" ? name.replace(/^\S+ /, "") : name;
}

function cut(text, room) {
  return text.length > room ? `${text.slice(0, Math.max(1, room - 1))}…` : text;
}

function ratio(n) {
  const r = covRatio(n.counts);
  return [r.of ? `${r.reviewed}/${r.of}` : "", r.unknown ? `+${r.unknown}?` : ""].filter(Boolean).join(" ") || (n.counts.not_applicable ? "n/a" : "");
}

function describe(n) {
  const parts = [];
  if (n.type === "finding") parts.push(`${n.severity || "not rated"}, ${n.status}`);
  if (n.relation) parts.push(n.relation);
  const work = [...COV_STATES, "not_applicable"].filter((k) => n.counts[k]).map((k) => `${n.counts[k]} ${covLabel(view.data.states, k).toLowerCase()}`);
  if (work.length) parts.push(`checks: ${work.join(", ")}`);
  if (n.findings && n.type !== "finding") parts.push(`${plural(n.findings.count, "finding")}, worst ${n.findings.worst || "not rated"}`);
  if (n.results) parts.push(`${plural(n.results, "scanner result")} to review`);
  if (n.also_at) parts.push(`also at ${n.also_at.map((a) => (state.route.params.names === "0" ? alias({ ...a, type: "operation" }) : a.label)).join(", ")}`);
  if (n.children && !n.open) parts.push(`${n.children} below, closed`);
  return parts.join(". ");
}

// ------------------------------------------------------------------ page

export function graph(main) {
  if (!view || view.eid !== state.eid || !view.body.isConnected) build(main);
  update();
}

function build(main) {
  clear(main);
  const controls = h("div");
  const trail = h("nav", { class: "trail", "aria-label": "Path to the root of this map" });
  const body = h("div", { class: "map-body" });
  view = { eid: state.eid, controls, trail, body, zoom: null, active: null, anchor: null, run: 0, data: null, seen: null };
  append(main, [
    h("div", { class: "page-head" }, h("h1", {}, "Surface map")),
    h("p", { class: "sub" }, "What the imports revealed, how far its assessment is, and where the findings are. What is not drawn is a number you can open."),
    controls,
    trail,
    body,
  ]);
  body.append(h("p", { class: "loading", role: "status" }, "Loading"));
}

async function update() {
  const mine = view;
  const run = (mine.run += 1);
  const p = state.route.params;
  renderControls(p);
  try {
    const data = await api.get(`${E()}/map`, { root: p.root, open: p.open, shut: p.shut, show: p.show });
    if (view !== mine || run !== mine.run) return; // a newer click has been answered already
    mine.data = data;
    draw();
  } catch (e) {
    if (view !== mine || run !== mine.run) return;
    clear(mine.body).append(errorBox(e, update));
    clear(mine.trail);
  }
}

function field(label, control) {
  return h("label", { class: "field" }, h("span", {}, label), control);
}

function select(name, options, value, onChange) {
  const el = h("select", { name }, options.map(([v, l]) => h("option", { value: v, selected: v === value }, l)));
  el.addEventListener("change", () => onChange(el.value));
  return el;
}

function renderControls(p) {
  // Keep the search field while somebody types in it.
  if (view.controls.contains(document.activeElement) && document.activeElement.type === "search") return;
  const states = view.data?.states;
  const marks = [["", "nothing"], ["findings", "Findings"], ["results", "New scanner results"], ...(states ? [...COV_STATES, "not_applicable"].map((k) => [k, states[k].label]) : p.mark ? [[p.mark, p.mark]] : [])];
  const hide = h("input", { type: "checkbox", name: "hide", checked: p.names === "0" });
  hide.addEventListener("change", () => setParams({ names: hide.checked ? "0" : null }));
  clear(view.controls).append(
    h(
      "div",
      { class: "filters map-controls" },
      searchBox(),
      field("Layout", select("layout", LAYOUTS, p.layout || "right", (v) => setParams({ layout: v === "right" ? null : v }))),
      field("Highlight", select("mark", marks, p.mark || "", (v) => setParams({ mark: v || null }))),
      h("label", { class: "row", title: "For a picture that leaves this computer" }, hide, "Hide names"),
      p.root || p.open || p.shut || p.show ? h("button", { type: "button", class: "ghost", onclick: () => setParams({ root: null, open: null, shut: null, show: null }) }, "Start again") : null,
    ),
  );
}

// ------------------------------------------------------------------ search

function searchBox() {
  const input = h("input", { type: "search", name: "find", size: 24, autocomplete: "off", placeholder: "host, path, user, finding", "data-filter-input": "", role: "combobox", "aria-expanded": "false", "aria-controls": "map-found", "aria-label": "Find a record in this engagement" });
  const found = h("ul", { id: "map-found", class: "map-found", role: "listbox", "aria-label": "Records found", hidden: true });
  let items = [];
  let at = 0;
  let timer = null;
  const show = (open) => {
    found.hidden = !open;
    input.setAttribute("aria-expanded", String(open));
  };
  const paint = (note) => {
    clear(found);
    items.forEach((it, i) => {
      const li = h("li", { role: "option", id: `map-found-${i}`, "aria-selected": String(i === at) }, h("span", { class: "muted" }, NAMES[it.type][0]), " ", it.label);
      li.addEventListener("mousedown", (ev) => {
        ev.preventDefault(); // keep the focus until the choice is made
        choose(it);
      });
      found.append(li);
    });
    if (note) found.append(h("li", { class: "muted", role: "presentation" }, note));
    if (items.length) input.setAttribute("aria-activedescendant", `map-found-${at}`);
    else input.removeAttribute("aria-activedescendant");
    show(true);
  };
  const choose = (it) => {
    input.value = "";
    input.blur();
    show(false);
    view.goTo = it.id;
    view.active = it.id;
    setParams({ root: null, show: it.id, sel: it.id });
  };
  const look = async () => {
    const q = input.value.trim();
    if (q.length < 2) return show(false);
    try {
      const r = await api.get(`${E()}/find`, { q });
      if (input.value.trim() !== q) return undefined;
      items = r.items;
      at = 0;
      paint(r.more ? "More records match. Type more of the name." : items.length ? "" : "No record has this in its name.");
    } catch (e) {
      items = [];
      paint(e.message);
    }
    return undefined;
  };
  input.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(look, 180);
  });
  input.addEventListener("blur", () => show(false));
  input.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") show(false);
    else if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      ev.preventDefault();
      at = Math.max(0, Math.min(items.length - 1, at + (ev.key === "ArrowDown" ? 1 : -1)));
      if (items.length) paint();
    } else if (ev.key === "Enter") {
      ev.preventDefault();
      if (!found.hidden && items[at]) choose(items[at]);
      else look();
    }
  });
  return h("div", { class: "field map-search" }, h("span", { "aria-hidden": "true" }, "Find"), input, found);
}

// ------------------------------------------------------------------ actions

const actions = {
  inspect(n) {
    if (n.type === "group") actions.toggle(n);
    else if (n.type === "engagement") setParams({ sel: null });
    else setParams({ sel: n.id });
  },
  toggle(n) {
    if (!n.children) return;
    const p = state.route.params;
    const open = new Set(list(p.open));
    const shut = new Set(list(p.shut));
    (n.open ? open : shut).delete(n.id);
    (n.open ? shut : open).add(n.id);
    view.active = n.id;
    const el = nodeElement(n.id);
    view.anchor = el ? { id: n.id, box: el.getBoundingClientRect(), focus: el.contains(document.activeElement) } : null;
    // The newest 60 choices are kept; the server reads no more than that.
    setParams({ open: [...open].slice(-60).join(","), shut: [...shut].slice(-60).join(",") });
  },
  reroot(n) {
    if (n.type === "group") return;
    view.active = n.id;
    setParams({ root: n.type === "engagement" ? null : n.id, sel: n.type === "engagement" ? null : n.id });
  },
};

function nodeElement(id) {
  return [...view.body.querySelectorAll("[data-node]")].find((x) => x.dataset.node === id);
}

// ------------------------------------------------------------------ drawing

function draw() {
  const { data } = view;
  const p = state.route.params;
  renderControls(p);
  renderTrail();
  const layout = LAYOUTS.some(([k]) => k === p.layout) ? p.layout : "right";
  if (view.scroller?.isConnected && view.seen) scrolls.set(view.seen, [view.scroller.scrollLeft, view.scroller.scrollTop]);
  const hadFocus = view.anchor?.focus || view.body.contains(document.activeElement);
  clear(view.body);
  view.scroller = null;
  const root = data.nodes[0];
  const closed = data.nodes.filter((n) => n.children && !n.open).length;
  const drawn = data.nodes.filter((n) => n.type !== "group").length;
  const r = covRatio(root.counts);
  const counted = !["finding", "evidence", "parameter"].includes(root.type);
  const summary = h(
    "p",
    {},
    counted ? [r.of ? `${r.reviewed} of ${r.of} applicable checks reviewed` : "No applicable checks yet", r.unknown ? `, ${r.unknown} undecided. ` : ". "] : null,
    counted ? [root.findings ? [plural(root.findings.count, "finding"), ", worst ", sev(root.findings.worst)] : "No findings", ". "] : null,
    `${plural(drawn, "record")} drawn, ${closed} can be opened.`,
  );
  view.body.append(h("div", { class: "map-sum" }, summary));
  if (data.nodes.length === 1 && root.type === "engagement" && !root.children) {
    view.body.append(h("div", { class: "empty" }, h("p", {}, "Nothing here yet. Import a file that one of your tools saved."), h("p", {}, h("a", { class: "btn", href: href("import") }, "Import"))));
    return;
  }
  if (data.full) view.body.append(h("p", { class: "notice" }, "This map is full. Close something, or make a record the root, to open more."));
  if (layout === "table") view.body.append(drawTable(data.nodes));
  else drawTree(data.nodes, layout);
  view.seen = picture();
  if (view.goTo || hadFocus) {
    const el = nodeElement(view.goTo || view.active) || nodeElement(root.id);
    el?.focus({ preventScroll: !view.goTo });
  }
  if (view.goTo) nodeElement(view.goTo)?.scrollIntoView({ block: "center", inline: "center" });
  view.goTo = null;
  view.anchor = null;
}

function renderTrail() {
  const { trail, nodes } = view.data;
  const { params } = state.route;
  clear(view.trail);
  if (!trail.length) return;
  view.trail.append(
    h(
      "ol",
      {},
      trail.map((t) => h("li", {}, h("a", { href: href("graph", { ...params, root: t.type === "engagement" ? null : t.id, sel: null }) }, params.names === "0" ? alias(t) : t.label))),
      h("li", { "aria-current": "true" }, fullName(nodes[0])),
    ),
  );
}

const height = (n) => (ratio(n) || n.type === "finding" ? CARD.tall : CARD.low);

function marked(n, mark) {
  if (!mark) return true;
  if (mark === "findings") return Boolean(n.findings) || n.type === "finding";
  if (mark === "results") return n.results > 0;
  return n.counts[mark] > 0;
}

/** Positions of all nodes and the size of the picture. */
function place(nodes, layout) {
  const kids = new Map(nodes.map((n) => [n.id, []]));
  for (const n of nodes) if (n.parent && kids.has(n.parent)) kids.get(n.parent).push(n);
  const at = new Map();
  const depth = Math.max(...nodes.map((n) => n.level));
  if (layout === "radial") {
    const leaves = nodes.filter((n) => !kids.get(n.id).length).length;
    const step = Math.max(150, (leaves * 17) / (2 * Math.PI * Math.max(1, depth)));
    let next = 0;
    const turn = new Map();
    const walk = (n) => {
      const below = kids.get(n.id);
      if (!below.length) turn.set(n.id, (next++ + 0.5) / leaves);
      else {
        below.forEach(walk);
        turn.set(n.id, (turn.get(below[0].id) + turn.get(below[below.length - 1].id)) / 2);
      }
    };
    walk(nodes[0]);
    const R = depth * step;
    const cx = R + 200;
    const cy = R + 40;
    for (const n of nodes) {
      const a = turn.get(n.id) * 2 * Math.PI - Math.PI / 2;
      at.set(n.id, { x: cx + Math.cos(a) * n.level * step, y: cy + Math.sin(a) * n.level * step, left: n.level > 0 && Math.cos(a) < -0.01 });
    }
    return { at, W: cx * 2, H: cy * 2 };
  }
  const across = layout === "right";
  const size = (n) => (across ? height(n) + 8 : CARD.w + 14);
  const need = new Map();
  for (const n of [...nodes].reverse()) need.set(n.id, Math.max(size(n), kids.get(n.id).reduce((a, k) => a + need.get(k.id), 0)));
  const level = across ? CARD.w + 44 : CARD.tall + 62;
  const put = (n, from) => {
    // Left to right, a record stands beside its first child: in a tall picture the root and every
    // parent are then at the top of what they hold, where reading starts.
    const below = kids.get(n.id);
    let cursor = across ? from : from + (need.get(n.id) - below.reduce((a, k) => a + need.get(k.id), 0)) / 2;
    for (const k of below) {
      put(k, cursor);
      cursor += need.get(k.id);
    }
    const mid = across ? from + height(n) / 2 : from + need.get(n.id) / 2;
    at.set(n.id, across ? { x: 12 + n.level * level, y: mid } : { x: mid, y: 12 + n.level * level });
  };
  put(nodes[0], 12);
  const main = 24 + depth * level + (across ? CARD.w + 24 : CARD.tall + 24);
  const cross = 24 + need.get(nodes[0].id);
  return { at, W: across ? main : cross, H: across ? cross : main };
}

function link(a, b, layout) {
  if (layout === "radial") return `M${a.x} ${a.y}L${b.x} ${b.y}`;
  if (layout === "right") {
    const x = a.x + CARD.w;
    return `M${x} ${a.y}C${x + 22} ${a.y} ${b.x - 22} ${b.y} ${b.x} ${b.y}`;
  }
  const y = a.y + a.h;
  return `M${a.x} ${y}C${a.x} ${y + 30} ${b.x} ${b.y - 30} ${b.x} ${b.y}`;
}

function miniBar(n, x, y, w) {
  const total = COV_STATES.reduce((a, k) => a + (n.counts[k] || 0), 0);
  const bar = s("g", { class: "map-bar" });
  let cursor = x;
  const shown = COV_STATES.filter((k) => n.counts[k]);
  for (const k of shown) {
    const part = Math.max(2, ((w - shown.length + 1) * n.counts[k]) / total);
    bar.append(s("rect", { class: `b-${k}`, x: cursor, y, width: part, height: 5, rx: 1 }));
    cursor += part + 1;
  }
  return bar;
}

function card(n, pos, layout) {
  const H = height(n);
  const x = layout === "right" ? 0 : -CARD.w / 2;
  const y = layout === "right" ? -H / 2 : 0;
  const g = s("g", { transform: `translate(${pos.x + x},${pos.y + y})` });
  if (n.type === "group") g.append(s("rect", { class: "card back", x: 4, y: 4, width: CARD.w - 2, height: H, rx: 4 }));
  g.append(s("rect", { class: "card", width: CARD.w, height: H, rx: 4 }));
  const badge = n.findings && n.type !== "finding" ? `▲${n.findings.count}` : "";
  const sevClass = `sv-${(n.type === "finding" ? n.severity : n.findings?.worst) || "none"}`;
  g.append(
    s("path", { class: `shape${n.type === "finding" ? ` ${sevClass}` : ""}`, d: SHAPES[n.type === "group" ? n.of : n.type], transform: `translate(15,${H === CARD.low ? 13 : 14})` }),
    s("text", { x: 28, y: H === CARD.low ? 17 : 18, text: cut(shortName(n), badge ? 25 - badge.length : 27) }),
  );
  if (badge) g.append(s("text", { class: `badge ${sevClass}`, x: CARD.w - 14, y: 18, "text-anchor": "end", text: badge }));
  if (n.type === "finding") g.append(s("text", { class: "small", x: 28, y: 33, text: `${n.severity || "not rated"}, ${n.status}` }));
  else if (H === CARD.tall) {
    g.append(miniBar(n, 28, 27, 62), s("text", { class: "small", x: COV_STATES.some((k) => n.counts[k]) ? 96 : 28, y: 33, text: ratio(n) }));
    if (n.results && ratio(n).length < 13) g.append(s("text", { class: "small", x: CARD.w - 14, y: 33, "text-anchor": "end", text: `${n.results} new` }));
  }
  if (n.children) g.append(handle(n, layout === "right" ? CARD.w : CARD.w / 2, layout === "right" ? H / 2 : H));
  return g;
}

function handle(n, x, y) {
  const text = n.open ? "−" : `+${n.children}`;
  const w = Math.max(18, text.length * 7 + 8);
  const g = s("g", { class: "handle", transform: `translate(${x},${y})` }, s("rect", { x: -w / 2, y: -8, width: w, height: 16, rx: 8 }), s("text", { y: 4, "text-anchor": "middle", text }), s("title", { text: n.open ? "Close" : `Open ${n.children}` }));
  g.addEventListener("click", (ev) => {
    ev.stopPropagation();
    actions.toggle(n);
  });
  return g;
}

function dot(n, pos) {
  const sevClass = `sv-${(n.type === "finding" ? n.severity : n.findings?.worst) || "none"}`;
  const side = pos.left ? -1 : 1;
  const name = cut(shortName(n), 26) + (n.findings && n.type !== "finding" ? ` ▲${n.findings.count}` : "");
  const g = s(
    "g",
    { transform: `translate(${pos.x},${pos.y})` },
    s("circle", { class: `halo b-${n.type === "finding" ? "none" : n.state}`, r: 11 }),
    s("path", { class: `shape${n.type === "finding" ? ` ${sevClass}` : ""}`, d: SHAPES[n.type === "group" ? n.of : n.type] }),
    s("text", { x: side * 15, y: 4, "text-anchor": pos.left ? "end" : "start", text: name }),
  );
  if (n.children && !n.open) g.append(handle(n, side * (15 + name.length * 6.7 + 18), 0));
  return g;
}

function drawTree(nodes, layout) {
  const { at, W, H } = place(nodes, layout);
  const mark = state.route.params.mark;
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const svg = s("svg", { class: "map", viewBox: `0 0 ${W} ${H}`, role: "tree", "aria-label": `Surface map of ${fullName(nodes[0])}. Arrow keys move, Enter inspects, R makes a record the root. The layout “Table” shows the same content.` });
  // Undecided work is hatched everywhere in the workbench.
  svg.append(s("defs", {}, s("pattern", { id: "map-hatch", width: 5, height: 5, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" }, s("rect", { class: "hatch", width: 2, height: 5 }))));
  const links = s("g", { "aria-hidden": "true" });
  const wires = new Map();
  for (const n of nodes) {
    at.get(n.id).h = height(n);
    if (!byId.has(n.parent)) continue;
    const wire = s("path", { class: `wire${marked(n, mark) ? "" : " dim"}`, d: link(at.get(n.parent), at.get(n.id), layout) });
    wires.set(n.id, wire);
    links.append(wire);
  }
  for (const n of nodes) {
    for (const other of n.also_at || []) {
      if (byId.has(other.id)) links.append(s("path", { class: "wire also", d: link(at.get(other.id), at.get(n.id), layout) }, s("title", { text: "also found here" })));
    }
  }
  svg.append(links);
  const siblings = new Map();
  for (const n of nodes) siblings.set(n.parent, [...(siblings.get(n.parent) || []), n.id]);
  const elements = new Map();
  const { sel } = state.route.params;
  if (!byId.has(view.active)) view.active = byId.has(sel) ? sel : nodes[0].id;
  for (const n of nodes) {
    const el = layout === "radial" ? dot(n, at.get(n.id)) : card(n, at.get(n.id), layout);
    const row = siblings.get(n.parent);
    // The name starts with the words on the screen, so that speech input can use them.
    const [short, full] = [shortName(n), fullName(n)];
    const about = [short, n.type === "group" ? "group" : NAMES[n.type][0], full === short ? "" : full, describe(n)].filter(Boolean).join(". ");
    for (const part of el.children) part.setAttribute("aria-hidden", "true");
    for (const [k, v] of Object.entries({
      class: `node ty-${n.type}${n.level === 0 ? " root" : ""}${marked(n, mark) ? "" : " dim"}`,
      role: "treeitem",
      tabindex: n.id === view.active ? "0" : "-1",
      "data-node": n.id,
      "aria-level": n.level + 1,
      "aria-posinset": row.indexOf(n.id) + 1,
      "aria-setsize": row.length,
      "aria-selected": String(n.id === sel),
      "aria-label": about,
    })) el.setAttribute(k, String(v));
    if (n.children) el.setAttribute("aria-expanded", String(n.open));
    el.prepend(s("title", { text: about }));
    el.addEventListener("click", () => {
      rove(n.id);
      actions.inspect(n);
    });
    el.addEventListener("dblclick", () => actions.reroot(n));
    const trace = (on) => () => {
      for (let m = n; m; m = byId.get(m.parent)) {
        elements.get(m.id).classList.toggle("hot", on);
        wires.get(m.id)?.classList.toggle("hot", on);
      }
    };
    el.addEventListener("pointerenter", trace(true));
    el.addEventListener("pointerleave", trace(false));
    el.addEventListener("focus", trace(true));
    el.addEventListener("blur", trace(false));
    elements.set(n.id, el);
    svg.append(el);
  }
  const rove = (id) => {
    elements.get(view.active)?.setAttribute("tabindex", "-1");
    view.active = id;
    elements.get(id).setAttribute("tabindex", "0");
  };
  svg.addEventListener("keydown", (ev) => {
    const n = byId.get(ev.target.closest("[data-node]")?.dataset.node);
    if (!n || ev.ctrlKey || ev.metaKey || ev.altKey) return;
    const i = nodes.indexOf(n);
    const target = { ArrowDown: nodes[i + 1], ArrowUp: nodes[i - 1], Home: nodes[0], End: nodes[nodes.length - 1] }[ev.key];
    let next = target;
    if (ev.key === "ArrowRight") {
      if (n.open) next = nodes[i + 1];
      else actions.toggle(n);
    } else if (ev.key === "ArrowLeft") {
      if (n.open) actions.toggle(n);
      else next = byId.get(n.parent);
    } else if (ev.key === "Enter" || ev.key === " ") actions.inspect(n);
    else if (ev.key === "r" || ev.key === "R") actions.reroot(n);
    else if (!(ev.key in { ArrowDown: 1, ArrowUp: 1, Home: 1, End: 1 })) return;
    ev.preventDefault();
    if (next) {
      rove(next.id);
      elements.get(next.id).focus();
    }
  });
  const scroller = h("div", { class: "map-scroll" }, svg);
  view.scroller = scroller;
  view.body.querySelector(".map-sum").append(toolbar(svg, W, H));
  view.body.append(legend(), scroller);
  // A wide picture starts a little smaller, so that the deepest level is visible.
  if (view.zoom === null || view.zoomFor !== layout) view.zoom = Math.max(0.65, Math.min(1, (scroller.clientWidth - 2) / W));
  view.zoomFor = layout;
  setZoom(svg, W, H, view.zoom);
  const { anchor } = view;
  if (anchor && elements.has(anchor.id)) {
    // An opened node stays where it was on the screen.
    const box = elements.get(anchor.id).getBoundingClientRect();
    scroller.scrollLeft += box.left - anchor.box.left;
    scroller.scrollTop += box.top - anchor.box.top;
  } else if (scrolls.has(picture())) [scroller.scrollLeft, scroller.scrollTop] = scrolls.get(picture());
  else if (layout !== "right" || H * view.zoom > scroller.clientHeight) {
    const r = at.get(nodes[0].id);
    scroller.scrollLeft = layout === "right" ? 0 : r.x * view.zoom - scroller.clientWidth / 2;
    scroller.scrollTop = layout === "radial" ? r.y * view.zoom - scroller.clientHeight / 2 : 0;
  }
  pan(scroller);
}

function setZoom(svg, W, H, zoom) {
  view.zoom = zoom;
  svg.setAttribute("width", Math.round(W * zoom));
  svg.setAttribute("height", Math.round(H * zoom));
  const out = view.body.querySelector("[data-zoom]");
  if (out) out.textContent = `${Math.round(zoom * 100)}%`;
}

/** Drag the background to move the picture. The scroll bars and arrow keys do the same. */
function pan(scroller) {
  let from = null;
  scroller.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0 || ev.target.closest("[data-node]")) return;
    from = [ev.clientX + scroller.scrollLeft, ev.clientY + scroller.scrollTop];
    scroller.setPointerCapture(ev.pointerId);
    scroller.classList.add("panning");
  });
  scroller.addEventListener("pointermove", (ev) => {
    if (from) [scroller.scrollLeft, scroller.scrollTop] = [from[0] - ev.clientX, from[1] - ev.clientY];
  });
  for (const end of ["pointerup", "pointercancel"]) {
    scroller.addEventListener(end, () => {
      from = null;
      scroller.classList.remove("panning");
    });
  }
}

function toolbar(svg, W, H) {
  const step = (by) => () => {
    const i = ZOOMS.reduce((best, z, k) => (Math.abs(z - view.zoom) < Math.abs(ZOOMS[best] - view.zoom) ? k : best), 0);
    setZoom(svg, W, H, ZOOMS[Math.max(0, Math.min(ZOOMS.length - 1, i + by))]);
  };
  const fit = () => setZoom(svg, W, H, Math.max(0.2, Math.min(1.5, (view.scroller.clientWidth - 4) / W, (view.scroller.clientHeight - 4) / H)));
  const button = (text, title, run) => h("button", { type: "button", class: "ghost", "aria-label": text.length === 1 ? title : null, title, onclick: run }, text);
  return h(
    "div",
    { class: "map-tools", role: "toolbar", "aria-label": "Picture" },
    button("−", "Smaller", step(-1)),
    h("span", { "data-zoom": "", class: "muted" }, ""),
    button("+", "Larger", step(1)),
    button("Fit", "Show the whole picture", fit),
    button("Save SVG", "Save this picture as SVG", () => saveSvg(svg, W, H)),
    button("Save PNG", "Save this picture as PNG", () => savePng(svg, W, H)),
  );
}

function legend() {
  const { states, nodes } = view.data;
  const types = [...new Set(nodes.map((n) => (n.type === "group" ? n.of : n.type)))].filter((t) => t !== "engagement");
  return h(
    "div",
    { class: "legend map-legend" },
    types.map((t) => h("span", {}, s("svg", { class: "map-key", viewBox: "-8 -8 16 16", "aria-hidden": "true" }, s("path", { class: "shape", d: SHAPES[t] })), NAMES[t][0])),
    COV_STATES.map((k) => h("span", {}, h("span", { class: `cov-key cov-${k}`, "aria-hidden": "true" }), covLabel(states, k))),
    h("span", {}, "3/5 +2?: 3 of 5 reviewed, 2 undecided"),
  );
}

// ------------------------------------------------------------------ table

function drawTable(nodes) {
  const mark = state.route.params.mark;
  const rows = nodes.filter((n) => marked(n, mark));
  const wrap = h("div");
  if (mark) wrap.append(h("p", { class: "muted" }, `${rows.length} of ${nodes.length} rows match the highlight.`));
  wrap.append(
    table(
      [
        {
          label: "Record",
          class: "path",
          cell: (n) => {
            const box = h("span", { class: "map-row" });
            box.style.paddingLeft = `${n.level * 18}px`;
            append(box, [
              n.children ? h("button", { type: "button", class: "ghost", "aria-expanded": String(n.open), "aria-label": n.open ? `Close ${fullName(n)}` : `+${n.children}, open ${fullName(n)}`, onclick: () => actions.toggle(n) }, n.open ? "−" : `+${n.children}`) : null,
              " ",
              fullName(n),
            ]);
            return box;
          },
        },
        { label: "Type", cell: (n) => (n.type === "group" ? "group" : NAMES[n.type][0]) },
        { label: "Checks", cell: (n) => (ratio(n) ? h("span", { class: "cov-cell", title: describe(n) }, h("span", { class: "cov-n" }, ratio(n)), covBar(n.counts)) : "") },
        { label: "Findings", cell: (n) => (n.type === "finding" ? [sev(n.severity), ` ${n.status}`] : n.findings ? [`${n.findings.count}, worst `, sev(n.findings.worst)] : "") },
        { label: "New results", num: true, cell: (n) => n.results || "" },
      ],
      rows,
      { caption: "Indented rows are below the row they follow.", rowId: (n) => n.id, selected: state.route.params.sel, onOpen: actions.inspect, empty: "Nothing matches the highlight." },
    ),
  );
  return wrap;
}

// ------------------------------------------------------------------ pictures

const LOOKS = ["fill", "fill-opacity", "stroke", "stroke-width", "stroke-dasharray", "opacity", "font-family", "font-size", "font-weight", "text-anchor"];

/** A copy that looks the same without this page: colors are written into it, scripts cannot be. */
function standalone(svg, W, H) {
  const copy = svg.cloneNode(true);
  const from = svg.querySelectorAll("*");
  copy.querySelectorAll("*").forEach((el, i) => {
    if (el.tagName === "title") return;
    const style = getComputedStyle(from[i]);
    for (const k of ["g", "defs", "pattern"].includes(el.tagName) ? ["opacity"] : LOOKS) {
      const v = style.getPropertyValue(k);
      if (v && v !== "none" && v !== "normal") el.setAttribute(k, v.replace(/url\(.*#([\w-]+)"?\)/, "url(#$1)"));
      else if (k === "fill" || k === "stroke") el.setAttribute(k, v || "none");
    }
    for (const a of [...el.attributes]) if (/^(class|role|tabindex|data-|aria-)/.test(a.name)) el.removeAttribute(a.name);
  });
  for (const a of ["class", "role", "aria-label"]) copy.removeAttribute(a);
  copy.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  copy.setAttribute("width", W);
  copy.setAttribute("height", H + 24);
  copy.setAttribute("viewBox", `0 0 ${W} ${H + 24}`);
  const page = getComputedStyle(document.body);
  copy.prepend(s("rect", { width: W, height: H + 24, fill: page.backgroundColor }));
  copy.append(s("text", { x: 12, y: H + 14, fill: page.color, "font-family": "sans-serif", "font-size": 11, text: `${fullName(view.data.nodes[0])}. ${fmtTime(new Date().toISOString())}. Counts planned checks, not the whole attack surface. 3/5 +2? = 3 of 5 reviewed, 2 undecided.` }));
  return new XMLSerializer().serializeToString(copy);
}

const fileName = (ext) => `surface-map-${new Date().toISOString().slice(0, 10)}.${ext}`;

function warnNames() {
  toast(state.route.params.names === "0" ? "Saved with names hidden" : "Saved. The picture shows real names; use “Hide names” before you share it");
}

function saveSvg(svg, W, H) {
  saveBlob(new Blob([standalone(svg, W, H)], { type: "image/svg+xml" }), fileName("svg"));
  warnNames();
}

async function savePng(svg, W, H) {
  try {
    const img = new Image();
    img.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(standalone(svg, W, H))}`;
    await img.decode();
    const scale = Math.min(2, 12_000 / Math.max(W, H + 24));
    const canvas = h("canvas", { width: Math.round(W * scale), height: Math.round((H + 24) * scale) });
    canvas.getContext("2d").drawImage(img, 0, 0, canvas.width, canvas.height);
    const blob = await new Promise((done) => canvas.toBlob(done, "image/png"));
    if (!blob) throw new Error("the picture is too large");
    saveBlob(blob, fileName("png"));
    warnNames();
  } catch (e) {
    toast(`PNG not saved: ${e.message}. Save it as SVG instead.`, "bad");
  }
}

// The page keeps its content when only the selection changes, so the map follows the URL itself.
window.addEventListener("hashchange", () => {
  if (!view?.body.isConnected) return;
  const sel = new URLSearchParams(location.hash.split("?")[1] || "").get("sel");
  for (const el of view.body.querySelectorAll("[role=treeitem]")) el.setAttribute("aria-selected", String(el.dataset.node === sel));
});
