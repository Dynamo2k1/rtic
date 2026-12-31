// Application state and hash routing. Routes are deep-linkable:
//   #/e/<engagement>/<view>?<filters>&sel=<record id>     #/settings     #/engagements

export const state = {
  session: null,
  actors: {},
  engagements: [],
  eid: null,
  route: { view: "engagements", eid: null, params: {} },
};

export const VIEWS = [
  // [id, label, shortcut key after "g"]
  ["overview", "Overview", "o"],
  ["scope", "Scope", "s"],
  ["inventory", "Inventory", "i"],
  ["graph", "Relationships", "l"],
  ["coverage", "Coverage map", "c"],
  ["matrix", "Assessment matrix", "m"],
  ["evidence", "Evidence", "e"],
  ["results", "Scanner results", "n"],
  ["findings", "Findings", "f"],
  ["timeline", "Timeline", "t"],
  ["review", "Review queue", "r"],
  ["import", "Import", "u"],
  ["export", "Reports and export", "x"],
];

export function parseHash(hash = location.hash) {
  const raw = hash.replace(/^#\/?/, "");
  const [path, query = ""] = raw.split("?");
  const parts = path.split("/").filter(Boolean).map(decodeURIComponent);
  const params = Object.fromEntries(new URLSearchParams(query));
  if (parts[0] === "e" && parts[1]) return { view: parts[2] || "overview", eid: parts[1], params };
  if (parts[0] === "settings") return { view: "settings", eid: null, params };
  return { view: "engagements", eid: null, params };
}

export function href(view, params = {}, eid = state.eid) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") q.set(k, v);
  const query = q.toString() ? `?${q}` : "";
  if (view === "settings") return `#/settings${query}`;
  if (view === "engagements" || !eid) return `#/engagements${query}`;
  return `#/e/${encodeURIComponent(eid)}/${view}${query}`;
}

export function go(view, params = {}, eid = state.eid) {
  location.hash = href(view, params, eid);
}

/** Merge into the current route's query (null removes a key) without losing other params. */
export function setParams(update, { replace = false } = {}) {
  const { view, eid, params } = state.route;
  const next = { ...params };
  for (const [k, v] of Object.entries(update)) {
    if (v === null || v === undefined || v === "") delete next[k];
    else next[k] = v;
  }
  const target = href(view, next, eid);
  if (replace) history.replaceState(null, "", target);
  else location.hash = target;
  if (replace) window.dispatchEvent(new HashChangeEvent("hashchange"));
}

export function openRecord(id) {
  setParams({ sel: id });
}

export function actorLabel(id) {
  return state.actors[id] || id || "";
}

// Filters persist per view (only the filter keys, never data) so a returning operator sees the
// same slice. They are restored only when the route carries no explicit filters.
const FILTER_KEY = (view) => `rtic.filters.${view}`;

export function saveFilters(view, values) {
  try {
    localStorage.setItem(FILTER_KEY(view), JSON.stringify(values));
  } catch {
    /* storage disabled: filters simply do not persist */
  }
}

export function savedFilters(view) {
  try {
    return JSON.parse(localStorage.getItem(FILTER_KEY(view)) || "{}");
  } catch {
    return {};
  }
}

export function only(params, keys) {
  return Object.fromEntries(keys.filter((k) => params[k]).map((k) => [k, params[k]]));
}

/** Filter values: explicit route params win; otherwise the persisted ones for this view. */
export function currentFilters(view, keys) {
  const fromRoute = only(state.route.params, keys);
  return Object.keys(fromRoute).length || state.route.params.cleared ? fromRoute : only(savedFilters(view), keys);
}

export function applyFilters(view, keys, values) {
  saveFilters(view, values);
  const next = { sel: state.route.params.sel };
  for (const k of keys) next[k] = values[k] || null;
  next.after = null;
  next.cleared = Object.keys(values).length ? null : "1";
  setParams(next);
}

/** Load the current view and inspector again after a change (a hash change alone keeps the list). */
export function refresh() {
  window.dispatchEvent(new Event("rtic:refresh"));
}
