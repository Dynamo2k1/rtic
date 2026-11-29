// DOM helpers. Every piece of data reaches the page through textContent or attribute setters,
// never innerHTML, so imported content stays inert (ADR-0012).

export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") el.className = value;
    else if (key === "text") el.textContent = String(value);
    else if (key === "dataset") Object.assign(el.dataset, value);
    else if (key.startsWith("on") && typeof value === "function") {
      el.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key === "value") el.value = value;
    else if (key === "checked" || key === "selected" || key === "disabled" || key === "hidden") {
      el[key] = Boolean(value);
    } else el.setAttribute(key, value === true ? "" : String(value));
  }
  append(el, children);
  return el;
}

export function append(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

export function clear(el) {
  while (el.firstChild) el.firstChild.remove();
  return el;
}

const SVG = "http://www.w3.org/2000/svg";
export function s(tag, attrs = {}, ...children) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null) continue;
    if (k === "text") el.textContent = String(v);
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, String(v));
  }
  append(el, children);
  return el;
}

// ------------------------------------------------------------------ formatting

export function fmtTime(iso) {
  if (!iso) return "";
  const m = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})(:\d{2})?/.exec(String(iso));
  return m ? `${m[1]} ${m[2]}Z` : String(iso);
}

export function plural(n, word, many = word + "s") {
  return `${n} ${n === 1 ? word : many}`;
}

export function short(id) {
  return String(id || "").replace(/^([a-z]{3}_)(.{6}).*(.{4})$/, "$1$2…$3");
}

const TONE = {
  // status values that need attention vs. are settled; text always carries the meaning
  allow: "ok", needs_review: "warn", deny: "bad",
  applicable: "info", not_applicable: "", unknown: "warn",
  not_assessed: "", in_progress: "info", blocked: "bad", completed: "ok", cancelled: "",
  unset: "", no_issue_observed: "ok", issue_observed: "bad", inconclusive: "warn",
  unreviewed: "warn", accepted: "ok", disputed: "bad", rejected: "bad", proposed: "warn",
  current: "ok", stale: "warn", needs_retest: "warn", retested: "ok",
  draft: "warn", confirmed: "ok", approved: "ok", superseded: "", withdrawn: "",
  open: "warn", dismissed: "", resolved: "ok", claimed: "info", done: "ok",
  available: "warn", lease_expired: "warn", success: "ok", denied: "bad", failure: "bad",
  include: "ok", exclude: "bad", ok: "ok", failed: "bad", experimental: "warn", stable: "ok",
};

export function pill(value, label) {
  const v = value ?? "—";
  return h("span", { class: `pill ${TONE[v] ?? ""}`, title: label ? `${label}: ${v}` : null }, String(v));
}

export function sev(value) {
  return h("span", { class: `sev sev-${value || "none"}` }, value || "not rated");
}

export function method(m) {
  return h("span", { class: "method" }, m || "");
}

export function kv(pairs) {
  const dl = h("dl", { class: "kv" });
  for (const [k, v] of pairs) {
    if (v === undefined) continue;
    dl.append(h("dt", {}, k), h("dd", {}, v === null || v === "" ? h("span", { class: "muted" }, "—") : v));
  }
  return dl;
}

export function section(title, ...children) {
  return h("section", { class: "panel" }, h("h2", {}, title), ...children);
}

export function empty(text) {
  return h("p", { class: "empty" }, text);
}

export function loading(what = "Loading") {
  return h("p", { class: "loading", role: "status" }, what);
}

export function errorBox(err, retry) {
  const box = h(
    "div",
    { class: "error-state", role: "alert" },
    h("p", {}, h("strong", {}, err.code ? `${err.code}: ` : "Error: "), err.message || String(err)),
  );
  if (err.details && Object.keys(err.details).length) {
    box.append(h("pre", { class: "text" }, JSON.stringify(err.details, null, 2)));
  }
  if (err.request_id) box.append(h("p", { class: "muted" }, `request ${err.request_id}`));
  if (retry) box.append(h("button", { type: "button", onclick: retry }, "Retry"));
  return box;
}
