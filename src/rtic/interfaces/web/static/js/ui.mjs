// Shared components: data tables with keyboard navigation, filters, pager, dialogs, JSON viewer.
import { h, clear, append, errorBox } from "./dom.mjs";
import { api } from "./api.mjs";
import { state, href } from "./state.mjs";

// ------------------------------------------------------------------ toast

export function toast(text, tone = "") {
  const box = document.getElementById("toast");
  const msg = h("div", { class: `msg ${tone}`, role: tone === "bad" ? "alert" : "status" }, text);
  box.append(msg);
  setTimeout(() => msg.remove(), tone === "bad" ? 9000 : 4500);
}

// ------------------------------------------------------------------ table

let sortedBy = null; // the header button that was pressed gets the focus back after loading

/** A column head. With column.sort (a key of the server) it is a button that sorts the whole list,
 * not only this page: first one way, then the other, then the order the list has by itself. */
function headCell(c, opts) {
  const th = h("th", { scope: "col", class: c.num ? "num" : c.class || null });
  if (!c.sort || !opts.onSort) {
    th.append(c.label);
    return th;
  }
  const [first, second] = c.num ? [`-${c.sort}`, c.sort] : [c.sort, `-${c.sort}`];
  const now = [first, second].indexOf(opts.sort || opts.defaultSort);
  const down = now >= 0 && (opts.sort || opts.defaultSort).startsWith("-") !== Boolean(c.worstFirst);
  if (now >= 0) th.setAttribute("aria-sort", down ? "descending" : "ascending");
  const press = () => {
    sortedBy = c.sort;
    opts.onSort(now < 0 ? first : now === 0 ? second : null);
  };
  const button = h("button", { type: "button", class: "sort", onclick: press }, c.label, h("span", { class: "dir", "aria-hidden": "true" }, now < 0 ? "↕" : down ? "↓" : "↑"));
  if (sortedBy === c.sort)
    requestAnimationFrame(() => {
      sortedBy = null;
      button.focus();
    });
  th.append(button);
  return th;
}

/**
 * columns: [{ label, cell: (row) => Node|string, class?, num?, sort?, worstFirst? }]
 * opts: { caption, rowId(row), selected, onOpen(row), empty, sort, defaultSort, onSort(key|null) }
 * Rows are focusable; ArrowUp/ArrowDown (or j/k) move, Enter/Space opens, Home/End jump.
 */
export function table(columns, rows, opts = {}) {
  if (!rows.length) return h("p", { class: "empty" }, opts.empty || "Nothing to show.");
  const tbody = h("tbody");
  const t = h(
    "table",
    { class: "grid" },
    opts.caption ? h("caption", {}, opts.caption) : null,
    h("thead", {}, h("tr", {}, columns.map((c) => headCell(c, opts)))),
    tbody,
  );
  rows.forEach((row, i) => {
    const id = opts.rowId ? opts.rowId(row) : null;
    const tr = h("tr", {
      tabindex: i === 0 || id === opts.selected ? "0" : "-1",
      "aria-selected": id && id === opts.selected ? "true" : "false",
      dataset: id ? { id } : {},
    });
    for (const c of columns) {
      const v = c.cell(row);
      tr.append(h("td", { class: [c.num ? "num" : "", c.class || ""].join(" ").trim() || null }, v ?? ""));
    }
    if (opts.onOpen) {
      tr.addEventListener("click", (ev) => {
        if (ev.target.closest("a,button,input,select")) return;
        opts.onOpen(row, tr);
      });
    }
    tbody.append(tr);
  });
  tbody.addEventListener("keydown", (ev) => {
    const tr = ev.target.closest("tr");
    if (!tr || ev.target !== tr) return;
    const all = [...tbody.rows];
    let idx = all.indexOf(tr);
    if (ev.key === "ArrowDown" || ev.key === "j") idx = Math.min(all.length - 1, idx + 1);
    else if (ev.key === "ArrowUp" || ev.key === "k") idx = Math.max(0, idx - 1);
    else if (ev.key === "Home") idx = 0;
    else if (ev.key === "End") idx = all.length - 1;
    else if ((ev.key === "Enter" || ev.key === " ") && opts.onOpen) {
      ev.preventDefault();
      opts.onOpen(rows[idx], tr);
      return;
    } else return;
    ev.preventDefault();
    all.forEach((r) => r.setAttribute("tabindex", "-1"));
    all[idx].setAttribute("tabindex", "0");
    all[idx].focus();
  });
  return h("div", { class: "table-wrap" }, t);
}

export function markSelected(container, id) {
  for (const tr of container.querySelectorAll("tbody tr")) {
    tr.setAttribute("aria-selected", tr.dataset.id === id ? "true" : "false");
  }
}

// ------------------------------------------------------------------ filters and pager

/** fields: [{ name, label, options: [[value, label]] } | { name, label, input: "text", placeholder }] */
export function filters(fields, values, onChange) {
  const form = h("form", { class: "filters", role: "search", "aria-label": "Filters" });
  for (const f of fields) {
    let control;
    if (f.options) {
      control = h(
        "select",
        { name: f.name },
        h("option", { value: "" }, f.any || "any"),
        f.options.map(([v, l]) => h("option", { value: v, selected: values[f.name] === v }, l ?? v)),
      );
      control.addEventListener("change", () => onChange(read()));
    } else {
      control = h("input", {
        name: f.name,
        type: "search",
        value: values[f.name] || "",
        placeholder: f.placeholder || "",
        "data-filter-input": "",
        size: f.size || 18,
      });
      control.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") {
          ev.preventDefault();
          onChange(read());
        }
      });
    }
    form.append(h("label", { class: "field" }, h("span", {}, f.label), control));
  }
  const reset = h("button", { type: "button", class: "ghost" }, "Clear filters");
  reset.addEventListener("click", () => onChange({}));
  form.append(reset);
  form.addEventListener("submit", (ev) => ev.preventDefault());
  function read() {
    const out = {};
    for (const el of form.elements) if (el.name && el.value) out[el.name] = el.value;
    return out;
  }
  return form;
}

/** Checkboxes for table rows: a column, the checked IDs, and a callback with their number. */
export function rowChecks(box, describe, onCount) {
  const selected = new Set();
  const set = (id, on) => (on ? selected.add(id) : selected.delete(id));
  const all = h("input", { type: "checkbox", "aria-label": "Check all rows on this page" });
  all.addEventListener("change", () => {
    for (const cb of box.querySelectorAll("input[data-row]")) {
      cb.checked = all.checked;
      set(cb.dataset.row, all.checked);
    }
    onCount(selected.size);
  });
  const cell = (r) => {
    const cb = h("input", { type: "checkbox", "data-row": r.id, "aria-label": describe(r) });
    cb.addEventListener("change", () => {
      set(r.id, cb.checked);
      onCount(selected.size);
    });
    return cb;
  };
  /** Check rows that other pages hold as well. */
  const check = (ids) => {
    for (const id of ids) selected.add(id);
    for (const cb of box.querySelectorAll("input[data-row]")) cb.checked = selected.has(cb.dataset.row);
    onCount(selected.size);
  };
  return { selected, check, column: { label: all, cell } };
}

export function pager(page, onNext, onFirst) {
  const box = h("div", { class: "pager" });
  box.append(h("span", {}, `${page.items.length} shown`));
  if (onFirst) box.append(h("button", { type: "button", onclick: onFirst }, "First page"));
  if (page.next_cursor) box.append(h("button", { type: "button", onclick: () => onNext(page.next_cursor) }, "Next page"));
  else box.append(h("span", { class: "muted" }, "end of list"));
  return box;
}

// ------------------------------------------------------------------ views

const sameQuery = (a, b) => JSON.stringify(Object.entries(a).sort()) === JSON.stringify(Object.entries(b).sort());

/** Named filters above a list, each with its number of rows. `values` is what the list shows now. */
export function viewBar(page, values) {
  const bar = h("nav", { class: "views", "aria-label": "Views" });
  const again = async () => {
    let views;
    try {
      views = await api.get(`/e/${encodeURIComponent(state.eid)}/views`, { page });
    } catch {
      return; // the list below reports what is wrong
    }
    const active = views.find((v) => sameQuery(v.query, values));
    clear(bar);
    bar.append(
      ...views.map((v) =>
        h("a", { class: `view${v.count ? "" : " none"}`, href: href(page, v.query), "aria-current": v === active ? "true" : null }, v.name, " ", h("b", {}, String(v.count))),
      ),
    );
    if (active?.id) bar.append(h("button", { type: "button", class: "ghost", onclick: () => remove(active, again) }, "Delete view"));
    else if (!active && Object.keys(values).length) bar.append(h("button", { type: "button", class: "ghost", onclick: () => save(page, values, again) }, "Save view…"));
  };
  again();
  return bar;
}

function save(page, query, done) {
  formDialog({
    title: "Save this view",
    intro: "The filters and the sort order get a name. The view is there in every engagement of this workspace.",
    fields: [{ name: "name", label: "Name", required: true }],
    onSubmit: async (v) => {
      await api.post("/views", { page, name: v.name, query });
      toast("View saved");
      await done();
    },
  });
}

async function remove(view, done) {
  try {
    await api.post(`/views/${view.id}/delete`, {});
    toast(`View "${view.name}" deleted. No record changed.`);
    await done();
  } catch (e) {
    toast(e.message, "bad");
  }
}

// ------------------------------------------------------------------ dialogs

/**
 * Form dialog. fields: [{ name, label, type: text|textarea|select|checkbox|number|file, options,
 * value, required, hint }]. onSubmit(values) returns a promise; errors are shown in the dialog.
 */
export function formDialog({ title, intro, fields, submitLabel = "Save", onSubmit, danger = false, preview = null }) {
  const dlg = document.getElementById("dialog");
  clear(dlg);
  const err = h("p", { class: "form-error", role: "alert" });
  const form = h("form", { class: "stack", method: "dialog", novalidate: true });
  for (const f of fields) {
    const id = `f-${f.name}`;
    let control;
    if (f.render) control = f.render(id); // must contain a control named f.name
    else if (f.type === "textarea") control = h("textarea", { id, name: f.name, required: f.required, maxlength: f.max || 10000 }, f.value || "");
    else if (f.type === "select") {
      control = h(
        "select",
        { id, name: f.name, required: f.required },
        f.options.map(([v, l]) => h("option", { value: v, selected: f.value === v }, l ?? v)),
      );
    } else if (f.type === "checkbox") control = h("input", { id, name: f.name, type: "checkbox", checked: f.value });
    else control = h("input", { id, name: f.name, type: f.type || "text", value: f.value ?? "", required: f.required, placeholder: f.placeholder || "", accept: f.accept || null });
    form.append(
      h(
        f.render ? "div" : "label", // a composite holds labels of its own
        { class: "field", for: f.render ? null : id },
        h(f.render ? "label" : "span", { for: f.render ? id : null }, f.label, f.required ? h("span", { "aria-hidden": "true" }, " *") : null),
        control,
        f.hint ? h("span", { class: "hint" }, f.hint) : null,
      ),
    );
  }
  const submit = h("button", { type: "submit", class: danger ? "danger" : "primary" }, submitLabel);
  const cancel = h("button", { type: "button", onclick: () => dlg.close() }, "Cancel");
  dlg.append(
    h("div", { class: "dlg-head" }, h("h2", { id: "dlg-title" }, title)),
    h("div", { class: "dlg-body" }, intro ? h("p", { class: "sub" }, intro) : null, preview, form, err),
    h("div", { class: "dlg-foot" }, cancel, submit),
  );
  dlg.setAttribute("aria-labelledby", "dlg-title");
  submit.addEventListener("click", async (ev) => {
    ev.preventDefault();
    err.textContent = "";
    const values = {};
    for (const f of fields) {
      const el = form.elements[f.name];
      if (f.type === "checkbox") values[f.name] = el.checked;
      else if (f.type === "file") values[f.name] = el.files?.[0] || null;
      else values[f.name] = el.value.trim();
      if (f.required && !values[f.name]) {
        err.textContent = `${f.label} is required.`;
        el.focus();
        return;
      }
    }
    submit.disabled = true;
    try {
      await onSubmit(values);
      dlg.close();
    } catch (e) {
      err.textContent = `${e.code ? e.code + ": " : ""}${e.message}`;
      if (e.details?.errors) err.textContent += " " + e.details.errors.map((x) => `${x.field}: ${x.problem}`).join("; ");
    } finally {
      submit.disabled = false;
    }
  });
  form.addEventListener("submit", (ev) => ev.preventDefault());
  dlg.showModal();
  const first = form.querySelector("input,select,textarea");
  (first || submit).focus();
}

// ------------------------------------------------------------------ inert JSON viewer

const REDACTED = /\[REDACTED:[a-z_]+:[0-9a-f]{12}\]/;

export function jsonView(value, depth = 0) {
  if (value === null || value === undefined) return h("span", { class: "z" }, "null");
  if (typeof value === "string") {
    return h("span", { class: REDACTED.test(value) ? "s redacted" : "s" }, JSON.stringify(value));
  }
  if (typeof value === "number" || typeof value === "boolean") return h("span", { class: "n" }, String(value));
  const isArr = Array.isArray(value);
  const entries = isArr ? value.map((v, i) => [i, v]) : Object.entries(value);
  if (!entries.length) return h("span", { class: "z" }, isArr ? "[]" : "{}");
  const det = h("details", { open: depth < 2 });
  det.append(h("summary", {}, isArr ? `[${entries.length}]` : `{${entries.length}}`));
  for (const [k, v] of entries) {
    det.append(h("div", { class: "line" }, h("span", { class: "k" }, isArr ? `${k}: ` : `${JSON.stringify(String(k))}: `), jsonView(v, depth + 1)));
  }
  return det;
}

// ------------------------------------------------------------------ async view helper

/** Render `load()` into `el`, with loading and error states and a retry button. */
export async function load(el, loader, render) {
  clear(el);
  el.setAttribute("aria-busy", "true");
  const note = h("p", { class: "loading", role: "status" }, "Loading");
  el.append(note);
  const show = (draw) => {
    clear(el);
    try {
      append(el, [draw()]);
    } catch (e) {
      clear(el);
      el.append(errorBox(e, () => load(el, loader, render)));
    }
    el.removeAttribute("aria-busy");
  };
  // The note is gone once something else was drawn here (the next view, a newer load): then this
  // answer comes too late and must not replace it.
  const late = () => note.parentNode !== el;
  try {
    const data = await loader();
    if (!late()) show(() => render(data));
  } catch (e) {
    if (!late()) show(() => errorBox(e, () => load(el, loader, render)));
  }
}
