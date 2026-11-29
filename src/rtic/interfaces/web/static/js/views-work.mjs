// Working views: overview, inventory, relationships, assessment matrix, evidence, findings.
import { api } from "./api.mjs";
import { h, s, clear, kv, pill, sev, method, fmtTime, plural, section } from "./dom.mjs";
import { table, filters, pager, load, formDialog, toast } from "./ui.mjs";
import { state, href, setParams, saveFilters, savedFilters, only } from "./state.mjs";
import { ENUMS, recordLink } from "./inspector.mjs";

const E = () => `/e/${encodeURIComponent(state.eid)}`;

function head(title, sub, ...extra) {
  return [h("div", { class: "page-head" }, h("h1", {}, title), ...extra), sub ? h("p", { class: "sub" }, sub) : null];
}

function stat(n, label, link, detail) {
  const inner = [h("div", { class: "n" }, String(n)), h("div", { class: "l" }, label), detail ? h("div", { class: "d" }, detail) : null];
  return link ? h("a", { class: "stat", href: link }, inner) : h("div", { class: "stat" }, inner);
}

/** Filter values: explicit route params win; otherwise the persisted ones for this view. */
function currentFilters(view, keys) {
  const fromRoute = only(state.route.params, keys);
  return Object.keys(fromRoute).length || state.route.params.cleared ? fromRoute : only(savedFilters(view), keys);
}

function applyFilters(view, keys, values) {
  saveFilters(view, values);
  const next = { sel: state.route.params.sel };
  for (const k of keys) next[k] = values[k] || null;
  next.after = null;
  next.cleared = Object.keys(values).length ? null : "1";
  setParams(next);
}

// ------------------------------------------------------------------ overview

export function overview(main) {
  load(main, () => api.get(`${E()}/brief`), (b) => {
    const e = b.engagement;
    const c = b.coverage;
    const n = c.counts;
    const m = (p) => href("matrix", p);
    const out = h("div");
    out.append(
      ...head(e.name, e.objective, pill(e.status, "engagement status")),
      kv([
        ["Owner", e.owner],
        ["Authorization reference", h("span", { class: "mono" }, e.authorization_ref)],
        ["Dates", `${e.starts_on || "?"} to ${e.ends_on || "?"}`],
        ["Engagement ID", h("span", { class: "mono" }, e.id)],
      ]),
    );
    const sc = b.scope;
    out.append(
      h("h2", {}, "Scope"),
      sc
        ? h("p", {}, `Approved version ${sc.version_no} (${fmtTime(sc.approved_at)}): ${plural(sc.includes, "include")}, ${plural(sc.excludes, "exclusion")}. `, h("a", { href: href("scope") }, "Open scope"), b.scope_draft_pending ? h("span", { class: "pill warn" }, "draft pending approval") : null)
        : h("p", { class: "notice bad" }, "No approved scope. Nothing here is authorized work, and imports are refused until a human approves a scope. ", h("a", { href: href("scope") }, "Open scope")),
    );
    out.append(
      h("h2", {}, "Coverage"),
      h("p", { class: "sub" }, `Denominator: ${c.applicable} applicable obligations. Each number opens the records behind it. Coverage counts obligations, not attack-surface completeness.`),
      h(
        "div",
        { class: "stats" },
        stat(c.applicable, "Applicable (denominator)", m({ set: "applicable" })),
        stat(c.evidence_reviewed_coverage.display, "Evidence-reviewed coverage", m({ set: "reviewed" }), `${c.evidence_reviewed_coverage.numerator} / ${c.evidence_reviewed_coverage.denominator}`),
        stat(c.execution_completion.display, "Execution completion", m({ set: "completed" }), `${c.execution_completion.numerator} / ${c.execution_completion.denominator}`),
        stat(n.incomplete, "Not yet completed", m({ set: "incomplete" })),
        stat(n.unknown_applicability, "Unknown applicability", m({ set: "unknown_applicability" })),
        stat(n.not_applicable, "Not applicable", m({ set: "not_applicable" })),
        stat(n.issue_observed, "Issue observed", m({ set: "issue_observed" })),
        stat(n.no_issue_observed, "No issue observed", m({ set: "no_issue_observed" }), "not proof of security"),
        stat(n.inconclusive, "Inconclusive", m({ set: "inconclusive" })),
        stat(n.blocked, "Blocked", m({ set: "blocked" })),
        stat(n.stale, "Stale or needs retest", m({ set: "stale" })),
        stat(n.completed_unreviewed, "Completed, review not accepted", m({ set: "completed_unreviewed" })),
        stat(n.completed_without_evidence, "Completed without evidence", m({ set: "completed_without_evidence" })),
      ),
    );
    const inv = b.inventory;
    out.append(
      h("h2", {}, "Inventory"),
      h(
        "div",
        { class: "stats" },
        stat(inv.assets, "Assets", href("inventory", { tab: "assets" })),
        stat(inv.operations, "Operations", href("inventory")),
        stat(inv.operations_needing_scope_review, "Operations needing scope review", href("inventory", { decision: "needs_review" })),
        stat(inv.quarantined_source_records, "Quarantined source entries", null, "out of scope or unparseable; not inventoried"),
      ),
    );
    const a = b.attention;
    const lists = [
      ["Open change records", a.open_changes, (x) => [recordLink(x.id), " ", x.reason]],
      ["Proposed attempts (AI or operator)", a.proposed_attempts, (x) => [recordLink(x.obligation_id, "obligation"), ` ${x.outcome}`]],
      ["Open proposals", a.open_proposals, (x) => [h("a", { href: href("review") }, x.id), ` ${x.kind} (${x.source})`]],
      ["Available review tasks", a.available_tasks, (x) => [recordLink(x.id), ` ${x.kind}`]],
      ["Blocked", a.blocked, (x) => [recordLink(x.id), ` ${x.blocker}`]],
      ["Awaiting review", a.awaiting_review, (x) => [recordLink(x.id), ` ${x.outcome}`]],
      ["Disputed", a.disputed, (x) => [recordLink(x.id), ` ${x.outcome}`]],
      ["Stale", a.stale, (x) => [recordLink(x.id), ` ${x.freshness}`]],
      ["Draft findings", a.draft_findings, (x) => [recordLink(x.id), ` ${x.title}`]],
    ];
    out.append(h("h2", {}, "Needs attention"));
    const cols = h("div", { class: "cols" });
    for (const [title, items, row] of lists) {
      cols.append(section(`${title} (${items.length})`, items.length ? h("ul", { class: "plain" }, items.slice(0, 8).map((x) => h("li", {}, row(x)))) : h("p", { class: "muted" }, "None.")));
    }
    out.append(cols);
    out.append(
      h("h2", {}, "Latest imports"),
      table(
        [
          { label: "Batch", cell: (r) => recordLink(r.id) },
          { label: "Source", cell: (r) => r.source_name, class: "path" },
          { label: "Adapter", cell: (r) => r.adapter },
          { label: "Imported", cell: (r) => fmtTime(r.created_at) },
          { label: "Entries", cell: (r) => r.entries, num: true },
          { label: "Accepted", cell: (r) => r.accepted, num: true },
          { label: "Quarantined", cell: (r) => r.quarantined, num: true },
          { label: "Rejected", cell: (r) => r.rejected, num: true },
        ],
        b.latest_imports,
        { empty: "No imports yet. Use Import to add a HAR, OpenAPI, Burp or inventory file." },
      ),
      h("div", { class: "notice info" }, h("ul", { class: "plain" }, b.notes.map((x) => h("li", {}, x)))),
    );
    return out;
  });
}

// ------------------------------------------------------------------ inventory

const OP_KEYS = ["host", "method", "decision"];

export function inventory(main) {
  const p = state.route.params;
  const tab = p.tab === "assets" ? "assets" : p.tab === "search" ? "search" : "operations";
  clear(main);
  main.append(
    ...head("Inventory", "Hosts, origins, operations and parameter names from imported sources. Parameter values are never inventory."),
    h(
      "div",
      { class: "row", role: "tablist", "aria-label": "Inventory views" },
      ["operations", "assets", "search"].map((t) =>
        h("a", { class: `btn ${t === tab ? "primary" : ""}`, role: "tab", "aria-selected": t === tab ? "true" : "false", href: href("inventory", { tab: t === "operations" ? null : t, sel: p.sel }) }, t === "search" ? "Full-text search" : t[0].toUpperCase() + t.slice(1)),
      ),
    ),
  );
  const body = h("div");
  main.append(body);
  if (tab === "assets") {
    load(body, () => api.get(`${E()}/assets`, { after: p.after, limit: 100 }), (page) => [
      table(
        [
          { label: "Asset", cell: (r) => h("span", { class: "mono" }, r.identity_key) },
          { label: "Kind", cell: (r) => r.kind },
          { label: "Interfaces", cell: (r) => r.interfaces, num: true },
          { label: "First seen", cell: (r) => fmtTime(r.first_seen_at) },
          { label: "Last seen", cell: (r) => fmtTime(r.last_seen_at) },
          { label: "ID", cell: (r) => h("span", { class: "id" }, r.id) },
        ],
        page.items,
        { caption: "Assets", rowId: (r) => r.id, selected: p.sel, onOpen: (r) => setParams({ sel: r.id }), empty: "No assets yet." },
      ),
      pager(page, (after) => setParams({ after }), p.after ? () => setParams({ after: null }) : null),
    ]);
    return;
  }
  if (tab === "search") {
    const form = h("form", { class: "filters", role: "search" });
    const input = h("input", { type: "search", name: "q", value: p.q || "", "aria-label": "Search redacted text", placeholder: "e.g. graphql login", "data-filter-input": "", size: 40 });
    form.append(h("label", { class: "field" }, h("span", {}, "Search redacted inventory and evidence text"), input), h("button", { type: "submit", class: "primary" }, "Search"));
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      setParams({ q: input.value.trim() || null });
    });
    body.append(form);
    const results = h("div");
    body.append(results);
    if (p.q) {
      load(results, () => api.get(`${E()}/search`, { q: p.q, limit: 50 }), (r) =>
        table(
          [
            { label: "Type", cell: (x) => x.subject_type },
            { label: "Record", cell: (x) => recordLink(x.subject_id) },
            { label: "Match", cell: (x) => x.snippet, class: "wrap" },
          ],
          r.items,
          { caption: `Matches for ${r.query_terms.join(" ")}`, rowId: (x) => x.subject_id, selected: p.sel, onOpen: (x) => setParams({ sel: x.subject_id }), empty: "No matches." },
        ),
      );
    }
    return;
  }
  const values = currentFilters("inventory", OP_KEYS);
  body.append(
    filters(
      [
        { name: "host", label: "Host (exact)", placeholder: "app.example.test" },
        { name: "method", label: "Method", options: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"].map((x) => [x, x]) },
        { name: "decision", label: "Scope decision", options: [["allow", "allow"], ["needs_review", "needs review"]] },
      ],
      values,
      (v) => applyFilters("inventory", OP_KEYS, v),
    ),
  );
  const list = h("div");
  body.append(list);
  load(list, () => api.get(`${E()}/operations`, { ...values, after: p.after, limit: 100 }), (page) => [
    table(
      [
        { label: "Method", cell: (r) => method(r.method) },
        { label: "Operation", cell: (r) => h("span", { title: r.path }, r.path, r.protocol === "graphql" ? h("span", { class: "muted" }, ` graphql ${r.graphql_operation_type || "?"} ${r.graphql_operation_name || "(unknown)"}`) : null), class: "path" },
        { label: "Host", cell: (r) => h("span", { class: "mono" }, r.host) },
        { label: "Scope", cell: (r) => pill(r.scope_decision, "scope decision") },
        { label: "Seen", cell: (r) => r.observation_count, num: true },
        { label: "Declared", cell: (r) => r.declared_count, num: true },
        { label: "Params", cell: (r) => r.parameters, num: true },
        { label: "Last seen", cell: (r) => fmtTime(r.last_seen_at) },
      ],
      page.items,
      {
        caption: "Operations. Seen counts observed traffic; declared counts API definition entries.",
        rowId: (r) => r.id,
        selected: p.sel,
        onOpen: (r) => setParams({ sel: r.id }),
        empty: Object.keys(values).length ? "No operations match these filters." : "No operations yet. Import a HAR, OpenAPI or Burp file.",
      },
    ),
    pager(page, (after) => setParams({ after }), p.after ? () => setParams({ after: null }) : null),
  ]);
}

// ------------------------------------------------------------------ relationships

const NODE_NAMES = { ast: "asset", ifc: "interface", opr: "operation", prm: "parameter", evd: "evidence", src: "source record" };

export function graph(main) {
  const p = state.route.params;
  clear(main);
  main.append(...head("Relationships", "A bounded neighbourhood around one record (depth 1 to 3, at most 60 edges). The table below lists the same edges for keyboard and screen reader use."));
  if (!p.root) {
    const box = h("div");
    main.append(box);
    load(box, () => api.get(`${E()}/assets`, { limit: 50 }), (page) => [
      h("p", {}, "Choose a starting record. You can also open Relationships from any operation or asset in the inspector."),
      table(
        [
          { label: "Asset", cell: (r) => h("a", { href: href("graph", { root: r.id }) }, r.identity_key) },
          { label: "Interfaces", cell: (r) => r.interfaces, num: true },
        ],
        page.items,
        { empty: "No assets yet." },
      ),
    ]);
    return;
  }
  const depth = Math.max(1, Math.min(3, Number(p.depth) || 1));
  const controls = h(
    "div",
    { class: "filters" },
    h("label", { class: "field" }, h("span", {}, "Depth"), (() => {
      const sel = h("select", { name: "depth" }, [1, 2, 3].map((d) => h("option", { value: d, selected: d === depth }, String(d))));
      sel.addEventListener("change", () => setParams({ depth: sel.value }));
      return sel;
    })()),
    h("a", { class: "btn", href: href("graph", { root: p.root, depth, sel: p.root }) }, "Inspect root"),
  );
  main.append(controls);
  const box = h("div");
  main.append(box);
  load(box, () => api.get(`${E()}/graph/${p.root}`, { depth, limit: 60 }), (g) => {
    const labels = g.labels || {};
    const label = (id) => labels[id] || id;
    const out = h("div");
    out.append(
      h("div", { class: "legend", "aria-label": "Legend" }, Object.entries(NODE_NAMES).map(([k, v]) => h("span", {}, h("span", { class: `swatch t-${k}`, "aria-hidden": "true" }), v))),
    );
    out.append(drawGraph(g, label));
    if (g.truncated) out.append(h("p", { class: "notice" }, "Neighbourhood truncated at 60 edges. Re-centre on a node to explore further."));
    out.append(
      h("h2", {}, `Edges (${g.edges.length})`),
      table(
        [
          { label: "From", cell: (e) => h("a", { href: href("graph", { root: e.src_id, depth }) }, `${NODE_NAMES[e.src_id.slice(0, 3)] || e.src_type}: ${label(e.src_id)}`), class: "path" },
          { label: "Relation", cell: (e) => e.rel_type.replaceAll("_", " ") },
          { label: "To", cell: (e) => h("a", { href: href("graph", { root: e.dst_id, depth }) }, `${NODE_NAMES[e.dst_id.slice(0, 3)] || e.dst_type}: ${label(e.dst_id)}`), class: "path" },
        ],
        g.edges,
        { empty: "This record has no relationships yet." },
      ),
    );
    return out;
  });
}

function drawGraph(g, label) {
  const W = 900;
  const H = 460;
  const cx = W / 2;
  const cy = H / 2;
  // Breadth-first rings around the root.
  const ring = new Map([[g.root, 0]]);
  const adj = new Map();
  for (const e of g.edges) {
    for (const [a, b] of [[e.src_id, e.dst_id], [e.dst_id, e.src_id]]) {
      if (!adj.has(a)) adj.set(a, []);
      adj.get(a).push(b);
    }
  }
  const queue = [g.root];
  while (queue.length) {
    const n = queue.shift();
    for (const m of adj.get(n) || []) {
      if (!ring.has(m)) {
        ring.set(m, ring.get(n) + 1);
        queue.push(m);
      }
    }
  }
  const byRing = new Map();
  for (const [id, r] of ring) {
    if (!byRing.has(r)) byRing.set(r, []);
    byRing.get(r).push(id);
  }
  const pos = new Map([[g.root, [cx, cy]]]);
  const maxR = Math.min(W, H) / 2 - 40;
  const rings = Math.max(1, ...byRing.keys());
  for (const [r, ids] of byRing) {
    if (r === 0) continue;
    const radius = (maxR * r) / rings;
    ids.sort();
    ids.forEach((id, i) => {
      const angle = (2 * Math.PI * i) / ids.length - Math.PI / 2 + r * 0.3;
      pos.set(id, [cx + radius * Math.cos(angle) * 1.6, cy + radius * Math.sin(angle)]);
    });
  }
  const svg = s("svg", { class: "graph", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Relationship graph around ${label(g.root)}: ${g.nodes.length} records, ${g.edges.length} edges. The edge table below has the same content.` });
  const edgeLayer = s("g");
  for (const e of g.edges) {
    const [x1, y1] = pos.get(e.src_id) || [cx, cy];
    const [x2, y2] = pos.get(e.dst_id) || [cx, cy];
    edgeLayer.append(s("line", { x1, y1, x2, y2 }, s("title", { text: e.rel_type })));
    if (g.edges.length <= 24) edgeLayer.append(s("text", { x: (x1 + x2) / 2, y: (y1 + y2) / 2 - 3, class: "edge-label", "text-anchor": "middle", text: e.rel_type.replaceAll("_", " ") }));
  }
  svg.append(edgeLayer);
  for (const [id, [x, y]] of pos) {
    const prefix = id.slice(0, 3);
    const text = label(id);
    const node = s(
      "g",
      { class: `node${id === g.root ? " root" : ""}`, tabindex: "0", role: "link", "aria-label": `${NODE_NAMES[prefix] || "record"} ${text}: re-centre`, transform: `translate(${x},${y})` },
      s("circle", { r: id === g.root ? 9 : 6, class: `t-${NODE_NAMES[prefix] ? prefix : "other"}` }),
      s("text", { x: 11, y: 4, text: text.length > 34 ? text.slice(0, 33) + "…" : text }),
      s("title", { text: `${NODE_NAMES[prefix] || ""} ${text}` }),
    );
    const go = () => setParams({ root: id, sel: id });
    node.addEventListener("click", go);
    node.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        go();
      }
    });
    svg.append(node);
  }
  return svg;
}

// ------------------------------------------------------------------ assessment matrix

const MATRIX_KEYS = ["set", "applicability", "execution", "outcome", "review", "freshness", "control", "subject"];
const SET_LABELS = {
  applicable: "applicable (coverage denominator)",
  completed: "completed (execution completion numerator)",
  reviewed: "evidence-reviewed (coverage numerator)",
  incomplete: "applicable, not yet completed",
  completed_unreviewed: "completed, review not accepted",
  completed_without_evidence: "completed without evidence",
  blocked: "blocked",
  cancelled: "cancelled",
  stale: "stale or needs retest",
  inconclusive: "inconclusive",
  issue_observed: "issue observed",
  no_issue_observed: "no issue observed",
  unknown_applicability: "unknown applicability",
  not_applicable: "not applicable",
};

export function matrix(main) {
  const p = state.route.params;
  const values = currentFilters("matrix", MATRIX_KEYS);
  clear(main);
  main.append(
    ...head(
      "Assessment matrix",
      "One row per obligation (control × subject × context). Five dimensions stay independent: applicability, execution, outcome, review and freshness.",
    ),
  );
  const opt = (k) => ENUMS[k].map((x) => [x, x.replaceAll("_", " ")]);
  main.append(
    filters(
      [
        { name: "set", label: "Coverage set", options: Object.entries(SET_LABELS) },
        { name: "applicability", label: "Applicability", options: opt("applicability") },
        { name: "execution", label: "Execution", options: opt("execution") },
        { name: "outcome", label: "Outcome", options: opt("outcome") },
        { name: "review", label: "Review", options: opt("review") },
        { name: "freshness", label: "Freshness", options: opt("freshness") },
        { name: "control", label: "Control ID", placeholder: "WEBAPI-AUTHZ-FUNCTION" },
        { name: "subject", label: "Subject ID", placeholder: "opr_…" },
      ],
      values,
      (v) => applyFilters("matrix", MATRIX_KEYS, v),
    ),
  );
  const box = h("div");
  main.append(box);
  const selected = new Set();
  load(box, () => api.get(`${E()}/obligations`, { ...values, after: p.after, limit: 100 }), (page) => {
    const bulk = h("div", { class: "actions", role: "group", "aria-label": "Bulk actions on checked rows" });
    const count = h("span", { class: "muted", "aria-live": "polite" }, "0 checked");
    const update = () => {
      count.textContent = `${selected.size} checked`;
      for (const b of bulk.querySelectorAll("button")) b.disabled = selected.size === 0;
    };
    bulk.append(
      count,
      h("button", { type: "button", disabled: true, onclick: () => bulkExecution(page.items, selected) }, "Set execution…"),
      h("button", { type: "button", disabled: true, onclick: () => bulkApplicability(page.items, selected) }, "Set applicability…"),
    );
    const all = h("input", { type: "checkbox", "aria-label": "Check all rows on this page" });
    all.addEventListener("change", () => {
      for (const cb of box.querySelectorAll("input[data-row]")) {
        cb.checked = all.checked;
        if (all.checked) selected.add(cb.dataset.row);
        else selected.delete(cb.dataset.row);
      }
      update();
    });
    const t = table(
      [
        {
          label: all,
          cell: (r) => {
            const cb = h("input", { type: "checkbox", "data-row": r.id, "aria-label": `Check ${r.control_id} ${r.method || ""} ${r.path || ""}` });
            cb.addEventListener("change", () => {
              if (cb.checked) selected.add(r.id);
              else selected.delete(r.id);
              update();
            });
            return cb;
          },
        },
        { label: "Control", cell: (r) => h("span", { title: r.control_title }, r.control_id) },
        { label: "Subject", cell: (r) => h("span", {}, method(r.method), " ", r.path || r.subject_id, r.graphql_operation_name ? ` ${r.graphql_operation_name}` : ""), class: "path" },
        { label: "Context", cell: (r) => r.context },
        { label: "Applicability", cell: (r) => pill(r.applicability, "applicability") },
        { label: "Execution", cell: (r) => pill(r.execution, "execution") },
        { label: "Outcome", cell: (r) => pill(r.outcome, "outcome") },
        { label: "Review", cell: (r) => pill(r.review, "review") },
        { label: "Freshness", cell: (r) => pill(r.freshness, "freshness") },
        { label: "Attempts", cell: (r) => r.attempts, num: true },
        { label: "Evidence", cell: (r) => r.evidence_count, num: true },
        { label: "Priority", cell: (r) => r.priority, num: true },
      ],
      page.items,
      {
        caption: "Obligations. Enter opens the inspector; Space checks the focused row's box after Tab.",
        rowId: (r) => r.id,
        selected: p.sel,
        onOpen: (r) => setParams({ sel: r.id }),
        empty: Object.keys(values).length ? "No obligations match these filters." : "No obligations yet. Generate a plan in Settings after importing inventory.",
      },
    );
    return [bulk, t, pager(page, (after) => setParams({ after }), p.after ? () => setParams({ after: null }) : null)];
  });
}

async function runBulk(items, selected, label, call) {
  const rows = items.filter((r) => selected.has(r.id));
  let ok = 0;
  const failed = [];
  for (const r of rows) {
    try {
      await call(r);
      ok += 1;
    } catch (e) {
      failed.push(`${r.control_id} ${r.path || r.subject_id}: ${e.message}`);
    }
  }
  toast(`${label}: ${ok} updated${failed.length ? `, ${failed.length} refused` : ""}`, failed.length ? "bad" : "");
  if (failed.length) toast(failed.slice(0, 5).join(" · "), "bad");
  window.dispatchEvent(new HashChangeEvent("hashchange"));
}

function bulkExecution(items, selected) {
  formDialog({
    title: `Set execution for ${selected.size} obligation(s)`,
    intro: "Each obligation is updated through the same service as a single change, with its own audit entry. Rows changed elsewhere since loading are refused, not overwritten.",
    fields: [
      { name: "value", label: "Execution", type: "select", options: [["planned", "planned"], ["in_progress", "in progress"], ["not_assessed", "not assessed"], ["blocked", "blocked"]] },
      { name: "blocker", label: "Blocker (required for blocked)" },
    ],
    submitLabel: "Apply",
    onSubmit: (v) => runBulk(items, selected, "Execution", (r) => api.post(`${E()}/obligations/${r.id}/execution`, { value: v.value, blocker: v.blocker, expected_row_version: r.row_version })),
  });
}

function bulkApplicability(items, selected) {
  formDialog({
    title: `Set applicability for ${selected.size} obligation(s)`,
    intro: "Not applicable needs a reason. Each change is recorded in the obligation's history.",
    fields: [
      { name: "value", label: "Applicability", type: "select", options: ENUMS.applicability.map((x) => [x, x.replaceAll("_", " ")]) },
      { name: "reason", label: "Reason", type: "textarea", required: true },
    ],
    submitLabel: "Apply",
    onSubmit: (v) => runBulk(items, selected, "Applicability", (r) => api.post(`${E()}/obligations/${r.id}/applicability`, { value: v.value, reason: v.reason, expected_row_version: r.row_version })),
  });
}

// ------------------------------------------------------------------ evidence

export function evidence(main) {
  const p = state.route.params;
  const values = currentFilters("evidence", ["kind", "batch"]);
  clear(main);
  main.append(
    ...head("Evidence", "Redacted, inert records with separate hashes for the original entry and the stored derivative. Response bodies are never stored."),
    filters(
      [
        { name: "kind", label: "Kind", options: [["http_exchange", "observed exchange"], ["api_definition", "API definition entry"], ["inventory_row", "inventory row"]] },
        { name: "batch", label: "Import batch ID", placeholder: "imp_…" },
      ],
      values,
      (v) => applyFilters("evidence", ["kind", "batch"], v),
    ),
  );
  const box = h("div");
  main.append(box);
  load(box, () => api.get(`${E()}/evidence`, { ...values, after: p.after, limit: 100 }), (page) => [
    table(
      [
        { label: "Evidence", cell: (r) => h("span", { class: "id" }, r.id) },
        { label: "Kind", cell: (r) => (r.kind === "api_definition" ? "declared" : r.kind === "inventory_row" ? "inventory" : "observed") },
        { label: "Request", cell: (r) => h("span", {}, method(r.method), " ", r.url || ""), class: "path" },
        { label: "Status", cell: (r) => r.status ?? "", num: true },
        { label: "Source", cell: (r) => `${r.adapter} ${r.source_name}`, class: "path" },
        { label: "Policy", cell: (r) => r.redaction_policy },
        { label: "Size", cell: (r) => `${r.derived_size}${r.truncated ? " (truncated)" : ""}`, num: true },
        { label: "Stored", cell: (r) => fmtTime(r.created_at) },
      ],
      page.items,
      { caption: "Evidence records (content opens in the inspector)", rowId: (r) => r.id, selected: p.sel, onOpen: (r) => setParams({ sel: r.id }), empty: "No evidence yet." },
    ),
    pager(page, (after) => setParams({ after }), p.after ? () => setParams({ after: null }) : null),
  ]);
}

// ------------------------------------------------------------------ findings

export function findings(main) {
  const p = state.route.params;
  clear(main);
  const create = h("button", { type: "button", class: "primary", onclick: () => findingDialog() }, "New draft finding");
  main.append(...head("Findings", "Drafts are not findings until a human confirms them with reviewed supporting evidence.", create));
  const box = h("div");
  main.append(box);
  load(box, () => api.get(`${E()}/findings`), (items) => {
    const groups = [
      ["Draft", items.filter((f) => f.status === "draft")],
      ["Confirmed", items.filter((f) => f.status === "confirmed")],
      ["Rejected", items.filter((f) => f.status === "rejected")],
    ];
    return groups.map(([title, rows]) => [
      h("h2", {}, `${title} (${rows.length})`),
      table(
        [
          { label: "Title", cell: (f) => f.title, class: "wrap" },
          { label: "Severity", cell: (f) => sev(f.severity) },
          { label: "Source", cell: (f) => f.source },
          { label: "Created", cell: (f) => fmtTime(f.created_at) },
          { label: "Reviewed", cell: (f) => fmtTime(f.reviewed_at) },
        ],
        rows,
        { rowId: (f) => f.id, selected: p.sel, onOpen: (f) => setParams({ sel: f.id }), empty: `No ${title.toLowerCase()} findings.` },
      ),
    ]);
  });
}

function findingDialog() {
  formDialog({
    title: "New draft finding",
    intro: "A draft is never a confirmed finding. Link the attempts and evidence that support it; confirmation is a separate review step.",
    fields: [
      { name: "title", label: "Title", required: true },
      { name: "severity", label: "Severity", type: "select", options: [["", "not rated"], ["informational", "informational"], ["low", "low"], ["medium", "medium"], ["high", "high"], ["critical", "critical"]] },
      { name: "severity_basis", label: "Severity basis", hint: "For example: operator judgment; CVSS vector" },
      { name: "description", label: "Description", type: "textarea" },
      { name: "impact", label: "Impact", type: "textarea" },
      { name: "remediation", label: "Remediation", type: "textarea" },
      { name: "attempt_ids", label: "Derived from attempt IDs", placeholder: "att_…" },
      { name: "evidence_ids", label: "Supporting evidence IDs", placeholder: "evd_…" },
      { name: "contradicting_evidence_ids", label: "Contradicting evidence IDs", placeholder: "evd_…" },
    ],
    submitLabel: "Create draft",
    onSubmit: async (v) => {
      const ids = (x) => x.split(/[\s,]+/).filter(Boolean);
      const f = await api.post(`${E()}/findings`, {
        title: v.title,
        severity: v.severity || null,
        severity_basis: v.severity_basis,
        description: v.description,
        impact: v.impact,
        remediation: v.remediation,
        attempt_ids: ids(v.attempt_ids),
        evidence_ids: ids(v.evidence_ids),
        contradicting_evidence_ids: ids(v.contradicting_evidence_ids),
      });
      toast("Draft finding created");
      setParams({ sel: f.id });
    },
  });
}
