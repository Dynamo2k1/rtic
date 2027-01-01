// Working views: overview, inventory, assessment matrix, evidence, findings.
import { api } from "./api.mjs";
import { h, clear, kv, pill, sev, method, fmtTime, plural, section } from "./dom.mjs";
import { table, filters, pager, load, formDialog, toast, rowChecks, viewBar } from "./ui.mjs";
import { state, href, setParams, currentFilters, applyFilters, only, refresh } from "./state.mjs";
import { covBar, covLegend } from "./charts.mjs";
import { ENUMS, recordLink, flagPill, attemptDialog } from "./inspector.mjs";
import { retests } from "./views-retests.mjs";
import { findingDialog } from "./finding-form.mjs";

const E = () => `/e/${encodeURIComponent(state.eid)}`;

function head(title, sub, ...extra) {
  return [h("div", { class: "page-head" }, h("h1", {}, title), ...extra), sub ? h("p", { class: "sub" }, sub) : null];
}

function stat(n, label, link, detail) {
  const inner = [h("div", { class: "n" }, String(n)), h("div", { class: "l" }, label), detail ? h("div", { class: "d" }, detail) : null];
  return link ? h("a", { class: "stat", href: link }, inner) : h("div", { class: "stat" }, inner);
}

// ------------------------------------------------------------------ overview

/** Where each next step of the brief is done. */
const STEP_VIEW = {
  draft_scope: ["scope"],
  approve_scope: ["scope"],
  renew_scope: ["scope"],
  import: ["import"],
  plan: ["settings"],
  decide_proposals: ["review"],
  triage_stale: ["review"],
  review_results: ["matrix", { state: "concluded" }],
  confirm_findings: ["findings"],
  risk_ended: ["findings", { tab: "retests", state: "risk" }],
  review_scanner_results: ["results", { status: "new" }],
  unblock: ["matrix", { state: "blocked" }],
  decide_applicability: ["matrix", { state: "unknown" }],
  do_open_work: ["matrix", { state: "open" }],
  report: ["export"],
};

export function overview(main) {
  load(main, () => Promise.all([api.get(`${E()}/brief`), api.get(`${E()}/coverage-map`)]), ([b, map]) => {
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
    if (b.next_steps.length) {
      out.append(
        h("h2", {}, "Next steps"),
        h("ol", { class: "steps" }, b.next_steps.map((x) =>
          h("li", { "data-step": x.code }, h("a", { href: href(...STEP_VIEW[x.code]) }, x.what), x.count > 1 ? ` (${x.count})` : null))),
      );
    }
    out.append(
      h("h2", {}, "Coverage"),
      ...(map.controls.length ? [covBar(map.totals, { tall: true }), covLegend(map.states, map.totals, (k) => m({ state: k }))] : []),
      h("p", { class: "sub" }, `${c.applicable} applicable obligations. Coverage counts planned work, not attack-surface completeness. `, h("a", { href: href("coverage") }, "Open the coverage map")),
      h(
        "div",
        { class: "stats" },
        stat(c.evidence_reviewed_coverage.display, "Evidence-reviewed coverage", m({ set: "reviewed" }), `${c.evidence_reviewed_coverage.numerator} / ${c.evidence_reviewed_coverage.denominator}`),
        stat(c.execution_completion.display, "Execution completion", m({ set: "completed" }), `${c.execution_completion.numerator} / ${c.execution_completion.denominator}`),
        stat(n.issue_observed, "Issue observed", m({ set: "issue_observed" })),
        stat(n.no_issue_observed, "No issue observed", m({ set: "no_issue_observed" }), "not proof of security"),
        stat(n.inconclusive, "Inconclusive", m({ set: "inconclusive" })),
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
        stat(inv.services, "Network services", href("inventory", { tab: "services" })),
        stat(inv.entities, "Directory and cloud objects", href("inventory", { tab: "objects" })),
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
      ["Scanner results", a.scanner_results, (x) => [recordLink(x.id), " ", sev(x.severity), ` ${x.title}`]],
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
        { empty: "No imports yet. Use Import to add a file exported by your tools." },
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
  const tab = ["assets", "services", "objects", "search"].includes(p.tab) ? p.tab : "operations";
  clear(main);
  main.append(
    ...head("Inventory", "Hosts, web operations, network services and directory objects from imported sources. Parameter values are never inventory."),
    h(
      "div",
      { class: "row", role: "tablist", "aria-label": "Inventory views" },
      ["operations", "services", "objects", "assets", "search"].map((t) =>
        h("a", { class: `btn ${t === tab ? "primary" : ""}`, role: "tab", "aria-selected": t === tab ? "true" : "false", href: href("inventory", { tab: t === "operations" ? null : t, sel: p.sel }) }, t === "search" ? "Full-text search" : t[0].toUpperCase() + t.slice(1)),
      ),
    ),
  );
  const body = h("div");
  main.append(body);
  if (tab === "services") {
    load(body, () => api.get(`${E()}/interfaces`, { kind: "network_service", after: p.after, limit: 100 }), (page) => [
      table(
        [
          { label: "Service", cell: (r) => h("span", { class: "mono" }, r.identity_key) },
          { label: "Name", cell: (r) => r.service_name || h("span", { class: "muted" }, "not identified") },
          { label: "Product", cell: (r) => r.product || "" },
          { label: "Version", cell: (r) => r.version || "", class: "path" },
          { label: "TLS", cell: (r) => (r.tls ? "yes" : "no") },
          { label: "Seen", cell: (r) => r.observation_count, num: true },
          { label: "Last seen", cell: (r) => fmtTime(r.last_seen_at) },
        ],
        page.items,
        {
          caption: "Network services from scanner imports (nmap XML). Only open ports are imported.",
          rowId: (r) => r.id,
          selected: p.sel,
          onOpen: (r) => setParams({ sel: r.id }),
          empty: "No network services yet. Import an nmap XML scan (nmap -oX).",
        },
      ),
      pager(page, (after) => setParams({ after }), p.after ? () => setParams({ after: null }) : null),
    ]);
    return;
  }
  if (tab === "objects") {
    objectsTab(body, p);
    return;
  }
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

function objectsTab(body, p) {
  const types = ["user", "computer", "group", "domain"];
  body.append(filters([{ name: "type", label: "Object type", options: types.map((x) => [x, x]) }], { type: p.type }, (v) => setParams({ type: v.type || null, after: null })));
  const list = h("div");
  body.append(list);
  load(list, () => api.get(`${E()}/entities`, { type: p.type, after: p.after, limit: 100 }), (page) => [
    table(
      [
        { label: "Name", cell: (r) => h("span", { title: r.name }, r.name), class: "path" },
        { label: "Type", cell: (r) => r.object_type },
        { label: "Belongs to", cell: (r) => r.asset, class: "path" },
        { label: "Flags on", cell: (r) => on(r).join(", ") || h("span", { class: "muted" }, "none"), class: "wrap" },
        { label: "Unknown", cell: (r) => (missing(r) ? h("span", {}, flagPill(null), ` ${missing(r)}`) : "") },
        { label: "Last seen", cell: (r) => fmtTime(r.last_seen_at) },
      ],
      page.items,
      {
        caption: "Directory objects and cloud resources. A flag the collector did not report is unknown, not off.",
        rowId: (r) => r.id,
        selected: p.sel,
        onOpen: (r) => setParams({ sel: r.id }),
        empty: p.type ? "No objects of this type." : "No directory objects or cloud accounts yet. Import SharpHound or Prowler files.",
      },
    ),
    pager(page, (after) => setParams({ after }), p.after ? () => setParams({ after: null }) : null),
  ]);
  const on = (r) => Object.keys(r.attributes).filter((k) => r.attributes[k] === true).sort();
  const missing = (r) => Object.values(r.attributes).filter((v) => v === null).length;
}

// ------------------------------------------------------------------ assessment matrix

const MATRIX_KEYS = ["set", "applicability", "execution", "outcome", "review", "freshness", "state", "control", "subject", "asset", "sort"];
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
  const show = (v) => applyFilters("matrix", MATRIX_KEYS, v);
  main.append(
    viewBar("matrix", values),
    filters(
      [
        { name: "state", label: "State", options: [["reviewed", "reviewed"], ["concluded", "not yet accepted"], ["stale", "stale"], ["blocked", "blocked"], ["open", "not done"], ["unknown", "applicability unknown"], ["not_applicable", "not applicable"]] },
        { name: "set", label: "Coverage set", options: Object.entries(SET_LABELS) },
        { name: "applicability", label: "Applicability", options: opt("applicability") },
        { name: "execution", label: "Execution", options: opt("execution") },
        { name: "outcome", label: "Outcome", options: opt("outcome") },
        { name: "review", label: "Review", options: opt("review") },
        { name: "freshness", label: "Freshness", options: opt("freshness") },
        { name: "control", label: "Control ID", placeholder: "WEBAPI-AUTHZ-FUNCTION" },
        { name: "subject", label: "Subject ID", placeholder: "opr_…, ifc_… or ent_…" },
        { name: "asset", label: "Asset ID", placeholder: "ast_…" },
      ],
      values,
      (v) => show(values.sort ? { ...v, sort: values.sort } : v),
    ),
  );
  const box = h("div");
  main.append(box);
  load(box, () => api.get(`${E()}/obligations`, { ...values, after: p.after, limit: 100 }), (page) => {
    const bulk = h("div", { class: "actions", role: "group", "aria-label": "Bulk actions on checked rows" });
    const count = h("span", { class: "muted", "aria-live": "polite" }, "0 checked");
    const checks = rowChecks(box, (r) => `Check ${r.control_id} ${r.subject_label || r.subject_id}`, (n) => {
      count.textContent = `${n} checked`;
      for (const b of bulk.querySelectorAll("button")) b.disabled = n === 0;
    });
    const { selected } = checks;
    bulk.append(
      count,
      h("button", { type: "button", disabled: true, onclick: () => bulkReview(selected) }, "Review…"),
      h("button", { type: "button", disabled: true, onclick: () => bulkExecution(page.items, selected) }, "Set execution…"),
      h("button", { type: "button", disabled: true, onclick: () => bulkApplicability(page.items, selected) }, "Set applicability…"),
    );
    const t = table(
      [
        checks.column,
        { label: "Control", sort: "control", cell: (r) => h("span", { title: r.control_title }, r.control_id) },
        {
          label: "Subject",
          sort: "subject",
          cell: (r) =>
            r.subject_type === "entity"
              ? h("span", { title: r.subject_label }, r.subject_label)
              : r.subject_type === "interface"
              ? h("span", { title: r.interface_key }, r.interface_key, r.service_name || r.service_product ? h("span", { class: "muted" }, ` ${[r.service_name, r.service_product, r.service_version].filter(Boolean).join(" ")}`) : null)
              : h("span", {}, method(r.method), " ", r.path || r.subject_id, r.graphql_operation_name ? ` ${r.graphql_operation_name}` : ""),
          class: "path",
        },
        page.items.some((r) => r.context !== "default") ? { label: "Context", cell: (r) => r.context } : null,
        { label: "Applicability", cell: (r) => pill(r.applicability, "applicability") },
        { label: "Execution", cell: (r) => pill(r.execution, "execution") },
        { label: "Outcome", cell: (r) => pill(r.outcome, "outcome") },
        { label: "Review", cell: (r) => pill(r.review, "review") },
        { label: "Freshness", cell: (r) => pill(r.freshness, "freshness") },
        { label: "Attempts", cell: (r) => r.attempts, num: true },
        { label: "Evidence", cell: (r) => r.evidence_count, num: true },
        { label: "Priority", sort: "priority", cell: (r) => r.priority, num: true },
        { label: "Changed", sort: "updated", cell: (r) => fmtTime(r.updated_at) },
      ].filter(Boolean),
      page.items,
      {
        caption: "Obligations. Enter opens the inspector; Space checks the focused row's box after Tab.",
        rowId: (r) => r.id,
        selected: p.sel,
        onOpen: (r) => setParams({ sel: r.id }),
        sort: values.sort,
        onSort: (sort) => show(sort ? { ...values, sort } : only(values, MATRIX_KEYS.filter((k) => k !== "sort"))),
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
      failed.push(`${r.control_id} ${r.subject_label || r.subject_id}: ${e.message}`);
    }
  }
  toast(`${label}: ${ok} updated${failed.length ? `, ${failed.length} refused` : ""}`, failed.length ? "bad" : "");
  if (failed.length) toast(failed.slice(0, 5).join(" · "), "bad");
  refresh();
}

const PREVIEW = [
  ["ready", "Ready", "Nothing speaks against these."],
  ["look", "Look first", "Open these one by one, or check them here if you already have."],
  ["refused", "Cannot be accepted", ""],
];

/** Review several results. The dialog shows every one of them, and why some need a closer look. */
async function bulkReview(selected) {
  let items;
  try {
    items = await api.post(`${E()}/review-preview`, { ids: [...selected] });
  } catch (e) {
    toast(e.message, "bad");
    return;
  }
  const picked = new Set(items.filter((i) => i.state === "ready").map((i) => i.id));
  const row = (i) => {
    const check = h("input", { type: "checkbox", checked: picked.has(i.id), "data-pick": i.id });
    check.addEventListener("change", () => (check.checked ? picked.add(i.id) : picked.delete(i.id)));
    const text = [h("b", {}, i.control_id), ` ${i.subject_label || i.subject_id}`];
    return h(
      "li",
      {},
      i.state === "refused" ? h("span", {}, text) : h("label", {}, check, " ", text),
      h("div", { class: "muted" }, i.applicability === "not_applicable" ? "not applicable" : `${(i.outcome || "no result").replaceAll("_", " ")}, ${plural(i.evidence_count, "evidence record")}`, i.summary ? `: ${i.summary.length > 200 ? `${i.summary.slice(0, 200)}…` : i.summary}` : ""),
      i.reasons.map((x) => h("div", { class: "why" }, x)),
    );
  };
  const preview = h(
    "div",
    { class: "batch", role: "group", "aria-label": "Checked results" },
    PREVIEW.map(([key, title, about]) => {
      const of = items.filter((i) => i.state === key);
      return of.length ? [h("h3", {}, `${title} (${of.length})`), about ? h("p", { class: "muted" }, about) : null, h("ul", {}, of.map(row))] : null;
    }),
  );
  formDialog({
    title: `Review ${plural(items.length, "result")}`,
    preview,
    fields: [
      { name: "value", label: "Decision for the checked ones", type: "select", options: [["accepted", "accept"], ["disputed", "dispute"], ["rejected", "reject"]] },
      { name: "note", label: "Note", type: "textarea", hint: "Needed to dispute or reject. It is stored with each of them." },
    ],
    submitLabel: "Record review",
    onSubmit: (v) => {
      if (!picked.size) throw new Error("Check at least one result.");
      if (v.value !== "accepted" && !v.note) throw new Error("Say why, in the note.");
      return runBulk(items, picked, "Review", (r) => api.post(`${E()}/obligations/${r.id}/review`, { value: v.value, reason: v.note, expected_row_version: r.row_version }));
    },
  });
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

const EVIDENCE_LABEL = { http_exchange: "observed", api_definition: "declared", inventory_row: "inventory", service_scan: "service", directory_object: "directory", cloud_check: "cloud", scanner_result: "scanner" };

export function evidence(main) {
  const p = state.route.params;
  const values = currentFilters("evidence", ["kind", "batch"]);
  clear(main);
  main.append(
    ...head("Evidence", "Redacted, inert records with separate hashes for the original entry and the stored derivative. Response bodies are never stored."),
    filters(
      [
        { name: "kind", label: "Kind", options: [["http_exchange", "observed exchange"], ["api_definition", "API definition entry"], ["inventory_row", "inventory row"], ["service_scan", "network service"], ["directory_object", "directory object"], ["cloud_check", "cloud check"], ["scanner_result", "scanner result"]] },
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
        { label: "Kind", cell: (r) => EVIDENCE_LABEL[r.kind] || r.kind },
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
  const tab = p.tab === "retests" ? "retests" : "list";
  const link = (key, label) => h("a", { class: `btn ${key === tab ? "primary" : ""}`, role: "tab", "aria-selected": key === tab ? "true" : "false", href: href("findings", { tab: key === "list" ? null : key, sel: p.sel }) }, label);
  main.append(h("div", { class: "row", role: "tablist", "aria-label": "Findings views" }, link("list", "All findings"), link("retests", "Retests and accepted risk")));
  if (tab === "retests") {
    retests(main, (place) => attemptDialog(place, place.original));
    return;
  }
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
          { label: "CVSS", cell: (f) => (f.cvss ? `${f.cvss.score.toFixed(1)} (v${f.cvss.version})` : "") },
          { label: "Weakness", cell: (f) => f.cwe_id || "" },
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
