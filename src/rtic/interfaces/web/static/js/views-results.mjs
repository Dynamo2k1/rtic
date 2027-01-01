// Scanner results: what tools reported. A person dismisses a result or makes a draft finding of it.
import { api } from "./api.mjs";
import { h, clear, kv, pill, sev, fmtTime, plural } from "./dom.mjs";
import { table, filters, pager, load, formDialog, toast, rowChecks, viewBar } from "./ui.mjs";
import { state, href, setParams, currentFilters, applyFilters, only, refresh } from "./state.mjs";

const E = () => `/e/${encodeURIComponent(state.eid)}`;
const KEYS = ["status", "severity", "tool", "latest", "again", "sort"];
const MOST = 2000; // rows that "check all" collects at most
const BATCH = 100; // rows the server decides on at once
const SEVERITIES = ["critical", "high", "medium", "low", "informational", "unknown"];

const same = (x) => [x, x];

/** Facts that change how a row should be read. */
function marks(r) {
  return [
    r.seen_since_decision ? h("span", { class: "pill warn", title: "Reported again by an import after the decision" }, "seen again") : null,
    r.in_latest_import ? null : h("span", { class: "pill", title: "The latest import of this tool did not report it. It may be fixed, or the scan was partial: retest to know." }, "not in latest scan"),
  ];
}

export function results(main) {
  const p = state.route.params;
  const values = currentFilters("results", KEYS);
  const show = (v) => applyFilters("results", KEYS, v);
  clear(main);
  main.append(
    h("div", { class: "page-head" }, h("h1", {}, "Scanner results")),
    h("p", { class: "sub" }, "What tools reported, most severe first. A result is not a finding. Dismiss it with a reason, or make a draft finding and test it."),
    viewBar("results", values),
    filters(
      [
        { name: "status", label: "Status", options: ["new", "promoted", "dismissed"].map(same) },
        { name: "severity", label: "Severity", options: [...SEVERITIES.map(same), ["critical,high", "critical or high"]] },
        { name: "latest", label: "In latest scan", options: ["yes", "no"].map(same) },
        { name: "again", label: "Seen again", options: [["yes", "after a decision"]] },
        { name: "tool", label: "Tool", placeholder: "nuclei" },
      ],
      values,
      (v) => show(values.sort ? { ...v, sort: values.sort } : v),
    ),
  );
  const box = h("div");
  main.append(box);
  load(box, () => api.get(`${E()}/scanner-results`, { ...values, after: p.after, limit: 100 }), (page) => {
    const count = h("span", { class: "muted", "aria-live": "polite" }, "0 checked");
    const bulk = h("div", { class: "actions", role: "group", "aria-label": "Actions on checked rows" }, count);
    const checks = rowChecks(box, (r) => `Check ${r.title}, ${r.target}`, (n) => {
      count.textContent = `${n} checked`;
      for (const b of bulk.querySelectorAll("button:not(.ghost)")) b.disabled = n === 0;
    });
    const known = new Map(page.items.map((r) => [r.id, r]));
    const ids = () => [...known.keys()].filter((id) => checks.selected.has(id));
    const everything = async (ev) => {
      ev.target.disabled = true;
      let after = null;
      try {
        do {
          const more = await api.get(`${E()}/scanner-results`, { ...values, after, limit: 200 });
          for (const r of more.items) known.set(r.id, r);
          after = more.next_cursor;
        } while (after && known.size < MOST);
        checks.check(known.keys());
        if (after) toast(`The first ${known.size} are checked. Narrow the filters for the rest.`);
      } catch (e) {
        toast(e.message, "bad");
      }
      ev.target.disabled = false;
    };
    bulk.append(
      h("button", { type: "button", disabled: true, onclick: () => promote(ids()) }, "Make one draft finding"),
      h("button", { type: "button", disabled: true, onclick: () => dismiss(ids().map((id) => known.get(id))) }, "Dismiss…"),
      page.next_cursor || p.after ? h("button", { type: "button", class: "ghost", onclick: everything }, "Check all pages") : "",
    );
    const c = page.counts;
    return [
      h("p", { class: "muted" }, `${c.new} not reviewed, ${c.promoted} made into findings, ${c.dismissed} dismissed.`),
      bulk,
      table(
        [
          checks.column,
          { label: "Severity", sort: "severity", worstFirst: true, cell: (r) => sev(r.severity) },
          { label: "Result", sort: "title", cell: (r) => [r.title, r.matcher ? h("span", { class: "muted" }, ` ${r.matcher}`) : null], class: "wrap" },
          { label: "Where", sort: "target", cell: (r) => h("span", { title: r.target }, r.target), class: "path" },
          { label: "Status", cell: (r) => [r.status === "new" ? null : pill(r.status), ...marks(r)] },
          { label: "Tool", sort: "tool", cell: (r) => r.tool },
          { label: "Seen", sort: "seen", cell: (r) => r.sightings, num: true },
          { label: "Last seen", sort: "last_seen", cell: (r) => fmtTime(r.last_seen_at) },
        ],
        page.items,
        {
          rowId: (r) => r.id,
          selected: p.sel,
          onOpen: (r) => setParams({ sel: r.id }),
          sort: values.sort,
          defaultSort: "severity",
          onSort: (sort) => show(sort ? { ...values, sort } : only(values, KEYS.filter((k) => k !== "sort"))),
          empty: Object.keys(values).length ? "No scanner results match these filters." : "No scanner results yet. Import a Nuclei JSON file to add some.",
        },
      ),
      pager(page, (after) => setParams({ after }), p.after ? () => setParams({ after: null }) : null),
    ];
  });
}

function promote(ids) {
  formDialog({
    title: "Make a draft finding",
    intro: `${plural(ids.length, "result")} will support one draft. The draft keeps the scanner's text and rating. It still needs a tested, reviewed issue before it can be confirmed.`,
    fields: [],
    submitLabel: "Make draft",
    onSubmit: async () => {
      const f = await api.post(`${E()}/scanner-results`, { action: "promote", ids });
      toast("Draft finding created");
      location.hash = href("findings", { sel: f.id });
    },
  });
}

/** What is about to be dismissed, by rule, the most severe first. */
function summary(rows) {
  const rank = (s) => (SEVERITIES.includes(s) ? SEVERITIES.indexOf(s) : SEVERITIES.length);
  const rules = new Map();
  for (const r of rows) {
    const g = rules.get(r.rule_id) || { title: r.title, severity: r.severity, n: 0, open: 0 };
    if (rank(r.severity) < rank(g.severity)) g.severity = r.severity;
    g.n += 1;
    rules.set(r.rule_id, g);
  }
  const severe = rows.filter((r) => rank(r.severity) < 2).length;
  return h(
    "div",
    { class: "batch", role: "group", "aria-label": "Results to dismiss" },
    severe ? h("p", { class: "why" }, `${severe} of them ${severe === 1 ? "is" : "are"} rated high or critical.`) : null,
    h("ul", {}, [...rules.values()].sort((a, b) => rank(a.severity) - rank(b.severity) || b.n - a.n).map((g) => h("li", {}, sev(g.severity), ` ${g.title}`, h("span", { class: "muted" }, ` × ${g.n}`)))),
  );
}

function dismiss(rows) {
  const ids = rows.map((r) => r.id);
  formDialog({
    title: `Dismiss ${plural(ids.length, "result")}`,
    preview: summary(rows),
    intro: "They stay recorded with your reason. If a later scan reports one again, it is marked as seen again.",
    fields: [{ name: "reason", label: "Reason", type: "textarea", required: true, max: 2000 }],
    submitLabel: "Dismiss",
    onSubmit: async (v) => {
      for (let i = 0; i < ids.length; i += BATCH) await api.post(`${E()}/scanner-results`, { action: "dismiss", ids: ids.slice(i, i + BATCH), reason: v.reason });
      toast(`${plural(ids.length, "result")} dismissed`);
      refresh();
    },
  });
}

async function reopen(id) {
  try {
    await api.post(`${E()}/scanner-results`, { action: "reopen", ids: [id] });
    toast("Result reopened");
    refresh();
  } catch (e) {
    toast(e.message, "bad");
  }
}

/** Inspector body for one result. */
export async function resultDetail(id, idLink) {
  const r = await api.get(`${E()}/scanner-results/${id}`);
  const f = r.fingerprint_fields;
  const text = (label, value) => (value ? [h("h3", {}, label), h("pre", { class: "text", tabindex: "0", "aria-label": label }, value)] : []);
  return h(
    "div",
    {},
    h("h3", {}, r.title),
    kv([
      ["Status", [pill(r.status), " ", ...marks(r)]],
      ["Reason", r.reason || null],
      ["Severity", [sev(r.severity), h("span", { class: "muted" }, ` rated by ${r.tool}`)]],
      ["CVSS", r.cvss ? `${r.cvss.score.toFixed(1)} (${r.cvss.label}, v${r.cvss.version})` : null],
      ["Weakness", r.cwe_id],
      ["CVE", r.cve_ids.join(", ") || null],
      ["Where", h("span", { class: "mono wrap" }, r.target)],
      ["Rule", h("span", { class: "mono wrap" }, r.rule_id)],
      ["Operation", r.operation_id ? idLink(r.operation_id) : null],
      ["Interface", r.interface_id ? idLink(r.interface_id) : null],
      ["Findings", r.findings.length ? r.findings.map((x) => h("div", {}, idLink(x))) : null],
    ]),
    h(
      "div",
      { class: "actions" },
      r.status === "new"
        ? [h("button", { type: "button", class: "primary", onclick: () => promote([id]) }, "Make draft finding"), h("button", { type: "button", onclick: () => dismiss([r]) }, "Dismiss…")]
        : h("button", { type: "button", onclick: () => reopen(id) }, "Reopen"),
    ),
    text("Description from the scanner", r.description),
    text("Remediation from the scanner", r.remediation),
    h("h3", {}, "Seen"),
    h("ul", { class: "plain" }, r.sightings.map((x) => h("li", {}, `${fmtTime(x.imported_at)} in ${x.source_name}, `, sev(x.severity)))),
    r.passed_later.length
      ? [
          h("h3", {}, "Passed later"),
          h("p", { class: "muted" }, "The same check passed on the same place in a later file. Nothing was closed: retest, then record the retest."),
          h("ul", { class: "plain" }, r.passed_later.map((x) => h("li", {}, `${fmtTime(x.imported_at)} in ${x.source_name} `, idLink(x.evidence_id)))),
        ]
      : null,
    h("h3", {}, "Evidence"),
    h("ul", { class: "plain" }, r.evidence.map((x) => h("li", {}, idLink(x)))),
    h("h3", {}, "Why rows count as this result"),
    h("p", { class: "muted" }, `Recipe ${r.recipe}: the same rule, matcher and place${f.parameters?.length ? ", with the same parameter names" : ""}.`),
    h("pre", { class: "text", tabindex: "0", "aria-label": "Fields compared" }, Object.entries(f).filter(([, v]) => v?.length).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : v}`).join("\n")),
  );
}
