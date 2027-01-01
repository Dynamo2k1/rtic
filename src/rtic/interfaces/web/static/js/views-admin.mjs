// Scope, timeline and changes, review queue, import, reports and export, settings, engagements.
import { api, download } from "./api.mjs";
import { h, clear, kv, pill, fmtTime, plural, section } from "./dom.mjs";
import { table, pager, load, formDialog, toast, jsonView } from "./ui.mjs";
import { state, href, go, setParams, actorLabel, refresh } from "./state.mjs";
import { recordLink } from "./inspector.mjs";

const E = () => `/e/${encodeURIComponent(state.eid)}`;

function head(title, sub, ...extra) {
  return [h("div", { class: "page-head" }, h("h1", {}, title), ...extra), sub ? h("p", { class: "sub" }, sub) : null];
}


async function guarded(promise, message) {
  try {
    const r = await promise;
    toast(message);
    refresh();
    return r;
  } catch (e) {
    toast(`${e.code ? e.code + ": " : ""}${e.message}`, "bad");
    throw e;
  }
}

// ------------------------------------------------------------------ scope

export function scope(main) {
  const p = state.route.params;
  load(main, () => api.get(`${E()}/scope`), (versions) => {
    const out = h("div");
    out.append(
      ...head("Scope", "Versioned authorization. Exclusions override inclusions. An approved version is immutable; changes start a new draft that a human approves. RTIC classifies proposed work, but it cannot restrict external tools."),
    );
    const draft = versions.find((v) => v.status === "draft");
    const active = versions.find((v) => v.status === "approved");
    const chosen = versions.find((v) => v.id === p.version) || draft || active || versions[0];
    const actions = h("div", { class: "actions" });
    if (!draft) {
      actions.append(
        h("button", { type: "button", class: "primary", onclick: () => guarded(api.post(`${E()}/scope/draft`, { copy_active: true }), "Draft created from the approved version") }, active ? "New draft from approved version" : "Create first draft"),
      );
    }
    out.append(actions);
    if (!versions.length) {
      out.append(h("p", { class: "empty" }, "No scope versions yet. Create a draft, add include and exclude rules, then approve it."));
      return out;
    }
    out.append(
      h("h2", {}, "Versions"),
      table(
        [
          { label: "Version", cell: (v) => h("a", { href: href("scope", { version: v.id }) }, `v${v.version_no}`) },
          { label: "Status", cell: (v) => pill(v.status, "scope status") },
          { label: "Rules", cell: (v) => v.rules.length, num: true },
          { label: "Source document", cell: (v) => v.source_ref || "", class: "path" },
          { label: "Approved", cell: (v) => (v.approved_at ? `${fmtTime(v.approved_at)} by ${actorLabel(v.approved_by)}` : "") },
          { label: "Created", cell: (v) => `${fmtTime(v.created_at)} by ${actorLabel(v.created_by)}` },
        ],
        versions.slice().reverse(),
        { rowId: (v) => v.id, selected: chosen.id, onOpen: (v) => setParams({ version: v.id }) },
      ),
    );
    out.append(versionDetail(chosen));
    out.append(classifier(!!draft));
    return out;
  });
}

function versionDetail(v) {
  const editable = v.status === "draft";
  const box = section(`Version ${v.version_no} (${v.status})`);
  box.append(
    kv([
      ["ID", h("span", { class: "mono" }, v.id)],
      ["Source document", v.source_ref || null],
      ["Source SHA-256", v.source_sha256 ? h("span", { class: "mono" }, v.source_sha256) : null],
      ["Effective from", v.effective_from || null],
      ["Expires", v.expires_at || null],
      ["Permitted activities", v.permitted_activities.join(", ") || null],
      ["Prohibited activities", v.prohibited_activities.join(", ") || null],
      ["Constraints", v.constraints_text || null],
      ["Notes", v.notes || null],
      ["Row version", String(v.row_version)],
    ]),
  );
  if (editable) {
    box.append(
      h(
        "div",
        { class: "actions" },
        h("button", { type: "button", onclick: () => ruleDialog() }, "Add rule"),
        h("button", { type: "button", onclick: () => fieldsDialog(v) }, "Edit details"),
        h("button", {
          type: "button",
          class: "primary",
          onclick: () =>
            formDialog({
              title: `Approve scope version ${v.version_no}`,
              intro: `This authorizes work for ${plural(v.rules.filter((r) => r.effect === "include").length, "include rule")} and ${plural(v.rules.filter((r) => r.effect === "exclude").length, "exclusion")}. Approval is recorded under your name and the version becomes immutable. Conclusions on subjects that are no longer allowed become stale.`,
              fields: [],
              submitLabel: "Approve",
              onSubmit: () => guarded(api.post(`${E()}/scope/${v.id}/approve`, { expected_row_version: v.row_version }), "Scope approved"),
            }),
        }, "Approve…"),
        h("button", {
          type: "button",
          class: "danger",
          onclick: () => formDialog({ title: "Withdraw draft", intro: "The draft is kept in history as withdrawn.", fields: [], submitLabel: "Withdraw", danger: true, onSubmit: () => guarded(api.post(`${E()}/scope/draft/withdraw`, {}), "Draft withdrawn") }),
        }, "Withdraw draft"),
      ),
    );
  }
  box.append(
    h("h3", {}, "Rules"),
    table(
      [
        { label: "#", cell: (r) => r.position, num: true },
        { label: "Effect", cell: (r) => pill(r.effect, "effect") },
        { label: "Kind", cell: (r) => r.kind.replace("_", " ") },
        { label: "Value as written", cell: (r) => h("span", { class: "mono" }, r.value_raw) },
        { label: "Normalized", cell: (r) => h("span", { class: "mono" }, r.value_norm) },
        { label: "Ports", cell: (r) => r.ports || "any" },
        { label: "Schemes", cell: (r) => r.schemes || "any" },
        { label: "Note", cell: (r) => r.note || "", class: "wrap" },
        ...(editable
          ? [{ label: "", cell: (r) => h("button", { type: "button", class: "ghost", "aria-label": `Remove rule ${r.position} ${r.value_raw}`, onclick: () => guarded(api.post(`${E()}/scope/rules/${r.id}/remove`, {}), "Rule removed") }, "Remove") }]
          : []),
      ],
      v.rules,
      { empty: editable ? "No rules yet. An empty scope authorizes nothing." : "This version has no rules." },
    ),
    h("p", { class: "muted" }, "Exclusions always win over inclusions."),
  );
  return box;
}

function ruleDialog() {
  formDialog({
    title: "Add scope rule",
    intro: "Write *.example.test for strict subdomains, a hostname or IP, a CIDR range, a URL prefix, or an opaque asset ID. Ambiguous input is refused rather than guessed.",
    fields: [
      { name: "effect", label: "Effect", type: "select", options: [["include", "include"], ["exclude", "exclude"]] },
      { name: "value", label: "Value", required: true, placeholder: "*.example.test" },
      { name: "kind", label: "Kind", type: "select", options: [["", "infer from value"], ["host", "host"], ["domain_suffix", "domain suffix"], ["cidr", "CIDR"], ["url_prefix", "URL prefix"], ["asset_id", "asset ID"]] },
      { name: "ports", label: "Ports (optional)", placeholder: "443,8443" },
      { name: "schemes", label: "Schemes (optional)", placeholder: "https" },
      { name: "note", label: "Note", type: "textarea" },
    ],
    submitLabel: "Add rule",
    onSubmit: (v) => guarded(api.post(`${E()}/scope/draft/rules`, { effect: v.effect, value: v.value, kind: v.kind || null, ports: v.ports || null, schemes: v.schemes || null, note: v.note }), "Rule added"),
  });
}

function fieldsDialog(v) {
  const list = (x) => x.split(",").map((y) => y.trim()).filter(Boolean);
  formDialog({
    title: "Edit draft details",
    fields: [
      { name: "source_ref", label: "Source document reference", value: v.source_ref },
      { name: "permitted", label: "Permitted activities (comma-separated)", value: v.permitted_activities.join(", ") },
      { name: "prohibited", label: "Prohibited activities (comma-separated)", value: v.prohibited_activities.join(", ") },
      { name: "effective_from", label: "Effective from (YYYY-MM-DD)", value: v.effective_from || "" },
      { name: "expires_at", label: "Expires (YYYY-MM-DD)", value: v.expires_at || "" },
      { name: "constraints_text", label: "Constraints", type: "textarea", value: v.constraints_text },
      { name: "notes", label: "Notes", type: "textarea", value: v.notes },
    ],
    onSubmit: (x) =>
      guarded(
        api.post(`${E()}/scope/draft/fields`, {
          source_ref: x.source_ref,
          permitted_activities: list(x.permitted),
          prohibited_activities: list(x.prohibited),
          effective_from: x.effective_from || null,
          expires_at: x.expires_at || null,
          constraints_text: x.constraints_text,
          notes: x.notes,
          expected_row_version: v.row_version,
        }),
        "Draft updated",
      ),
  });
}

function classifier(hasDraft) {
  const box = section("Classify a target");
  const input = h("input", { type: "text", name: "target", size: 48, placeholder: "https://app.example.test/login", "aria-label": "Target URL, host or IP" });
  const preview = h("input", { type: "checkbox", name: "preview", disabled: !hasDraft });
  const result = h("div", { "aria-live": "polite" });
  const form = h(
    "form",
    { class: "filters" },
    h("label", { class: "field" }, h("span", {}, "Target"), input),
    h("label", { class: "row" }, preview, hasDraft ? "Preview against the draft" : "Preview against a draft (no draft open)"),
    h("button", { type: "submit", class: "primary" }, "Classify"),
  );
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    if (!input.value.trim()) return;
    load(result, () => api.get(`${E()}/classify`, { target: input.value.trim(), preview_draft: preview.checked ? "true" : null }), (d) =>
      h(
        "div",
        { class: "panel" },
        h("p", {}, pill(d.decision, "decision"), " ", h("span", { class: "mono" }, d.target)),
        kv([
          ["Reasons", h("ul", { class: "plain" }, d.reasons.map((r) => h("li", {}, r)))],
          ["Matched rules", d.matched_rule_ids.join(", ") || null],
          ["Normalized", d.normalized_target ? h("span", { class: "mono" }, JSON.stringify(d.normalized_target)) : null],
          ["Scope version", d.scope_version_no ? `v${d.scope_version_no} (${d.scope_status})` : null],
          ["Authorizes new work", d.authorizes_new_work ? "yes" : "no"],
          ["Policy engine", d.policy_engine_version],
        ]),
      ),
    );
  });
  box.append(h("p", { class: "sub" }, "Deterministic and offline: no DNS lookup and no request to the target."), form, result);
  return box;
}

// ------------------------------------------------------------------ timeline and changes

export function timeline(main) {
  const p = state.route.params;
  const tab = p.tab || "events";
  clear(main);
  main.append(
    ...head("Timeline and changes", "Attributable events, what each import changed, and why conclusions became stale."),
    h(
      "div",
      { class: "row", role: "tablist", "aria-label": "Timeline views" },
      [["events", "Events"], ["diff", "Import diff"], ["changes", "Change records"]].map(([t, l]) => h("a", { class: `btn ${t === tab ? "primary" : ""}`, role: "tab", "aria-selected": t === tab ? "true" : "false", href: href("timeline", { tab: t === "events" ? null : t, sel: p.sel }) }, l)),
    ),
  );
  const body = h("div");
  main.append(body);
  if (tab === "diff") {
    load(body, () => Promise.all([api.get(`${E()}/imports`, { limit: 50 }), api.get(`${E()}/diff`, { batch: p.batch, limit: 100 })]), ([batches, d]) => diffView(batches, d));
    return;
  }
  if (tab === "changes") {
    const status = p.status || "open";
    const sel = h("select", { name: "status", "aria-label": "Change status" }, ["open", "confirmed", "dismissed", "resolved", "all"].map((x) => h("option", { value: x, selected: x === status }, x)));
    sel.addEventListener("change", () => setParams({ status: sel.value, after: null }));
    body.append(h("div", { class: "filters" }, h("label", { class: "field" }, h("span", {}, "Status"), sel)));
    const list = h("div");
    body.append(list);
    load(list, () => api.get(`${E()}/changes`, { status: status === "all" ? null : status, after: p.after, limit: 100 }), (page) => [
      table(
        [
          { label: "Change", cell: (c) => h("span", { class: "id" }, c.id) },
          { label: "Status", cell: (c) => pill(c.status, "change") },
          { label: "Reason", cell: (c) => c.reason, class: "wrap" },
          { label: "Obligation", cell: (c) => recordLink(c.obligation_id) },
          { label: "Detected", cell: (c) => fmtTime(c.detected_at) },
        ],
        page.items,
        { rowId: (c) => c.id, selected: p.sel, onOpen: (c) => setParams({ sel: c.id }), empty: `No ${status === "all" ? "" : status + " "}change records.` },
      ),
      pager(page, (after) => setParams({ after }), p.after ? () => setParams({ after: null }) : null),
    ]);
    return;
  }
  const after = Number(p.after_seq || 0);
  load(body, () => api.get(`${E()}/timeline`, { after_seq: after, limit: 100 }), (page) => [
    table(
      [
        { label: "#", cell: (e) => e.seq, num: true },
        { label: "When", cell: (e) => fmtTime(e.created_at) },
        { label: "Who", cell: (e) => actorLabel(e.actor_id) },
        { label: "Action", cell: (e) => h("span", { class: "mono" }, e.action) },
        { label: "Outcome", cell: (e) => pill(e.outcome, "outcome") },
        { label: "Subject", cell: (e) => (e.subject_id ? recordLink(e.subject_id) : e.subject_type) },
        { label: "Detail", cell: (e) => summarize(e.detail), class: "wrap" },
      ],
      page.items,
      { caption: "Audit events, oldest first (denied attempts included)", empty: "No events." },
    ),
    h(
      "div",
      { class: "pager" },
      after ? h("button", { type: "button", onclick: () => setParams({ after_seq: null }) }, "First page") : null,
      page.items.length === 100 ? h("button", { type: "button", onclick: () => setParams({ after_seq: page.next_after_seq }) }, "Next page") : h("span", { class: "muted" }, "end of log"),
    ),
  ]);
}

function summarize(detail) {
  if (!detail || typeof detail !== "object") return "";
  return Object.entries(detail)
    .slice(0, 6)
    .map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v).slice(0, 80) : String(v).slice(0, 80)}`)
    .join(" · ");
}

function diffView(batches, d) {
  const out = h("div");
  const sel = h("select", { "aria-label": "Import batch" }, batches.map((b) => h("option", { value: b.id, selected: b.id === d.batch?.id }, `${fmtTime(b.created_at)} ${b.source_name} (${b.adapter})`)));
  sel.addEventListener("change", () => setParams({ batch: sel.value }));
  out.append(h("div", { class: "filters" }, h("label", { class: "field" }, h("span", {}, "Import"), sel)));
  if (!d.batch) {
    out.append(h("p", { class: "empty" }, "No imports yet."));
    return out;
  }
  out.append(h("p", { class: "sub" }, `Compared with the previous import: ${d.previous_batch ? `${d.previous_batch.source_name} at ${fmtTime(d.previous_batch.created_at)}` : "none (first import)"}.`));
  const ops = d.operations;
  const opRow = [
    { label: "Operation", cell: (o) => [h("span", { class: "method" }, o.method), " ", o.path, o.graphql_operation_name ? ` ${o.graphql_operation_name}` : ""], class: "path" },
    { label: "Origin", cell: (o) => h("span", { class: "mono" }, o.origin) },
  ];
  out.append(
    h("h2", {}, `Changed operations (${ops.changed.total})`),
    table(
      [
        ...opRow,
        { label: "Material", cell: (o) => (o.material ? h("span", { class: "pill warn" }, "material") : h("span", { class: "pill" }, "informational")) },
        { label: "What changed", cell: (o) => [(o.material_reasons || []).join("; "), " ", h("span", { class: "muted" }, JSON.stringify(o.changes))], class: "wrap" },
      ],
      ops.changed.items,
      { rowId: (o) => o.id, onOpen: (o) => setParams({ sel: o.id }), empty: "No changed operations." },
    ),
    h("h2", {}, `New operations (${ops.new.total})`),
    table(opRow, ops.new.items, { rowId: (o) => o.id, onOpen: (o) => setParams({ sel: o.id }), empty: "No new operations." }),
    h("p", { class: "muted" }, `${ops.reobserved_unchanged.total} re-observed unchanged. ${ops.not_reobserved.total} not re-observed: absence from one capture is not evidence of removal.`),
  );
  const ents = d.entities;
  if (ents && ents.new.total + ents.changed.total + ents.not_reobserved.total) {
    const name = { label: "Object", cell: (o) => `${o.object_type} ${o.name}`, class: "path" };
    const open = { rowId: (o) => o.id, onOpen: (o) => setParams({ sel: o.id }) };
    out.append(
      h("h2", {}, `Changed directory objects and cloud resources (${ents.changed.total})`),
      table([name, { label: "What changed", cell: (o) => (o.material_reasons.length ? o.material_reasons.join("; ") : JSON.stringify(o.changes)), class: "wrap" }], ents.changed.items, { ...open, empty: "None changed." }),
      h("h2", {}, `New directory objects and cloud resources (${ents.new.total})`),
      table([name, { label: "Identity", cell: (o) => o.identity_key, class: "path" }], ents.new.items, { ...open, empty: "None new." }),
      ents.not_reobserved.total ? h("p", { class: "muted" }, `${ents.not_reobserved.total} not re-observed among the object types this file contains.`) : null,
    );
  }
  const st = d.staleness.change_records;
  out.append(
    h("h2", {}, `Conclusions made stale by this import (${st.total})`),
    table(
      [
        { label: "Change", cell: (c) => recordLink(c.id) },
        { label: "Obligation", cell: (c) => recordLink(c.obligation_id) },
        { label: "Status", cell: (c) => pill(c.status, "change") },
        { label: "Reason", cell: (c) => c.reason, class: "wrap" },
      ],
      st.items,
      { empty: "No concluded obligation depended on what changed." },
    ),
    h("p", { class: "muted" }, `${d.staleness.affected_without_conclusion} affected obligation(s) had no conclusion yet, so nothing became stale for them.`),
    h("h3", {}, "Rules"),
    h("ul", { class: "plain" }, d.definitions.material_change.map((x) => h("li", {}, `Material: ${x}`)), d.definitions.not_material.map((x) => h("li", { class: "muted" }, `Not material: ${x}`))),
  );
  return out;
}

// ------------------------------------------------------------------ review queue

export function review(main) {
  const p = state.route.params;
  clear(main);
  main.append(...head("Review queue", "Proposals from AI clients and operators change nothing until a human accepts them. Review tasks have bounded claim leases."));
  const props = h("div");
  const tasks = h("div");
  main.append(h("h2", {}, "Open proposals"), props, h("h2", {}, "Review tasks"), tasks);
  load(props, () => api.get(`${E()}/proposals`, { status: "open" }), (items) =>
    table(
      [
        { label: "Kind", cell: (x) => x.kind.replace("_", " ") },
        { label: "Source", cell: (x) => (x.source === "ai_suggestion" ? "AI suggestion" : "operator") },
        { label: "From", cell: (x) => actorLabel(x.created_by) },
        { label: "Subject", cell: (x) => (x.subject_id ? recordLink(x.subject_id) : "") },
        { label: "Text (untrusted)", cell: (x) => x.text, class: "wrap" },
        { label: "Created", cell: (x) => fmtTime(x.created_at) },
        {
          label: "Decision",
          cell: (x) =>
            h(
              "span",
              { class: "row nowrap" },
              h("button", { type: "button", class: "primary", "aria-label": `Accept proposal ${x.id}`, onclick: () => decide(x, true) }, "Accept"),
              h("button", { type: "button", "aria-label": `Reject proposal ${x.id}`, onclick: () => decide(x, false) }, "Reject"),
            ),
        },
      ],
      items,
      { empty: "No open proposals." },
    ),
  );
  load(tasks, () => api.get(`${E()}/tasks`, { status: p.task_status || null, limit: 100 }), (page) => [
    table(
      [
        { label: "Task", cell: (t) => t.title, class: "wrap" },
        { label: "Kind", cell: (t) => t.kind.replace("_", " ") },
        { label: "Status", cell: (t) => pill(t.effective_status, "task") },
        { label: "Holder", cell: (t) => (t.claimed_by_label ? `${t.claimed_by_label}${t.lease_active ? "" : " (expired)"}` : "") },
        { label: "Lease until", cell: (t) => (t.lease_active ? fmtTime(t.lease_expires_at) : "") },
      ],
      page.items,
      { rowId: (t) => t.id, selected: p.sel, onOpen: (t) => setParams({ sel: t.id }), empty: "No review tasks." },
    ),
    pager(page, (after) => setParams({ after }), null),
  ]);
}

function decide(x, accept) {
  formDialog({
    title: accept ? "Accept proposal" : "Reject proposal",
    intro: accept ? "Accepting records the proposal as your reviewed decision. It does not mark any obligation complete." : "The proposal is kept, marked rejected, with your note.",
    fields: [{ name: "note", label: "Note", type: "textarea", required: !accept }],
    submitLabel: accept ? "Accept" : "Reject",
    danger: !accept,
    onSubmit: (v) => guarded(api.post(`${E()}/proposals/${x.id}/decide`, { accept, note: v.note }), accept ? "Proposal accepted" : "Proposal rejected"),
  });
}

// ------------------------------------------------------------------ import

const ADAPTERS = [
  ["har", "HAR (.har)"],
  ["openapi", "OpenAPI / Swagger (JSON or YAML)"],
  ["burp", "Burp Suite 'Save items' XML"],
  ["nmap", "nmap XML (-oX)"],
  ["nessus", "Nessus export (.nessus)"],
  ["sharphound", "SharpHound JSON (users, computers, groups or domains)"],
  ["nuclei", "Nuclei JSON (-jsonl or -json-export)"],
  ["ffuf", "ffuf JSON (-of json)"],
  ["httpx", "httpx JSON Lines (-json)"],
  ["subfinder", "subfinder JSON Lines (-oJ)"],
  ["prowler", "Prowler OCSF JSON (-M json-ocsf)"],
  ["inventory-json", "Inventory JSON"],
  ["inventory-csv", "Inventory CSV"],
];

export function importView(main) {
  clear(main);
  main.append(...head("Import", "Choose a local file. It is read by this browser and sent only to the local workbench, then processed by the same pipeline as the CLI: validate, redact, normalize, classify scope, commit. Nothing is fetched and no target is contacted."));
  const result = h("div", { "aria-live": "polite" });
  const file = h("input", { type: "file", name: "file", required: true });
  const adapter = h("select", { name: "adapter" }, ADAPTERS.map(([v, l]) => h("option", { value: v }, l)));
  const baseUrl = h("input", { type: "url", name: "base_url", placeholder: "https://staging.example.test/root", size: 36 });
  const oos = h("select", { name: "oos" }, h("option", { value: "quarantine" }, "quarantine (keep a minimal record)"), h("option", { value: "drop" }, "drop (count only)"));
  const preview = h("button", { type: "button", class: "primary" }, "Preview (dry run)");
  const commit = h("button", { type: "button", disabled: true }, "Commit import");
  const form = h(
    "form",
    { class: "panel stack" },
    h("label", { class: "field" }, h("span", {}, "File"), file, h("span", { class: "hint" }, "Up to 48 MiB through the browser; use the CLI for larger files.")),
    h("label", { class: "field" }, h("span", {}, "Format"), adapter),
    h("label", { class: "field" }, h("span", {}, "Base URL (OpenAPI only)"), baseUrl, h("span", { class: "hint" }, "API root for relative server URLs.")),
    h("label", { class: "field" }, h("span", {}, "Out-of-scope entries"), oos),
    h("div", { class: "actions" }, preview, commit),
  );
  form.addEventListener("submit", (ev) => ev.preventDefault());
  let lastKey = null;
  const send = async (dryRun) => {
    const f = file.files?.[0];
    if (!f) {
      toast("Choose a file first", "bad");
      return;
    }
    if (f.size > 48 * 1024 * 1024) {
      toast("File is larger than 48 MiB; use rtic import file in the terminal.", "bad");
      return;
    }
    const content = await toBase64(f);
    const key = `${f.name}:${f.size}:${f.lastModified}:${adapter.value}:${baseUrl.value}`;
    preview.disabled = commit.disabled = true;
    load(
      result,
      () =>
        api.post(`${E()}/import`, {
          adapter: adapter.value,
          filename: f.name,
          content_base64: content,
          dry_run: dryRun,
          base_url: adapter.value === "openapi" && baseUrl.value ? baseUrl.value : null,
          out_of_scope: oos.value,
        }),
      (s) => {
        lastKey = dryRun ? key : null;
        if (!dryRun) toast(s.duplicate_of ? "Identical import already committed; nothing changed" : `Committed batch ${s.batch_id}`);
        return summaryView(s);
      },
    ).finally(() => {
      preview.disabled = false;
      commit.disabled = lastKey !== key;
    });
  };
  preview.addEventListener("click", () => send(true));
  commit.addEventListener("click", () => send(false));
  for (const el of [file, adapter, baseUrl, oos]) el.addEventListener("change", () => (commit.disabled = true));
  main.append(form, result);
  const batches = h("div");
  main.append(h("h2", {}, "Committed imports"), batches);
  load(batches, () => api.get(`${E()}/imports`, { limit: 50 }), (items) =>
    table(
      [
        { label: "Batch", cell: (b) => recordLink(b.id) },
        { label: "Source", cell: (b) => b.source_name, class: "path" },
        { label: "Adapter", cell: (b) => b.adapter },
        { label: "Imported", cell: (b) => fmtTime(b.created_at) },
        { label: "Entries", cell: (b) => b.entries, num: true },
        { label: "Accepted", cell: (b) => b.accepted, num: true },
        { label: "Quarantined", cell: (b) => b.quarantined, num: true },
        { label: "Rejected", cell: (b) => b.rejected, num: true },
      ],
      items,
      { rowId: (b) => b.id, onOpen: (b) => setParams({ sel: b.id }), empty: "No imports yet." },
    ),
  );
}

function toBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(reader.error);
    reader.onload = () => resolve(String(reader.result).split(",", 2)[1] || "");
    reader.readAsDataURL(file);
  });
}

function summaryView(s) {
  const out = h("div", { class: "panel" });
  out.append(
    h("h2", {}, s.duplicate_of ? `Already imported (batch ${s.duplicate_of})` : s.dry_run ? "Preview: nothing was written" : `Committed batch ${s.batch_id}`),
    kv([
      ["Source", `${s.source_name} (${s.source_size} bytes, sha256 ${String(s.source_sha256).slice(0, 16)}…)`],
      ["Adapter", `${s.adapter} v${s.adapter_version}`],
      ["Scope", `v${s.scope_version_no}`],
      ["Entries", String(s.entries)],
      ["Accepted", `${s.accepted} (needs review: ${s.needs_review})`],
      ["Quarantined", String(s.quarantined)],
      ["Dropped", String(s.dropped)],
      ["Rejected", String(s.rejected)],
      ["New records", Object.entries(s.new || {}).map(([k, v]) => `${k} ${v}`).join(", ") || "none"],
      ["Redactions", Object.entries(s.redactions || {}).map(([k, v]) => `${k} ${v}`).join(", ") || "none"],
      ["History", s.history ? `${s.history.material_changes} material change(s), ${s.history.obligations_marked_stale} obligation(s) marked stale` : null],
    ]),
  );
  if (s.warnings?.length) out.append(h("h3", {}, `Warnings (${s.warnings.length})`), h("ul", { class: "plain mono" }, s.warnings.map((w) => h("li", {}, w))));
  return out;
}

// ------------------------------------------------------------------ reports and export

export function exportView(main) {
  clear(main);
  main.append(...head("Reports and export", "Downloads are audited exports under your name. Reports state scope, sources, exclusions, unknowns, denominators, definitions and limitations; evidence stays redacted."));
  const btn = (label, path, cls = null) =>
    h("button", {
      type: "button",
      class: cls,
      onclick: async (ev) => {
        ev.target.disabled = true;
        try {
          const r = await download(path);
          toast(`Saved ${r.name} (${r.bytes} bytes)`);
        } catch (e) {
          toast(`${e.code ? e.code + ": " : ""}${e.message}`, "bad");
        } finally {
          ev.target.disabled = false;
        }
      },
    }, label);
  main.append(
    h(
      "div",
      { class: "cols" },
      section(
        "Report",
        h("p", { class: "sub" }, "One HTML file with findings, coverage charts, what was not tested, retests and a timeline. It opens without a network and prints cleanly."),
        h("div", { class: "actions" }, btn("HTML report", `${E()}/report/html`, "primary")),
        h("p", { class: "sub" }, "For other tools: Markdown, JSON, and CSV that spreadsheets cannot run as formulas."),
        h("div", { class: "actions" }, btn("Markdown", `${E()}/report/markdown`), btn("JSON", `${E()}/report/json`), btn("CSV: obligations", `${E()}/report/csv-obligations`), btn("CSV: findings", `${E()}/report/csv-findings`)),
      ),
      section(
        "Engagement archive",
        h("p", { class: "sub" }, "A verifiable .rticx archive (manifest and hashes) of this engagement's redacted records. Restore it with rtic restore into an isolated workspace."),
        h("div", { class: "actions" }, btn("Download archive", `${E()}/export`)),
      ),
    ),
  );
  const checks = h("div");
  main.append(h("h2", {}, "Before you send it"), checks);
  load(checks, () => api.get(`${E()}/report-checks`), reportChecks);
  const prev = h("div");
  main.append(h("h2", {}, "Report preview (Markdown source, shown as plain text)"), prev);
  load(prev, () => api.get(`${E()}/report-preview`), (r) => h("pre", { class: "text", tabindex: "0", "aria-label": "Report preview" }, r.markdown));
}

/** Where all the records behind a check are; without a view, the first ones are linked. */
const CHECK_VIEW = {
  scanner_results_new: ["results", { status: "new" }],
  stale: ["matrix", { state: "stale" }],
  not_accepted: ["matrix", { state: "concluded" }],
  blocked: ["matrix", { state: "blocked" }],
  not_done: ["matrix", { state: "open" }],
  unknown_applicability: ["matrix", { state: "unknown" }],
  open_proposals: ["review", {}],
  scope_missing: ["scope", {}],
  scope_expired: ["scope", {}],
};

function reportChecks(r) {
  const list = (level) =>
    h("ul", { class: "plain" }, r.items.filter((x) => x.level === level).map((x) => {
      const view = CHECK_VIEW[x.code];
      const links = view ? [h("a", { href: href(...view) }, "Show")] : x.ids.slice(0, 5).flatMap((id) => [recordLink(id), " "]);
      return h("li", { "data-check": x.code }, h("b", {}, String(x.count)), ` ${x.message} `, links);
    }));
  return [
    r.ready ? h("p", {}, "Nothing to fix.") : [h("h3", {}, "Fix first"), list("fix")],
    r.items.some((x) => x.level === "open") ? [h("h3", {}, "Still open"), h("p", { class: "sub" }, "You can send the report with these. It states them."), list("open")] : null,
    h(
      "details",
      {},
      h("summary", {}, `${r.passed.length} checks passed, ${r.skipped.length} skipped`),
      h("ul", { class: "plain" }, r.passed.map((c) => h("li", {}, `Passed: ${c.replaceAll("_", " ")}`)), r.skipped.map((x) => h("li", {}, `Skipped: ${x.code.replaceAll("_", " ")}. ${x.reason}`))),
    ),
  ];
}

// ------------------------------------------------------------------ settings and engagements

export function settings(main) {
  clear(main);
  main.append(...head("Settings and integrations", "Local storage health, the real capabilities of each import adapter, installed control packs and plan generation. Nothing here contacts the network."));
  const health = h("div");
  const adapters = h("div");
  const packs = h("div");
  main.append(h("h2", {}, "Workspace health"), health, h("h2", {}, "Import adapters"), adapters, h("h2", {}, "Control packs and plans"), packs);
  load(health, () => Promise.all([api.get("/health"), api.get("/session")]), ([d, s]) => [
    kv([
      ["Signed in as", s.actor],
      ["Workspace", `${s.workspace} (${d.workspace_path})`],
      ["rtic", d.rtic_version],
      ["Schema version", String(s.schema_version)],
    ]),
    table(
      [
        { label: "Check", cell: (c) => c.check.replaceAll("_", " ") },
        { label: "Status", cell: (c) => pill(c.ok ? "ok" : "failed", "check") },
        { label: "Detail", cell: (c) => c.detail, class: "wrap" },
      ],
      d.checks,
      {},
    ),
    h("p", { class: "muted" }, `Counts: ${Object.entries(d.counts).map(([k, v]) => `${k} ${v}`).join(", ")}`),
  ]);
  load(adapters, () => api.get("/adapters"), (items) =>
    table(
      [
        { label: "Adapter", cell: (a) => `${a.name}${a.version ? " v" + a.version : ""}` },
        { label: "Available", cell: (a) => (a.available ? "yes" : `no: install ${a.install}`) },
        { label: "Formats", cell: (a) => (a.formats || []).join("; "), class: "wrap" },
        { label: "Versions", cell: (a) => a.supported_versions || "", class: "wrap" },
        { label: "Limits", cell: (a) => a.limits || "", class: "wrap" },
        { label: "Known limitations", cell: (a) => h("ul", { class: "plain" }, (a.limitations || []).map((x) => h("li", {}, x))), class: "wrap" },
      ],
      items,
      {},
    ),
  );
  const loadPacks = () => load(packs, () => Promise.all([api.get("/packs"), api.get("/packs/builtin")]), ([items, builtin]) => {
    const offer = builtin.filter((b) => !b.installed);
    const install = async (b, ev) => {
      const button = ev.currentTarget;
      button.disabled = true;
      try {
        await api.post("/packs", { name: b.pack_id });
        toast(`${b.pack_id}@${b.version} installed`);
        loadPacks();
      } catch (e) {
        button.disabled = false;
        toast(e.message, "bad");
      }
    };
    const out = [
      table(
        [
          { label: "Pack", cell: (p) => `${p.pack_id}@${p.version}` },
          { label: "Title", cell: (p) => p.title, class: "wrap" },
          { label: "Maturity", cell: (p) => pill(p.maturity, "maturity") },
          { label: "Controls", cell: (p) => p.controls, num: true },
          { label: "Installed", cell: (p) => fmtTime(p.installed_at) },
        ],
        items,
        { empty: "No packs installed yet." },
      ),
      offer.length
        ? h("ul", { class: "plain offers" }, offer.map((b) => h("li", {}, h("button", { type: "button", onclick: (ev) => install(b, ev) }, `Install ${b.pack_id} ${b.version}`), " ", h("span", { class: "muted" }, `${b.title}, ${b.controls} controls`))))
        : null,
    ];
    if (state.eid && items.length) {
      const sel = h("select", { "aria-label": "Pack" }, items.map((p) => h("option", { value: `${p.pack_id}@${p.version}` }, `${p.pack_id}@${p.version}`)));
      const res = h("div", { "aria-live": "polite" });
      const run = (dry) =>
        load(res, () => api.post(`${E()}/plan`, { pack: sel.value, dry_run: dry }), (r) => {
          if (!dry) toast("Plan generated");
          return h("div", { class: "panel" }, h("h3", {}, dry ? "Plan preview (nothing written)" : "Plan generated"), h("div", { class: "json" }, jsonView(r)));
        });
      out.push(
        h(
          "div",
          { class: "filters" },
          h("label", { class: "field" }, h("span", {}, "Generate a plan for this engagement from"), sel),
          h("button", { type: "button", onclick: () => run(true) }, "Preview plan"),
          h("button", { type: "button", class: "primary", onclick: () => run(false) }, "Generate plan"),
        ),
        res,
      );
    }
    return out;
  });
  loadPacks();
}

export function engagements(main) {
  load(main, () => api.get("/engagements"), (items) => [
    ...head("Engagements", "Each engagement is isolated: scope, inventory, evidence and history never cross between them."),
    table(
      [
        { label: "Name", cell: (e) => h("a", { href: href("overview", {}, e.id) }, e.name) },
        { label: "Status", cell: (e) => pill(e.status, "status") },
        { label: "Objective", cell: (e) => e.objective, class: "wrap" },
        { label: "Owner", cell: (e) => e.owner },
        { label: "Authorization", cell: (e) => h("span", { class: "mono" }, e.authorization_ref) },
        { label: "ID", cell: (e) => h("span", { class: "id" }, e.id) },
      ],
      items,
      { rowId: (e) => e.id, onOpen: (e) => go("overview", {}, e.id), empty: "No engagements yet. Create one with: rtic engagement create" },
    ),
  ]);
}
