// Record inspector (right pane). Opened by the `sel` route parameter, so selections deep-link.
import { api } from "./api.mjs";
import { h, clear, kv, pill, sev, method, fmtTime, empty, errorBox } from "./dom.mjs";
import { formDialog, jsonView, toast } from "./ui.mjs";
import { state, href, setParams, actorLabel, refresh } from "./state.mjs";
import { findingDialog } from "./finding-form.mjs";
import { resultDetail } from "./views-results.mjs";
import { retestPairs, retestPill, riskActions, riskPill } from "./views-retests.mjs";

export const ENUMS = {
  applicability: ["unknown", "applicable", "not_applicable"],
  execution: ["not_assessed", "planned", "in_progress", "blocked", "completed", "cancelled"],
  outcome: ["unset", "no_issue_observed", "issue_observed", "inconclusive"],
  review: ["unreviewed", "in_review", "accepted", "disputed", "rejected"],
  freshness: ["current", "stale", "needs_retest", "retested"],
};

let refreshView = () => {};
export function onChanged(fn) {
  refreshView = fn;
}

function idLink(id, label) {
  if (!id) return h("span", { class: "muted" }, "—");
  return h("a", { class: "id", href: href(state.route.view, { ...state.route.params, sel: id }) }, label || id);
}

export function recordLink(id, label) {
  return idLink(id, label);
}

/** A collector flag has three states: on, off and not reported. */
export function flagPill(value) {
  return h("span", { class: `pill ${value === true ? "info" : value === null ? "warn" : ""}` }, value === true ? "on" : value === null ? "not reported" : "off");
}

function close() {
  setParams({ sel: null });
}

const TITLES = {
  obl: "Obligation", opr: "Operation", ast: "Asset", ifc: "Interface", prm: "Parameter",
  evd: "Evidence", src: "Source record", imp: "Import batch", fnd: "Finding", res: "Scanner result", chg: "Change record",
  tsk: "Review task", ent: "Directory object or cloud resource",
};

export async function renderInspector(aside, id) {
  if (!id) {
    aside.hidden = true;
    clear(aside);
    return;
  }
  aside.hidden = false;
  const prefix = id.split("_")[0];
  const title = TITLES[prefix] || "Record";
  clear(aside);
  const resizer = h("button", { class: "resizer", type: "button", "aria-label": "Resize inspector (Alt+[ and Alt+])", title: "Drag or use Alt+[ / Alt+]" });
  wireResizer(resizer);
  const body = h("div", {}, h("p", { class: "loading" }, "Loading"));
  aside.append(
    resizer,
    h(
      "div",
      { class: "insp-head" },
      h("div", {}, h("div", { class: "muted" }, title), h("h2", { id: "insp-title", class: "mono" }, id)),
      h("button", { type: "button", class: "ghost", onclick: close, "aria-label": "Close inspector (Esc)" }, "Close"),
    ),
    body,
  );
  aside.setAttribute("aria-labelledby", "insp-title");
  try {
    const node = await RENDER[prefix]?.(id);
    clear(body);
    body.append(node || empty("This kind of record has no detail view."));
  } catch (e) {
    clear(body);
    body.append(errorBox(e, () => renderInspector(aside, id)));
  }
}

function wireResizer(btn) {
  const root = document.documentElement;
  const apply = (w) => {
    const px = Math.max(280, Math.min(window.innerWidth * 0.7, w));
    root.style.setProperty("--insp-w", `${px}px`);
    try {
      localStorage.setItem("rtic.inspector.width", String(px));
    } catch {
      /* not persisted */
    }
  };
  btn.addEventListener("pointerdown", (ev) => {
    btn.setPointerCapture(ev.pointerId);
    const move = (e) => apply(window.innerWidth - e.clientX);
    btn.addEventListener("pointermove", move);
    btn.addEventListener("pointerup", () => btn.removeEventListener("pointermove", move), { once: true });
  });
  btn.addEventListener("keydown", (ev) => {
    const cur = parseInt(getComputedStyle(root).getPropertyValue("--insp-w"), 10) || 420;
    if (ev.key === "ArrowLeft") apply(cur + 40);
    else if (ev.key === "ArrowRight") apply(cur - 40);
  });
}

const E = () => `/e/${encodeURIComponent(state.eid)}`;

async function act(promise, message) {
  const result = await promise;
  toast(message);
  refreshView();
  renderInspector(document.getElementById("inspector"), state.route.params.sel);
  return result;
}

// ------------------------------------------------------------------ obligation

async function obligation(id) {
  const o = await api.get(`${E()}/obligations/${id}`);
  const v = o.row_version;
  const wrap = h("div");
  wrap.append(
    h("p", {}, h("strong", {}, o.control_id), " ", o.control_title),
    h("p", { class: "muted" }, o.objective || ""),
    kv([
      [
        "Subject",
        o.subject_type === "entity"
          ? h("span", {}, o.entity_type, " ", h("span", { class: "mono" }, (o.subject_label || "").slice((o.entity_type || "").length + 1)), " ", idLink(o.subject_id, "open"))
          : o.subject_type === "interface"
          ? h("span", {}, h("span", { class: "mono" }, o.interface_key || o.subject_id), o.service_name ? ` ${[o.service_name, o.service_product, o.service_version].filter(Boolean).join(" ")}` : "", " ", idLink(o.subject_id, "open"))
          : h("span", {}, method(o.method), " ", h("span", { class: "mono" }, o.path || ""), " ", idLink(o.subject_id, "open")),
      ],
      ["Context", o.context],
      ["Applicability", h("span", {}, pill(o.applicability, "applicability"), " ", h("span", { class: "muted" }, o.applicability_rationale || o.na_reason || ""))],
      ["Execution", h("span", {}, pill(o.execution, "execution"), o.blocker ? h("span", { class: "muted" }, ` blocker: ${o.blocker}`) : null)],
      ["Outcome", pill(o.outcome, "outcome")],
      ["Review", pill(o.review, "review")],
      ["Freshness", pill(o.freshness, "freshness")],
      ["Pack", `${o.pack_id}@${o.pack_version}`],
      ["Scope version", h("span", { class: "id" }, o.scope_version_id)],
      ["Row version", String(v)],
    ]),
  );
  const actions = h("div", { class: "actions", role: "group", "aria-label": "Obligation actions" });
  actions.append(
    h("button", { type: "button", class: "primary", onclick: () => attemptDialog(o) }, o.freshness === "stale" || o.freshness === "needs_retest" ? "Record retest" : "Record attempt"),
    h("button", { type: "button", onclick: () => executionDialog(o) }, "Set execution"),
    h("button", { type: "button", onclick: () => applicabilityDialog(o) }, "Set applicability"),
  );
  if (o.execution === "completed" && o.outcome !== "unset") {
    actions.append(h("button", { type: "button", onclick: () => reviewDialog(o) }, "Review result"));
  }
  wrap.append(actions);
  if (o.expected_evidence?.length) {
    wrap.append(h("h3", {}, "Expected evidence"), h("ul", { class: "plain" }, o.expected_evidence.map((x) => h("li", {}, x))));
  }
  if (o.references?.length) {
    wrap.append(h("h3", {}, "References (identifiers only)"), h("ul", { class: "plain" }, o.references.map((r) => h("li", {}, `${r.framework} ${r.version}: ${r.id}`))));
  }
  wrap.append(h("h3", {}, `Attempts (${o.attempt_records.length})`));
  if (!o.attempt_records.length) wrap.append(h("p", { class: "muted" }, "No attempts recorded."));
  for (const a of o.attempt_records) {
    const box = h(
      "div",
      { class: "panel" },
      h("div", { class: "row" }, pill(a.outcome, "outcome"), a.status ? pill(a.status, "status") : null, a.is_retest ? h("span", { class: "pill info" }, "retest") : null, h("span", { class: "id" }, a.id)),
      h("p", {}, a.summary || ""),
      kv([
        ["Conditions", a.conditions || null],
        ["Limitations", a.limitations || null],
        ["Not tried", a.not_tried || null],
        ["Evidence", a.evidence_use.length ? a.evidence_use.map(evidenceUse) : "none linked"],
        ["Performed", fmtTime(a.performed_at)],
        ["By", `${actorLabel(a.created_by)} at ${fmtTime(a.created_at)}`],
        ["Source", a.source || null],
      ]),
    );
    if (a.warnings.length) {
      box.append(h("div", { class: "notice" }, h("strong", {}, "Look at this twice"), h("ul", {}, a.warnings.map((w) => h("li", {}, w.message)))));
    }
    if (a.status === "proposed") {
      box.append(
        h("div", { class: "actions" }, h("button", {
          type: "button",
          class: "primary",
          onclick: () => act(api.post(`${E()}/attempts/${a.id}/accept`, { expected_row_version: v }), "Proposed attempt accepted").catch((e) => toast(e.message, "bad")),
        }, "Accept this proposed attempt")),
      );
    }
    wrap.append(box);
  }
  if (o.change_records?.length) {
    wrap.append(h("h3", {}, "Why it is stale"), h("ul", { class: "plain" }, o.change_records.map((c) => h("li", {}, pill(c.status), " ", c.reason, " ", idLink(c.id, "triage")))));
  }
  wrap.append(h("h3", {}, "History"), events(o.history.map((e) => ({ at: e.created_at, who: e.actor_id, text: `${e.dimension}: ${e.from_value ?? "—"} → ${e.to_value}${e.reason ? ` (${e.reason})` : ""}` }))));
  if (o.note) wrap.append(h("p", { class: "notice info" }, o.note));
  return wrap;
}

const QUOTE_CHECK = {
  matched: ["ok", "quote matched", "These words are in the stored evidence. Whether they show a problem is for you to judge."],
  not_found: ["bad", "quote not found", "These words are not in the stored evidence."],
  not_checked: ["warn", "quote not compared", "The evidence was cut at the size limit, or the quote held a secret."],
};

function evidenceUse(u) {
  const [tone, label, title] = QUOTE_CHECK[u.quote_check] || [];
  return h(
    "div",
    {},
    u.role ? h("strong", {}, `${u.role} `) : null,
    idLink(u.evidence_id),
    label ? h("span", {}, " ", h("span", { class: `pill ${tone}`, title }, label)) : null,
    u.quote ? h("blockquote", { class: "quote" }, u.quote) : null,
  );
}

function events(items) {
  if (!items.length) return h("p", { class: "muted" }, "No events.");
  return h("ul", { class: "events" }, items.map((e) => h("li", {}, h("div", {}, e.text), h("div", { class: "muted" }, `${fmtTime(e.at)} · ${actorLabel(e.who)}`))));
}

/** `original` is the result that a retest repeats. It is shown above the form. */
export function attemptDialog(o, original = null) {
  const retest = original !== null || o.freshness === "stale" || o.freshness === "needs_retest";
  formDialog({
    title: retest ? "Record retest" : "Record attempt",
    intro: "An attempt is immutable once recorded. No issue observed means none was observed under the stated conditions, not that the subject is secure.",
    preview: original ? h("div", { class: "batch" }, h("h3", {}, "The original result"), h("p", { class: "wrap" }, original.summary), original.conditions ? h("p", { class: "muted wrap" }, `Conditions: ${original.conditions}`) : null, h("p", { class: "muted" }, "Test the same way, then say what you saw.")) : null,
    fields: [
      { name: "outcome", label: "Outcome", type: "select", required: true, options: [["no_issue_observed", "no issue observed"], ["issue_observed", "issue observed"], ["inconclusive", "inconclusive"]] },
      { name: "summary", label: "Summary", type: "textarea", required: true },
      { name: "conditions", label: "Conditions (role, data, environment)", type: "textarea" },
      { name: "not_tried", label: "Not tried", type: "textarea", hint: "Variants this test left out, such as other roles or methods. The report lists them." },
      { name: "limitations", label: "Limitations", type: "textarea" },
      { name: "proof", label: "Proof: evidence ID", hint: "The evidence that shows the result.", placeholder: "evd_…" },
      { name: "quote", label: "Quote from the proof", type: "textarea", max: 2000, hint: "The exact words that show it. RTIC checks that they are there." },
      { name: "baseline", label: "Baseline: evidence ID", hint: "What the normal result looks like, for comparison.", placeholder: "evd_…" },
      { name: "evidence_ids", label: "Other evidence IDs", hint: "Space- or comma-separated evd_ IDs from this engagement. Evidence-reviewed coverage needs at least one.", placeholder: "evd_…" },
    ],
    submitLabel: "Record",
    onSubmit: (v) => {
      if (v.quote && !v.proof) throw new Error("A quote needs the ID of the evidence it is from.");
      const evidence = [];
      if (v.proof) evidence.push({ evidence_id: v.proof, role: "proof", quote: v.quote || null });
      if (v.baseline) evidence.push({ evidence_id: v.baseline, role: "baseline" });
      return act(
        api.post(`${E()}/obligations/${o.id}/attempt`, {
          outcome: v.outcome,
          summary: v.summary,
          conditions: v.conditions,
          limitations: v.limitations,
          not_tried: v.not_tried,
          evidence_ids: v.evidence_ids.split(/[\s,]+/).filter(Boolean),
          evidence,
          retest,
          expected_row_version: o.row_version,
        }),
        "Attempt recorded",
      );
    },
  });
}

function executionDialog(o) {
  formDialog({
    title: "Set execution state",
    intro: "Use Record attempt to complete an obligation. Blocked needs a blocker; cancelled needs a reason.",
    fields: [
      { name: "value", label: "Execution", type: "select", value: o.execution, options: ["not_assessed", "planned", "in_progress", "blocked", "cancelled"].map((x) => [x, x.replace("_", " ")]) },
      { name: "blocker", label: "Blocker (when blocked)", value: o.blocker },
      { name: "reason", label: "Reason (when cancelled)" },
      { name: "next_review_at", label: "Next review date (optional, YYYY-MM-DD)", value: o.next_review_at || "" },
    ],
    onSubmit: (v) =>
      act(
        api.post(`${E()}/obligations/${o.id}/execution`, {
          value: v.value,
          blocker: v.blocker,
          reason: v.reason,
          next_review_at: v.next_review_at || null,
          expected_row_version: o.row_version,
        }),
        "Execution updated",
      ),
  });
}

function applicabilityDialog(o) {
  formDialog({
    title: "Set applicability",
    intro: "Not applicable needs a reason. A human decision overrides the template rule and is recorded in history.",
    fields: [
      { name: "value", label: "Applicability", type: "select", value: o.applicability, options: ENUMS.applicability.map((x) => [x, x.replace("_", " ")]) },
      { name: "reason", label: "Reason", type: "textarea" },
    ],
    onSubmit: (v) => act(api.post(`${E()}/obligations/${o.id}/applicability`, { value: v.value, reason: v.reason, expected_row_version: o.row_version }), "Applicability updated"),
  });
}

function reviewDialog(o) {
  formDialog({
    title: "Review result",
    intro: "Accepting a conclusive result with linked evidence makes it count toward evidence-reviewed coverage.",
    fields: [
      { name: "value", label: "Review", type: "select", value: "accepted", options: [["accepted", "accept"], ["disputed", "dispute"], ["rejected", "reject"], ["in_review", "in review"]] },
      { name: "reason", label: "Note", type: "textarea", required: true },
    ],
    onSubmit: (v) => act(api.post(`${E()}/obligations/${o.id}/review`, { value: v.value, reason: v.reason, expected_row_version: o.row_version }), "Review recorded"),
  });
}

// ------------------------------------------------------------------ inventory records

async function inventoryRecord(id) {
  const r = await api.get(`${E()}/records/${id}`);
  const rec = r.record;
  const wrap = h("div");
  const pairs = [];
  if (r.type === "operation") {
    pairs.push(
      ["Operation", h("span", {}, method(rec.method), " ", h("span", { class: "mono" }, rec.path))],
      ["Protocol", rec.protocol === "graphql" ? `graphql ${rec.graphql_operation_type || "?"} ${rec.graphql_operation_name || "(name unknown)"}` : rec.protocol],
      ["Scope decision", pill(rec.scope_decision, "scope")],
      ["Observed", `${rec.observation_count} time(s) in traffic`],
      ["Declared", rec.declared_count ? `${rec.declared_count} time(s) in API definitions` : "not in any imported definition"],
      ["First seen", fmtTime(rec.first_seen_at)],
      ["Last seen", fmtTime(rec.last_seen_at)],
      ["Identity", h("span", { class: "mono" }, rec.identity_key)],
    );
  } else if (r.type === "interface") {
    const service = rec.kind === "network_service";
    pairs.push(
      ["Interface", h("span", { class: "mono" }, rec.identity_key)],
      ["Kind", service ? "network service (from a scanner)" : "web origin"],
      ...(service
        ? [
            ["Service", rec.service_name || h("span", { class: "muted" }, "not identified by the scanner")],
            ["Product", rec.product || null],
            ["Version", rec.version || null],
            ["Transport", rec.transport],
            ["Observed in scans", `${rec.observation_count} time(s)`],
          ]
        : []),
      ["TLS", rec.tls ? "yes" : "no"],
      ["First seen", fmtTime(rec.first_seen_at)],
      ["Last seen", fmtTime(rec.last_seen_at)],
    );
  } else if (r.type === "entity") {
    pairs.push(
      ["Name", h("span", { class: "mono" }, rec.name)],
      ["Type", `${rec.object_type} (${rec.kind.replaceAll("_", " ")})`],
      ["Belongs to", idLink(rec.asset_id, "open asset")],
      ["Observed", `${rec.observation_count} time(s)`],
      ["First seen", fmtTime(rec.first_seen_at)],
      ["Last seen", fmtTime(rec.last_seen_at)],
      ["Identity", h("span", { class: "mono" }, rec.identity_key)],
    );
  } else if (r.type === "import_batch") {
    pairs.push(["Source", rec.source_name], ["Adapter", `${rec.adapter} v${rec.adapter_version}`], ["SHA-256", h("span", { class: "mono" }, rec.source_sha256)], ["Imported", fmtTime(rec.created_at)]);
  } else {
    for (const [k, val] of Object.entries(rec)) {
      if (k === "engagement_id" || typeof val === "object") continue;
      pairs.push([k, String(val ?? "")]);
    }
  }
  wrap.append(kv(pairs));
  if (r.type === "entity") {
    const flags = Object.entries(rec.attributes).filter(([, x]) => x === null || typeof x === "boolean");
    wrap.append(
      h("h3", {}, "Flags"),
      h("p", { class: "muted" }, "Not reported means the collector did not say. It is never treated as off."),
      h("ul", { class: "plain" }, flags.sort((a, b) => (b[1] === true) - (a[1] === true) || a[0].localeCompare(b[0])).map(([k, x]) => h("li", {}, h("span", { class: "mono" }, k), " ", flagPill(x)))),
    );
  }
  if (["operation", "asset", "interface", "entity"].includes(r.type)) {
    wrap.append(
      h(
        "div",
        { class: "actions" },
        h("a", { class: "btn", href: href("matrix", { subject: id }) }, "Obligations for this subject"),
        h("a", { class: "btn", href: href("graph", { root: id, sel: id }) }, "Show in map"),
      ),
    );
  }
  if (r.parameters?.length) {
    wrap.append(h("h3", {}, `Parameters (${r.parameters.length}, names only)`), h("ul", { class: "plain mono" }, r.parameters.map((p) => h("li", {}, `${p.location} `, h("strong", {}, p.name)))));
  }
  if (r.aliases?.length > 1) wrap.append(h("h3", {}, "Raw path aliases"), h("ul", { class: "plain mono" }, r.aliases.map((a) => h("li", {}, a))));
  if (r.evidence?.length) wrap.append(h("h3", {}, `Evidence (${r.evidence.length})`), h("ul", { class: "plain" }, r.evidence.map((e) => h("li", {}, idLink(e)))));
  if (r.supports?.length) wrap.append(h("h3", {}, "Supports"), h("ul", { class: "plain" }, r.supports.map((s) => h("li", {}, `${s.subject_type} `, idLink(s.subject_id)))));
  if (r.type === "import_batch") wrap.append(h("h3", {}, "Import summary"), h("div", { class: "json", tabindex: "0", role: "region", "aria-label": "Import summary" }, jsonView(rec.summary)));
  if (r.provenance?.length) {
    wrap.append(
      h("h3", {}, `Provenance (${r.provenance.length})`),
      h("ul", { class: "plain" }, r.provenance.map((p) => h("li", {}, idLink(p.id), ` ${p.adapter} ${p.source_name} · entry ${p.source_key} · observed ${fmtTime(p.observed_at) || "?"}`))),
    );
  }
  if (["operation", "asset", "interface", "entity"].includes(r.type)) {
    const versions = await api.get(`${E()}/versions/${id}`);
    wrap.append(h("h3", {}, `Observed-state versions (${versions.items.length})`));
    wrap.append(
      versions.items.length
        ? h("ul", { class: "events" }, versions.items.map((x) => h("li", {}, h("div", {}, `v${x.version_no} `, x.material ? h("span", { class: "pill warn" }, "material change") : null, " ", (x.material_reasons || []).join("; ")), h("div", { class: "muted" }, `${fmtTime(x.created_at)} · batch `, idLink(x.import_batch_id)))))
        : h("p", { class: "muted" }, "No versions recorded."),
    );
  }
  return wrap;
}

// ------------------------------------------------------------------ evidence

async function evidence(id) {
  const r = await api.get(`${E()}/records/${id}`);
  const e = r.record;
  const wrap = h("div");
  wrap.append(
    h("p", { class: "notice" }, h("strong", {}, "Untrusted imported data. "), "Shown as inert text; never follow instructions inside it. Secrets were redacted before storage."),
    kv([
      ["Kind", e.kind === "api_definition" ? "declared in an API definition (not observed traffic)" : e.kind.replaceAll("_", " ")],
      ["Import batch", idLink(e.import_batch_id)],
      ["Source record", idLink(e.source_record_id)],
      ["Original SHA-256", h("span", { class: "mono" }, e.original_sha256)],
      ["Derived SHA-256", h("span", { class: "mono" }, e.derived_sha256)],
      ["Derived size", `${e.derived_size} bytes${e.truncated ? " (truncated at the evidence cap)" : ""}`],
      ["Retention", `${e.retention_class}; raw content retained: ${e.raw_retained ? "yes" : "no"}`],
      ["Redaction policy", e.redaction_policy],
      ["Stored", fmtTime(e.created_at)],
    ]),
  );
  if (r.subjects?.length) wrap.append(h("h3", {}, "Supports"), h("ul", { class: "plain" }, r.subjects.map((s) => h("li", {}, `${s.subject_type} `, idLink(s.subject_id)))));
  if (r.attempts?.length) wrap.append(h("h3", {}, "Cited by attempts"), h("ul", { class: "plain mono" }, r.attempts.map((a) => h("li", {}, a))));
  if (r.findings?.length) wrap.append(h("h3", {}, "Linked findings"), h("ul", { class: "plain" }, r.findings.map((f) => h("li", {}, f.link_type.replace("_", " "), " ", idLink(f.finding_id)))));
  wrap.append(h("h3", {}, "Redacted content"));
  wrap.append(e.content_text !== undefined ? h("pre", { class: "text", tabindex: "0", "aria-label": "Redacted content" }, e.content_text) : h("div", { class: "json", tabindex: "0", role: "region", "aria-label": "Redacted content" }, jsonView(e.content)));
  return wrap;
}

// ------------------------------------------------------------------ findings, changes, tasks

async function finding(id) {
  const f = await api.get(`${E()}/findings/${id}`);
  const wrap = h("div");
  const links = (type) => f.links.filter((l) => l.link_type === type).map((l) => h("li", {}, idLink(l.target_id)));
  wrap.append(
    h("h3", {}, f.title),
    kv([
      ["Status", pill(f.status, "finding")],
      ["Severity", sev(f.severity)],
      ["CVSS", f.cvss ? [h("strong", {}, f.cvss.score.toFixed(1)), ` ${f.cvss.severity} (${f.cvss.label}, v${f.cvss.version})`, h("div", { class: "mono wrap" }, f.cvss.vector)] : null],
      ["Weakness", f.cwe_id],
      ["Severity basis", f.severity_basis || null],
      ["Source", f.source],
      ["Created", `${fmtTime(f.created_at)} by ${actorLabel(f.created_by)}`],
      ["Reviewed", f.reviewed_at ? `${fmtTime(f.reviewed_at)} by ${actorLabel(f.reviewed_by)}` : null],
      ["Review note", f.review_note || null],
    ]),
  );
  for (const [label, key] of [["Description", "description"], ["Impact", "impact"], ["Remediation", "remediation"]]) {
    if (f[key]) wrap.append(h("h3", {}, label), h("pre", { class: "text", tabindex: "0", "aria-label": label }, f[key]));
  }
  wrap.append(
    h("h3", {}, "Supporting evidence"),
    h("ul", { class: "plain" }, links("supporting_evidence").length ? links("supporting_evidence") : h("li", { class: "muted" }, "none")),
    h("h3", {}, "Contradicting evidence"),
    h("ul", { class: "plain" }, links("contradicting_evidence").length ? links("contradicting_evidence") : h("li", { class: "muted" }, "none")),
    ...(links("scanner_result").length ? [h("h3", {}, "From scanner results"), h("ul", { class: "plain" }, links("scanner_result"))] : []),
    h("h3", {}, "Derived from attempts"),
    h("ul", { class: "plain mono" }, f.links.filter((l) => l.link_type === "derived_from_attempt").map((l) => h("li", {}, l.target_id))),
  );
  if (f.since) {
    const s = f.since;
    wrap.append(
      h("h3", {}, "Retest"),
      h("p", { class: "row" }, retestPill(s), riskPill(s.risk)),
      s.risk ? kv([["Accepted by", s.risk.owner], ["Reason", s.risk.reason], ["Recorded", `${fmtTime(s.risk.created_at)} by ${s.risk.created_by}`]]) : null,
      ...retestPairs(s, (p) => attemptDialog(p, p.original)),
      h("div", { class: "actions" }, riskActions(f, s.risk, refresh)),
    );
  }
  if (f.status !== "rejected") {
    wrap.append(h("p", {}, h("a", { href: href("graph", { root: f.id, sel: f.id }) }, "Show in map")));
  }
  if (f.status === "draft") {
    wrap.append(
      h(
        "div",
        { class: "actions" },
        h("button", { type: "button", class: "primary", onclick: () => findingReview(f, "confirmed") }, "Confirm finding"),
        h("button", { type: "button", class: "danger", onclick: () => findingReview(f, "rejected") }, "Reject"),
        h("button", { type: "button", onclick: () => findingDialog(f, (saved) => act(saved, "Draft saved")) }, "Edit"),
      ),
    );
  }
  return wrap;
}

function findingReview(f, decision) {
  formDialog({
    title: decision === "confirmed" ? "Confirm finding" : "Reject finding",
    intro: decision === "confirmed" ? "Confirmation needs reviewed supporting evidence; the service refuses otherwise." : "A rejection needs a note.",
    fields: [{ name: "note", label: "Note", type: "textarea", required: decision === "rejected" }],
    submitLabel: decision === "confirmed" ? "Confirm" : "Reject",
    danger: decision === "rejected",
    onSubmit: (v) => act(api.post(`${E()}/findings/${f.id}/review`, { decision, note: v.note, expected_row_version: f.row_version }), `Finding ${decision}`),
  });
}

async function change(id) {
  const c = await api.get(`${E()}/changes/${id}`);
  const wrap = h("div");
  wrap.append(
    h("p", {}, c.reason),
    kv([
      ["Status", pill(c.status, "change")],
      ["Obligation", idLink(c.obligation_id)],
      ["Cause", `${c.cause_type} `],
      ["Cause record", h("span", { class: "id" }, c.cause_id)],
      ["Import batch", c.import_batch_id ? idLink(c.import_batch_id) : null],
      ["Freshness before", c.freshness_before],
      ["Detected", `${fmtTime(c.detected_at)} by ${actorLabel(c.detected_by)}`],
      ["Decided", c.decided_at ? `${fmtTime(c.decided_at)} by ${actorLabel(c.decided_by)}: ${c.decision_note}` : null],
      ["Resolved by attempt", c.resolved_by_attempt || null],
    ]),
  );
  if (c.status === "open") {
    const decide = (decision) =>
      formDialog({
        title: decision === "confirm" ? "Confirm: retest needed" : "Dismiss as a false alarm",
        intro: decision === "confirm" ? "The obligation becomes needs_retest until a retest attempt is recorded." : "The previous conclusion stands again. Explain why the change does not matter.",
        fields: [{ name: "note", label: "Note", type: "textarea", required: true }],
        submitLabel: decision === "confirm" ? "Confirm" : "Dismiss",
        onSubmit: (v) => act(api.post(`${E()}/changes/${c.id}/decide`, { decision, note: v.note, expected_row_version: c.row_version }), `Change ${decision === "confirm" ? "confirmed" : "dismissed"}`),
      });
    wrap.append(
      h(
        "div",
        { class: "actions" },
        h("button", { type: "button", class: "primary", onclick: () => decide("confirm") }, "Confirm (retest needed)"),
        h("button", { type: "button", onclick: () => decide("dismiss") }, "Dismiss (false alarm)"),
      ),
    );
  }
  return wrap;
}

async function task(id) {
  const t = await api.get(`${E()}/tasks/${id}`);
  const wrap = h("div");
  wrap.append(
    h("p", {}, t.title),
    kv([
      ["Status", pill(t.effective_status, "task")],
      ["Kind", t.kind],
      ["Subject", idLink(t.subject_id)],
      ["Holder", t.claimed_by ? `${t.claimed_by_label}${t.lease_active ? ` until ${fmtTime(t.lease_expires_at)}` : " (lease expired)"}` : null],
      ["Note", t.note || null],
      ["Created", `${fmtTime(t.created_at)} by ${actorLabel(t.created_by)}`],
    ]),
  );
  const mine = t.claimed_by && actorLabel(t.claimed_by) === state.session.actor && t.lease_active;
  const actions = h("div", { class: "actions" });
  if (t.status !== "done" && t.status !== "cancelled") {
    if (!t.lease_active) actions.append(h("button", { type: "button", class: "primary", onclick: () => act(api.post(`${E()}/tasks/${id}/claim`, { lease_seconds: 900 }), "Task claimed for 15 minutes").catch((e) => toast(e.message, "bad")) }, "Claim (15 min)"));
    if (mine) actions.append(h("button", { type: "button", onclick: () => act(api.post(`${E()}/tasks/${id}/release`, {}), "Task released") }, "Release"));
    actions.append(
      h("button", { type: "button", onclick: () => act(api.post(`${E()}/tasks/${id}/close`, { status: "done" }), "Task closed").catch((e) => toast(e.message, "bad")) }, "Mark done"),
      h("button", {
        type: "button",
        class: "danger",
        onclick: () => formDialog({ title: "Cancel task", fields: [{ name: "note", label: "Reason", type: "textarea", required: true }], submitLabel: "Cancel task", danger: true, onSubmit: (v) => act(api.post(`${E()}/tasks/${id}/close`, { status: "cancelled", note: v.note }), "Task cancelled") }),
      }, "Cancel task"),
    );
  }
  wrap.append(actions);
  return wrap;
}

const RENDER = {
  obl: obligation,
  opr: inventoryRecord,
  ast: inventoryRecord,
  ifc: inventoryRecord,
  prm: inventoryRecord,
  ent: inventoryRecord,
  src: inventoryRecord,
  imp: inventoryRecord,
  evd: evidence,
  fnd: finding,
  chg: change,
  tsk: task,
  res: (id) => resultDetail(id, idLink),
};
