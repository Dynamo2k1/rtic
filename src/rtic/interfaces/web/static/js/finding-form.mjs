// The form for a draft finding, with a CVSS calculator. Scores come from the server, so the form,
// the CLI and reports can never disagree.
import { api } from "./api.mjs";
import { h, clear, sev } from "./dom.mjs";
import { formDialog, toast } from "./ui.mjs";
import { state, setParams } from "./state.mjs";

const E = () => `/e/${encodeURIComponent(state.eid)}`;
const SEVERITIES = ["informational", "low", "medium", "high", "critical"];

function split(vector) {
  const [prefix, ...parts] = vector.trim().split("/");
  return { version: prefix.replace("CVSS:", ""), values: new Map(parts.filter(Boolean).map((p) => p.split(":"))) };
}

/** A vector input, its score, and selects for the base metrics. Each part follows the other. */
function cvssField(id, value, metrics) {
  const input = h("input", { id, name: "cvss_vector", type: "text", value: value || "", placeholder: "CVSS:4.0/AV:N/…", spellcheck: "false", autocomplete: "off", class: "mono" });
  const score = h("div", { class: "cvss-score", role: "status" });
  const grid = h("div", { class: "cvss-grid" });
  const version = h(
    "select",
    { "aria-label": "CVSS version" },
    Object.keys(metrics).sort().reverse().map((v) => h("option", { value: v }, `CVSS ${v}`)),
  );
  let latest = 0;
  let timer = null;

  const show = async () => {
    const mine = ++latest;
    const vector = input.value.trim();
    if (!vector) return clear(score);
    let r;
    try {
      r = await api.get(`/cvss?vector=${encodeURIComponent(vector)}`);
    } catch (e) {
      r = { problem: e.message };
    }
    if (mine !== latest) return; // a newer edit is on its way
    clear(score);
    score.append(...(r.problem ? [r.problem] : [h("strong", {}, r.score.toFixed(1)), " ", sev(r.severity), " ", h("span", { class: "muted" }, `${r.label}, CVSS ${r.version}`)]));
  };

  const fillGrid = () => {
    const { values } = split(input.value);
    clear(grid);
    for (const m of metrics[version.value]) {
      const select = h(
        "select",
        { "data-metric": m.code, onchange: fromGrid },
        h("option", { value: "" }, "choose…"),
        m.values.map(([v, name]) => h("option", { value: v, selected: values.get(m.code) === v }, name)),
      );
      grid.append(h("label", {}, h("span", {}, m.name), select));
    }
  };

  const fromGrid = () => {
    const now = split(input.value);
    const base = [...grid.querySelectorAll("select")].filter((x) => x.value).map((x) => [x.dataset.metric, x.value]);
    const codes = new Set(metrics[version.value].map((m) => m.code));
    // Threat and environmental metrics typed by hand stay in the vector.
    const extra = now.version === version.value ? [...now.values].filter(([k]) => !codes.has(k)) : [];
    input.value = [`CVSS:${version.value}`, ...[...base, ...extra].map((x) => x.join(":"))].join("/");
    show();
  };

  input.addEventListener("input", () => {
    const v = split(input.value).version;
    if (metrics[v]) version.value = v;
    fillGrid();
    clearTimeout(timer);
    timer = setTimeout(show, 150);
  });
  version.addEventListener("change", () => {
    input.value = ""; // the versions have different metrics and scores that cannot be compared
    fillGrid();
    show();
  });
  if (metrics[split(input.value).version]) version.value = split(input.value).version;
  fillGrid();
  show();
  return h("div", { class: "cvss" }, input, score, h("details", {}, h("summary", {}, "Calculator"), version, grid));
}

/** Create a draft, or edit one when `f` is given; `save` gets the request and refreshes the page. */
export async function findingDialog(f = null, save = null) {
  let metrics;
  try {
    ({ metrics } = await api.get("/cvss"));
  } catch (e) {
    return toast(e.message);
  }
  const followsCvss = f?.cvss && f.severity === f.cvss.severity;
  const links = [
    { name: "attempt_ids", label: "Derived from attempt IDs", placeholder: "att_…" },
    { name: "evidence_ids", label: "Supporting evidence IDs", placeholder: "evd_…" },
    { name: "contradicting_evidence_ids", label: "Contradicting evidence IDs", placeholder: "evd_…" },
  ];
  formDialog({
    title: f ? "Edit draft finding" : "New draft finding",
    intro: f ? null : "A draft is never a confirmed finding. Link the attempts and evidence that support it; confirmation is a separate review step.",
    fields: [
      { name: "title", label: "Title", required: true, value: f?.title },
      { name: "cvss_vector", label: "CVSS vector", render: (id) => cvssField(id, f?.cvss_vector, metrics) },
      { name: "severity", label: "Severity", type: "select", value: followsCvss ? "" : f?.severity || "", options: [["", "from CVSS, or not rated"], ...SEVERITIES.map((x) => [x, x])] },
      { name: "severity_basis", label: "Reason for the severity", value: f?.severity_basis, hint: "Needed when the severity differs from the CVSS rating." },
      { name: "cwe_id", label: "Weakness", placeholder: "CWE-639", value: f?.cwe_id },
      { name: "description", label: "Description", type: "textarea", value: f?.description, max: 50000 },
      { name: "impact", label: "Impact", type: "textarea", value: f?.impact, max: 20000 },
      { name: "remediation", label: "Remediation", type: "textarea", value: f?.remediation, max: 20000 },
      ...(f ? [] : links),
    ],
    submitLabel: f ? "Save" : "Create draft",
    onSubmit: async (v) => {
      const fields = {
        title: v.title,
        severity: v.severity || null,
        severity_basis: v.severity_basis,
        cvss_vector: v.cvss_vector || null,
        cwe_id: v.cwe_id || null,
        description: v.description,
        impact: v.impact,
        remediation: v.remediation,
      };
      if (f) {
        return save(api.post(`${E()}/findings/${f.id}`, { changes: fields, expected_row_version: f.row_version }));
      }
      for (const { name } of links) fields[name] = v[name].split(/[\s,]+/).filter(Boolean);
      const made = await api.post(`${E()}/findings`, fields);
      toast("Draft finding created");
      setParams({ sel: made.id });
    },
  });
}
