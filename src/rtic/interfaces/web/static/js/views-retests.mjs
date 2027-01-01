// Confirmed findings after the first report: the original result beside its retest, and accepted risk.
import { api } from "./api.mjs";
import { h, clear, kv, sev, fmtTime, plural } from "./dom.mjs";
import { formDialog, load, toast } from "./ui.mjs";
import { state, href, setParams, refresh } from "./state.mjs";

const E = () => `/e/${encodeURIComponent(state.eid)}`;
const TONE = { still_there: "bad", inconclusive: "warn", not_retested: "warn", to_review: "info", not_observed: "ok" };
const words = (x) => (x || "").replaceAll("_", " ");

export const retestPill = (f) => h("span", { class: `pill ${TONE[f.state]}` }, f.label);

export function riskPill(risk) {
  if (!risk) return null;
  return h("span", { class: `pill ${risk.active ? "" : "warn"}` }, risk.active ? `risk accepted until ${risk.until}` : `risk acceptance ended ${risk.until}`);
}

/** One recorded result. Attempts never change, so both sides of a pair stay as they were. */
function side(title, a, extra) {
  if (!a) return h("div", {}, h("h4", {}, title), extra);
  return h(
    "div",
    {},
    h("h4", {}, `${title}: ${words(a.outcome)}`),
    h("p", { class: "muted" }, fmtTime(a.performed_at), a.review ? `, review: ${words(a.review)}` : ""),
    h("p", { class: "wrap" }, a.summary),
    a.conditions ? h("p", { class: "muted wrap" }, `Conditions: ${a.conditions}`) : null,
    a.not_tried ? h("p", { class: "muted wrap" }, `Not tried: ${a.not_tried}`) : null,
    extra,
  );
}

export function retestPairs(f, record) {
  return f.places.map((p) => {
    const again = h("button", { type: "button", onclick: () => record({ ...p, id: p.obligation_id }) }, p.retest ? "Record another retest…" : "Record a retest…");
    return h(
      "section",
      { class: "place" },
      h("p", {}, h("a", { href: href("matrix", { sel: p.obligation_id }) }, p.control_title), h("span", { class: "mono wrap" }, ` ${p.subject_label || ""}`)),
      h("div", { class: "pair" }, side("Original", p.original), side(p.retest ? (p.retests > 1 ? `Latest of ${p.retests} retests` : "Retest") : "Not retested", p.retest, h("div", { class: "actions" }, again))),
    );
  });
}

export function riskActions(f, risk, done) {
  const actions = [h("button", { type: "button", onclick: () => acceptRisk(f, risk, done) }, risk ? "Renew accepted risk…" : "Accept risk…")];
  if (risk) actions.push(h("button", { type: "button", onclick: () => endRisk(f, done) }, "End accepted risk…"));
  return actions;
}

function acceptRisk(f, risk, done) {
  formDialog({
    title: "Accept the risk",
    intro: "The finding stays confirmed, and the report says who accepted the risk until when. After that day RTIC asks again.",
    fields: [
      { name: "owner", label: "Who accepts it", required: true, value: risk?.owner, hint: "The person or role who may decide this, not the tester." },
      { name: "reason", label: "Reason", type: "textarea", required: true, max: 5000 },
      { name: "until", label: "Until", type: "date", required: true, hint: "At most a year ahead." },
    ],
    submitLabel: "Record",
    onSubmit: async (v) => {
      await api.post(`${E()}/findings/${f.id}/risk`, v);
      toast("Accepted risk recorded");
      done();
    },
  });
}

function endRisk(f, done) {
  formDialog({
    title: "End the accepted risk",
    intro: "The record of it stays.",
    fields: [{ name: "note", label: "Reason", type: "textarea", required: true, max: 5000 }],
    submitLabel: "End it",
    onSubmit: async (v) => {
      await api.post(`${E()}/findings/${f.id}/risk/end`, v);
      toast("The risk is no longer accepted");
      done();
    },
  });
}

/** The "Retests" tab of the findings. `record` opens the dialog for an attempt. */
export function retests(main, record) {
  const only = state.route.params.state;
  const box = h("div");
  main.append(box);
  load(box, () => api.get(`${E()}/retests`), (d) => {
    const shown = d.items.filter((f) => !only || f.state === only || (only === "risk" && f.risk));
    const chip = (key, label, n) => h("a", { class: `view${n ? "" : " none"}`, href: href("findings", { tab: "retests", state: key }), "aria-current": (only || null) === key ? "true" : null }, label, " ", h("b", {}, String(n)));
    return [
      h(
        "nav",
        { class: "views", "aria-label": "Filter by state" },
        chip(null, "All confirmed", d.items.length),
        d.states.map(([k, label]) => chip(k, label, d.counts[k])),
        chip("risk", "Risk accepted", d.items.filter((f) => f.risk).length),
      ),
      d.risk_ended ? h("p", { class: "notice" }, `${plural(d.risk_ended, "accepted risk")} ended. Retest, or decide again.`) : null,
      shown.length ? null : h("p", { class: "empty" }, d.items.length ? "No finding is in this state." : "No confirmed findings yet."),
      shown.map((f) =>
        h(
          "article",
          { class: "retest", "data-finding": f.id },
          h("h2", {}, h("button", { type: "button", class: "link", onclick: () => setParams({ sel: f.id }) }, f.title)),
          h("p", { class: "row" }, sev(f.severity), retestPill(f), riskPill(f.risk)),
          f.risk ? kv([["Risk accepted by", `${f.risk.owner}, until ${f.risk.until}`], ["Reason", f.risk.reason]]) : null,
          retestPairs(f, record),
          h("div", { class: "actions" }, riskActions(f, f.risk, refresh)),
        ),
      ),
    ];
  });
}
