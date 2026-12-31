// Coverage map: where the gaps are, by control and asset, and how the work progressed.
import { api } from "./api.mjs";
import { h, clear } from "./dom.mjs";
import { load, filters } from "./ui.mjs";
import { state, href, setParams } from "./state.mjs";
import { covBar, covLegend, covRatio, covLabel, burnup, COV_STATES } from "./charts.mjs";

const E = () => `/e/${encodeURIComponent(state.eid)}`;

export function coverage(main) {
  const pack = state.route.params.pack;
  clear(main);
  const body = h("div");
  main.append(
    h("div", { class: "page-head" }, h("h1", {}, "Coverage map")),
    h("p", { class: "sub" }, "What has been assessed, and what has not. Every mark opens the obligations behind it. This counts planned work; it cannot show parts of the target that no import has revealed."),
    body,
  );
  load(
    body,
    () => Promise.all([api.get(`${E()}/coverage-map`, { pack }), api.get(`${E()}/coverage-trend`, { pack }), pack ? api.get(`${E()}/coverage-map`) : null]),
    ([m, trend, all]) => {
      const packs = [...new Set((all || m).controls.map((c) => c.pack_id))];
      if (!packs.length) {
        return h("div", { class: "empty" }, h("p", {}, "No obligations yet. Import inventory, then generate a plan from a control pack."), h("p", {}, h("a", { class: "btn", href: href("import") }, "Import"), " ", h("a", { class: "btn", href: href("settings", {}, null) }, "Control packs")));
      }
      return [
        packs.length > 1 ? filters([{ name: "pack", label: "Control pack", options: packs.map((x) => [x, x]), any: "all packs" }], { pack }, (v) => setParams({ pack: v.pack || null })) : null,
        covBar(m.totals, { tall: true }),
        covLegend(m.states, m.totals, (k) => href("matrix", { state: k })),
        h("h2", {}, "By control and asset"),
        h("p", { class: "sub" }, "Each cell shows reviewed results out of applicable obligations. “+n?” counts obligations whose applicability nobody has decided."),
        grid(m),
        m.assets_omitted ? h("p", { class: "muted" }, `${m.assets_omitted} more asset(s) are not shown. They have the least unfinished work, and the totals include them.`) : null,
        h("h2", {}, "Progress over time"),
        burnup(trend),
      ];
    },
  );
}

function describe(m, counts, issues) {
  const parts = [...COV_STATES, "not_applicable"].filter((k) => counts[k]).map((k) => `${counts[k]} ${covLabel(m.states, k).toLowerCase()}`);
  if (issues) parts.push(`issue observed in ${issues}`);
  return parts.join(", ");
}

function cell(m, counts, issues, where, params) {
  const r = covRatio(counts);
  const text = r.of ? `${r.reviewed}/${r.of}` : r.unknown ? "" : "n/a";
  const undecided = r.unknown ? `+${r.unknown}?` : "";
  const flagged = issues ? `▲${issues}` : "";
  const about = `${where}: ${describe(m, counts, issues)}`;
  return h(
    "a",
    { class: "cov-cell", href: href("matrix", params), title: about, "aria-label": `${[text, undecided, flagged].filter(Boolean).join(" ")} ${about}`, "data-control": params.control, "data-asset": params.asset },
    h("span", { class: "cov-n" }, text ? h("span", {}, text) : null, undecided ? [" ", h("span", { class: "muted" }, undecided)] : null, flagged ? [" ", h("span", { class: "cov-issue" }, flagged)] : null),
    covBar(counts),
  );
}

function grid(m) {
  const cols = m.assets;
  const body = h("tbody");
  let pack = null;
  for (const c of m.controls) {
    const id = `${c.pack_id} ${c.pack_version}`;
    if (id !== pack) {
      pack = id;
      body.append(h("tr", { class: "cov-pack" }, h("th", { colspan: cols.length + 2, scope: "colgroup" }, id)));
    }
    body.append(
      h(
        "tr",
        {},
        h("th", { scope: "row" }, h("span", { class: "cov-title" }, c.title), h("span", { class: "id" }, c.control_id)),
        h("td", {}, cell(m, c.counts, c.issues, `${c.control_id} on all assets`, { control: c.control_id })),
        cols.map((a) => {
          const x = c.cells[a.id];
          return h("td", {}, x ? cell(m, x.counts, x.issues, `${c.control_id} on ${a.label}`, { control: c.control_id, asset: a.id }) : h("span", { class: "cov-none", title: "This control has no obligations on this asset" }, "·"));
        }),
      ),
    );
  }
  return h(
    "div",
    { class: "table-wrap cov-wrap", tabindex: "0", role: "region", "aria-label": "Coverage by control and asset" },
    h(
      "table",
      { class: "grid cov-grid" },
      h("caption", {}, "▲ marks observed issues. Hover or focus a cell for its full breakdown."),
      h("thead", {}, h("tr", {}, h("th", { scope: "col" }, "Control"), h("th", { scope: "col" }, "All assets"), cols.map((a) => h("th", { scope: "col", title: a.label }, h("span", { class: "cov-asset" }, a.label))))),
      body,
    ),
  );
}
