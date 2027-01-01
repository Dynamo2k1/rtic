// Coverage map: where the gaps are, by control and asset, and how the work progressed.
import { api } from "./api.mjs";
import { h, clear } from "./dom.mjs";
import { load, filters } from "./ui.mjs";
import { state, href, setParams } from "./state.mjs";
import { covBar, covLegend, covRatio, covLabel, burnup, COV_STATES } from "./charts.mjs";

const E = () => `/e/${encodeURIComponent(state.eid)}`;

export function coverage(main) {
  const { pack, tab } = state.route.params;
  clear(main);
  const body = h("div");
  const link = (key, label) => h("a", { class: `btn ${key === (tab || null) ? "primary" : ""}`, role: "tab", "aria-selected": key === (tab || null) ? "true" : "false", href: href("coverage", { tab: key }) }, label);
  main.append(
    h("div", { class: "page-head" }, h("h1", {}, "Coverage map")),
    h("div", { class: "row", role: "tablist", "aria-label": "Coverage views" }, link(null, "By control and asset"), link("checklists", "Framework checklists")),
  );
  if (tab === "checklists") {
    main.append(body);
    checklists(body);
    return;
  }
  main.append(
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

const SHOW = {
  missing: ["not in the plan", (i) => !i.counts],
  unfinished: ["planned and unfinished", (i) => i.counts && ["concluded", "stale", "blocked", "open", "unknown"].some((k) => i.counts[k])],
  issues: ["with observed issues", (i) => i.issues],
};

/** A framework item by item: what the plan covers, how far that is, and what nobody planned. */
function checklists(body) {
  const { list = "wstg", show } = state.route.params;
  load(
    body,
    () => api.get(`${E()}/checklist`, { name: list }),
    (c) => {
      const all = c.groups.flatMap((g) => g.items);
      const wanted = SHOW[show]?.[1] || (() => true);
      const rows = all.filter(wanted).length;
      const tables = c.groups.map((g) => [g, g.items.filter(wanted)]).filter(([, items]) => items.length);
      return [
        filters(
          [
            { name: "list", label: "Framework", options: Object.entries(c.available).filter(([k]) => k !== "wstg"), any: c.available.wstg },
            { name: "show", label: "Show", options: Object.entries(SHOW).map(([k, [label]]) => [k, label]), any: "all items" },
          ],
          { list, show },
          (v) => setParams({ list: v.list || null, show: v.show || null }),
        ),
        h("h2", {}, c.title),
        h("p", { class: "checklist-sum" }, h("strong", {}, `${c.not_planned} of ${all.length} items are not in the plan. `), c.notice),
        c.not_planned && c.pack
          ? h("p", { class: "muted" }, "To plan every item, install the ", h("code", {}, c.pack), " pack under ", h("a", { href: href("settings", {}, null) }, "Settings"), " and generate a plan from it.")
          : null,
        rows
          ? h(
              "div",
              { class: "table-wrap cov-wrap", tabindex: "0", role: "region", "aria-label": c.title },
              h(
                "table",
                { class: "grid cov-grid checklist" },
                h("caption", {}, "State shows reviewed results out of applicable checks. “+n?” counts checks whose applicability nobody has decided. ▲ marks observed issues."),
                h("thead", {}, h("tr", {}, h("th", { scope: "col" }, "Item"), h("th", { scope: "col" }, "State"), h("th", { scope: "col" }, "Checks in your plan"))),
                h("tbody", {}, tables.map(([g, items]) => [h("tr", { class: "cov-pack" }, h("th", { colspan: 3, scope: "colgroup" }, g.title)), items.map((i) => checklistRow(c, i))])),
              ),
            )
          : h("p", { class: "empty" }, "No item matches this filter."),
      ];
    },
  );
}

function checklistRow(c, i) {
  const one = i.controls.length === 1;
  return h(
    "tr",
    { "data-item": i.id },
    h("th", { scope: "row" }, h("span", { class: "cov-title" }, i.title), h("span", { class: "id" }, i.id)),
    h("td", { class: "checklist-state" }, i.counts ? (one ? cell(c, i.counts, i.issues, i.controls[0].control_id, { control: i.controls[0].control_id }) : tally(c, i.counts, i.issues)) : h("span", { class: "muted" }, "Not in the plan")),
    h(
      "td",
      { class: "wrap" },
      h("ul", { class: "plain" }, i.controls.map((x) => h("li", {}, h("a", { href: href("matrix", { control: x.control_id }), "data-control": x.control_id, title: `${x.control_id}: ${describe(c, x.counts, x.issues)}` }, x.title), " ", h("span", { class: "muted" }, x.pack_id)))),
    ),
  );
}

function describe(m, counts, issues) {
  const parts = [...COV_STATES, "not_applicable"].filter((k) => counts[k]).map((k) => `${counts[k]} ${covLabel(m.states, k).toLowerCase()}`);
  if (issues) parts.push(`issue observed in ${issues}`);
  return parts.join(", ");
}

function marks(counts, issues) {
  const r = covRatio(counts);
  return { text: r.of ? `${r.reviewed}/${r.of}` : r.unknown ? "" : "n/a", undecided: r.unknown ? `+${r.unknown}?` : "", flagged: issues ? `▲${issues}` : "" };
}

function numbers(counts, { text, undecided, flagged }) {
  return [
    h("span", { class: "cov-n" }, text ? h("span", {}, text) : null, undecided ? [" ", h("span", { class: "muted" }, undecided)] : null, flagged ? [" ", h("span", { class: "cov-issue" }, flagged)] : null),
    covBar(counts),
  ];
}

function cell(m, counts, issues, where, params) {
  const shown = marks(counts, issues);
  const about = `${where}: ${describe(m, counts, issues)}`;
  return h(
    "a",
    { class: "cov-cell", href: href("matrix", params), title: about, "aria-label": `${Object.values(shown).filter(Boolean).join(" ")} ${about}`, "data-control": params.control, "data-asset": params.asset },
    numbers(counts, shown),
  );
}

/** The same numbers without a link: several controls together have no single list behind them. */
function tally(m, counts, issues) {
  return h("span", { class: "cov-cell still", title: describe(m, counts, issues) }, numbers(counts, marks(counts, issues)));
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
