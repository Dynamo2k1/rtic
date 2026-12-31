// Charts, drawn as plain HTML and SVG. Colors come from CSS classes (checked for contrast and color
// vision deficiency in both themes); widths use the CSSOM because the CSP forbids style attributes.
import { h, s, fmtTime } from "./dom.mjs";

/** Coverage states in display order. The first six are drawn; "not applicable" is only counted. */
export const COV_STATES = ["reviewed", "concluded", "stale", "blocked", "open", "unknown"];

export function covLabel(states, key) {
  return states[key]?.label || key;
}

/** One whole split into parts. Decorative to assistive technology: the legend carries the numbers. */
export function covBar(counts, { tall = false } = {}) {
  const bar = h("div", { class: `cov-bar${tall ? " tall" : ""}`, "aria-hidden": "true" });
  for (const k of COV_STATES) {
    if (!counts[k]) continue;
    const seg = h("span", { class: `cov-${k}` });
    seg.style.flexGrow = String(counts[k]);
    bar.append(seg);
  }
  return bar;
}

/** Legend and table view in one: every state with its count, linking to the records behind it. */
export function covLegend(states, counts, link) {
  return h(
    "ul",
    { class: "cov-legend" },
    [...COV_STATES, "not_applicable"].map((k) =>
      h(
        "li",
        {},
        h(
          "a",
          { href: link(k), "data-state": k, title: states[k].meaning },
          h("span", { class: `cov-key cov-${k}`, "aria-hidden": "true" }),
          h("b", {}, String(counts[k] || 0)),
          " ",
          covLabel(states, k),
        ),
      ),
    ),
  );
}

/** "3 of 5 reviewed": the denominator is applicable work; undecided work is named separately. */
export function covRatio(counts) {
  const of = ["reviewed", "concluded", "stale", "blocked", "open"].reduce((a, k) => a + (counts[k] || 0), 0);
  return { reviewed: counts.reviewed || 0, of, unknown: counts.unknown || 0 };
}

// ------------------------------------------------------------------ burn-up

const SERIES = [
  ["applicable", "Applicable"],
  ["completed", "Completed"],
  ["reviewed", "Reviewed"],
  ["stale", "Stale"],
];
const W = 960;
const H = 200;
const PAD = { l: 44, r: 116, t: 14, b: 28 };

function niceStep(max) {
  const raw = Math.max(1, max / 4);
  const pow = 10 ** Math.floor(Math.log10(raw));
  return [1, 2, 5, 10].map((m) => m * pow).find((v) => v >= raw);
}

/** Step lines over time. Arrow keys, Home and End move the readout; the table has the same numbers. */
export function burnup(trend) {
  const pts = trend.points;
  if (!pts.length) return h("p", { class: "empty" }, "No plan yet, so there is no progress to draw.");
  const t = pts.map((p) => Date.parse(p.at));
  const t0 = t[0];
  // Hold the last value a little, so a step at the very end is visible.
  const t1 = Math.max(t[t.length - 1] + (t[t.length - 1] - t0) * 0.03, t0 + 1000);
  const top = Math.max(1, ...pts.map((p) => p.applicable));
  const step = niceStep(top);
  const yMax = Math.ceil(top / step) * step;
  const x = (v) => PAD.l + ((v - t0) / (t1 - t0)) * (W - PAD.l - PAD.r);
  const y = (v) => H - PAD.b - (v / yMax) * (H - PAD.t - PAD.b);
  const last = pts[pts.length - 1];
  const svg = s("svg", {
    class: "burnup",
    viewBox: `0 0 ${W} ${H}`,
    role: "img",
    tabindex: "0",
    "aria-label": `Progress over time. Now: ${SERIES.map(([k, l]) => `${l.toLowerCase()} ${last[k]}`).join(", ")}. Use the arrow keys to read earlier values, or open the table below.`,
  });
  for (let v = 0; v <= yMax; v += step) {
    svg.append(s("line", { class: "gridline", x1: PAD.l, x2: W - PAD.r, y1: y(v), y2: y(v) }), s("text", { class: "tick", x: PAD.l - 8, y: y(v) + 4, "text-anchor": "end", text: v }));
  }
  const days = t1 - t0 > 2 * 864e5;
  const label = (v) => (days ? new Date(v).toISOString().slice(0, 10) : `${new Date(v).toISOString().slice(11, 19)}Z`);
  svg.append(
    s("text", { class: "tick", x: PAD.l, y: H - 8, text: label(t0) }),
    s("text", { class: "tick", x: W - PAD.r, y: H - 8, "text-anchor": "end", text: label(t1) }),
  );
  for (const m of trend.marks) {
    const at = Date.parse(m.at);
    if (at < t0 || at > t1) continue;
    svg.append(s("path", { class: `mark mark-${m.kind}`, d: `M${x(at)} ${H - PAD.b}v7` }, s("title", { text: `${m.label}, ${fmtTime(m.at)}` })));
  }
  for (const [k] of SERIES) {
    let d = `M${x(t[0])} ${y(pts[0][k])}`;
    for (let i = 1; i < pts.length; i += 1) d += `H${x(t[i])}V${y(pts[i][k])}`;
    svg.append(s("path", { class: `line line-${k}`, d: `${d}H${W - PAD.r}` }));
  }
  // Name each line at its end; push labels apart when lines end close together.
  const ends = SERIES.map(([k, l]) => ({ k, l, at: y(last[k]) })).sort((a, b) => a.at - b.at);
  for (let i = 1; i < ends.length; i += 1) ends[i].at = Math.max(ends[i].at, ends[i - 1].at + 15);
  const over = ends[ends.length - 1].at - (H - PAD.b + 4);
  if (over > 0) for (let i = ends.length - 1, floor = H - PAD.b + 4; i >= 0; i -= 1, floor -= 15) ends[i].at = Math.min(ends[i].at, floor);
  for (const e of ends) {
    svg.append(s("path", { class: `line line-${e.k}`, d: `M${W - PAD.r + 2} ${y(last[e.k])}L${W - PAD.r + 10} ${e.at}h8` }), s("text", { class: "end", x: W - PAD.r + 22, y: e.at + 4, text: `${e.l} ${last[e.k]}` }));
  }
  const cross = s("line", { class: "cross", y1: PAD.t, y2: H - PAD.b, visibility: "hidden" });
  svg.append(cross);
  const tip = h("p", { class: "chart-tip", role: "status" }, "Point at the chart, or focus it and use the arrow keys, to read a moment.");
  let cur = pts.length - 1;
  const show = (i) => {
    cur = Math.max(0, Math.min(pts.length - 1, i));
    const p = pts[cur];
    cross.setAttribute("x1", x(t[cur]));
    cross.setAttribute("x2", x(t[cur]));
    cross.setAttribute("visibility", "visible");
    tip.textContent = `${fmtTime(p.at)}: ${SERIES.map(([k, l]) => `${l} ${p[k]}`).join(" · ")}`;
  };
  svg.addEventListener("pointermove", (ev) => {
    const box = svg.getBoundingClientRect();
    const at = t0 + (((ev.clientX - box.left) / box.width) * W - PAD.l) / (W - PAD.l - PAD.r) * (t1 - t0);
    let i = t.findIndex((v) => v > at);
    if (i < 0) i = pts.length;
    show(i - 1);
  });
  svg.addEventListener("keydown", (ev) => {
    const to = { ArrowLeft: cur - 1, ArrowRight: cur + 1, Home: 0, End: pts.length - 1 }[ev.key];
    if (to === undefined) return;
    ev.preventDefault();
    show(to);
  });
  return h(
    "div",
    { class: "chart" },
    svg,
    tip,
    h(
      "details",
      { class: "chart-table" },
      h("summary", {}, "Show as table"),
      h(
        "div",
        { class: "table-wrap", tabindex: "0", role: "region", "aria-label": "Progress over time as a table" },
        h(
          "table",
          { class: "grid" },
          h("thead", {}, h("tr", {}, h("th", { scope: "col" }, "When"), SERIES.map(([, l]) => h("th", { scope: "col", class: "num" }, l)))),
          h("tbody", {}, pts.map((p) => h("tr", {}, h("td", {}, fmtTime(p.at)), SERIES.map(([k]) => h("td", { class: "num" }, p[k]))))),
        ),
      ),
    ),
  );
}
