// SPDX-License-Identifier: AGPL-3.0-only
// The built-in charts of the Dashboards tab: each panel of a dashboard as a line chart in SVG or as a tile with a number. Built from the history the service keeps
// (GET /v1/metrics/history). Only attributes and text nodes are made here (no style attribute, no markup, nothing run from the data); the colours are classes of app.css.
import { h, svg } from './dom.js';
import {
  scaleLinear, yDomain, linePath, nearestIndex, formatValue, timeTicks, timeLabel, seriesStats, seriesStyle, markerPath, demoLineX, demoLabelX, DEMO_LABEL, measuredOnly,
} from './lib.js';

const W = 480;
const H = 190;
const M = { l: 52, r: 20, t: 10, b: 24 };
const PW = W - M.l - M.r;
const PH = H - M.t - M.b;
const FLAGS = ['updown', 'yesno', 'active', 'failing'];

const hms = t => {
  const d = new Date(t * 1000);
  const p = n => String(n).padStart(2, '0');
  return `${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} UTC`;
};

// How a tile looks for its value: good, bad or neither (the words say the same, colour is not the only sign).
export function tileClass(unit, v) {
  if (typeof v !== 'number') return 'tile-stat unknown';
  if (unit === 'updown') return v >= 1 ? 'tile-stat ok' : 'tile-stat bad';
  if (unit === 'failing') return v >= 1 ? 'tile-stat bad' : 'tile-stat ok';
  return 'tile-stat';
}

export function statTile(panel) {
  const first = panel.series[0];
  const stats = first ? seriesStats(first.v) : null;
  if (panel.unit === 'text') {
    return h('div', { class: panel.text ? 'tile-stat' : 'tile-stat unknown' }, h('h3', null, panel.title), h('div', { class: 'big' }, panel.text || 'no data yet'));
  }
  if (!stats) return h('div', { class: 'tile-stat unknown' }, h('h3', null, panel.title), h('div', { class: 'big' }, 'no data yet'));
  if (panel.series.length === 1) {
    return h('div', { class: tileClass(panel.unit, stats.last) }, h('h3', null, panel.title), h('div', { class: 'big' }, formatValue(stats.last, panel.unit)));
  }
  const rows = panel.series.map(s => {
    const st = seriesStats(s.v);
    return h('li', null, h('span', { class: 'tile-name' }, s.name), ' ', h('strong', null, st ? formatValue(st.last, panel.unit) : '–'));
  });
  return h('div', { class: 'tile-stat' }, h('h3', null, panel.title), h('ul', { class: 'tile-list' }, rows));
}

function swatch(style) {
  const bits = [svg('path', { class: `chart-line ${style.cls}`, d: 'M1 7H27', fill: 'none', 'stroke-width': 2, 'stroke-dasharray': style.dash || false })];
  bits.push(svg('path', { class: `chart-marker ${style.cls}`, d: markerPath(style.marker, 14, 7, 3.5), 'stroke-width': 1.5 }));
  return svg('svg', { class: 'chart-swatch', viewBox: '0 0 28 14', width: 28, height: 14, role: 'presentation', focusable: 'false' }, bits);
}

// opts: { range: '1h' | '24h', now: seconds, demoUntil: seconds (0: none), cursor: { idx } | undefined }. Returns { el, svgEl, setCursor(idx) }.
export function chartPanel(panel, opts) {
  const head = h('h3', null, panel.title);
  const box = h('section', { class: 'chart', 'data-panel': panel.id, 'aria-label': panel.title }, head);
  if (!panel.series.length) {
    box.append(h('p', { class: 'chart-empty' }, 'No data yet. The history starts when this service starts.'));
    return { el: box, svgEl: null, setCursor() {} };
  }
  const span = opts.range === '24h' ? 86400 : 3600;
  const x1 = opts.now;
  const x0 = x1 - span;
  const sx = scaleLinear(x0, x1, M.l, M.l + PW);
  const all = panel.series.flatMap(s => s.v);
  const dom = yDomain(panel.unit, all);
  const sy = scaleLinear(dom.range[0], dom.range[1], M.t + PH, M.t);
  const step = FLAGS.includes(panel.unit);

  const parts = [];
  for (const v of dom.ticks) {
    const y = sy(v);
    parts.push(svg('line', { class: 'chart-grid', x1: M.l, x2: M.l + PW, y1: y, y2: y }));
    parts.push(svg('text', { class: 'chart-tick', x: M.l - 6, y: y + 4, 'text-anchor': 'end' }, formatValue(v, panel.unit)));
  }
  for (const t of timeTicks(x0, x1, 5)) {
    const x = sx(t);
    parts.push(svg('line', { class: 'chart-grid v', x1: x, x2: x, y1: M.t, y2: M.t + PH }));
    parts.push(svg('text', { class: 'chart-tick', x, y: H - 6, 'text-anchor': 'middle' }, timeLabel(t, span)));
  }
  parts.push(svg('line', { class: 'chart-axis', x1: M.l, x2: M.l, y1: M.t, y2: M.t + PH }), svg('line', { class: 'chart-axis', x1: M.l, x2: M.l + PW, y1: M.t + PH, y2: M.t + PH }));

  // where the example part of the history ends: a dashed line and its label (the page's notice says the same in words)
  const dx = demoLineX(opts.demoUntil, x0, x1, M.l, M.l + PW);
  if (dx !== null) {
    parts.push(svg('line', { class: 'chart-demo-line', x1: dx, x2: dx, y1: M.t, y2: M.t + PH, 'stroke-width': 1.5, 'stroke-dasharray': '6 4' }));
    parts.push(svg('text', { class: 'chart-demo-text', x: demoLabelX(dx, M.l, M.l + PW, 42), y: M.t + 10, 'text-anchor': 'middle' }, DEMO_LABEL));
  }

  const styles = panel.series.map((_, i) => seriesStyle(i));
  panel.series.forEach((s, i) => {
    const xs = s.t.map(sx);
    const ys = s.v.map(v => (v === null ? null : sy(Math.min(dom.range[1], Math.max(dom.range[0], v)))));
    parts.push(svg('path', { class: `chart-line ${styles[i].cls}`, d: linePath(xs, ys, step), fill: 'none', 'stroke-width': 2, 'stroke-dasharray': styles[i].dash || false, 'stroke-linejoin': 'round' }));
    const last = ys.length - 1 - [...ys].reverse().findIndex(y => y !== null);
    if (ys.some(y => y !== null)) parts.push(svg('path', { class: `chart-marker ${styles[i].cls}`, d: markerPath(styles[i].marker, xs[last], ys[last], 3.5), 'stroke-width': 1.5 }));
  });

  // the cursor: a line and a marker on each series, shown by a class
  const cursorLine = svg('line', { class: 'chart-cursor-line', x1: 0, x2: 0, y1: M.t, y2: M.t + PH });
  const cursorMarks = panel.series.map((_, i) => svg('path', { class: `chart-marker chart-cursor-mark ${styles[i].cls}`, d: '', 'stroke-width': 1.5 }));
  const cursor = svg('g', { class: 'chart-cursor' }, cursorLine, cursorMarks);
  parts.push(cursor);

  const ref = panel.series[0].t;
  const readout = h('p', { class: 'chart-readout', role: 'status', 'aria-live': 'polite' }, 'Hover or focus the chart (arrow keys) to read values.');
  let idx = -1;
  const setCursor = i => {
    if (i < 0 || i >= ref.length) {
      idx = -1;
      cursor.setAttribute('class', 'chart-cursor');
      return;
    }
    idx = i;
    const t = ref[i];
    const x = sx(t);
    cursorLine.setAttribute('x1', String(x));
    cursorLine.setAttribute('x2', String(x));
    const texts = [];
    panel.series.forEach((s, k) => {
      const j = nearestIndex(s.t, t);
      const v = j >= 0 && s.t[j] === t ? s.v[j] : null;
      const mark = cursorMarks[k];
      if (v === null) mark.setAttribute('d', '');
      else mark.setAttribute('d', markerPath(styles[k].marker, x, sy(Math.min(dom.range[1], Math.max(dom.range[0], v))), 4.5));
      texts.push(`${s.name} ${formatValue(v, panel.unit)}`);
    });
    cursor.setAttribute('class', 'chart-cursor on');
    readout.textContent = `${opts.demoUntil > 0 && t <= opts.demoUntil ? 'Example data, ' : ''}${hms(t)}: ${texts.join(', ')}`;
  };
  const at = ev => {
    const r = ev.currentTarget.getBoundingClientRect();
    if (!r.width) return;
    const x = ((ev.clientX - r.left) * W) / r.width;
    setCursor(nearestIndex(ref, x0 + ((x - M.l) / PW) * (x1 - x0)));
  };
  const svgEl = svg('svg', {
    class: 'chart-svg', viewBox: `0 0 ${W} ${H}`, role: 'img', tabindex: 0, focusable: 'true', preserveAspectRatio: 'xMidYMid meet',
    'aria-label': `${panel.title}. A line chart; focus it and use the left and right arrow keys to read the values.${dx !== null ? ' The part before the dashed line is example data, not measured.' : ''}`,
    on: {
      pointermove: at,
      pointerleave: ev => { if (document.activeElement !== ev.currentTarget) setCursor(-1); },
      focus: () => { if (idx < 0) setCursor(ref.length - 1); },
      blur: () => setCursor(-1),
      keydown: ev => {
        const key = ev.key;
        if (key === 'ArrowLeft') setCursor(Math.max(0, (idx < 0 ? ref.length : idx) - 1));
        else if (key === 'ArrowRight') setCursor(Math.min(ref.length - 1, idx < 0 ? ref.length - 1 : idx + 1));
        else if (key === 'Home') setCursor(0);
        else if (key === 'End') setCursor(ref.length - 1);
        else if (key === 'Escape') setCursor(-1);
        else return;
        ev.preventDefault();
      },
    },
  }, svg('title', null, panel.title), parts);

  const legend = h('ul', { class: 'chart-legend' }, panel.series.map((s, i) => {
    const st = seriesStats(measuredOnly(s.t, s.v, opts.demoUntil));
    const note = opts.demoUntil > 0 ? (st ? ' (measured part only)' : 'no measured value yet: example data only') : 'no value';
    return h('li', null, swatch(styles[i]), h('span', { class: 'legend-name' }, s.name), ' ',
      h('span', { class: 'legend-stats' }, st ? `last ${formatValue(st.last, panel.unit)}, lowest ${formatValue(st.min, panel.unit)}, highest ${formatValue(st.max, panel.unit)}${opts.demoUntil > 0 ? note : ''}` : note));
  }));
  box.append(svgEl, readout, legend);
  if (opts.cursor !== undefined && opts.cursor >= 0) setCursor(Math.min(opts.cursor, ref.length - 1));
  return { el: box, svgEl, setCursor, cursorIndex: () => idx };
}

// The whole dashboard: the tiles, then the charts. Returns { el, charts } (charts by panel id, for keeping the cursor over a refresh).
export function dashboardCharts(history, opts) {
  const tiles = history.panels.filter(p => p.kind === 'stat');
  const lines = history.panels.filter(p => p.kind !== 'stat');
  const charts = new Map();
  const grid = lines.map(p => {
    const c = chartPanel(p, { range: opts.range, now: history.now, demoUntil: history.demoUntil, cursor: opts.cursors && opts.cursors.get(p.id) });
    charts.set(p.id, c);
    return c.el;
  });
  const el = h('div', { class: 'dash-charts' }, tiles.length ? h('div', { class: 'tile-row' }, tiles.map(statTile)) : null, h('div', { class: 'chart-grid-wrap' }, grid));
  return { el, charts };
}

