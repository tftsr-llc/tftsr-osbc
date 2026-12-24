// SPDX-License-Identifier: AGPL-3.0-only
// Building the page: text goes in as text nodes, attributes are a short list of known names, nothing is parsed as markup.

import { configWarnings, frameSrcOk } from './lib.js';

// h builds an element. Attributes are a short list of known names; text is a text node; nothing is parsed as markup.
export function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if ((k === 'href' && !/^#\/[a-z]+$/.test(v) && !(v.startsWith('https://') && tag === 'a')) || (k === 'src' && !/^\/ui\/[a-z-]+\.svg$/.test(v))) throw new Error(`${k} is not one the page links to`);
    if (k === 'class') el.className = v;
    else if (k === 'on') for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
    else if (/^(type|name|value|id|for|autocomplete|placeholder|disabled|href|rel|target|role|aria-[a-z]+|data-[a-z]+|src|alt|title|colspan|scope|required|minlength|autofocus|checked|rows|accept|min|max|step|open|spellcheck|inputmode|multiple|tabindex|readonly)$/.test(k)) el.setAttribute(k, v === true ? '' : String(v));
    else throw new Error(`attribute ${k} is not one the page uses`);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

const SVG_NS = 'http://www.w3.org/2000/svg';
const SVG_TAGS = /^(svg|g|path|line|rect|text|title|circle)$/;
const SVG_ATTRS = /^(viewBox|d|x|y|x1|x2|y1|y2|cx|cy|r|width|height|fill|stroke|stroke-width|stroke-dasharray|stroke-linecap|stroke-linejoin|fill-rule|text-anchor|dominant-baseline|class|role|tabindex|focusable|preserveAspectRatio|id|aria-[a-z]+)$/;

// svg builds an element of a chart: only the tags and attributes of the list (never style, a link or an event attribute), text as a text node; listeners through "on", as h does.
export function svg(tag, attrs, ...kids) {
  if (!SVG_TAGS.test(tag)) throw new Error(`${tag} is not a tag the charts use`);
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'on') for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
    else if (SVG_ATTRS.test(k)) el.setAttribute(k, String(v));
    else throw new Error(`attribute ${k} is not one the charts use`);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

export function safeLink(url, text) {
  try {
    const u = new URL(url);
    if (u.protocol === 'https:') return h('a', { href: u.href, rel: 'noopener noreferrer', target: '_blank' }, text);
  } catch { /* not a link */ }
  return document.createTextNode(text);
}

export function table(head, rows, empty) {
  if (!rows.length) return h('div', { class: 'table-wrap' }, h('p', { class: 'empty' }, empty));
  return h('div', { class: 'table-wrap' }, h('table', null, h('thead', null, h('tr', null, head.map(t => h('th', { scope: 'col' }, t)))), h('tbody', null, rows)));
}

// download hands a text, or a Blob, to the browser as a file. The address is made here, from the text, and given up at once.
export function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// frame makes the one frame of the page: a dashboard of the configured Grafana. The address is checked here once more (it must be exactly what grafanaFrameUrl makes), the frame is
// sandboxed (scripts, the origin's own storage and forms: what a Grafana needs, and no pop-up, no top navigation, no download), sends no referrer, asks for no feature of
// the browser, and loads when it is seen. The page's policy lets it frame only the configured origin.
export function frame(src, title) {
  if (!frameSrcOk(src)) throw new Error('that is not an address the page frames');
  const el = document.createElement('iframe');
  el.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms');
  el.setAttribute('referrerpolicy', 'no-referrer');
  el.setAttribute('loading', 'lazy');
  el.setAttribute('allow', '');
  el.setAttribute('title', String(title));
  el.className = 'grafana-frame';
  el.setAttribute('src', src);
  return el;
}

// warningNotices is one box for each warning of a configuration: what is wrong, and what to do. A note is drawn quietly. They cannot be closed: they go when the
// configuration is put right.
export function warningNotices(warnings) {
  return configWarnings(warnings).map(w => h('div', { class: `notice confwarn${w.kind === 'warning' ? ' warn' : ''}` },
    h('p', null, w.kind === 'warning' ? h('span', { class: 'glyph', 'aria-hidden': 'true' }, '▲') : null, h('strong', null, `${w.title}: `), w.text),
    w.todo ? h('p', null, h('strong', null, 'What to do: '), w.todo) : null));
}
