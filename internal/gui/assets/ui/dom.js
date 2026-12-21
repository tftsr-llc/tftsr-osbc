// SPDX-License-Identifier: AGPL-3.0-only
// Building the page: text goes in as text nodes, attributes are a short list of known names, nothing is parsed as markup.

// h builds an element. Attributes are a short list of known names; text is a text node; nothing is parsed as markup.
export function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if ((k === 'href' && !/^#\/[a-z]+$/.test(v) && !(v.startsWith('https://') && tag === 'a')) || (k === 'src' && !/^\/ui\/[a-z-]+\.svg$/.test(v))) throw new Error(`${k} is not one the page links to`);
    if (k === 'class') el.className = v;
    else if (k === 'on') for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
    else if (/^(type|name|value|id|for|autocomplete|placeholder|disabled|href|rel|target|role|aria-[a-z]+|data-[a-z]+|src|alt|title|colspan|scope|required|minlength|autofocus|checked|rows|accept|min|max|step|open|spellcheck|inputmode|multiple|tabindex)$/.test(k)) el.setAttribute(k, v === true ? '' : String(v));
    else throw new Error(`attribute ${k} is not one the page uses`);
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

// go moves to a page once: by the hash (whose change routes) or, when it is the page already shown, by routing.
function go(hash) {
  if (location.hash === hash) route();
  else location.hash = hash;
}

export function table(head, rows, empty) {
  if (!rows.length) return h('div', { class: 'table-wrap' }, h('p', { class: 'empty' }, empty));
  return h('div', { class: 'table-wrap' }, h('table', null, h('thead', null, h('tr', null, head.map(t => h('th', { scope: 'col' }, t)))), h('tbody', null, rows)));
}

// download hands a text to the browser as a file. The address is made here, from the text, and given up at once.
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
