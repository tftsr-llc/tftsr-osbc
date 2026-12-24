// SPDX-License-Identifier: AGPL-3.0-only
// What the console of this SBC made for an administrator to take away (docs/CONSOLE.md): captures, and backups that are encrypted with their passphrase.
import { h, table, download } from './dom.js';
import { plain, listOf, errorText, formatTime, formatBytes } from './lib.js';

const notice = (kind, text) => h('p', { class: kind, role: kind === 'error' ? 'alert' : 'status' }, text);
const FILE_NAME = /^osbc-(capture|backup)-[a-z0-9-]+\.(pcap|osbc)$/;

export function consoleFilesPanel(ctx) {
  const box = h('div');
  const msg = h('div');
  const gone = () => !box.isConnected; // the page was left, or drawn again. The number of the view does not say it: it goes up when the page with this panel is put up
  const fetchFile = async (name, all) => {
    all.forEach(b => { b.disabled = true; });
    msg.replaceChildren(notice('notice', 'The file is being fetched. The SBC sends it slowly, so that calls are not disturbed.'));
    const r = await ctx.api('GET', '/v1/console/files/{name}', { name }, undefined, undefined, 'file');
    if (gone()) return;
    all.forEach(b => { b.disabled = false; });
    if (r.status !== 200 || !r.body) { msg.replaceChildren(notice('error', r.status === 200 ? 'The download was cut off. Try again.' : errorText(r.status, r.body))); return; }
    msg.replaceChildren();
    download(FILE_NAME.test(name) ? name : 'osbc-file.bin', r.body, 'application/octet-stream');
  };
  const load = async () => {
    const r = await ctx.api('GET', '/v1/console/files', {});
    if (gone()) return;
    if (r.status === 404) { box.replaceChildren(h('p', { class: 'help' }, 'This SBC has no console that makes files.')); return; }
    if (r.status !== 200 || !r.body) { box.replaceChildren(notice('error', errorText(r.status, r.body))); return; }
    const all = [];
    const rows = listOf(r.body.files).map(f => {
      const get = h('button', { type: 'button', class: 'secondary', 'aria-label': `Download ${plain(f.name)}`, on: { click: () => fetchFile(f.name, all) } }, 'Download');
      all.push(get);
      return h('tr', null, h('td', { class: 'wrap' }, plain(f.name)), h('td', null, f.kind === 'backup' ? 'backup (encrypted)' : 'capture'), h('td', null, formatBytes(f.size)), h('td', null, formatTime(f.made)), h('td', null, formatTime(f.ends)), h('td', null, get));
    });
    box.replaceChildren(table(['File', 'What it is', 'Size', 'Made', 'Deleted at', 'Actions'], rows, 'There is no file.'));
  };
  load();
  return h('div', null, h('h2', null, 'Files of the console'), h('p', { class: 'help' }, 'Captures (net capture LINK save) and encrypted backups (backup create save) that were made in the console of this node. Each is there for a day. A capture has telephone numbers of callers. Every download is in the audit log.'), msg, box);
}
