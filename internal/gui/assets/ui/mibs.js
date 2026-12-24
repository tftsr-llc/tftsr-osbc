// SPDX-License-Identifier: AGPL-3.0-only
// The buttons that download the SNMP modules (MIBs) of this SBC, for the monitoring system: at the SNMPv3 channel (what is sent) and at the snmp section of the configuration (what can be read).
import { h, download } from './dom.js';
import { errorText } from './lib.js';

// mibButtons asks for the modules by name; channel is the saved SNMPv3 channel whose own enterprise OID the module is to have, '' for the product's.
export function mibButtons(ctx, names, help, channel) {
  const note = h('div');
  const get = async name => {
    note.replaceChildren();
    const r = await ctx.api('GET', '/v1/mibs/{name}', { name }, undefined, channel ? { channel } : undefined, true);
    if (r.status === 200 && typeof r.body === 'string') download(`${name}.txt`, r.body, 'text/plain');
    else note.replaceChildren(h('p', { class: 'error', role: 'alert' }, r.status === 404 && channel ? 'Save the channel first: the MIB is made for the enterprise OID of the saved channel.' : errorText(r.status, null)));
  };
  return h('div', { class: 'field' }, h('p', { class: 'help' }, help),
    names.map(n => h('button', { type: 'button', class: 'secondary', on: { click: () => get(n) } }, `Download ${n}`)), note);
}
