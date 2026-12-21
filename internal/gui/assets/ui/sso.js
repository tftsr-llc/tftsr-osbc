// SPDX-License-Identifier: AGPL-3.0-only
// The single sign-on page: who may sign in through OpenID Connect or a directory, and with which role. The service checks every setting; the page only helps
// to write them. A secret is never typed here: the settings name the files that hold them.
import { h } from './dom.js';
import { plain, errorText, listOf, splitWords, roleMapToText, textToRoleMap, callbackUrl, ROLES, fileField, uploadTarget, bytesToBase64, AREA_DIRS } from './lib.js';

const notice = (kind, text) => h('p', { class: kind, role: kind === 'error' ? 'alert' : 'status' }, text);

function field(id, title, help, input) {
  return h('div', { class: 'field' }, h('label', { for: id }, title), help ? h('p', { class: 'help' }, help) : null, input);
}

function text(id, value, attrs) {
  const el = h('input', { type: 'text', id, autocomplete: 'off', spellcheck: 'false', ...attrs });
  el.value = typeof value === 'string' ? value : '';
  return el;
}

// Under a field that names a file: a button that sends the file to the single sign-on folder of the host (a root helper checks it and gives it the owner and mode the
// service reads) and puts its path in the field. Shown only to who may manage files, and when the folder is the one the helper writes.
function withUpload(ctx, key, input, dir) {
  const spec = fileField(key);
  if (!spec || !listOf(ctx.state.me.permissions).includes('files.manage') || dir !== AREA_DIRS.sso) return input;
  const out = h('div');
  const say = (kind, t) => out.replaceChildren(h('p', { class: kind, role: kind === 'error' ? 'alert' : 'status' }, t));
  const pick = h('input', { type: 'file', class: 'hidden', 'aria-label': `File for ${key}`, on: { change: async ev => {
    const file = ev.target.files[0];
    ev.target.value = '';
    if (!file) return;
    if (file.size > 65536) { say('error', 'The file is larger than 64 KiB: a secret or a certificate is smaller than that.'); return; }
    const t = uploadTarget(spec, input.value, file.name);
    const r = await ctx.api('PUT', '/v1/files/{area}/{name}', { area: t.area, name: t.name }, { content: bytesToBase64(new Uint8Array(await file.arrayBuffer())) });
    if (r.status !== 204 && r.status !== 200) { say('error', errorText(r.status, r.body)); return; }
    input.value = t.path;
    say('good', `Uploaded to ${t.path} (it replaced a file of that name, if there was one). Save the settings to use it.`);
  } } });
  return h('div', null, input, h('div', { class: 'toolbar' }, h('button', { type: 'button', class: 'secondary', on: { click: () => pick.click() } }, spec.kind === 'secret' ? 'Upload the secret file…' : 'Upload the certificate…'), pick), out);
}

function check(id, title, help, on) {
  const box = h('input', { type: 'checkbox', id, checked: on === true });
  return { box, node: h('div', null, h('div', { class: 'field check' }, box, h('label', { for: id }, title)), h('p', { class: 'help' }, help)) };
}

function area(id, value, rows) {
  const el = h('textarea', { id, rows: rows || 5, spellcheck: 'false', autocomplete: 'off' });
  el.value = value;
  return el;
}

export async function ssoView(ctx) {
  const my = ctx.state.epoch;
  const r = await ctx.api('GET', '/v1/sso/settings', {});
  if (my !== ctx.state.epoch) return;
  if (r.status !== 200 || !r.body || typeof r.body.oidc !== 'object' || typeof r.body.ldap !== 'object' || r.body.oidc === null || r.body.ldap === null) {
    ctx.shell('sso', [h('h1', null, 'Single sign-on'), notice('error', errorText(r.status, r.body))]);
    return;
  }
  const o = r.body.oidc;
  const l = r.body.ldap;
  const dir = plain(r.body.secret_dir, 200);
  const msg = h('div');
  const suggested = callbackUrl(location.origin);

  // ---- OpenID Connect
  const oOn = check('o-on', 'Allow signing in with OpenID Connect', 'Shows a "Sign in with ..." button on the login page. Local accounts keep working whatever is set here.', o.enabled);
  const oLabel = text('o-name', o.name);
  const oIssuer = text('o-iss', o.issuer, { placeholder: 'https://keycloak.example.com/realms/osbc' });
  const oClient = text('o-cid', o.client_id);
  const oSecret = text('o-sec', o.client_secret_file, { placeholder: `${dir}/oidc-client-secret` });
  const oRedirect = text('o-red', o.redirect_url, { placeholder: suggested || 'https://this-sbc.example.com:8443/v1/sso/oidc/callback' });
  const oScopes = text('o-scp', listOf(o.scopes).join(' '));
  const oCA = text('o-ca', o.ca_file, { placeholder: `${dir}/idp-ca.pem` });
  const oUser = text('o-usr', o.username_claim);
  const oRoles = text('o-rcl', o.roles_claim, { placeholder: 'groups' });
  const oMap = area('o-map', roleMapToText(o.role_map));
  const oTest = h('button', { type: 'button', class: 'secondary' }, 'Test OpenID Connect');
  const oSec = h('details', { class: 'section', open: true }, h('summary', null, 'OpenID Connect (Keycloak and other providers)'),
    h('p', { class: 'help' }, 'The browser goes to the provider, the user signs in there, and the provider sends them back with a code. The provider\'s certificate is always checked.'),
    oOn.node,
    field('o-name', 'Name on the button', 'What the login page says: "Sign in with <name>".', oLabel),
    field('o-iss', 'Issuer address', 'The address of the provider\'s realm or tenant, exactly as the provider names itself (https only, no trailing slash unless the provider uses one).', oIssuer),
    field('o-cid', 'Client id', 'The client this SBC is registered as at the provider.', oClient),
    field('o-sec', 'Client secret file', `The path of a file that holds the client secret. The secret is never typed here and never shown. Put the file in ${dir || 'the single sign-on directory'}, owned by root, group osbc, mode 0640. Leave empty for a public client (the exchange is then protected by PKCE alone).`, withUpload(ctx, 'sso.oidc.client_secret_file', oSecret, dir)),
    field('o-red', 'Redirect address', `Where the provider sends the browser back. Register exactly this address at the provider. ${suggested ? `For this page it is ${suggested}` : 'It is this SBC\'s own https address followed by /v1/sso/oidc/callback.'}`, oRedirect),
    field('o-scp', 'Scopes', 'Separated by spaces. openid is required; the roles claim may need more (for example groups).', oScopes),
    field('o-ca', 'CA certificates file (optional)', `A PEM file with the certificate authority that signed the provider's certificate, when it is a private one. It replaces the host's list of authorities for this provider; the file must be in ${dir || 'the single sign-on directory'}.`, withUpload(ctx, 'sso.oidc.ca_file', oCA, dir)),
    field('o-usr', 'User name claim', 'The claim that holds the user name shown in the SBC and its audit log (preferred_username if left empty; the subject is used when the token has none).', oUser),
    field('o-rcl', 'Roles claim', 'The claim that lists the user\'s groups or roles. A dotted name reaches into objects: realm_access.roles for the realm roles of Keycloak.', oRoles),
    field('o-map', 'Role map', `One line for each group or role: value => role. The roles are ${ROLES.join(', ')}. A user with several gets the highest (admin, operator, viewer, auditor). A user with none of them gets no access at all.`, oMap),
    h('div', { class: 'toolbar' }, oTest));

  // ---- LDAP
  const lOn = check('l-on', 'Allow signing in with a directory (LDAP or Active Directory)', 'Shows a choice of "Local account" or the directory on the login page. Local accounts keep working whatever is set here.', l.enabled);
  const lName = text('l-name', l.name);
  const lUrl = text('l-url', l.url, { placeholder: 'ldaps://ldap.example.com:636' });
  const lTls = check('l-tls', 'Use StartTLS (for an ldap:// address)', 'Encrypts a connection that begins in the clear. An ldap:// address without it is refused: a password is never sent unencrypted. Leave it off for ldaps://.', l.start_tls);
  const lCA = text('l-ca', l.ca_file, { placeholder: `${dir}/directory-ca.pem` });
  const lDn = text('l-dn', l.bind_dn, { placeholder: 'cn=osbc-svc,ou=service,dc=example,dc=com' });
  const lPw = text('l-pw', l.bind_password_file, { placeholder: `${dir}/ldap-bind-password` });
  const lBase = text('l-base', l.user_base, { placeholder: 'ou=people,dc=example,dc=com' });
  const lFilter = text('l-flt', l.user_filter, { placeholder: '(&(objectClass=person)(uid={username}))' });
  const lAttr = text('l-uat', l.username_attribute);
  const lGAttr = text('l-gat', l.group_attribute);
  const lGBase = text('l-gb', l.group_base, { placeholder: 'ou=groups,dc=example,dc=com' });
  const lGFilter = text('l-gf', l.group_filter, { placeholder: '(member={dn})' });
  const lMap = area('l-map', roleMapToText(l.role_map));
  const lTime = text('l-to', String(Number.isInteger(l.timeout_seconds) ? l.timeout_seconds : 10), { inputmode: 'numeric' });
  const lTest = h('button', { type: 'button', class: 'secondary' }, 'Test the directory');
  const lSec = h('details', { class: 'section', open: true }, h('summary', null, 'LDAP and Active Directory'),
    h('p', { class: 'help' }, 'A service account finds the user\'s entry, then the password is checked by signing in to the directory as that user. The directory\'s certificate is always checked.'),
    lOn.node,
    field('l-name', 'Name on the login page', 'What the choice on the login page is called.', lName),
    field('l-url', 'Directory address', 'ldaps://host or ldaps://host:636 (encrypted from the start), or ldap://host with StartTLS ticked.', lUrl),
    lTls.node,
    field('l-ca', 'CA certificates file (optional)', `A PEM file with the certificate authority that signed the directory's certificate, when it is a private one. It must be in ${dir || 'the single sign-on directory'}.`, withUpload(ctx, 'sso.ldap.ca_file', lCA, dir)),
    field('l-dn', 'Service account DN', 'The account that searches for users. Give it read access to the user and group entries only. The directory is never searched anonymously.', lDn),
    field('l-pw', 'Service account password file', `The path of a file that holds the service account's password. The password is never typed here and never shown. Put the file in ${dir || 'the single sign-on directory'}, owned by root, group osbc, mode 0640.`, withUpload(ctx, 'sso.ldap.bind_password_file', lPw, dir)),
    field('l-base', 'User search base', 'Where users are searched for (the whole subtree below it).', lBase),
    field('l-flt', 'User search filter', 'Must contain {username}, which is replaced by what the user typed, with every special character made harmless. Use (sAMAccountName={username}) on Active Directory. A name that matches more than one entry is refused.', lFilter),
    field('l-uat', 'User name attribute', 'The attribute that holds the user name shown in the SBC and its audit log (uid; sAMAccountName on Active Directory).', lAttr),
    field('l-gat', 'Group attribute', 'The attribute of the user\'s entry that lists the groups the user is in (memberOf).', lGAttr),
    field('l-gb', 'Group search base (optional)', 'When the directory does not list groups on the user (no memberOf), the groups are searched for here instead.', lGBase),
    field('l-gf', 'Group search filter (optional)', 'Used with the group search base. {dn} is the user\'s DN, {username} what the user typed; both are made harmless. Default (member={dn}).', lGFilter),
    field('l-map', 'Role map', `One line for each group: the group's full DN => role. For example cn=osbc-admins,ou=groups,dc=example,dc=com => admin. The roles are ${ROLES.join(', ')}. A user with several gets the highest. A user in none of them gets no access at all.`, lMap),
    field('l-to', 'Time limit in seconds', 'For the whole sign-in against the directory (1 to 60).', lTime),
    h('div', { class: 'toolbar' }, lTest));

  const gather = () => {
    const om = textToRoleMap(oMap.value);
    if (!om.ok) return { error: `OpenID Connect role map: ${om.error}` };
    const lm = textToRoleMap(lMap.value);
    if (!lm.ok) return { error: `Directory role map: ${lm.error}` };
    const secs = Number(lTime.value.trim());
    if (!Number.isInteger(secs) || secs < 1 || secs > 60) return { error: 'The time limit is a whole number of seconds, 1 to 60.' };
    return {
      body: {
        oidc: { enabled: oOn.box.checked, name: oLabel.value.trim(), issuer: oIssuer.value.trim(), client_id: oClient.value.trim(), client_secret_file: oSecret.value.trim(), redirect_url: oRedirect.value.trim(), scopes: splitWords(oScopes.value), ca_file: oCA.value.trim(), username_claim: oUser.value.trim(), roles_claim: oRoles.value.trim(), role_map: om.map },
        ldap: { enabled: lOn.box.checked, name: lName.value.trim(), url: lUrl.value.trim(), start_tls: lTls.box.checked, ca_file: lCA.value.trim(), bind_dn: lDn.value.trim(), bind_password_file: lPw.value.trim(), user_base: lBase.value.trim(), user_filter: lFilter.value.trim(), username_attribute: lAttr.value.trim(), group_attribute: lGAttr.value.trim(), group_base: lGBase.value.trim(), group_filter: lGFilter.value.trim(), role_map: lm.map, timeout_seconds: secs },
      },
    };
  };

  const save = h('button', { type: 'submit' }, 'Save the settings');
  const form = h('form', {
    class: 'panel wide', on: {
      submit: async ev => {
        ev.preventDefault();
        const g = gather();
        if (g.error) { msg.replaceChildren(notice('error', g.error)); return; }
        save.disabled = true;
        const res = await ctx.api('PUT', '/v1/sso/settings', {}, g.body);
        if (my !== ctx.state.epoch) return;
        if (res.status === 200) { ctx.redraw(); return; }
        save.disabled = false;
        msg.replaceChildren(notice('error', errorText(res.status, res.body)));
      },
    },
  }, oSec, lSec, h('div', { class: 'notice warn' }, 'Saving ends every session that was started through single sign-on. Local accounts, and your own session, are not touched. Nothing is changed when a setting is refused.'), save);

  const tryIt = (btn, provider) => async () => {
    btn.disabled = true;
    msg.replaceChildren(notice('status', 'Trying the saved settings...'));
    const res = await ctx.api('POST', '/v1/sso/test', {}, { provider });
    btn.disabled = false;
    if (my !== ctx.state.epoch) return;
    if (res.status !== 200 || !res.body) { msg.replaceChildren(notice('error', errorText(res.status, res.body))); return; }
    msg.replaceChildren(notice(res.body.ok ? 'good' : 'error', `${provider === 'oidc' ? 'OpenID Connect' : 'Directory'}: ${plain(res.body.message, 400)}`));
  };
  oTest.addEventListener('click', tryIt(oTest, 'oidc'));
  lTest.addEventListener('click', tryIt(lTest, 'ldap'));

  ctx.shell('sso', [
    h('h1', null, 'Single sign-on'),
    h('p', { class: 'help' }, 'Let people sign in with the accounts they already have, and decide their role from their groups. The break-glass local administrator keeps working, whatever is set here. The tests below use the saved settings and sign nobody in.'),
    msg,
    form,
  ]);
}
