# Fleet management by the license server (design)

Status: design, from the owner's requirement of 2026-11-28 that the license server also supports **remote configuration of the SBCs it governs**.
The server is the private repository `osbc-license-server`; the managed-mode client on the SBC and the protocol are in this
(public, AGPL) repository, so customers can audit exactly what the server can do to their SBC.

## Why this needs care

The server holds the keys to every attached 911 SBC. A compromised or mistaken fleet server could change the configuration of
hundreds of emergency call paths at once. Every rule below limits that blast radius.

## Principles

1. **The SBC pulls; the server never connects in.** Each managed SBC polls the server over mutual TLS (client certificate issued at
   enrolment, server identity pinned). No management port is open on the service NICs; the management NIC makes an outbound connection
   only. An SBC works fully with the server absent, and a managed SBC keeps running its last good configuration.
2. **Signed configuration bundles.** The SBC accepts a bundle only when it carries the signatures of **k of n approvers** whose public keys the SBC's
   owner enrolled (hardware-token keys; the approvals are checked **by the SBC**, not only by the server, so a compromised server cannot push alone), a
   `not_after` date, a newer sequence number, and a target that is this SBC. The keys are **per tenant**, enrolled by each SBC's owner; there is no vendor-wide
   configuration key, so neither the vendor nor the hosted service can push to a customer's SBC without the owner's approvers. These keys are separate from
   the license keys, and every signed object type has its own domain-separation prefix. The bundle is the versioned configuration document of the export/import item, so it passes the same strict parser,
   validation, `kamailio -c`, atomic install and rollback.
3. **Apply with commit-confirm.** A remotely pushed change is applied with automatic revert unless the SBC confirms itself healthy (a self-test
   OPTIONS and INVITE through the SBC, **never over an emergency route**) within the window.
4. **A local scope limit, deny by default.** The SBC's owner decides what may be managed remotely, and nothing is until the owner opts in, section by
   section. **Never remotely changeable, whatever the bundle says:** the scope limits themselves, the **set of approver public keys**, the kill switch, the managed-mode settings, API users and
   authentication, TLS trust anchors and the egress policy. Network, NIC roles, firewall and HA need a local confirmation. Routes, trunks and limits are the
   most dangerous section for 911 (a wrong route or a limit of 0 blocks emergency calls): they are opt-in, are checked by the SBC against its own safety rules
   (an emergency route may not be removed, no limit may be 0), and apply with commit-confirm. A change to an **emergency route, or to anything an emergency route depends on** (its trunk, a limit or a number translation that applies to it), is never validated by the self-test INVITE (which
   must not use it): the SBC sends an **OPTIONS reachability probe to every emergency next hop** before committing, and such a change always needs a local confirmation. A local kill switch (console and API) ends management at once.
5. **Server-side guard rails** (in addition to the SBC-side approvals above). Approval for **every** change, not only multi-SBC ones (an attacker could push N single-SBC changes); staged rollouts (one canary, then a
   percentage, then all) with automatic stop on a failed health report; a full audit trail (who, what, when, to which SBCs, result); drift detection (the
   SBC reports a hash of its configuration); templates and groups; per-SBC overrides.
6. **Air-gapped sites.** The same signed bundle can be carried on media and imported locally; the SBC cannot tell the difference.
7. **Emergency calls come first.** A bundle never applies while it would end an established call (a restart is deferred until the
   maintenance rules allow it, see the drain policy), and a failed apply never leaves an SBC without a working configuration.
8. **Privacy and secrets.** The server stores configuration, not call data. Secrets are never in a bundle: TLS keys, SIP digest passwords, API
   tokens and SNMP communities are provisioned locally or by an encrypted channel the owner enables. The health report carries counts and hashes, never caller
   identities or numbers.

## Protocol sketch (to be specified before building)

- Enrolment: a one-time token from the server; the SBC generates its key pair, the server signs the client certificate. **The server's certificate or CA pin is provisioned out of band** (printed on the enrolment document or entered locally), never learned on first use, with a rotation procedure. The server binds the mTLS identity to the `{id}` in every path.
- `GET /v1/sbc/{id}/desired` (long poll): returns the desired state: bundle version and hash, signature, license refresh, revocation list.
- `POST /v1/sbc/{id}/report`: applied version, configuration hash, health, license state, alarms summary.
- All messages have sequence numbers and are bounded in size; the SBC rate-limits itself.

## What lives where

| In `tftsr-osbc` (open) | In `osbc-license-server` (private) |
|---|---|
| The managed-mode client, the protocol specification, the bundle format, scope limits, kill switch, commit-confirm integration | Enrolment, fleet inventory, templates and groups, the approval and rollout engine, the audit trail, the approval workflow (the SBC verifies the approvers' signatures itself; the approvers' keys are the tenant's, never the server's), the web console, the hosted service |

## Roadmap items

MUST: the configuration export/import item (the bundle) comes first; then the managed-mode client with the scope limits and the kill switch; then the protocol
specification and a test server in the open repo (for tests only); the real server follows in the private repository. SHOULD: staged rollout and drift detection.
Pricing of the fleet-management uplift is the owner's and is not published in this repository.

## Licenses, revocations and the 911 features

The `desired` message may also carry a license refresh or a revocation list. A license refresh carries the issuing key's chain (see LICENSE-V2.md: the online issuer signs licenses; the offline root signs issuer certificates and revocation lists), a revocation list needs the **root** signature, and neither is signed by the config approvers; a revocation
takes effect after a grace period announced to the operator, so a compromised or mistaken server can never switch off 911 features fleet-wide on its own.
