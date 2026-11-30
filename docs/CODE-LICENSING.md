# Source-code licensing options (research, 2026-11-28)

A practical survey, **not legal advice**: the owner made the final choice without outside counsel (a lawyer's read would still be worth having). Written from well-known public facts without consulting primary sources; details the researcher was unsure of are marked "verify". Context: OSBC will be published on GitHub and **stays open source, including the 911 features** (owner decision, 2026-11-28), while the owner's IP is protected as far as an open-source model allows. The license server is a separate private repository and is never published. The Enterprise features (HA, SIPREC, LoST routing, the 911 set, transcoding, WebRTC) are paid ([LICENSING.md](LICENSING.md)), but paid means a subscription for signed builds, updates, support and a license key, not closed code.

## 1. The central fact

A license check in public source code can be edited by anyone who builds from source, under any license. A public verifier is an honesty and audit mechanism, not a lock. Only a handful of things protect revenue:

1. Official **signed builds, images and updates**, so a rebuilt copy cannot take your updates.
2. **Terms** that forbid circumventing the check (a contract or copyright condition, enforced by lawyers, not by code).
3. **Trademark** rules, so a fork must rename.
4. **Support, updates and certification evidence** only for customers (911 buyers need a vendor to hold accountable).
5. A **private license server and private signing keys**: the public verifier holds only public keys, so a leaked verifier cannot mint licenses accepted by official builds.
6. For the strongest protection, keeping the Enterprise code **out of the public repo** and shipping it as signed binaries.

What does not work: obfuscation (delays a determined engineer), CODEOWNERS and branch protection (they stop merges into your repo, not forks), hiding the check in complicated code.

## 2. The options

| Model | OSI-approved? | Examples | Stops editing the check? | Stops fork-and-sell? | Stops hosted-service resale? | Community view |
|---|---|---|---|---|---|---|
| A. Apache-2.0 or MIT core + closed private repo for Enterprise | Yes | many vendors; Grafana Enterprise is a closed build | Yes for the closed code | No for the core | No | Best |
| B. Open core: `enterprise/` directory under a source-available license in the same repo | Core yes, `ee/` no | GitLab (MIT + EE, DCO), Mattermost, n8n (`.ee.` files) | By contract only | By contract only | By contract only | Accepted; some dislike visible EE code |
| C. AGPLv3 + commercial dual license | Yes | Grafana, MinIO, Nextcloud; Redis and Elastic added AGPL options in 2024 to 2025 | No (the check is AGPL code) | Partly (forks stay AGPL) | Partly (network clause) | Mixed; many companies ban AGPL |
| D. Elastic License 2.0 | No | Elasticsearch/Kibana (until AGPL added), Airbyte | Contractually yes: may not "move, change, disable, or circumvent the license key functionality" | Not outright | Yes (no managed service) | Tolerated; untested in court |
| E. Business Source License 1.1 | No | MariaDB, HashiCorp (2023), Redpanda | Only through the Additional Use Grant | Yes for production use outside the grant, until the Change Date (at most 4 years) | If the grant says so | Polarising (OpenTofu) |
| F. Functional Source License | No ("fair source") | Sentry | Weak: bars competing use only | Yes for 2 years per release, then Apache-2.0 or MIT | If competing | Milder than BSL |
| G. PolyForm family | No | Shield, Small Business, Noncommercial | Not as such | Shield: no competing use | Shield: yes if competing | Little known |
| H. SSPL | No (rejected by OSI) | MongoDB | No | No | Yes, extremely | Worst |
| I. n8n Sustainable Use License | No | n8n | By contract | Internal business or non-commercial use only | Yes | Accepted; says it is not open source |

Contribution rules: GitLab uses a DCO; Mattermost, Grafana, Elastic and HashiCorp use CLAs. Relicensing events (HashiCorp and others) were possible because those vendors held CLAs or the code was under a permissive license; under DCO only, relicensing needs every contributor's consent. Pick the license before the first push: relicensing later triggers forks (Elasticsearch to OpenSearch, Terraform to OpenTofu, Redis to Valkey). Do not add extra restrictions onto GPL or AGPL text (in Neo4j v. PureThink the court held that a licensee could not strip an added Commons Clause restriction as a "further restriction"; the advice stands, because it is simpler not to add terms).

## 3. Key design for the offline verifier

- Public verifier, public license format: fine (nothing secret).
- A **key ring**: each public key has a key id, a validity window and a role. Best: an offline root key (HSM or air-gapped) signs short-lived issuing keys; the binary embeds the root public key. Simpler: embed two or more public keys (current and next) and ship the next one before it is needed.
- Compromise response: remove the key id in an update, ship a signed revocation list (offline sites get it on update media), keep license lifetimes short.
- Signed payload: a domain-separation prefix, canonical encoding, version, key id, customer id, tier, features, caps, issue and expiry dates; reject unknown fields and versions (our `internal/license` already does most of this). Test fixtures use a test key only; CI fails if a production key id or private key appears in the repo.
- Private keys in an HSM or KMS that supports Ed25519, with dual control for signing.
- Soft-bind licenses to `/etc/machine-id` (clones copy it); fail safe: never drop live emergency calls on a license failure (grace period and warnings, as in LICENSING.md).

## 4. Kamailio and RTPEngine (GPL) in the same image

Shipping the Go programs beside them is generally acceptable as "aggregation": they are separate processes talking over sockets and the RTPEngine control protocol, and the generated `kamailio.cfg` is input to an interpreter. One point is **not settled**: the generated JavaScript policy script runs inside Kamailio and calls it through its KEMI bindings, which the FSF can treat as linking; that is harmless if the Kamailio modules involved are GPL-2.0-or-later and a conflict if one is GPL-2.0-only (the RPM declares `GPL-2.0`), so counsel must confirm. Obligations: provide license texts and the corresponding source for the exact Kamailio, RTPEngine and Rocky packages in the image (source RPMs or a source tarball beside the download, and a written offer valid three years for GPLv2); keep notices. Avoid: linking (cgo to their libraries), custom Kamailio C modules (derivative, must be GPL), private patches to Kamailio or RTPEngine, copying stock Kamailio config or RTPEngine code into proprietary templates, and an image EULA that restricts the GPL parts (carve them out). Static GPL, AGPL or LGPL Go dependencies in our binaries are a problem (Go links statically). Codec patents (AMR, EVS) for transcoding are a separate matter. Confirm each Kamailio module's license (some may be GPLv2-only).

## 5. Recommended structure: fully open source, protected by copyleft, trademark and subscriptions

Source-available licenses (ELv2, BSL, FSL, PolyForm, a source-available `enterprise/` directory) are **not open source** and are therefore excluded by the owner's decision. What remains is an OSI license for everything, and the protection comes from other places.

**What "protecting IP" can and cannot mean in open source.** You cannot stop a person from reading, running or modifying the code, and an edit that removes a license check is allowed by every OSI license. What you can protect:

1. **Against proprietary forks and closed SaaS clones:** copyleft. Under AGPLv3 anyone who modifies OSBC and lets users interact with it over a network must offer those users the source of the modified version, and anyone who ships it must provide the source under the same license (whether SIP callers count as "users interacting remotely" is for the attorney). A company cannot take OSBC, add features and close them.
2. **The name and the brand:** trademark ("OSBC", "TFTSR", the logos). A fork must rename. Trademark terms are allowed alongside AGPLv3 (section 7(e) permits declining trademark rights).
3. **The ability to sell a non-AGPL license:** if you hold the copyright (a CLA from every contributor) you can dual-license: OEMs, carriers and vendors who cannot accept AGPL buy a commercial license. This is a revenue line that open-source-only licenses do not give you.
4. **The things customers actually pay for:** signed official builds and ISOs, the update repository, support, certification evidence, the hosted license service, and the license key that turns on the paid features in the official build. A fork can run, but it cannot use your signed updates, your name, your support or your license service.
5. **The private pieces:** the license server and its keys (separate private repo), the release pipeline and signing keys, customer data.
6. **Patents:** AGPLv3 includes a patent license from every contributor to every user, and defends against patent trolls inside the community; you hold no patents today, so nothing more to protect.

**Be honest about the license check.** In open code it is a compliance mechanism, not DRM: someone can compile a build without it. That is acceptable because the people who would do that were never going to pay, and the people who pay (PSAPs, providers, small businesses that need support) are buying support, updates, certification and a vendor to hold accountable. Subscription terms may decline to provide updates, support and keys to someone who redistributes the paid binaries; they must not restrict what AGPL grants for the source or for a binary you give them (AGPL section 10, no further restrictions), so a subscription cannot forbid redistribution of AGPL code, only end the service relationship. Red Hat's model is the precedent and also a cautionary tale (the CentOS reaction).

**Options that stay open source:**

| Model | OSI | What it protects | Costs / risks | Examples |
|---|---|---|---|---|
| **1. AGPLv3 + CLA + commercial (dual) license + trademark + subscriptions (recommended)** | Yes | Proprietary forks, closed SaaS clones; lets you sell a non-AGPL license to OEMs; brand | Some companies ban AGPL; a CLA adds contributor friction; CLA holder must be trustworthy | Grafana, Nextcloud, MinIO, Mattermost (partly); Redis and Elastic added AGPL options in 2024 to 2025 |
| 2. GPLv3 + CLA + dual license | Yes | Proprietary redistribution; but a closed hosted service is allowed (no network clause) | Weaker against hosted clones, which is the main SBC-as-a-service risk | Many projects |
| 3. MPL-2.0 (file-level copyleft) | Yes | Changes to your files stay open; can combine with proprietary add-ons | Competitors can add closed modules around it | Mozilla projects |
| 4. Apache-2.0 or MIT + trademark + subscriptions | Yes | Only the name, the signed builds and the services | A competitor can fork, close it and sell it; maximum adoption | Many projects |

**Decided by the owner on 2026-11-28 (decided without outside counsel): Model 1.** Everything in the public repo, 911 features included, under AGPLv3, with a CLA (Apache ICLA style, via CLA Assistant) so you can offer the commercial license; a `TRADEMARKS.md`; signed builds; DCO-style sign-off in addition if you like. AGPLv3 is compatible with the Apache, MIT and BSD Go dependencies we use, and with Kamailio (the RPM declares GPL-2.0; upstream's "or later" status is to be confirmed by counsel) and RTPEngine (GPLv3) as separate processes (see section 4); keep GPL-incompatible dependencies out.

**Repository layout.**

- Public `tftsr-osbc` (AGPLv3, everything the product does): CLI, daemon, config engine, API, GUI, the Kamailio and RTPEngine generators, all 911 features, the **license verifier and the license file format** (public keys only, a key ring with key ids so keys rotate and a root key can sign sub-issuer keys), image build recipes (no keys), docs, `LICENSE`, `NOTICE`, `THIRD_PARTY_LICENSES`, `TRADEMARKS.md`, `CONTRIBUTING.md` (CLA), `SECURITY.md`.
- Private `osbc-license-server` (its own repository, never in `tftsr-osbc`, never published): issuing, signing keys, customer and entitlement data, the hosted service, the product sold to larger providers. Keys in an HSM or KMS with dual control.
- Private release pipeline: signing keys for images and RPMs, the update repository.

**Trademark policy** (modelled on Mozilla, Rust, Mattermost): reserve "OSBC" and "TFTSR" and the logos; nominative use is fine ("works with OSBC"); forks and rebuilds must rename and drop the logos; only unmodified official signed builds may be called OSBC; no implied endorsement or certification. Clear and register the marks ("OSBC" is an acronym and may be crowded or descriptive). Do not call anything not OSI-licensed "open source".

**Tier names:** Community (free), Business (capacity subscriptions) and PSAP (the 911 set, with HA and SIPREC as add-ons). Do not market Community for emergency calling.

**Alternatives that are not open source** (listed because they came up, excluded by decision): a closed or source-available `enterprise/` directory, BSL, FSL, ELv2, PolyForm. They protect more but give up the open-source label.

## 6. Before the first public push

1. Secrets audit across the full git history (gitleaks, trufflehog): private keys, test licenses, customer data, internal hostnames and addresses, credentials, username paths; rotate anything that appeared; consider a fresh squashed history.
2. CI check that no production key, license-server code or customer data is in the tree.
3. Dependency licenses (`go-licenses`; npm checker for the GUI; fonts and icons); no GPL, AGPL or LGPL Go dependencies.
4. SBOM (`syft`, `cyclonedx-gomod`), `govulncheck`, `NOTICE`, `THIRD_PARTY_LICENSES`, SPDX headers (`reuse lint`), the GPL source and written-offer pack for the image.
5. GitHub settings: branch protection, CODEOWNERS, secret scanning and push protection, Dependabot, signed tags, the CLA or DCO bot, `SECURITY.md`.
6. Confirm code ownership (employment or invention-assignment, contractors, copied code).
7. Clear and register the trademarks; finalise the customer terms (a lawyer's read is recommended here, because these are paid contracts) for official binaries and subscriptions.

## 7. Open legal questions (for a lawyer if the owner decides to ask one)

The AGPL-3.0-only decision and the CLA texts (relicensing grant to the Project Owner only; patent termination; the commitment in section 7); the aggregation analysis for the exact image (generated config, the JavaScript policy script, the RTPEngine kernel module); the image EULA carve-out and the GPL source offer; emergency-calling liability and "compliance" claims (Kari's Law, RAY BAUM'S Act), avoiding kill switches; codec and patent licensing; export control for encryption; availability of the "OSBC" and "TFTSR" marks and nominative use of "Kamailio", "RTPEngine" and "Rocky Linux"; CLA versus DCO; privacy and telemetry in the license server; key-management governance; and enforcement against forks that swap the public key.

## 8. Offering the source of a modified build (AGPL-3.0-only, section 13)

Users who interact with a modified version over a network must be offered its corresponding source. Every build says where its source is: `internal/buildinfo.SourceURL`. The offer reaches **everybody who can reach the service, with no login and whatever their role**: `GET /v1/source`, `externalDocs.url` in `GET /v1/openapi.json`, and (for those who may read it) `GET /v1/status`; `osbc-cli show version` and `osbc-api version` show it. It defaults to the public repository, which is right for an unmodified build. The GUI's about page will show the same link (M3).

**Whoever builds a modified version sets it to where that version's source is offered**, at link time:

- the image: `docker build --build-arg OSBC_SOURCE_URL=https://git.example.org/acme/osbc ...` (`packaging/sbc/Containerfile` fails the build unless `osbc-api version` then prints exactly that URL);
- any other build: `go build -ldflags "-X github.com/tftsr-llc/tftsr-osbc/internal/buildinfo.SourceURL=https://git.example.org/acme/osbc" ./cmd/...`, and **check the output of `osbc-api version`**: the Go linker silently ignores a `-X` whose symbol path it cannot place (a misspelling), the default then stays, and the default is valid, so the service would start and offer the wrong source.

What the service does check: a value that is not a valid offer makes `osbc-api` refuse to start and `osbc-api version` fail. A valid offer is a lowercase `https://` URL of at most 512 bytes, made of the characters a location needs (no spaces, quotes, angle brackets, backslash, `@`, `?` or `#`), with no credentials, query or fragment; a port, if any, of 1 to 65535; and a host that is either a DNS name of two or more valid labels (not ending in a number, which would be an old-style address such as `127.1`, and not a name that exists on one network only, such as `localhost`, `.local`, `.internal`, `.lan`, `.test`, `.example`, `.home.arpa`) or a public IP address (IPv4 outside the private, loopback, link-local, documentation, benchmarking, translation, multicast and reserved ranges; IPv6 only inside the global unicast block `2000::/3` and outside the blocks set aside for protocols, documentation, 6to4 and translation). `osbc-cli` shows a source URL that a server reports, in text and in `-json`, only when it passes the same check. No check can know that the location really serves the source: that is for the builder to verify.
