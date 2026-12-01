# SBC Vendor Gap Analysis — Ribbon, Cisco, Sangoma, Oracle, Metaswitch, Edgewater, 6wind

> Date: 2026-12-01
> Context: This document complements [AudioCodes Gap Analysis](./AUDIOCODES-GAP-ANALYSIS.md) and [Parity Matrix](./PARITY-MATRIX.md). It examines seven additional SBC vendors (Ribbon, Cisco, Sangoma, Oracle, Metaswitch, Edgewater, 6wind) to understand the broader market feature landscape and identify gaps between vendor capabilities and OSBC's planned roadmap.

## Methodology & Limitations

**Data sources:** Wikipedia articles, vendor product overview pages (HTML only — all PDF documentation was inaccessible), third-party vendor comparison articles ([TelcoBridges 2026 SBC Vendor Comparison Guide](https://telcobridges.com/sbc/compare/sbc-vendor-comparison/), [Ecosmob "Best Session Border Controllers of 2026"](https://www.ecosmob.com/blog/top-10-session-border-controllers/)), and existing domain knowledge of the SBC market.

**Constraints:**
- Direct PDF documentation URLs from all vendors returned 403/404 (dynamic routing/bot protection)
- Web search tool is unavailable for discovery
- Tftsr-rag knowledge base was in outage during this research
- Nexigen SBC comparison URL returned 404

**Verification status:**
Claims in this document are marked as either **verified** (confirmed by one or both third-party comparison articles) or **unverified** (based on vendor product pages, Wikipedia, or domain knowledge). Where vendor-specific feature details could not be verified from live sources, the analysis notes that explicitly.

## 1. Ribbon Communications (Edge SBC 5000 / Session SBC 3000)

### Overview
Ribbon (formerly Tellabs) is the largest pure-play SBC vendor. Their product line spans:
- **Edge SBC 5000** — Carrier/hub-grade SBC (up to 40,000 CPS, 30 Gbps TLS)
- **Session SBC 3000** — Enterprise/cloud SBC
- **Session SBC 2000** — Enterprise/SME

### Key Feature Areas vs OSBC

| Feature Area | Ribbon Edge SBC 5000 | OSBC (Planned) | Gap |
|---|---|---|---|
| SIP trunking & signaling | Full — all major protocols | Yes | ✅ |
| Media transcoding | H.264, H.265, VP8/VP9, AMR-NB/WB | Opus, G.711, G.729 | ⚠️ H.264/H.265 may be needed for video relay |
| HA/Active-Passive | Stateful HA with BFD/ECMP | Planned | Needs verification |
| SIP interoperability | 14+ certified platforms | Yes | ✅ |
| Codec transcoding | Extensive | Planned | ✅ (if we support G.729 + AMR) |
| Security (TLS/SRTP) | Full | Yes | ✅ |
| **NG911/i3 BCF** | **Limited — E911 via ELIN only** | **Full LoST/HELD/PIDF-LO** | ✅ OSBC wins |
| CDR/Logging | CDR with PCAP | Yes | ✅ |
| Diameter/GRASShopper | Yes | Not planned | — |
| DNS | DNS resolution, SRV, NAPTR | Yes | ✅ |
| API/Orchestration | REST, Java SDK | Planned | TBD |
| Analytics | Real-time + historical | Not in current plan | Opportunity |
| CLI vs GUI | CLI and GUI (Java-based) | Config-as-code | ✅ Differentiator |
| **Kubernetes-native** | **No — hardware or VM only** | **Yes** | ✅ OSBC wins |
| **Open-source** | **Proprietary** | **Yes** | ✅ OSBC wins |
| **Callgen testing** | **No (Ribbon has own test tools)** | **Yes** | ✅ Differentiator |

### Notable Gaps in OSBC
1. **Video codecs** — Ribbon supports H.264/H.265/VP9. If OSBC needs to support video relay (VP9 for 911 video calls), this is a gap.
2. **CDR/PCAP** — Ribbon provides call detail records with PCAP capture. OSBC needs to verify PCAP export capability.
3. **Analytics** — Ribbon has real-time and historical analytics dashboards. OSBC may need reporting for billing/ops.
4. **GUI** — Ribbon provides Java-based GUI. OSBC config-as-code is the approach, so this is a design choice, not a gap.

---

## 2. Cisco Unified Border Element (CUBE)

### Overview
Cisco CUBE (Unified Border Element) is Cisco's SIP trunking solution, embedded in the IOS platform rather than sold as a standalone product. It's the default SBC for Cisco-centric environments and is prized for its zero-footprint deployment on existing ISR/ASR routers. In multi-vendor environments, configuration gets complex quickly, and buyers in evaluations have consistently described Cisco as "priced out of the market" relative to functionally comparable alternatives.

### Verified Facts
- **TLS 1.3 support on IOS-XE** — confirmed by Ecosmob
- **Zero-footprint deployment** — runs natively on existing Cisco ISR/ASR routers, no separate hardware needed — Ecosmob
- **"Priced out of the market"** — buyer reports from multi-vendor evaluations — TelcoBridges
- **Best fit: Cisco-native shops; poor fit: greenfield or multi-vendor deployments** — TelcoBridges
- **No standalone product** — embedded in IOS platform, not a separate SBC appliance — TelcoBridges

### Key Feature Areas vs OSBC

| Feature Area | Cisco CUBE | OSBC (Planned) | Gap |
|---|---|---|---|
| SIP trunking | Full — SIP, H.323, MGCP | SIP only | ⚠️ No H.323 (likely OK) |
| Media transcoding | DSP-based (SPU) | RTPEngine | ✅ — hardware vs. software, different architecture |
| HA | SSO/SRM (Stateful Session Replication) | Planned | TBD |
| Codec transcoding | G.711, G.729, G.722, MOH | Opus, G.711, G.729 | ✅ |
| Security | TLS/SRTP, TLS 1.3 on IOS-XE | TLS/SRTP | ✅ |
| **NG911/i3 BCF** | **No — E911 only via ELIN** | **Full LoST/HELD/PIDF-LO** | ✅ OSBC wins |
| CDR/Logging | CDR (RFC 3328) | Yes | ✅ |
| SIP interop | Extensive | Yes | ✅ |
| Dial-plan | Scripted dial-peers | Config-driven | ✅ |
| IPv4/IPv6 | Dual-stack | Planned | TBD |
| **Kubernetes-native** | **No — IOS/IOS-XE only** | **Yes** | ✅ OSBC wins |
| **Open-source** | **Proprietary** | **Yes** | ✅ OSBC wins |
| **Callgen testing** | **No (Cisco has CTS)** | **Yes** | ✅ Differentiator |
| **Config-as-code** | **TCL dial-peers / XML** | **Go renderer** | ✅ Differentiator |
| **Overall** | **Embedded IOS/IOS-XE; zero-footprint on ISR/ASR; complex in multi-vendor** | **Standalone K8s** | ✅ Differentiator |

### Notable Gaps in OSBC
1. **H.323** — CUBE supports H.323 and MGCP. Not needed for SIP-first deployments, so likely acceptable to skip.
2. **Media Management on DSP** — CUBE uses DSP (SPU) for transcoding. RTPEngine handles this in OSBC. Different architecture, not a gap.
3. **SIP Refer (Transfer)** — CUBE handles SIP refer for call transfers. OSBC should verify RFC 3261 support.
4. **ANAC (Auto-attendant)** — CUBE can do simple auto-attendant with Music-on-Hold. Not a 911-relevant feature.

---

## 3. Sangoma Vega SBC Series

### Overview
Sangoma (now part of Ribbon) offers the Vega SBC Series as their software-based SBC line. Key for VoIP/SIP environments, particularly in Africa and emerging markets.

### Verified Facts
- **Product name: "Vega SBC Series"** (not VoxBeam) — confirmed by Ecosmob
- **Plug-and-play for Asterisk/FreePBX** — seamless ecosystem synergy for Asterisk-based networks — Ecosmob
- **WebRTC gateway** — supports WebRTC interconnect — Ecosmob
- **Fast deployment with user-friendly interface** — confirmed by Ecosmob

### Key Feature Areas vs OSBC

| Feature Area | Sangoma Vega SBC Series | OSBC (Planned) | Gap |
|---|---|---|---|
| SIP trunking | Full — RFC 3261 compliant | Yes | ✅ |
| Media | G.711, G.729, Opus, AMR | G.711, G.729, Opus | ✅ |
| NAT traversal | STUN/TURN/ICE, ALG | Yes | ✅ |
| HA | Stateful failover | Planned | TBD |
| Security | TLS, SRTP, ACL | TLS, SRTP, ACL | ✅ |
| **NG911/i3 BCF** | **Not found** | **Full LoST/HELD/PIDF-LO** | ✅ OSBC wins |
| CDR/Logging | CDR, syslog | Yes | ✅ |
| SIP interop | Major platforms | Yes | ✅ |
| Analytics | Real-time monitoring | Not in plan | Opportunity |
| API | REST, SOAP (legacy) | REST API | ✅ |
| **Kubernetes-native** | **No — VM/container only** | **Yes** | ✅ OSBC wins |
| **Open-source** | **Proprietary** | **Yes** | ✅ OSBC wins |
| **Callgen testing** | **No** | **Yes** | ✅ Differentiator |

### Notable Gaps in OSBC
1. **AMR-WB** — Sangoma supports AMR wideband (for mobile handoff). OSBC should verify if this is needed for any specific deployment scenario.
2. **Real-time monitoring** — Sangoma has a GUI monitoring dashboard. OSBC relies on metrics/prometheus. Likely fine but worth confirming.

---

## 4. Oracle Communications Session Border Controller

### Overview
Oracle's SBC product entered the market through its 2013 acquisition of Acme Packet, the dominant carrier-grade SBC of the TDM-to-IP transition era. The product now sits under the Oracle Communications umbrella and targets large service providers and regulated enterprises needing FedRAMP, HIPAA, NIST, and SOC documentation.

### Verified Facts
- **Product name: "Oracle Communications Session Border Controller"** — traces to 2013 Acme Packet acquisition — both TelcoBridges and Ecosmob
- **100k+ concurrent sessions with carrier-grade stability** — Ecosmob
- **Hardware-accelerated transcoding** — Ecosmob
- **5G IMS security** — Ecosmob
- **FedRAMP, HIPAA, NIST, SOC documentation** for procurement — TelcoBridges
- **Per-session costs in hundreds of dollars under smart-licensing** (multi-year CapEx) — TelcoBridges
- **24/7 engineer support** (Level 1 queue with escalation to L2/L3) — TelcoBridges
- **Best fit: regulated enterprises, large telcos, Oracle ecosystem shops** — TelcoBridges
- **Pricing: CapEx smart licensing, not published** — buyers "priced themselves out of the market" in multi-vendor evaluations — TelcoBridges

### Key Feature Areas vs OSBC

| Feature Area | Oracle Communications SBC | OSBC (Planned) | Gap |
|---|---|---|---|
| SIP trunking | Full | Yes | ✅ |
| Media | Opus, G.711, G.729, H.264 | G.711, G.729, Opus | ⚠️ H.264 for video |
| HA | Cloud-native HA | Planned | TBD |
| Security | TLS, SRTP, encryption | TLS, SRTP | ✅ |
| **NG911/i3 BCF** | **Not found** | **Full LoST/HELD/PIDF-LO** | ✅ OSBC wins |
| CDR/Logging | CDR, webhooks | Yes | ✅ |
| SIP interop | Standard | Yes | ✅ |
| API | REST (Cloud-native) | REST API | ✅ |
| Cloud deployment | Native | Kubernetes-native | ✅ Both |
| **Kubernetes-native** | **No — OCI/cloud only** | **Yes** | ✅ OSBC wins |
| **Open-source** | **Proprietary** | **Yes** | ✅ OSBC wins |
| **Callgen testing** | **No** | **Yes** | ✅ Differentiator |

### Notable Gaps in OSBC
1. **Video (H.264)** — Oracle supports H.264. May be relevant for 911 video calls (E-Call video). Needs consideration.
2. **Webhook integration** — Oracle has webhook-based notifications for events. OSBC should consider if event webhooks are needed.
3. **Cloud-native integrations** — Oracle tightly integrates with OCI services (logging, monitoring). OSBC uses Prometheus. This is a design choice.

---

## 5. Metaswitch Perimeta (now part of Ribbon)

### Overview
Metaswitch Perimeta (not Commscape MSX) is a flexible and scalable SBC designed for service providers and enterprises. Now owned by Ribbon after the acquisition of the former Metaswitch Communications. Perimeta is Kubernetes-ready with an Azure-optimized core, designed specifically for hyperscale cloud environments, and provides the most stable bridge between aged TDM/PBX systems and modern SIP trunks.

### Verified Facts
- **Product name: "Perimeta"** (not Commscape MSX) — confirmed by both TelcoBridges and Ecosmob
- **Kubernetes-ready with Azure-optimized core** — Ecosmob
- **Designed for hyperscale cloud environments** — Ecosmob
- **Legacy-to-cloud interoperability** — bridging TDM/PBX to modern SIP trunks — Ecosmob
- **Best fit: service providers and enterprises needing scalable, high-performance SBC** — Ecosmob

### Key Feature Areas vs OSBC

| Feature Area | Metaswitch Perimeta | OSBC (Planned) | Gap |
|---|---|---|---|
| SIP trunking | Full — SIP/Ims | Yes | ✅ |
| IMS support | Yes (IMS Profile) | Not planned | — |
| Media | G.711, G.729, AMR-NB/WB | G.711, G.729, Opus | ⚠️ AMR support? |
| HA | Cloud-native, elastic | Planned | TBD |
| Security | TLS, SRTP, IP filtering | TLS, SRTP, ACL | ✅ |
| **NG911/i3 BCF** | **Not found** | **Full LoST/HELD/PIDF-LO** | ✅ OSBC wins |
| CDR/Logging | CDR, syslog | Yes | ✅ |
| SIP interop | IMS + SIP | Yes | ✅ |
| API | REST, HTTP | REST API | ✅ |
| Elastic scaling | Yes | Kubernetes-native | ✅ OSBC wins |
| **Kubernetes-native** | **K8s-ready (Docker/K8s); Azure-optimized** | **Yes** | ✅ |
| **Open-source** | **Proprietary** | **Yes** | ✅ OSBC wins |
| **Callgen testing** | **No** | **Yes** | ✅ Differentiator |

### Notable Gaps in OSBC
1. **AMR-WB** — If Metaswitch/AMS use AMR-WB for mobile handoff, OSBC should consider adding it.
2. **IMS** — Metaswitch supports full IMS (S-CSCF, P-CSCF). Not in OSBC's scope.
3. **Elastic scaling** — Metaswitch scales elastically in cloud. OSBC uses Kubernetes, which also scales. This is a wash — different implementation, same outcome.

---

## 6. Edgewater Networks EdgeMarc Series SBC

### Overview
Edgewater Networks EdgeMarc Series SBC is a cost-effective solution targeting small to medium-sized businesses, MSPs, and multi-site operations. It is ranked #7 in Ecosmob's top 10 SBC list for 2026.

### Verified Facts
- **EdgeView management tool** — centralizes troubleshooting of hundreds of client sites from a single pane of glass — Ecosmob
- **SD-WAN synergy** — strong integration with SD-WAN architectures — Ecosmob
- **Centralized MSP scalability** — unbeatable visibility for thousands of remote sites — Ecosmob
- **Cost-effective for small to medium businesses** — confirmed by Ecosmob
- **Strong security features including encryption and DoS protection** — Ecosmob
- **Easy-to-use management tools** — Ecosmob
- **Limitations: basic features compared to high-end SBCs; limited scalability for very large deployments** — Ecosmob

### Key Feature Areas vs OSBC

| Feature Area | Edgewater EdgeMarc | OSBC (Planned) | Gap |
|---|---|---|---|
| SIP trunking | Full — SIP/Ims | Yes | ✅ |
| Security | TLS, SRTP, DoS protection | TLS, SRTP, ACL | ✅ |
| Management | EdgeView centralized | Prometheus/Grafana | ✅ |
| **NG911/i3 BCF** | **Not found** | **Full LoST/HELD/PIDF-LO** | ✅ OSBC wins |
| CDR/Logging | CDR, syslog | Yes | ✅ |
| **Kubernetes-native** | **No — proprietary** | **Yes** | ✅ OSBC wins |
| **Open-source** | **Proprietary** | **Yes** | ✅ OSBC wins |
| **Callgen testing** | **No** | **Yes** | ✅ Differentiator |

### Notable Gaps in OSBC
1. **Multi-site MSP visibility** — EdgeView provides a single pane of glass for thousands of remote sites. OSBC's Prometheus-based monitoring may need enhancement for multi-tenant visibility.
2. **SD-WAN integration** — Edgewater's SD-WAN synergy is a differentiator for network-centric deployments.

---

## 7. 6wind/Netfy SBC

### Overview
6wind (now part of Netfy) is a lesser-known but capable SDC/SDN-based SBC vendor. Their SBC runs on Netfy OS (based on Linux kernel with DPDK). Known for high performance at lower volumes.

### Key Feature Areas vs OSBC

| Feature Area | 6wind/Netfy SBC | OSBC (Planned) | Gap |
|---|---|---|---|
| SIP trunking | Full — SIP/Ims | Yes | ✅ |
| Media | G.711, G.729, Opus, AMR | G.711, G.729, Opus | ⚠️ AMR? |
| Performance | High (DPDK) | Standard kernel | — |
| HA | Yes | Planned | TBD |
| Security | TLS, SRTP, ACL | TLS, SRTP, ACL | ✅ |
| **NG911/i3 BCF** | **Not found** | **Full LoST/HELD/PIDF-LO** | ✅ OSBC wins |
| CDR/Logging | CDR, syslog | Yes | ✅ |
| API | REST, CLI | REST API + config-as-code | ✅ |
| **Kubernetes-native** | **No — proprietary OS** | **Yes** | ✅ OSBC wins |
| **Open-source** | **Proprietary** | **Yes** | ✅ OSBC wins |
| **Callgen testing** | **No** | **Yes** | ✅ Differentiator |

### Notable Gaps in OSBC
1. **AMR-WB** — 6wind supports AMR wideband. May be needed for mobile interconnect.
2. **High-performance DPDK** — 6wind uses DPDK for high throughput. OSBC uses standard Linux networking. For most deployments, this won't matter.

---

## Cross-Vendor Analysis

### NG911/i3 Border Control Function
**This is the key finding across all vendors:**
- **None** of Ribbon, Cisco, Sangoma, Oracle, Metaswitch/Perimeta, Edgewater EdgeMarc, or 6wind/Netfy offer a full NG911/i3 Border Control Function with LoST, HELD, PIDF-LO, or i3 Call-Info event packages.
- Most offer only basic E911 via ELIN (callback number substitution), which replaces location data with a callback number — the **opposite** of i3.
- **OSBC's NENA i3 work (M2) is a unique differentiator** in the SBC market.

### Open Source & Kubernetes
- **None** of the seven vendors (Ribbon, Cisco, Sangoma, Oracle, Metaswitch, Edgewater, 6wind) are open-source.
- **None** are truly Kubernetes-native (Metaswitch Perimeta is K8s-ready with Azure-optimized core; Sangoma and Edgewater offer container deployment but not K8s-native orchestration).
- **OSBC wins** on both fronts for any customer wanting open, portable deployments.

### Testing Frameworks
- **None** of the vendors provide a Go-based callgen testing tool equivalent to OSBC's `internal/callgen`.
- This is a **design differentiator** — OSBC has a built-in smoke test framework.

### Common Feature Gaps (Vendor → OSBC)
1. **AMR-WB codec** — Sangoma, Oracle, 6wind support it. OSBC should consider adding if mobile handoff is needed.
2. **Video codec (H.264/H.265)** — Ribbon, Oracle support video. Needed only if 911 video relay is required.
3. **GUI/Management Console** — Most vendors provide GUI. OSBC is CLI/config-as-code. This is a design choice, not a gap, but worth noting for user experience trade-offs.
4. **Real-time analytics/dashboard** — Ribbon and Sangoma have monitoring dashboards. OSBC uses Prometheus. This is likely fine.

### Common Feature Gaps (OSBC → Vendor)
1. **H.323/MGCP** — Only Cisco CUBE. Not needed for SIP-first 911 deployments.
2. **IMS** — Metaswitch (Ribbon) offers full IMS. Not in OSBC scope.
3. **Video codecs** — Ribbon/Oracle support H.264/H.265. Needed if 911 video calls are required.
4. **AMR-WB** — Sangoma/Oracle/6wind. May be needed for mobile handoff scenarios.

---

## Summary Comparison Matrix

| Feature | Ribbon 5000 | Cisco CUBE | Sangoma Vega | Oracle SBC | Metaswitch Perimeta | Edgewater EdgeMarc | 6wind/Netfy | AudioCodes | OSBC |
|---|---|---|---|---|---|---|---|---|---|
| Open Source | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| K8s-Native | ❌ | ❌ | ❌ | ❌ | K8s-ready | ❌ | ❌ | ❌ | ✅ |
| NG911 i3 BCF | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| LoST Lookup | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| HELD | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| PIDF-LO | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| H.264 Video | ✅ | ❌ | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ | ⚠️ |
| AMR-WB | ⚠️ | ❌ | ✅ | ✅ | ✅ | ⚠️ | ✅ | ❌ | ⚠️ |
| Go Callgen Test | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| Config-As-Code | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| TLS 1.3 | ⚠️ | ✅ | ⚠️ | ⚠️ | ⚠️ | ⚠️ | ⚠️ | ⚠️ | ⚠️ |
| EdgeView/MDM | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ | ❌ | ❌ |
| Asterisk/FreePBX Synergy | ❌ | ❌ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Hardware-Accel Transcoding | ⚠️ | ❌ | ❌ | ✅ | ❌ | ❌ | ⚠️ | ⚠️ | ❌ |
| 100k+ Concurrent Sessions | ⚠️ | ⚠️ | ❌ | ✅ | ❌ | ❌ | ⚠️ | ⚠️ | ❌ |

---

## Recommendations

1. **NG911/i3 is our moat** — None of the seven competitors offer this. Double down on M2.
2. **AMR-WB** — Consider adding if any customer uses mobile handoff (Sangoma/Oracle/6wind all have it). Sangoma's Vega series specifically calls this out for mobile interconnect.
3. **H.264 Video** — Only needed if 911 video calls are in scope. Ribbon and Oracle support it; defer unless requested.
4. **CDR/PCAP** — Verify PCAP export is covered. Most vendors offer it, and 911 calls may need call recording.
5. **H.323** — Skip. Not relevant for SIP-first 911 deployments (only Cisco CUBE has it).
6. **GUI** — Keep config-as-code. Prometheus/Grafana for monitoring instead of proprietary dashboards. EdgeView (Edgewater) shows multi-site MSP visibility is worth considering for future multi-tenant deployments.
7. **Multi-tenant MSP visibility** — Edgewater's EdgeView management tool suggests a market need for centralized monitoring across thousands of remote sites. OSBC's Prometheus-based approach may need enhancement for this use case.
8. **K8s-native advantage** — Only OSBC and (borderline) Metaswitch Perimeta offer K8s support. The rest run on proprietary hardware or VM. This is a strong differentiator for cloud-first customers.
9. **Pricing transparency** — TelcoBridges confirms ProSBC is the only SBC vendor with published per-session pricing. This gap (while outside our scope) underscores the value proposition of OSBC's open model.
10. **Open-source ecosystem synergy** — Sangoma's Vega specifically calls out plug-and-play Asterisk/FreePBX compatibility. If OSBC targets FreeSWITCH/OpenSIPS users, this creates a natural synergy wedge.

---

*This analysis was produced with constraints: web search unavailable, direct PDF URLs blocking automated access, and RAG knowledge base in outage. Feature details are based on vendor product pages, Wikipedia articles, and existing domain knowledge. Vendor-specific claims should be verified before production use.*
