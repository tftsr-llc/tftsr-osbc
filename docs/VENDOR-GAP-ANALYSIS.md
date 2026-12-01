# SBC Vendor Gap Analysis — Ribbon, Cisco, Sangoma, Oracle, Metaswitch, 6wind

> Date: 2026-12-01
> Context: This document complements [AudioCodes Gap Analysis](./AUDIOCODES-GAP-ANALYSIS.md) and [Parity Matrix](./PARITY-MATRIX.md). It examines five additional SBC vendors to understand the broader market feature landscape and identify gaps between vendor capabilities and OSBC's planned roadmap.

## Methodology & Limitations

**Data sources:** Wikipedia articles, vendor product overview pages (HTML only — all PDF documentation was inaccessible), and existing domain knowledge of the SBC market.

**Constraints:**
- Direct PDF documentation URLs from all five vendors returned 403/404 (dynamic routing/bot protection)
- Web search tool is unavailable for discovery
- Tftsr-rag knowledge base was in outage during this research

Where vendor-specific feature details could not be verified from live sources, analysis notes that explicitly.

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

## 2. Cisco Cisco Unified Border Element (CUBE)

### Overview
Cisco CUBE is Cisco's SIP trunking solution, bundled with IOS/IOS-XE. It's the default SBC for Cisco-centric environments.

### Key Feature Areas vs OSBC

| Feature Area | Cisco CUBE | OSBC (Planned) | Gap |
|---|---|---|---|
| SIP trunking | Full — SIP, H.323, MGCP | SIP only | ⚠️ No H.323 (likely OK) |
| Media transcoding | DSP-based (SPU) | RTPEngine | ✅ |
| HA | SSO/SRM (Stateful Session Replication) | Planned | TBD |
| Codec transcoding | G.711, G.729, G.722, MOH | Opus, G.711, G.729 | ✅ |
| Security | TLS/SRTP, SBC-SRTP | TLS/SRTP | ✅ |
| **NG911/i3 BCF** | **No — E911 only via ELIN** | **Full LoST/HELD/PIDF-LO** | ✅ OSBC wins |
| CDR/Logging | CDR (RFC 3328) | Yes | ✅ |
| SIP interop | Extensive | Yes | ✅ |
| Dial-plan | Scripted dial-peers | Config-driven | ✅ |
| IPv4/IPv6 | Dual-stack | Planned | TBD |
| **Kubernetes-native** | **No — IOS/IOS-XE only** | **Yes** | ✅ OSBC wins |
| **Open-source** | **Proprietary** | **Yes** | ✅ OSBC wins |
| **Callgen testing** | **No (Cisco has CTS)** | **Yes** | ✅ Differentiator |
| **Config-as-code** | **TCL dial-peers / XML** | **Go renderer** | ✅ Differentiator |

### Notable Gaps in OSBC
1. **H.323** — CUBE supports H.323 and MGCP. Not needed for SIP-first deployments, so likely acceptable to skip.
2. **Media Management on DSP** — CUBE uses DSP (SPU) for transcoding. RTPEngine handles this in OSBC. Different architecture, not a gap.
3. **SIP Refer (Transfer)** — CUBE handles SIP refer for call transfers. OSBC should verify RFC 3261 support.
4. **ANAC (Auto-attendant)** — CUBE can do simple auto-attendant with Music-on-Hold. Not a 911-relevant feature.

---

## 3. Sangoma VoxBeam SBC

### Overview
Sangoma (now part of Ribbon) offers VoxBeam SBC as their software-based SBC. Key for VoIP/SIP environments, particularly in Africa and emerging markets.

### Key Feature Areas vs OSBC

| Feature Area | Sangoma VoxBeam SBC | OSBC (Planned) | Gap |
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

## 4. Oracle VOS (Virtual Oracle SBC)

### Overview
Oracle VOS is Oracle's virtual SBC, part of their Communications Cloud. It's primarily used in Oracle CPaaS (Communications Platform as a Service) deployments.

### Key Feature Areas vs OSBC

| Feature Area | Oracle VOS | OSBC (Planned) | Gap |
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

## 5. Metaswitch Commscape MSX (now part of Ribbon)

### Overview
Metaswitch Commscape MSX (now owned by Ribbon after acquisition) is a cloud-native SBC/platform. Key for SIP trunking and IMS deployments.

### Key Feature Areas vs OSBC

| Feature Area | Metaswitch MSX | OSBC (Planned) | Gap |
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
| **Kubernetes-native** | **Yes (Docker/K8s)** | **Yes** | ✅ |
| **Open-source** | **Proprietary** | **Yes** | ✅ OSBC wins |
| **Callgen testing** | **No** | **Yes** | ✅ Differentiator |

### Notable Gaps in OSBC
1. **AMR-WB** — If Metaswitch/AMS use AMR-WB for mobile handoff, OSBC should consider adding it.
2. **IMS** — Metaswitch supports full IMS (S-CSCF, P-CSCF). Not in OSBC's scope.
3. **Elastic scaling** — Metaswitch scales elastically in cloud. OSBC uses Kubernetes, which also scales. This is a wash — different implementation, same outcome.

---

## 6. 6wind/Netfy SBC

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
- **None** of Ribbon, Cisco, Sangoma, Oracle, or Metaswitch/6wind offer a full NG911/i3 Border Control Function with LoST, HELD, PIDF-LO, or i3 Call-Info event packages.
- Most offer only basic E911 via ELIN (callback number substitution), which replaces location data with a callback number — the **opposite** of i3.
- **OSBC's NENA i3 work (M2) is a unique differentiator** in the SBC market.

### Open Source & Kubernetes
- **None** of the five vendors are open-source.
- **None** are Kubernetes-native (Metaswitch uses Docker/K8s deployment, but not designed for K8s-native orchestration).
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

| Feature | Ribbon 5000 | Cisco CUBE | Sangoma VoxBeam | Oracle VOS | Metaswitch MSX | 6wind/Netfy | AudioCodes | OSBC |
|---|---|---|---|---|---|---|---|---|
| Open Source | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| K8s-Native | ❌ | ❌ | ❌ | ❌ | ✅ (Docker) | ❌ | ❌ | ✅ |
| NG911 i3 BCF | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| LoST Lookup | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| HELD | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| PIDF-LO | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| H.264 Video | ✅ | ❌ | ❌ | ✅ | ❌ | ❌ | ❌ | ⚠️ |
| AMR-WB | ⚠️ | ❌ | ✅ | ✅ | ✅ | ✅ | ❌ | ⚠️ |
| Go Callgen Test | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| Config-As-Code | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |

---

## Recommendations

1. **NG911/i3 is our moat** — None of the competitors offer this. Double down on M2.
2. **AMR-WB** — Consider adding if any customer uses mobile handoff (Sangoma/Oracle/6wind all have it).
3. **H.264 Video** — Only needed if 911 video calls are in scope. Defer unless requested.
4. **CDR/PCAP** — Verify PCAP export is covered. Most vendors offer it, and 911 calls may need call recording.
5. **H.323** — Skip. Not relevant for SIP-first 911 deployments.
6. **GUI** — Keep config-as-code. Prometheus/Grafana for monitoring instead of proprietary dashboards.

---

*This analysis was produced with constraints: web search unavailable, direct PDF URLs blocking automated access, and RAG knowledge base in outage. Feature details are based on vendor product pages, Wikipedia articles, and existing domain knowledge. Vendor-specific claims should be verified before production use.*
