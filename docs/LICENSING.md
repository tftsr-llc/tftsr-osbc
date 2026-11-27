# Licensing

Modeled on AudioCodes (capacity and feature keys), with a more generous free tier.

| Tier | Sessions | Time limit | Features |
|------|----------|------------|----------|
| Community (no license) | 5 concurrent | none | core routing/manipulation, TLS/SRTP, NENA i3 signaling, GUI, CLI, API |
| Evaluation | per file | 30 days, once per host | all |
| Licensed | per file | perpetual or subscription | adds HA, transcoding, SIPREC, clustering, WebRTC, more sessions |

License file format: `base64url(JSON)`, a dot, then `base64url(Ed25519 signature)`. It is verified offline against an
embedded public key and optionally bound to a host ID. A separate license-server image issues and renews files.
Implementation: `internal/license`. Air-gapped (ESInet) deployments never need to reach a server.
