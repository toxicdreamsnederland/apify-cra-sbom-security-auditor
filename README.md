# EU Cyber Resilience Act (CRA) SBOM & `security.txt` Evidence Auditor

Deterministic **EU Cyber Resilience Act (Regulation (EU) 2024/2847)** technical readiness auditor built for B2B engineering, DevSecOps, and compliance teams under active **Article 14 reporting enforcement (in force since 11 Sept 2026)** and ahead of the **CE-marking deadline (11 Dec 2027)**.

## What This Actor Checks
- **7 Lockfile Formats -> Persisted CycloneDX 1.6 JSON:** Parses `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements.txt`, `poetry.lock`, `Cargo.lock`, and `go.mod` deterministically (bounded up to `5,000` components per target) and persists a full `CycloneDX 1.6` document to the Key-Value Store (`sbomKey`).
- **Live OSV.dev Batch + `/v1/vulns/{id}` Severity Check:** Maps extracted Package URLs (`purl`) against `api.osv.dev/v1/querybatch`, hydrates up to 15 unique findings via `/v1/vulns/{id}` to extract CVSS severity (`Critical`, `High`, `Moderate`, `Low`), and surfaces failures transparently via `osvStatus` (`OSV_LOOKUP_FAILED`).
- **RFC 9116 `/.well-known/security.txt` Audit:** Validates `Contact` and future `Expires` (RFC 3339) fields using IP-pinned SSRF-hardened HTTPS sockets (blocking loopback, RFC1918, cloud metadata, and embedded IPv6 addresses).
- **CRA Annex III Scope Classifier:** Identifies Default vs. Important Class I / Class II vs. Critical Annex IV product tiers using word-boundary classification.

## Pricing & Safety Policy
- **Event:** `product-cra-audited` (**$0.035 USD** per audited target).
- **Zero-Charge Failures:** Invalid URLs, SSRF-blocked IPs, unreachable hosts, failed OSV lookups (when auditing lockfile-only), and budget-exceeded items cost **$0.00**.
- **Bounded Inputs:** Total run capped at max 50 targets and bounded wall-clock execution (`180s`). Keep combined lockfile payloads compact within standard Apify input limits.
- **Scope Disclosure:** Produces technical SBOM and preparation evidence only; does not provide legal advice, Notified Body CE certification, or official ENISA portal submissions.

Operated by **Toxic Dreams (d/b/a DynoNode)** · Web UI & Signed Evidence ZIPs: https://craguard.dynonode.com/ · Support: `info@dynonode.com`.
