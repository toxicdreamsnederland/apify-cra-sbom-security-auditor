# EU Cyber Resilience Act (CRA) SBOM & `security.txt` Evidence Auditor

Deterministic **EU Cyber Resilience Act (Regulation (EU) 2024/2847)** technical readiness auditor built for B2B engineering, DevSecOps, and compliance teams under active **Article 14 reporting enforcement (in force since 11 Sept 2026)** and ahead of the **CE-marking deadline (11 Dec 2027)**.

## What This Actor Checks
- **7 Lockfile Formats -> Persisted CycloneDX 1.6 JSON:** Parses `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, pinned `requirements.txt` (`==`/`===`), `poetry.lock`, `Cargo.lock`, and `go.mod` deterministically (bounded up to `5,000` components per target) and persists a full `CycloneDX 1.6` document to the Key-Value Store (`sbomKey`) upon confirmed PPE charge.
- **Live OSV.dev Batch + `/v1/vulns/{id}` Severity Check:** Sends extracted `{ package: { name, ecosystem }, version }` tuples (up to `1,000` components per target) to `api.osv.dev/v1/querybatch`, hydrates up to **15** unique findings via `/v1/vulns/{id}` (`hydratedVulnCount`) for CVSS / `database_specific.severity` classification (`Critical`, `High`, `Moderate`, `Low`), and surfaces partial coverage (`OSV_PARTIAL_COVERAGE`), skipped checks (`OSV_SKIPPED`), or failures (`OSV_LOOKUP_FAILED`). Note: CRA Art. 14 applies to actively exploited vulnerabilities and severe incidents; CVSS-critical CVEs (`CRITICAL_OSV_CVE_DETECTED`) are technical remediation signals, not automatic Art. 14 filings.
- **RFC 9116 `/.well-known/security.txt` Audit:** Validates `Contact` and future `Expires` (RFC 3339) fields using IP-pinned SSRF-hardened HTTPS sockets (blocking loopback, RFC1918, cloud metadata, and embedded IPv6 addresses).
- **CRA Annex III Scope Classifier:** Identifies Default vs. Important Class I / Class II vs. Critical Annex IV product tiers, and explicitly flags stand-alone SaaS/remote data processing for applicability verification.

## Pricing & Safety Policy
- **Event:** `product-cra-audited` (**$0.035 USD** per audited target).
- **Zero-Charge vs. Mixed-Case Billing:** Targets where no domain is reachable AND no pinned components are parsed (or invalid/SSRF-blocked targets, failed lockfile-only OSV lookups, or budget-exceeded items) cost **$0.00**. If a domain is unreachable (`DOMAIN_UNREACHABLE`) but a valid pinned lockfile IS supplied and audited, the SBOM/CVE audit is delivered and billed at **$0.035**. All-failing runs stop after at most 4 uncharged failures (~`$0.003` bounded compute).
- **Bounded Inputs:** Max 50 targets and up to `150,000` chars per `lockfileContent` within Apify payload limits, with a `180s` run wall-clock deadline.
- **Scope Disclosure:** Produces technical SBOM and preparation evidence only; does not provide legal advice, Notified Body CE certification, or official ENISA portal submissions.

Operated by **Toxic Dreams (d/b/a DynoNode)** · Support: `info@dynonode.com`.
