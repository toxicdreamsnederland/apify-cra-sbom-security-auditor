# EU Cyber Resilience Act (CRA) SBOM & `security.txt` Evidence Auditor

Deterministic **EU Cyber Resilience Act (Regulation (EU) 2024/2847)** technical readiness auditor built for B2B engineering, DevSecOps, and compliance teams under active **Article 14 reporting enforcement (in force since 11 Sept 2026)** and ahead of the **CE-marking deadline (11 Dec 2027)**.

## What This Actor Checks
- **6 Lockfiles + `go.mod` Manifest -> Persisted CycloneDX 1.6 JSON:** Parses `package-lock.json` (skipping local workspace/link entries), `pnpm-lock.yaml`, `yarn.lock`, pinned `requirements.txt` (`==`/`===`), `poetry.lock`, `Cargo.lock`, and `go.mod` manifest deterministically (bounded up to `5,000` components per target) and persists a full `CycloneDX 1.6` document to the Key-Value Store (`sbomKey`) only after confirmed PPE charge.
- **Live OSV.dev Batch + Top-15 `/v1/vulns/{id}` Severity Check:** Sends extracted `{ package: { name, ecosystem }, version }` tuples (up to `1,000` components per target) to `api.osv.dev/v1/querybatch`, hydrates up to **15** unique findings via `/v1/vulns/{id}` (`hydratedVulnCount`) for CVSS / `database_specific.severity` classification (`Critical`, `High`, `Moderate`, `Low`), and flags `OSV_PARTIAL_COVERAGE`, `OSV_HYDRATION_PARTIAL`, `OSV_SKIPPED`, or `OSV_LOOKUP_FAILED`. Note: CRA Art. 14 applies to actively exploited vulnerabilities and severe incidents; CVSS-critical CVEs (`CRITICAL_OSV_CVE_DETECTED`) are technical remediation signals, not automatic Art. 14 filings.
- **RFC 9116 `/.well-known/security.txt` Audit:** Validates `Contact` and future `Expires` (RFC 3339) fields using IP-pinned SSRF-hardened HTTPS sockets (blocking loopback, RFC1918, cloud metadata, and embedded IPv6 addresses).
- **Indicative CRA Annex III Scope Classifier:** Heuristic product classification identifying Default vs. Important Class I / Class II vs. Critical Annex IV (e.g. HSM / smart meter gateway) tiers, and flagging remote SaaS for applicability verification.

## Pricing & Safety Policy
- **Event:** `product-cra-audited` (**$0.035 USD** per successfully audited target).
- **Zero-Charge Guarantees & Bounded Failures:** Targets where no domain is reachable AND no pinned components are parsed, invalid/SSRF-blocked/DNS-unresolvable hosts, any run where an enabled OSV lookup fails (`OSV_LOOKUP_FAILED` even with a reachable domain), budget-exceeded items, and targets skipped by `maxTargets`/`180s` deadline/4-failure breaker all receive an explicit dataset record with **`billed: false` ($0.00)**. If a domain is unreachable (`DOMAIN_UNREACHABLE`) but a valid pinned lockfile IS supplied and cleanly OSV-audited, that SBOM/CVE audit is delivered and billed at **$0.035**. All-failing runs stop after at most 4 uncharged failures (~`$0.003` bounded compute).
- **Bounded Inputs:** Max 50 targets (`default: 20`) and up to `150,000` chars per `lockfileContent`, within a `180s` run wall-clock deadline.
- **Scope Disclosure:** Produces technical SBOM and heuristic preparation evidence only; does not provide legal advice, Notified Body CE certification, or official ENISA portal submissions.

Operated by **Toxic Dreams (d/b/a DynoNode)** · Support: `info@dynonode.com`.
