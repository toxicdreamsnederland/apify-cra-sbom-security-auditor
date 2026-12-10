import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createActorSession, safePublicFetch } from './runtime.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ACTOR_ROOT = path.resolve(__dirname, '..');

const COVERAGE_NOTE =
  'Deterministic EU Cyber Resilience Act (Verordening (EU) 2024/2847) technical preparation audit: persisted CycloneDX 1.6 SBOM, OSV.dev batch + /v1/vulns severity lookup, RFC 9116 security.txt check, and Annex III classification. Technical evidence only; not legal advice or CE certification.';

const OSV_ECOSYSTEM_MAP = { npm: 'npm', pypi: 'PyPI', cargo: 'crates.io', golang: 'Go' };

function makePurl(type, name, version) {
  const ver = version ? `@${encodeURIComponent(version)}` : '';
  if (type === 'npm' && name.startsWith('@') && name.includes('/')) {
    const [scope, pkg] = name.split('/');
    return `pkg:npm/${encodeURIComponent(scope)}/${encodeURIComponent(pkg)}${ver}`;
  }
  if (type === 'golang') {
    const parts = name.split('/');
    const ns = parts.slice(0, -1).map(encodeURIComponent).join('/');
    const pkg = encodeURIComponent(parts[parts.length - 1]);
    return ns ? `pkg:golang/${ns}/${pkg}${ver}` : `pkg:golang/${pkg}${ver}`;
  }
  return `pkg:${type}/${encodeURIComponent(name.toLowerCase())}${ver}`;
}

export function detectLockfileFormat(filename, content) {
  const fn = String(filename || '').toLowerCase();
  if (fn.endsWith('package-lock.json')) return 'package-lock.json';
  if (fn.endsWith('pnpm-lock.yaml')) return 'pnpm-lock.yaml';
  if (fn.endsWith('yarn.lock')) return 'yarn.lock';
  if (fn.endsWith('requirements.txt')) return 'requirements.txt';
  if (fn.endsWith('poetry.lock')) return 'poetry.lock';
  if (fn.endsWith('cargo.lock')) return 'Cargo.lock';
  if (fn.endsWith('go.mod')) return 'go.mod';
  const txt = String(content || '').trim();
  if (txt.startsWith('{') && (txt.includes('"packages"') || txt.includes('"dependencies"'))) return 'package-lock.json';
  if (/^lockfileVersion:/m.test(txt)) return 'pnpm-lock.yaml';
  if (/^__metadata:/m.test(txt) || /^"# yarn lockfile/i.test(txt)) return 'yarn.lock';
  if (/^\[\[package\]\]/m.test(txt) && /\bsource\s*=|\bcategory\s*=|\bfiles\s*=/m.test(txt)) return 'poetry.lock';
  if (/^\[\[package\]\]/m.test(txt)) return 'Cargo.lock';
  if (/^module\s+\S+/m.test(txt)) return 'go.mod';
  return 'requirements.txt';
}

export function parseLockfile(formatOrName, content) {
  const format = detectLockfileFormat(formatOrName, content);
  const text = String(content || '');
  const raw = [];
  if (format === 'package-lock.json') {
    const json = JSON.parse(text);
    if (json.packages && typeof json.packages === 'object') {
      for (const [pkgPath, meta] of Object.entries(json.packages)) {
        if (!pkgPath || !meta?.version) continue;
        const idx = pkgPath.lastIndexOf('node_modules/');
        const name = idx >= 0 ? pkgPath.slice(idx + 13) : pkgPath;
        if (name) raw.push({ name, version: meta.version, ecosystem: 'npm' });
      }
    } else if (json.dependencies && typeof json.dependencies === 'object') {
      const walk = (deps) => {
        for (const [n, m] of Object.entries(deps || {})) {
          if (m?.version) raw.push({ name: n, version: m.version, ecosystem: 'npm' });
          if (m?.dependencies) walk(m.dependencies);
        }
      };
      walk(json.dependencies);
    }
  } else if (format === 'pnpm-lock.yaml') {
    let inPackages = false;
    for (const line of text.split(/\r?\n/)) {
      if (/^(packages|snapshots):\s*$/.test(line)) { inPackages = true; continue; }
      if (/^[a-zA-Z0-9_-]+:\s*/.test(line) && !/^\s/.test(line)) { inPackages = false; continue; }
      if (!inPackages) continue;
      const m = line.match(/^\s{2,4}'?\/?((?:@[^/@:\s]+\/)?[^/@:\s()]+)[@/]([0-9][^():'\s]+)/);
      if (m) raw.push({ name: m[1], version: m[2], ecosystem: 'npm' });
    }
  } else if (format === 'yarn.lock') {
    for (const block of text.split(/\r?\n(?=\S)/)) {
      const first = block.split(/\r?\n/)[0] || '';
      if (!first || first.startsWith('#') || first.startsWith('__metadata')) continue;
      const ver = block.match(/^\s+version(?::\s*|\s+)"?([^"\r\n]+)"?/m);
      if (!ver) continue;
      const spec = first.split(',')[0].trim().replace(/^"+|"+$/g, '').replace(/:$/, '');
      const atIdx = spec.lastIndexOf('@');
      if (atIdx > 0) raw.push({ name: spec.slice(0, atIdx), version: ver[1].trim(), ecosystem: 'npm' });
    }
  } else if (format === 'requirements.txt') {
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.split('#')[0].trim();
      if (!line || line.startsWith('-')) continue;
      const m = line.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|===|~=|>=)\s*([A-Za-z0-9._+-]+)/);
      if (m) raw.push({ name: m[1], version: m[2], ecosystem: 'pypi' });
    }
  } else if (format === 'poetry.lock' || format === 'Cargo.lock') {
    const eco = format === 'poetry.lock' ? 'pypi' : 'cargo';
    for (const c of text.split(/\[\[package\]\]/)) {
      const n = c.match(/^\s*name\s*=\s*"([^"]+)"/m);
      const v = c.match(/^\s*version\s*=\s*"([^"]+)"/m);
      if (n && v) raw.push({ name: n[1], version: v[1], ecosystem: eco });
    }
  } else if (format === 'go.mod') {
    let inReq = false;
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.replace(/\/\/.*$/, '').trim();
      if (!line) continue;
      if (/^require\s*\($/.test(line)) { inReq = true; continue; }
      if (inReq && line === ')') { inReq = false; continue; }
      const req = line.startsWith('require ') ? line.slice(8).trim() : (inReq ? line : '');
      const m = req && req.match(/^([^\s]+)\s+(v?[0-9][^\s]*)/);
      if (m) raw.push({ name: m[1], version: m[2], ecosystem: 'golang' });
    }
  }

  const seen = new Map();
  for (const item of raw) {
    const key = `${item.ecosystem}:${item.name}@${item.version}`;
    if (!seen.has(key)) seen.set(key, { ...item, purl: makePurl(item.ecosystem, item.name, item.version) });
  }
  return { format, components: Array.from(seen.values()) };
}

function buildCycloneDxBom({ productName, format, components }) {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      component: { type: 'application', 'bom-ref': 'root-product', name: productName },
      properties: [{ name: 'craguard:lockfile_format', value: format }]
    },
    components: components.map(c => ({
      type: 'library',
      'bom-ref': `${c.ecosystem}:${c.name}@${c.version}`,
      name: c.name,
      version: c.version,
      purl: c.purl
    }))
  };
}

export function analyzeSecurityTxt(text) {
  const fields = {};
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    const k = line.slice(0, idx).trim().toLowerCase();
    const v = line.slice(idx + 1).trim();
    if (!fields[k]) fields[k] = [];
    fields[k].push(v);
  }
  const hasContact = (fields.contact || []).some(v => /^(mailto:|https?:\/\/|tel:)/i.test(v));
  const expiresRaw = (fields.expires || [])[0] || '';
  const expiresMs = expiresRaw ? Date.parse(expiresRaw) : NaN;
  const expiresValid = Number.isFinite(expiresMs) && expiresMs > Date.now();
  let score = 0;
  if (hasContact) score += 40;
  if (expiresValid) score += 30;
  if ((fields.policy || []).length > 0) score += 10;
  if ((fields.canonical || []).length > 0) score += 10;
  if ((fields['preferred-languages'] || []).length > 0) score += 10;
  return { valid: hasContact && expiresValid && !/<html/i.test(text), score };
}

export function classifyCraTier(category = 'saas') {
  const d = String(category || 'saas').toLowerCase();
  if (/\b(hsm|hardware security module|smart meter|smartcard)\b/.test(d)) return 'Critical (Annex IV)';
  if (/\b(firewall|firewalls|ids|ips|hypervisor|container runtime)\b/.test(d)) return 'Important Class II (Annex III)';
  if (/\b(password manager|vpn|browser|operating system|siem|iam|router|modem|switch)\b/.test(d)) return 'Important Class I (Annex III)';
  return 'Default Digital Product';
}

export function inferCriticality(detail) {
  const dbSev = String(detail?.database_specific?.severity || '').toUpperCase();
  if (dbSev === 'CRITICAL') return 'critical';
  if (dbSev === 'HIGH') return 'high';
  if (dbSev === 'LOW') return 'low';
  if (dbSev === 'MODERATE' || dbSev === 'MEDIUM') return 'moderate';
  const scoreStr = String(detail?.severity?.[0]?.score || '');
  const numericM = scoreStr.match(/^\d+(?:\.\d+)?$/);
  if (numericM) {
    const sc = Number(numericM[0]);
    if (sc >= 9.0) return 'critical';
    if (sc >= 7.0) return 'high';
    if (sc >= 4.0) return 'moderate';
    return 'low';
  }
  return 'moderate';
}

async function fetchJsonCapped(url, init, maxBytes, timeoutMs) {
  const res = await fetch(url, { ...init, signal: AbortSignal.timeout(Math.max(500, timeoutMs)) });
  if (!res.ok) throw new Error(`OSV_HTTP_${res.status}`);
  const cl = Number(res.headers.get('content-length') || 0);
  if (cl > maxBytes) throw new Error('OSV_TOO_LARGE');
  const chunks = [];
  let total = 0;
  if (res.body) {
    for await (const chunk of res.body) {
      total += chunk.byteLength;
      if (total > maxBytes) throw new Error('OSV_TOO_LARGE');
      chunks.push(chunk);
    }
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

export async function runActor({ customFetcher = null, customDnsLookup = null, customOsvFetcher = null, customOsvVulnFetcher = null } = {}) {
  const session = await createActorSession(ACTOR_ROOT, { eventPriceUsd: 0.035 });
  const startedAt = Date.now();
  const MAX_RUN_MS = 180_000;
  const MAX_UNCHARGED_FAILURES = 4;

  try {
    const input = session.input || {};
    const maxTargets = Math.min(50, Math.max(1, Number(input.maxTargets || 20)));
    const maxComponents = Math.min(5000, Math.max(1, Number(input.maxComponentsPerLockfile || 2500)));
    const checkOsvLive = input.checkOsvLive !== false;
    const rawTargets = Array.isArray(input.targets) ? input.targets.slice(0, maxTargets) : [];

    let unchargedFailures = 0;

    for (let idx = 0; idx < rawTargets.length; idx++) {
      const item = rawTargets[idx];
      const remainingMs = () => MAX_RUN_MS - (Date.now() - startedAt);
      if (remainingMs() <= 0) break;
      if (!session.hasBudgetFor(1)) break;

      const productName = String(item?.productName || `Digital Product ${idx + 1}`).slice(0, 160);
      const rawDomain = String(item?.domain || '').trim();
      const hasLockfile = Boolean(item?.lockfileContent && String(item.lockfileContent).trim().length > 0);
      const lockfileName = String(item?.lockfileName || '');
      const lockfileContent = String(item?.lockfileContent || '').slice(0, 150_000);

      let normalizedOrigin = null;
      let domainFetchOk = false;
      let domainUnreachable = false;
      let securityTxtValid = false;
      let securityTxtScore = 0;
      let targetBlocked = false;
      let domainFailureReason = null;

      if (rawDomain) {
        if (rawDomain.length > 2048 || /\s/.test(rawDomain)) {
          targetBlocked = true;
          domainFailureReason = 'INVALID_OR_SSRF_BLOCKED_TARGET';
        } else {
          let origin = null;
          try {
            const candidateUrl = /^https?:\/\//i.test(rawDomain) ? rawDomain : `https://${rawDomain}`;
            origin = new URL(candidateUrl).origin;
            normalizedOrigin = origin;
          } catch {
            targetBlocked = true;
            domainFailureReason = 'INVALID_OR_SSRF_BLOCKED_TARGET';
          }

          if (origin && !targetBlocked) {
            const fetchOpts = (ms) => ({
              maxHops: 2,
              maxBytes: 128_000,
              totalDeadlineMs: Math.min(ms, Math.max(500, remainingMs())),
              headers: { 'User-Agent': 'DynoNode-CRAGuard-Actor/1.0 (+https://craguard.dynonode.com)' },
              customFetcher,
              customDnsLookup
            });

            let wk = { ok: false, status: 0, blocked: false, html: '' };
            try {
              wk = await safePublicFetch(`${origin}/.well-known/security.txt`, fetchOpts(8000));
            } catch {
              wk = { ok: false, status: 0, blocked: false, html: '' };
            }

            if (wk.blocked) {
              targetBlocked = true;
              domainFailureReason = 'INVALID_OR_SSRF_BLOCKED_TARGET';
            } else if (wk.ok && wk.status >= 200 && wk.status < 300) {
              domainFetchOk = true;
              const sec = analyzeSecurityTxt(wk.html);
              securityTxtValid = sec.valid;
              securityTxtScore = sec.score;
            } else {
              let rootRes = { ok: false, status: 0, blocked: false, html: '' };
              try {
                rootRes = await safePublicFetch(origin, fetchOpts(6000));
              } catch {
                rootRes = { ok: false, status: 0, blocked: false, html: '' };
              }
              if (rootRes.blocked) {
                targetBlocked = true;
                domainFailureReason = 'INVALID_OR_SSRF_BLOCKED_TARGET';
              } else if (rootRes.ok && rootRes.status >= 200 && rootRes.status < 400) {
                domainFetchOk = true;
              } else {
                domainUnreachable = true;
                domainFailureReason = rootRes.status ? 'HTTP_NON_2XX_UNBILLED' : 'UNREACHABLE_UNBILLED';
              }
            }
          }
        }
      }

      let parsed = { format: 'none', components: [] };
      if (!targetBlocked && hasLockfile) {
        try {
          parsed = parseLockfile(lockfileName, lockfileContent);
          parsed.components = parsed.components.slice(0, maxComponents);
        } catch {
          parsed = { format: 'invalid', components: [] };
        }
      }

      const auditable = !targetBlocked && (domainFetchOk || parsed.components.length > 0);
      if (!auditable) {
        unchargedFailures++;
        await session.pushData({
          productName,
          domain: rawDomain || null,
          billed: false,
          craTier: classifyCraTier(item?.productCategory),
          readinessScore: 0,
          grade: 'F',
          lockfileFormat: parsed.format,
          componentCount: 0,
          osvCheckedCount: 0,
          osvStatus: 'skipped',
          totalVulns: 0,
          criticalVulns: 0,
          securityTxtValid: false,
          securityTxtScore: 0,
          sbomKey: null,
          sbomSerialNumber: null,
          gaps: [domainFailureReason || 'UNREACHABLE_UNBILLED'],
          coverageNote: COVERAGE_NOTE,
          error: domainFailureReason || 'Target unreachable / empty lockfile',
          auditedAt: new Date().toISOString()
        });
        if (unchargedFailures >= MAX_UNCHARGED_FAILURES) break;
        continue;
      }

      // Live OSV querybatch (chunked up to 1000) + /v1/vulns/{id} severity hydration
      let osvStatus = parsed.components.length > 0 && checkOsvLive ? 'ok' : 'skipped';
      let osvCheckedCount = 0;
      let totalVulns = 0;
      let criticalVulns = 0;
      const foundIds = new Set();

      if (parsed.components.length > 0 && checkOsvLive) {
        const queries = parsed.components.slice(0, 1000).map(c => ({
          package: { name: c.name, ecosystem: OSV_ECOSYSTEM_MAP[c.ecosystem] || c.ecosystem },
          version: c.version
        }));
        try {
          for (let qIdx = 0; qIdx < queries.length; qIdx += 500) {
            if (remainingMs() < 500) throw new Error('OSV_RUN_BUDGET_EXCEEDED');
            const chunk = queries.slice(qIdx, qIdx + 500);
            const osvJson = customOsvFetcher
              ? await customOsvFetcher({ queries: chunk })
              : await fetchJsonCapped(
                  'https://api.osv.dev/v1/querybatch',
                  { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ queries: chunk }) },
                  2 * 1024 * 1024,
                  Math.min(8000, remainingMs())
                );
            osvCheckedCount += chunk.length;
            for (const resItem of (osvJson?.results || [])) {
              for (const v of (resItem?.vulns || [])) {
                totalVulns++;
                if (v?.id && foundIds.size < 15) foundIds.add(v.id);
              }
            }
          }
          await Promise.all(Array.from(foundIds).map(async (id) => {
            try {
              if (remainingMs() < 400) return;
              const detail = customOsvVulnFetcher
                ? await customOsvVulnFetcher(id)
                : await fetchJsonCapped(
                    `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`,
                    {},
                    512 * 1024,
                    Math.min(4000, remainingMs())
                  );
              if (detail && inferCriticality(detail) === 'critical') criticalVulns++;
            } catch {}
          }));
        } catch {
          osvStatus = 'failed';
        }
      }

      if (osvStatus === 'failed' && !domainFetchOk) {
        unchargedFailures++;
        await session.pushData({
          productName,
          domain: rawDomain || null,
          billed: false,
          craTier: classifyCraTier(item?.productCategory),
          readinessScore: 0,
          grade: 'F',
          lockfileFormat: parsed.format,
          componentCount: parsed.components.length,
          osvCheckedCount,
          osvStatus: 'failed',
          totalVulns: 0,
          criticalVulns: 0,
          securityTxtValid: false,
          securityTxtScore: 0,
          sbomKey: null,
          sbomSerialNumber: null,
          gaps: ['OSV_LOOKUP_FAILED'],
          coverageNote: COVERAGE_NOTE,
          error: 'OSV.dev vulnerability lookup failed; event not billed',
          auditedAt: new Date().toISOString()
        });
        if (unchargedFailures >= MAX_UNCHARGED_FAILURES) break;
        continue;
      }

      unchargedFailures = 0;

      let sbomKey = null;
      let sbomSerialNumber = null;
      if (parsed.components.length > 0) {
        const bom = buildCycloneDxBom({ productName, format: parsed.format, components: parsed.components });
        sbomKey = `SBOM_${idx + 1}.cdx.json`;
        sbomSerialNumber = bom.serialNumber;
        await session.setValue(sbomKey, bom);
      }

      const gaps = [];
      if (!parsed.components.length) gaps.push('NO_SBOM_LOCKFILE_SUPPLIED');
      if (parsed.components.length > 0 && osvStatus === 'skipped') gaps.push('OSV_SKIPPED');
      if (osvStatus === 'failed') gaps.push('OSV_LOOKUP_FAILED');
      if (osvStatus === 'ok' && osvCheckedCount < parsed.components.length) gaps.push('OSV_PARTIAL_COVERAGE');
      if (criticalVulns > 0) gaps.push('CRITICAL_OSV_CVE_ART14_REVIEW');
      if (normalizedOrigin && domainUnreachable) gaps.push('DOMAIN_UNREACHABLE');
      else if (normalizedOrigin && !securityTxtValid) gaps.push('INVALID_OR_MISSING_SECURITY_TXT');

      let score = 100;
      if (!parsed.components.length) score -= 35;
      if (parsed.components.length > 0 && osvStatus === 'skipped') score -= 15;
      if (osvStatus === 'failed') score -= 30;
      if (osvStatus === 'ok' && osvCheckedCount < parsed.components.length) score -= 10;
      score -= Math.min(35, criticalVulns * 15 + Math.max(0, totalVulns - criticalVulns) * 3);
      if (normalizedOrigin && (domainUnreachable || !securityTxtValid)) score -= 25;
      score = Math.max(0, Math.min(100, score));
      const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F';

      const chargeRes = await session.charge('product-cra-audited', 1);
      if (chargeRes.charged || !chargeRes.eventChargeLimitReached) {
        await session.pushData({
          productName,
          domain: normalizedOrigin ? new URL(normalizedOrigin).hostname : null,
          billed: Boolean(chargeRes.charged && !chargeRes.unbilledTestRun),
          craTier: classifyCraTier(item?.productCategory),
          readinessScore: score,
          grade,
          lockfileFormat: parsed.format,
          componentCount: parsed.components.length,
          osvCheckedCount,
          osvStatus,
          totalVulns,
          criticalVulns,
          securityTxtValid,
          securityTxtScore,
          sbomKey,
          sbomSerialNumber,
          gaps,
          coverageNote: COVERAGE_NOTE,
          error: null,
          auditedAt: new Date().toISOString()
        });
      }
      if (chargeRes.eventChargeLimitReached) break;
    }

    return await session.exit({ ok: true });
  } catch (err) {
    return await session.exit({ failed: true, error: err.message });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runActor();
}
