/**
 * CraSbomGate — Core EU Cyber Resilience Act (Regulation (EU) 2024/2847) Article 14 Triage Engine.
 *
 * Pure TypeScript / Node.js built-ins only (zero external runtime dependencies).
 *
 * Capabilities:
 * - Parses & validates CycloneDX 1.6 (and 1.5) JSON SBOMs across npm, cargo, pypi, maven, golang, nuget, generic PURLs
 * - Matches vulnerability / CISA KEV advisories (external feed + optional embedded CycloneDX vulnerabilities[])
 * - Applies OpenVEX v0.2.0 `not_affected` / `fixed` filtering with justification verification
 * - Computes deterministic EU CRA Article 14(2) ENISA statutory deadlines:
 *     24h Early Warning | 72h Vulnerability Notification | 14d Final Report
 * - Produces `gateVerdict: PASS | WARN | BLOCK`, ENISA Early Warning Draft (with legal disclaimer),
 *   Slack/Linear/Jira-ready `alertPayload`, and deterministic SHA-256 `auditHash`
 */

import { createHash } from 'node:crypto';

export const HOURS_24_MS = 24 * 60 * 60 * 1000;
export const HOURS_72_MS = 72 * 60 * 60 * 1000;
export const DAYS_14_MS = 14 * 24 * 60 * 60 * 1000;

export const OPENVEX_VALID_JUSTIFICATIONS = new Set<string>([
  'component_not_present',
  'vulnerable_code_not_present',
  'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary',
  'inline_mitigations_already_exist',
]);

export const CRA_LEGAL_DISCLAIMER =
  'LEGAL DISCLAIMER: @veristack/n8n-nodes-compliance-guard (CraSbomGate) is an automated technical triage and ' +
  'compliance preparation tool ONLY. It does NOT submit notifications to ENISA or national CSIRTs and does NOT ' +
  'constitute legal advice. A designated human security/compliance officer MUST verify findings and manually submit ' +
  'statutory reports via the ENISA Single Reporting Platform (SRP) within EU CRA (Regulation (EU) 2024/2847) Article 14 deadlines.';

export type VulnerabilitySeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
export type CraUrgency =
  | 'BREACHED_24H'
  | 'CRITICAL_UNDER_6H'
  | 'ACTIVE_24H_WINDOW'
  | 'ADVISORY_NON_KEV'
  | 'MITIGATED';
export type CraGateVerdict = 'PASS' | 'WARN' | 'BLOCK';
export type OpenVexStatus = 'not_affected' | 'fixed' | 'affected' | 'under_investigation';

export interface ParsedSbomComponent {
  bomRef?: string;
  name: string;
  version: string;
  purl: string;
  ecosystem: string;
  group?: string;
}

export interface AdvisoryInput {
  id: string;
  cve?: string;
  ecosystem?: string;
  packageName?: string;
  purl?: string;
  introduced?: string | null;
  fixed?: string | null;
  affectedVersions?: string[];
  severity?: string;
  activelyExploited?: boolean;
  cisaKev?: boolean;
  detectedAt?: string;
  mitigationAvailableAt?: string;
  summary?: string;
}

export interface OpenVexStatementInput {
  vulnerability?: { name?: string; '@id'?: string } | string;
  products?: Array<{ '@id'?: string; subcomponents?: Array<{ '@id'?: string }> } | string>;
  status: OpenVexStatus;
  justification?: string;
  impact_statement?: string;
  action_statement?: string;
  timestamp?: string;
}

export interface CraSlaClock {
  detectedAt: string;
  evaluatedAt: string;
  earlyWarning24hDeadline: string;
  vulnerabilityNotification72hDeadline: string;
  finalReport14dDeadline: string;
  earlyWarningRemainingSeconds: number;
  vulnerabilityNotificationRemainingSeconds: number;
  finalReportRemainingSeconds: number;
  earlyWarningCountdown: string;
  enisa24hRequired: boolean;
  urgency: CraUrgency;
}

export interface EvaluatedFinding {
  advisoryId: string;
  cve: string | null;
  componentName: string;
  installedVersion: string;
  componentPurl: string;
  ecosystem: string;
  severity: VulnerabilitySeverity;
  activelyExploited: boolean;
  cisaKev: boolean;
  fixedVersion: string | null;
  summary: string;
  openVexStatus: OpenVexStatus | null;
  openVexJustification: string | null;
  openVexImpactStatement: string | null;
  suppressed: boolean;
  suppressionReason: string | null;
  sla: CraSlaClock;
}

export interface CraGateOptions {
  sbom: unknown;
  advisories?: AdvisoryInput[];
  openVex?: unknown;
  evaluationTimestamp?: string; // Deterministic override for "now" (ISO-8601 UTC)
  defaultDetectedAt?: string; // Deterministic fallback for detectedAt (ISO-8601 UTC)
  blockOnSeverities?: VulnerabilitySeverity[]; // Default: ['CRITICAL'] (KEV/activelyExploited always BLOCK)
  requireVexJustification?: boolean; // Default: true (per OpenVEX v0.2.0 spec for not_affected)
  includeEmbeddedSbomVulnerabilities?: boolean; // Default: true
  manufacturerName?: string;
  productName?: string;
  csirtMemberState?: string;
}

export interface CraGateResult {
  gateVerdict: CraGateVerdict;
  enisa24hActionRequired: boolean;
  evaluatedAt: string;
  sbomMetadata: {
    bomFormat: string;
    specVersion: string;
    serialNumber: string | null;
    productName: string;
    productVersion: string | null;
    componentCount: number;
  };
  counts: {
    totalComponents: number;
    matchedFindings: number;
    activeFindings: number;
    suppressedByOpenVex: number;
    activelyExploitedActive: number;
    criticalActive: number;
    highActive: number;
  };
  earliestDeadlines: {
    earlyWarning24h: string | null;
    vulnerabilityNotification72h: string | null;
    finalReport14d: string | null;
    earliestRemainingSeconds: number | null;
    earliestCountdown: string | null;
    urgency: CraUrgency | 'NONE';
  };
  activeFindings: EvaluatedFinding[];
  suppressedFindings: EvaluatedFinding[];
  warnings: string[];
  enisaEarlyWarningDraft: {
    legalDisclaimer: string;
    humanSubmissionRequired: true;
    statutoryBasis: string;
    manufacturerName: string;
    csirtMemberState: string;
    productName: string;
    generatedAt: string;
    blockingFindingsCount: number;
    markdownSummary: string;
  };
  alertPayload: {
    severity: 'CRITICAL' | 'WARNING' | 'OK';
    title: string;
    summary: string;
    recommendedAction: string;
    slackText: string;
  };
  auditHash: string;
}

function normalizeSeverity(raw?: string): VulnerabilitySeverity {
  const up = (raw ?? '').trim().toUpperCase();
  if (up === 'CRITICAL' || up === 'HIGH' || up === 'MEDIUM' || up === 'LOW') return up;
  if (up === 'MODERATE') return 'MEDIUM';
  return 'UNKNOWN';
}

function parseTimestampMs(iso: string | undefined, label: string, fallbackMs: number): number {
  if (!iso || !iso.trim()) return fallbackMs;
  const parsed = Date.parse(iso.trim());
  if (!Number.isFinite(parsed)) {
    throw new Error(`Invalid ISO-8601 timestamp for ${label}: "${iso}".`);
  }
  return parsed;
}

export function formatRemainingDuration(seconds: number): string {
  const overdue = seconds < 0;
  const abs = Math.abs(seconds);
  const days = Math.floor(abs / 86400);
  const hours = Math.floor((abs % 86400) / 3600);
  const mins = Math.floor((abs % 3600) / 60);
  const core = days > 0 ? `${days}d ${hours}h ${mins}m` : `${hours}h ${mins}m`;
  return overdue ? `OVERDUE by ${core}` : `${core} remaining`;
}

export function computeCraSlaClock(params: {
  detectedAt: string;
  evaluatedAtMs: number;
  mitigationAvailableAt?: string;
  activelyExploited: boolean;
  suppressed: boolean;
}): CraSlaClock {
  const detectedMs = parseTimestampMs(params.detectedAt, 'detectedAt', params.evaluatedAtMs);
  const mitigationMs = params.mitigationAvailableAt
    ? parseTimestampMs(params.mitigationAvailableAt, 'mitigationAvailableAt', detectedMs)
    : detectedMs;
  const nowMs = params.evaluatedAtMs;

  const ewMs = detectedMs + HOURS_24_MS;
  const vnMs = detectedMs + HOURS_72_MS;
  const frMs = mitigationMs + DAYS_14_MS;

  const ewRemSec = Math.floor((ewMs - nowMs) / 1000);
  const vnRemSec = Math.floor((vnMs - nowMs) / 1000);
  const frRemSec = Math.floor((frMs - nowMs) / 1000);

  const enisa24hRequired = params.activelyExploited && !params.suppressed;

  let urgency: CraUrgency;
  if (params.suppressed) {
    urgency = 'MITIGATED';
  } else if (!params.activelyExploited) {
    urgency = 'ADVISORY_NON_KEV';
  } else if (ewRemSec <= 0) {
    urgency = 'BREACHED_24H';
  } else if (ewRemSec <= 6 * 3600) {
    urgency = 'CRITICAL_UNDER_6H';
  } else {
    urgency = 'ACTIVE_24H_WINDOW';
  }

  return {
    detectedAt: new Date(detectedMs).toISOString(),
    evaluatedAt: new Date(nowMs).toISOString(),
    earlyWarning24hDeadline: new Date(ewMs).toISOString(),
    vulnerabilityNotification72hDeadline: new Date(vnMs).toISOString(),
    finalReport14dDeadline: new Date(frMs).toISOString(),
    earlyWarningRemainingSeconds: ewRemSec,
    vulnerabilityNotificationRemainingSeconds: vnRemSec,
    finalReportRemainingSeconds: frRemSec,
    earlyWarningCountdown: formatRemainingDuration(ewRemSec),
    enisa24hRequired,
    urgency,
  };
}

export function parseEcosystemFromPurl(purl: string): string {
  const m = /^pkg:([a-z0-9.+-]+)\//i.exec(purl.trim());
  return m?.[1] ? m[1].toLowerCase() : 'generic';
}

function normalizePkgName(ecosystem: string, name: string): string {
  const trimmed = name.trim();
  if (ecosystem === 'pypi') {
    return trimmed.toLowerCase().replace(/[-_.]+/g, '-').replace(/^-+|-+$/g, '');
  }
  if (ecosystem === 'npm' || ecosystem === 'nuget') {
    return trimmed.toLowerCase();
  }
  return trimmed;
}

export function compareVersions(a: string, b: string): number {
  const split = (v: string): { nums: number[]; pre: string | null } => {
    const clean = v.trim().replace(/^v/i, '').split('+')[0] ?? '';
    const dashIdx = clean.indexOf('-');
    const core = dashIdx >= 0 ? clean.slice(0, dashIdx) : clean;
    const pre = dashIdx >= 0 ? clean.slice(dashIdx + 1) : null;
    const nums = core.split('.').map((seg) => {
      const m = /^(\d+)/.exec(seg);
      return m?.[1] ? Number.parseInt(m[1], 10) : 0;
    });
    return { nums, pre };
  };

  const va = split(a);
  const vb = split(b);
  const len = Math.max(va.nums.length, vb.nums.length);
  for (let i = 0; i < len; i += 1) {
    const x = va.nums[i] ?? 0;
    const y = vb.nums[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  if (va.pre === null && vb.pre === null) return 0;
  if (va.pre !== null && vb.pre === null) return -1;
  if (va.pre === null && vb.pre !== null) return 1;
  return va.pre! < vb.pre! ? -1 : va.pre! > vb.pre! ? 1 : 0;
}

export function isVersionAffected(
  installed: string,
  introduced: string | null | undefined,
  fixed: string | null | undefined,
  affectedVersions?: string[],
): boolean {
  const cleanInstalled = installed.trim();
  if (!cleanInstalled) return false;

  if (affectedVersions && affectedVersions.length > 0) {
    return affectedVersions.some((v) => v.trim() === cleanInstalled);
  }
  if (introduced && introduced !== '0' && compareVersions(cleanInstalled, introduced) < 0) {
    return false;
  }
  if (fixed && compareVersions(cleanInstalled, fixed) >= 0) {
    return false;
  }
  return true;
}

function stripPurlVersion(purl: string): string {
  const qIdx = purl.indexOf('?');
  const base = qIdx >= 0 ? purl.slice(0, qIdx) : purl;
  const atIdx = base.lastIndexOf('@');
  // Preserve scoped npm @scope/pkg (where @ precedes /)
  if (atIdx > base.lastIndexOf('/')) {
    return base.slice(0, atIdx);
  }
  return base;
}

function extractPurlName(purl: string): string | null {
  const withoutVer = stripPurlVersion(purl);
  const slashIdx = withoutVer.indexOf('/');
  if (slashIdx < 0) return null;
  const raw = withoutVer.slice(slashIdx + 1);
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

interface ParsedSbom {
  bomFormat: string;
  specVersion: string;
  serialNumber: string | null;
  productName: string;
  productVersion: string | null;
  productPurl: string | null;
  components: ParsedSbomComponent[];
  embeddedAdvisories: AdvisoryInput[];
}

export function parseCycloneDxSbom(rawSbom: unknown, warnings: string[]): ParsedSbom {
  if (!rawSbom || typeof rawSbom !== 'object' || Array.isArray(rawSbom)) {
    throw new Error('CycloneDX SBOM must be a JSON object.');
  }
  const obj = rawSbom as Record<string, unknown>;
  if (obj.bomFormat !== 'CycloneDX') {
    throw new Error(`Invalid SBOM bomFormat "${String(obj.bomFormat ?? '')}". Expected "CycloneDX".`);
  }
  const specVersion = typeof obj.specVersion === 'string' ? obj.specVersion.trim() : '';
  if (specVersion !== '1.6' && specVersion !== '1.5') {
    throw new Error(`Unsupported CycloneDX specVersion "${specVersion}". Expected "1.6" (or "1.5").`);
  }
  if (specVersion === '1.5') {
    warnings.push('CycloneDX specVersion 1.5 detected; EU CRA best practice recommends CycloneDX 1.6.');
  }
  if (!Array.isArray(obj.components)) {
    throw new Error('Invalid CycloneDX SBOM: "components" must be an array.');
  }
  if (obj.components.length > 10000) {
    throw new Error('CycloneDX SBOM exceeds 10,000 components safety limit.');
  }

  const metadata =
    obj.metadata && typeof obj.metadata === 'object' && !Array.isArray(obj.metadata)
      ? (obj.metadata as Record<string, unknown>)
      : {};
  const metaComp =
    metadata.component && typeof metadata.component === 'object' && !Array.isArray(metadata.component)
      ? (metadata.component as Record<string, unknown>)
      : {};

  const productName = typeof metaComp.name === 'string' && metaComp.name.trim() ? metaComp.name.trim() : 'unnamed-product';
  const productVersion = typeof metaComp.version === 'string' && metaComp.version.trim() ? metaComp.version.trim() : null;
  const productPurl = typeof metaComp.purl === 'string' && metaComp.purl.trim() ? metaComp.purl.trim() : null;
  const serialNumber = typeof obj.serialNumber === 'string' && obj.serialNumber.trim() ? obj.serialNumber.trim() : null;

  const components: ParsedSbomComponent[] = [];
  const byBomRef = new Map<string, ParsedSbomComponent>();

  for (const raw of obj.components) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
    const rec = raw as Record<string, unknown>;
    const name = typeof rec.name === 'string' ? rec.name.trim() : '';
    const version = typeof rec.version === 'string' ? rec.version.trim() : '';
    const group = typeof rec.group === 'string' && rec.group.trim() ? rec.group.trim() : undefined;
    const fullName = group && !name.startsWith(`${group}/`) ? `${group}/${name}` : name;
    const purl =
      typeof rec.purl === 'string' && rec.purl.trim()
        ? rec.purl.trim()
        : name && version
          ? `pkg:generic/${encodeURIComponent(fullName)}@${version}`
          : '';
    if (!fullName || !version || !purl) continue;

    const comp: ParsedSbomComponent = {
      bomRef: typeof rec['bom-ref'] === 'string' ? rec['bom-ref'] : undefined,
      name: fullName,
      version,
      purl,
      ecosystem: parseEcosystemFromPurl(purl),
      group,
    };
    components.push(comp);
    if (comp.bomRef) byBomRef.set(comp.bomRef, comp);
  }

  // Optional embedded CycloneDX 1.6 vulnerabilities[] extraction
  const embeddedAdvisories: AdvisoryInput[] = [];
  if (Array.isArray(obj.vulnerabilities)) {
    for (const rawV of obj.vulnerabilities) {
      if (!rawV || typeof rawV !== 'object' || Array.isArray(rawV)) continue;
      const v = rawV as Record<string, unknown>;
      const id = typeof v.id === 'string' ? v.id.trim() : '';
      if (!id) continue;

      let severity = 'UNKNOWN';
      if (Array.isArray(v.ratings) && v.ratings.length > 0) {
        const first = v.ratings[0] as Record<string, unknown>;
        if (typeof first?.severity === 'string') severity = first.severity;
      }

      const props = Array.isArray(v.properties) ? (v.properties as Array<Record<string, unknown>>) : [];
      const hasKevProp = props.some(
        (p) =>
          typeof p?.name === 'string' &&
          /(?:cisa:kev|actively[_-]?exploited)/i.test(p.name) &&
          String(p.value).toLowerCase() === 'true',
      );

      const affects = Array.isArray(v.affects) ? (v.affects as Array<Record<string, unknown>>) : [];
      for (const aff of affects) {
        const ref = typeof aff?.ref === 'string' ? aff.ref : '';
        const target = byBomRef.get(ref) ?? components.find((c) => c.purl === ref);
        if (!target) continue;
        embeddedAdvisories.push({
          id,
          cve: id.startsWith('CVE-') ? id : undefined,
          purl: target.purl,
          ecosystem: target.ecosystem,
          packageName: target.name,
          affectedVersions: [target.version],
          severity,
          activelyExploited: hasKevProp,
          cisaKev: hasKevProp,
          summary: typeof v.description === 'string' ? v.description : `Embedded CycloneDX vulnerability ${id}`,
        });
      }
    }
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion,
    serialNumber,
    productName,
    productVersion,
    productPurl,
    components,
    embeddedAdvisories,
  };
}

interface NormalizedVexStatement {
  vulnIds: Set<string>;
  productIds: Set<string>;
  status: OpenVexStatus;
  justification: string | null;
  impactStatement: string | null;
}

function parseOpenVexStatements(rawVex: unknown): NormalizedVexStatement[] {
  if (!rawVex) return [];

  const rawStatements: OpenVexStatementInput[] = [];
  const collectFromDoc = (doc: unknown) => {
    if (!doc || typeof doc !== 'object') return;
    if (Array.isArray(doc)) {
      for (const item of doc) {
        if (item && typeof item === 'object' && 'statements' in (item as Record<string, unknown>)) {
          collectFromDoc(item);
        } else if (item && typeof item === 'object' && 'status' in (item as Record<string, unknown>)) {
          rawStatements.push(item as OpenVexStatementInput);
        }
      }
      return;
    }
    const obj = doc as Record<string, unknown>;
    if (Array.isArray(obj.statements)) {
      for (const st of obj.statements) {
        if (st && typeof st === 'object' && 'status' in (st as Record<string, unknown>)) {
          rawStatements.push(st as OpenVexStatementInput);
        }
      }
    } else if ('status' in obj) {
      rawStatements.push(obj as unknown as OpenVexStatementInput);
    }
  };

  collectFromDoc(rawVex);

  const normalized: NormalizedVexStatement[] = [];
  for (const st of rawStatements) {
    const vulnIds = new Set<string>();
    if (typeof st.vulnerability === 'string' && st.vulnerability.trim()) {
      vulnIds.add(st.vulnerability.trim().toUpperCase());
    } else if (st.vulnerability && typeof st.vulnerability === 'object') {
      if (typeof st.vulnerability.name === 'string' && st.vulnerability.name.trim()) {
        vulnIds.add(st.vulnerability.name.trim().toUpperCase());
      }
      if (typeof st.vulnerability['@id'] === 'string' && st.vulnerability['@id'].trim()) {
        vulnIds.add(st.vulnerability['@id'].trim().toUpperCase());
      }
    }
    if (vulnIds.size === 0) continue;

    const productIds = new Set<string>();
    for (const prod of st.products ?? []) {
      if (typeof prod === 'string' && prod.trim()) {
        productIds.add(prod.trim());
      } else if (prod && typeof prod === 'object') {
        if (typeof prod['@id'] === 'string' && prod['@id'].trim()) {
          productIds.add(prod['@id'].trim());
        }
        for (const sub of prod.subcomponents ?? []) {
          if (sub && typeof sub['@id'] === 'string' && sub['@id'].trim()) {
            productIds.add(sub['@id'].trim());
          }
        }
      }
    }

    normalized.push({
      vulnIds,
      productIds,
      status: st.status,
      justification: typeof st.justification === 'string' && st.justification.trim() ? st.justification.trim() : null,
      impactStatement:
        typeof st.impact_statement === 'string' && st.impact_statement.trim()
          ? st.impact_statement.trim()
          : null,
    });
  }

  return normalized;
}

function findMatchingVexStatement(
  statements: NormalizedVexStatement[],
  advisory: AdvisoryInput,
  component: ParsedSbomComponent,
  productPurl: string | null,
): NormalizedVexStatement | null {
  const targetVulnIds = new Set<string>();
  if (advisory.id) targetVulnIds.add(advisory.id.trim().toUpperCase());
  if (advisory.cve) targetVulnIds.add(advisory.cve.trim().toUpperCase());

  const compPurlBase = stripPurlVersion(component.purl);

  for (const st of statements) {
    let vulnMatches = false;
    for (const vid of targetVulnIds) {
      if (st.vulnIds.has(vid)) {
        vulnMatches = true;
        break;
      }
    }
    if (!vulnMatches) continue;

    // Product match: empty productIds applies globally, or matches exact component PURL,
    // versionless component PURL, component name, or root product PURL.
    if (st.productIds.size === 0) return st;
    for (const pid of st.productIds) {
      if (
        pid === component.purl ||
        stripPurlVersion(pid) === compPurlBase ||
        (productPurl && pid === productPurl) ||
        pid.toLowerCase() === component.name.toLowerCase()
      ) {
        return st;
      }
    }
  }
  return null;
}

function advisoryMatchesComponent(advisory: AdvisoryInput, component: ParsedSbomComponent): boolean {
  if (advisory.purl) {
    const advPurl = advisory.purl.trim();
    if (advPurl === component.purl) return true;
    const advEco = parseEcosystemFromPurl(advPurl);
    const advName = extractPurlName(advPurl);
    if (
      advEco === component.ecosystem &&
      advName &&
      normalizePkgName(advEco, advName) === normalizePkgName(component.ecosystem, component.name)
    ) {
      return isVersionAffected(
        component.version,
        advisory.introduced,
        advisory.fixed,
        advisory.affectedVersions,
      );
    }
    return false;
  }

  if (!advisory.packageName) return false;
  const advEco = (advisory.ecosystem ?? component.ecosystem).trim().toLowerCase();
  if (advEco !== component.ecosystem) return false;
  if (normalizePkgName(advEco, advisory.packageName) !== normalizePkgName(component.ecosystem, component.name)) {
    return false;
  }
  return isVersionAffected(
    component.version,
    advisory.introduced,
    advisory.fixed,
    advisory.affectedVersions,
  );
}

export function evaluateCraSbomGate(options: CraGateOptions): CraGateResult {
  const warnings: string[] = [];
  const parsedSbom = parseCycloneDxSbom(options.sbom, warnings);

  const nowMs = parseTimestampMs(options.evaluationTimestamp, 'evaluationTimestamp', Date.now());
  const defaultDetectedMs = parseTimestampMs(options.defaultDetectedAt, 'defaultDetectedAt', nowMs);
  const evaluatedAt = new Date(nowMs).toISOString();

  const blockSeverities = new Set<VulnerabilitySeverity>(options.blockOnSeverities ?? ['CRITICAL']);
  const requireVexJustification = options.requireVexJustification ?? true;
  const includeEmbedded = options.includeEmbeddedSbomVulnerabilities ?? true;

  const allAdvisories: AdvisoryInput[] = [
    ...(options.advisories ?? []),
    ...(includeEmbedded ? parsedSbom.embeddedAdvisories : []),
  ];

  const vexStatements = parseOpenVexStatements(options.openVex);

  const activeFindings: EvaluatedFinding[] = [];
  const suppressedFindings: EvaluatedFinding[] = [];
  const seenKeys = new Set<string>();

  for (const comp of parsedSbom.components) {
    for (const adv of allAdvisories) {
      if (!advisoryMatchesComponent(adv, comp)) continue;

      const dedupKey = `${adv.cve ?? adv.id}::${comp.purl}`;
      if (seenKeys.has(dedupKey)) continue;
      seenKeys.add(dedupKey);

      const severity = normalizeSeverity(adv.severity);
      const activelyExploited = Boolean(adv.activelyExploited || adv.cisaKev);
      const cisaKev = Boolean(adv.cisaKev);
      const detectedIso = adv.detectedAt
        ? new Date(parseTimestampMs(adv.detectedAt, 'advisory.detectedAt', defaultDetectedMs)).toISOString()
        : new Date(defaultDetectedMs).toISOString();

      const vex = findMatchingVexStatement(vexStatements, adv, comp, parsedSbom.productPurl);
      let suppressed = false;
      let suppressionReason: string | null = null;

      if (vex) {
        if (vex.status === 'fixed') {
          suppressed = true;
          suppressionReason = `OpenVEX status "fixed"${vex.impactStatement ? `: ${vex.impactStatement}` : ''}`;
        } else if (vex.status === 'not_affected') {
          const hasValidJustification =
            (vex.justification !== null && OPENVEX_VALID_JUSTIFICATIONS.has(vex.justification)) ||
            Boolean(vex.impactStatement);
          if (!requireVexJustification || hasValidJustification) {
            suppressed = true;
            suppressionReason = `OpenVEX status "not_affected" (${vex.justification ?? 'impact_statement'})`;
          } else {
            warnings.push(
              `OpenVEX "not_affected" statement for ${adv.cve ?? adv.id} on ${comp.purl} lacks a valid OpenVEX v0.2.0 justification or impact_statement; suppression rejected.`,
            );
          }
        }
      }

      const sla = computeCraSlaClock({
        detectedAt: detectedIso,
        evaluatedAtMs: nowMs,
        mitigationAvailableAt: adv.mitigationAvailableAt,
        activelyExploited,
        suppressed,
      });

      const finding: EvaluatedFinding = {
        advisoryId: adv.id,
        cve: adv.cve ?? (adv.id.startsWith('CVE-') ? adv.id : null),
        componentName: comp.name,
        installedVersion: comp.version,
        componentPurl: comp.purl,
        ecosystem: comp.ecosystem,
        severity,
        activelyExploited,
        cisaKev,
        fixedVersion: adv.fixed ?? null,
        summary: adv.summary ?? `Vulnerability ${adv.cve ?? adv.id} in ${comp.name}@${comp.version}`,
        openVexStatus: vex?.status ?? null,
        openVexJustification: vex?.justification ?? null,
        openVexImpactStatement: vex?.impactStatement ?? null,
        suppressed,
        suppressionReason,
        sla,
      };

      if (suppressed) {
        suppressedFindings.push(finding);
      } else {
        activeFindings.push(finding);
      }
    }
  }

  // Sort active findings: actively exploited / earliest 24h deadline first, then severity
  const sevRank: Record<VulnerabilitySeverity, number> = {
    CRITICAL: 0,
    HIGH: 1,
    MEDIUM: 2,
    LOW: 3,
    UNKNOWN: 4,
  };
  activeFindings.sort((a, b) => {
    if (a.activelyExploited !== b.activelyExploited) return a.activelyExploited ? -1 : 1;
    if (a.sla.earlyWarningRemainingSeconds !== b.sla.earlyWarningRemainingSeconds) {
      return a.sla.earlyWarningRemainingSeconds - b.sla.earlyWarningRemainingSeconds;
    }
    return sevRank[a.severity] - sevRank[b.severity];
  });

  const activelyExploitedActive = activeFindings.filter((f) => f.activelyExploited);
  const criticalActive = activeFindings.filter((f) => f.severity === 'CRITICAL').length;
  const highActive = activeFindings.filter((f) => f.severity === 'HIGH').length;
  const enisa24hActionRequired = activelyExploitedActive.length > 0;

  const hasBlockingFinding = activeFindings.some(
    (f) => f.activelyExploited || blockSeverities.has(f.severity),
  );

  let gateVerdict: CraGateVerdict = 'PASS';
  if (hasBlockingFinding) {
    gateVerdict = 'BLOCK';
  } else if (activeFindings.length > 0 || warnings.length > 0) {
    gateVerdict = 'WARN';
  }

  const urgentFinding = activelyExploitedActive[0] ?? activeFindings[0] ?? null;
  const earliestDeadlines = urgentFinding
    ? {
        earlyWarning24h: urgentFinding.sla.earlyWarning24hDeadline,
        vulnerabilityNotification72h: urgentFinding.sla.vulnerabilityNotification72hDeadline,
        finalReport14d: urgentFinding.sla.finalReport14dDeadline,
        earliestRemainingSeconds: urgentFinding.sla.earlyWarningRemainingSeconds,
        earliestCountdown: urgentFinding.sla.earlyWarningCountdown,
        urgency: urgentFinding.sla.urgency as CraUrgency | 'NONE',
      }
    : {
        earlyWarning24h: null,
        vulnerabilityNotification72h: null,
        finalReport14d: null,
        earliestRemainingSeconds: null,
        earliestCountdown: null,
        urgency: 'NONE' as const,
      };

  const manufacturerName = options.manufacturerName?.trim() || 'Unspecified Manufacturer';
  const productName = options.productName?.trim() || parsedSbom.productName;
  const csirtMemberState = (options.csirtMemberState?.trim() || 'DE').toUpperCase();

  const mdLines: string[] = [
    '# EU CRA Article 14 — ENISA / CSIRT Early Warning Draft',
    '',
    `> **HUMAN SUBMISSION REQUIRED:** ${CRA_LEGAL_DISCLAIMER}`,
    '',
    `- **Product:** ${productName}${parsedSbom.productVersion ? ` v${parsedSbom.productVersion}` : ''}`,
    `- **Manufacturer:** ${manufacturerName} (Coordinator CSIRT: ${csirtMemberState})`,
    `- **Gate Verdict:** **${gateVerdict}** | **24h ENISA Required:** ${enisa24hActionRequired ? 'YES' : 'NO'}`,
    `- **Evaluated At (UTC):** ${evaluatedAt}`,
  ];

  if (earliestDeadlines.earlyWarning24h) {
    mdLines.push(
      `- **Stage 1 Early Warning (24h):** ${earliestDeadlines.earlyWarning24h} (${earliestDeadlines.earliestCountdown})`,
      `- **Stage 2 Vulnerability Notification (72h):** ${earliestDeadlines.vulnerabilityNotification72h}`,
      `- **Stage 3 Final Report (14d):** ${earliestDeadlines.finalReport14d}`,
    );
  }

  if (activeFindings.length > 0) {
    mdLines.push('', '## Active Unmitigated Findings');
    for (const f of activeFindings) {
      mdLines.push(
        `- **${f.cve ?? f.advisoryId}** (${f.severity}${f.activelyExploited ? ', ACTIVELY EXPLOITED / KEV' : ''}) — \`${f.componentPurl}\` | Fix: ${f.fixedVersion ?? 'Pending vendor patch'} | 24h Deadline: ${f.sla.earlyWarning24hDeadline}`,
      );
    }
  }

  const alertSeverity: 'CRITICAL' | 'WARNING' | 'OK' =
    gateVerdict === 'BLOCK' ? 'CRITICAL' : gateVerdict === 'WARN' ? 'WARNING' : 'OK';

  const alertTitle =
    gateVerdict === 'BLOCK'
      ? `[CRA BLOCK] ${enisa24hActionRequired ? '24h ENISA Early Warning Required' : 'Critical Vulnerability Blocked'} — ${productName}`
      : gateVerdict === 'WARN'
        ? `[CRA WARN] ${activeFindings.length} Active Advisory(ies) Require Triage — ${productName}`
        : `[CRA PASS] SBOM Clean (${suppressedFindings.length} OpenVEX mitigated) — ${productName}`;

  const alertSummary =
    gateVerdict === 'BLOCK'
      ? `${activelyExploitedActive.length} actively exploited (KEV) and ${activeFindings.length} total active finding(s). Earliest 24h ENISA deadline: ${earliestDeadlines.earlyWarning24h ?? 'N/A'} (${earliestDeadlines.earliestCountdown ?? 'N/A'}).`
      : gateVerdict === 'WARN'
        ? `${activeFindings.length} non-blocking active finding(s), ${suppressedFindings.length} suppressed via OpenVEX. Schedule patch & 72h/14d tracking.`
        : `0 active findings across ${parsedSbom.components.length} CycloneDX ${parsedSbom.specVersion} component(s) (${suppressedFindings.length} mitigated via OpenVEX).`;

  const recommendedAction =
    gateVerdict === 'BLOCK'
      ? 'Halt release promotion, notify designated security officer immediately, and prepare manual ENISA SRP Stage 1 Early Warning submission within 24h.'
      : gateVerdict === 'WARN'
        ? 'Create engineering triage ticket (Linear/Jira), verify exploitability, and publish updated OpenVEX or patched release.'
        : 'Proceed with release pipeline and archive the deterministic SHA-256 audit hash.';

  const auditPreimage = JSON.stringify({
    gateVerdict,
    enisa24hActionRequired,
    evaluatedAt,
    serialNumber: parsedSbom.serialNumber,
    productName,
    activeIds: activeFindings.map((f) => `${f.advisoryId}:${f.componentPurl}:${f.sla.earlyWarning24hDeadline}`),
    suppressedIds: suppressedFindings.map((f) => `${f.advisoryId}:${f.componentPurl}:${f.openVexStatus}`),
  });
  const auditHash = createHash('sha256').update(auditPreimage).digest('hex');

  return {
    gateVerdict,
    enisa24hActionRequired,
    evaluatedAt,
    sbomMetadata: {
      bomFormat: parsedSbom.bomFormat,
      specVersion: parsedSbom.specVersion,
      serialNumber: parsedSbom.serialNumber,
      productName,
      productVersion: parsedSbom.productVersion,
      componentCount: parsedSbom.components.length,
    },
    counts: {
      totalComponents: parsedSbom.components.length,
      matchedFindings: activeFindings.length + suppressedFindings.length,
      activeFindings: activeFindings.length,
      suppressedByOpenVex: suppressedFindings.length,
      activelyExploitedActive: activelyExploitedActive.length,
      criticalActive,
      highActive,
    },
    earliestDeadlines,
    activeFindings,
    suppressedFindings,
    warnings,
    enisaEarlyWarningDraft: {
      legalDisclaimer: CRA_LEGAL_DISCLAIMER,
      humanSubmissionRequired: true,
      statutoryBasis:
        'Regulation (EU) 2024/2847 (Cyber Resilience Act) — Article 14(1)–(2) (effective 11 September 2026)',
      manufacturerName,
      csirtMemberState,
      productName,
      generatedAt: evaluatedAt,
      blockingFindingsCount: activelyExploitedActive.length,
      markdownSummary: mdLines.join('\n'),
    },
    alertPayload: {
      severity: alertSeverity,
      title: alertTitle,
      summary: alertSummary,
      recommendedAction,
      slackText: `*${alertTitle}*\n${alertSummary}\n_Action:_ ${recommendedAction}`,
    },
    auditHash,
  };
}
