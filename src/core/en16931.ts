/**
 * En16931EInvoice — Core Germany 01/01/2027 XRechnung 3.0.2 & EN 16931 UN/CEFACT CII Engine.
 *
 * Key engineering guarantees:
 * - Zero external runtime dependencies (pure TypeScript + Node.js built-ins)
 * - BigInt cent-exact integer arithmetic (0 IEEE-754 floating-point drift; detects 1-cent tamper)
 * - Supports Invoice (TypeCode 380) & Credit Note (TypeCode 381) with preceding invoice ref (BT-25)
 * - Strict KoSIT Leitweg-ID ISO 7064 Mod 97-10 & ISO 13616 IBAN Mod-97 checksum validation
 * - Full EU Reverse Charge (AE), Intra-Community (K), Standard (S), Exempt (E), Export (G), Zero (Z)
 * - Independent raw CII XML validator enforcing EN 16931 (BR-CO-10..BR-CO-18, BR-CO-15) & BR-DE rules
 */

import { createHash } from 'node:crypto';
import { isValidIban } from './redactor';
import {
  findByPath,
  findChild,
  findChildren,
  parseXmlStrict,
  textByPath,
  XmlParseError,
} from './xml-parser';

export const XRECHNUNG_3_0_GUIDELINE_ID =
  'urn:cen.eu:en16931:2017#compliant#urn:xeinkauf.de:kosit:xrechnung_3.0';
export const EN16931_CII_GUIDELINE_ID = 'urn:cen.eu:en16931:2017';
export const PEPPOL_BUSINESS_PROCESS_ID =
  'urn:fdc:peppol.eu:2017:poacc:billing:01:1.0';

export type EinvoiceProfile = 'XRECHNUNG_3_0' | 'EN16931_CII';
export type InvoiceTypeCode = '380' | '381' | '384' | '389' | '326';
export type VatCategoryCode = 'S' | 'AE' | 'K' | 'E' | 'Z' | 'G' | 'O';

export interface PostalAddressInput {
  line1: string;
  line2?: string;
  city: string;
  postalCode: string;
  countryCode: string;
  subdivision?: string;
}

export interface TradeContactInput {
  name: string;
  phone: string;
  email: string;
}

export interface ElectronicAddressInput {
  schemeId: string;
  value: string;
}

export interface PartyInput {
  name: string;
  tradingName?: string;
  vatId?: string;
  taxRegistrationId?: string;
  legalRegistrationId?: string;
  address: PostalAddressInput;
  contact?: TradeContactInput;
  electronicAddress?: ElectronicAddressInput;
}

export interface PaymentMeansInput {
  typeCode: string; // '58' SEPA credit transfer, '30' credit transfer, '48' card, etc.
  information?: string;
  paymentReference?: string;
  iban?: string;
  bic?: string;
  accountName?: string;
}

export interface AllowanceChargeInput {
  isCharge: boolean;
  amount: string | number; // Decimal EUR/currency string or number -> parsed via BigInt
  reason?: string;
  reasonCode?: string;
  vatCategoryCode?: VatCategoryCode;
  vatRatePercent?: string | number;
}

export interface InvoiceLineInput {
  id: string;
  name: string;
  description?: string;
  quantity: string | number;
  unitCode: string; // UN/ECE Rec 20, e.g. 'HUR', 'C62', 'DAY', 'MON'
  netUnitPrice: string | number;
  vatCategoryCode: VatCategoryCode;
  vatRatePercent: string | number;
  lineAllowancesCharges?: Array<{
    isCharge: boolean;
    amount: string | number;
    reason?: string;
    reasonCode?: string;
  }>;
  note?: string;
}

export interface PrecedingInvoiceInput {
  invoiceNumber: string;
  issueDate?: string;
}

export interface InvoiceInput {
  profile?: EinvoiceProfile;
  invoiceNumber: string;
  typeCode: InvoiceTypeCode;
  issueDate: string; // YYYY-MM-DD
  deliveryDate: string; // YYYY-MM-DD
  dueDate?: string; // YYYY-MM-DD
  currencyCode: string; // ISO 4217 e.g. 'EUR'
  buyerReference: string; // BT-10 (Leitweg-ID for German B2G or routing reference)
  orderReference?: string;
  contractReference?: string;
  paymentTermsDescription?: string;
  seller: PartyInput;
  buyer: PartyInput;
  paymentMeans: PaymentMeansInput;
  lines: InvoiceLineInput[];
  documentAllowances?: AllowanceChargeInput[];
  documentCharges?: AllowanceChargeInput[];
  prepaidAmount?: string | number;
  roundingAmount?: string | number;
  precedingInvoices?: PrecedingInvoiceInput[];
  notes?: Array<{ subjectCode?: string; content: string }>;
}

export interface ComputedTaxBreakdown {
  categoryCode: VatCategoryCode;
  ratePercent: string;
  basisCents: bigint;
  taxCents: bigint;
  basisAmount: string;
  taxAmount: string;
  exemptionReason?: string;
  exemptionReasonCode?: string;
}

export interface ComputedTotals {
  lineTotalCents: bigint;
  allowanceTotalCents: bigint;
  chargeTotalCents: bigint;
  taxBasisTotalCents: bigint;
  taxTotalCents: bigint;
  grandTotalCents: bigint;
  prepaidCents: bigint;
  roundingCents: bigint;
  duePayableCents: bigint;
  lineTotalAmount: string;
  allowanceTotalAmount: string;
  chargeTotalAmount: string;
  taxBasisTotalAmount: string;
  taxTotalAmount: string;
  grandTotalAmount: string;
  prepaidAmount: string;
  roundingAmount: string;
  duePayableAmount: string;
}

export interface ValidationViolation {
  code: string;
  severity: 'ERROR' | 'WARNING';
  field: string;
  bt?: string;
  message: string;
}

export interface XmlValidationResult {
  valid: boolean;
  verdict: 'VALID' | 'INVALID';
  profileDetected: EinvoiceProfile | 'UNKNOWN';
  summary: {
    invoiceNumber: string | null;
    typeCode: string | null;
    issueDate: string | null;
    currencyCode: string | null;
    buyerReference: string | null;
    sellerName: string | null;
    buyerName: string | null;
    lineCount: number;
    taxBasisTotal: string | null;
    taxTotal: string | null;
    grandTotal: string | null;
    duePayable: string | null;
  };
  errorCount: number;
  warningCount: number;
  checkedRulesCount: number;
  violatedRuleCodes: string[];
  violations: ValidationViolation[];
  warnings: ValidationViolation[];
  xmlSha256: string;
}

export interface GenerateEinvoiceResult {
  valid: boolean;
  profile: EinvoiceProfile;
  typeCode: InvoiceTypeCode;
  invoiceNumber: string;
  currencyCode: string;
  totals: {
    lineTotalAmount: string;
    allowanceTotalAmount: string;
    chargeTotalAmount: string;
    taxBasisTotalAmount: string;
    taxTotalAmount: string;
    grandTotalAmount: string;
    prepaidAmount: string;
    roundingAmount: string;
    duePayableAmount: string;
  };
  taxBreakdowns: Array<{
    categoryCode: VatCategoryCode;
    ratePercent: string;
    basisAmount: string;
    taxAmount: string;
    exemptionReason?: string;
    exemptionReasonCode?: string;
  }>;
  xml: string;
  xmlSha256: string;
  validation: XmlValidationResult;
}

const ISO_4217_CURRENCIES = new Set<string>([
  'EUR', 'USD', 'GBP', 'CHF', 'PLN', 'CZK', 'DKK', 'SEK', 'NOK',
  'HUF', 'RON', 'BGN', 'CAD', 'AUD', 'JPY', 'CNY', 'SGD', 'VND',
]);

const EU_MEMBER_STATES = new Set<string>([
  'AT', 'BE', 'BG', 'CY', 'CZ', 'DE', 'DK', 'EE', 'EL', 'ES',
  'FI', 'FR', 'GR', 'HR', 'HU', 'IE', 'IT', 'LT', 'LU', 'LV',
  'MT', 'NL', 'PL', 'PT', 'RO', 'SE', 'SI', 'SK',
]);

const ISO_3166_ALPHA2 = new Set<string>([
  ...EU_MEMBER_STATES,
  'GB', 'XI', 'CH', 'NO', 'IS', 'LI', 'US', 'CA', 'AU', 'JP',
  'CN', 'SG', 'VN', 'KR', 'IN', 'BR', 'MX', 'NZ', 'AE', 'TR', 'UA',
]);

const ALLOWED_TYPE_CODES = new Set<string>(['326', '380', '381', '384', '389', '875', '876', '877']);
const ALLOWED_VAT_CATEGORIES = new Set<string>(['S', 'AE', 'K', 'E', 'Z', 'G', 'O']);

const EU_VAT_PATTERNS: Readonly<Record<string, RegExp>> = {
  AT: /^ATU\d{8}$/,
  BE: /^BE[01]\d{9}$/,
  BG: /^BG\d{9,10}$/,
  CY: /^CY\d{8}[A-Z]$/,
  CZ: /^CZ\d{8,10}$/,
  DE: /^DE\d{9}$/,
  DK: /^DK\d{8}$/,
  EE: /^EE\d{9}$/,
  EL: /^EL\d{9}$/,
  ES: /^ES[A-Z0-9]\d{7}[A-Z0-9]$/,
  FI: /^FI\d{8}$/,
  FR: /^FR[A-HJ-NP-Z0-9]{2}\d{9}$/,
  HR: /^HR\d{11}$/,
  HU: /^HU\d{8}$/,
  IE: /^IE(?:\d{7}[A-Z]{1,2}|\d[A-Z+*]\d{5}[A-Z])$/,
  IT: /^IT\d{11}$/,
  LT: /^LT(?:\d{9}|\d{12})$/,
  LU: /^LU\d{8}$/,
  LV: /^LV\d{11}$/,
  MT: /^MT\d{8}$/,
  NL: /^NL\d{9}B\d{2}$/,
  PL: /^PL\d{10}$/,
  PT: /^PT\d{9}$/,
  RO: /^RO\d{2,10}$/,
  SE: /^SE\d{12}$/,
  SI: /^SI\d{8}$/,
  SK: /^SK\d{10}$/,
  XI: /^XI(?:\d{9}|\d{12}|GD\d{3}|HA\d{3})$/,
};

// ============================================================================
// BigInt Exact Decimal Arithmetic (Zero Floating-Point Drift)
// ============================================================================

/**
 * Exact half-away-from-zero division for BigInt numerator / positive BigInt denominator.
 */
export function roundDivHalfAwayFromZero(numerator: bigint, denominator: bigint): bigint {
  if (denominator <= 0n) {
    throw new Error('Denominator must be positive.');
  }
  const sign = numerator < 0n ? -1n : 1n;
  const absNum = numerator < 0n ? -numerator : numerator;
  const quotient = absNum / denominator;
  const remainder = absNum % denominator;
  const rounded = remainder * 2n >= denominator ? quotient + 1n : quotient;
  return sign * rounded;
}

/**
 * Parses a decimal string or number into a scaled BigInt integer with `scale` decimal digits.
 * Pure string digit arithmetic: never introduces IEEE-754 binary fraction errors.
 */
export function parseScaledBigInt(value: string | number, scale: number): bigint {
  const raw = typeof value === 'number' ? value.toFixed(Math.max(scale + 2, 6)) : String(value).trim();
  const match = /^([+-])?(\d+)(?:\.(\d+))?$/.exec(raw);
  if (!match) {
    throw new Error(`Invalid decimal numeric value "${String(value)}".`);
  }
  const sign = match[1] === '-' ? -1n : 1n;
  const intPart = match[2]!;
  const fracPart = match[3] ?? '';

  const intBig = BigInt(intPart) * 10n ** BigInt(scale);
  if (fracPart.length === 0) {
    return sign * intBig;
  }

  if (fracPart.length <= scale) {
    const padded = fracPart.padEnd(scale, '0');
    return sign * (intBig + BigInt(padded));
  }

  // Round half-away-from-zero when extra fractional digits exist
  const kept = BigInt(fracPart.slice(0, scale) || '0');
  const nextDigit = Number(fracPart[scale]!);
  const carry = nextDigit >= 5 ? 1n : 0n;
  return sign * (intBig + kept + carry);
}

/**
 * Parses a strict monetary amount (at most 2 decimal places when strict=true) into exact BigInt cents.
 */
export function parseCentsBigInt(value: string | number, strictTwoDecimals = false): bigint {
  const raw = typeof value === 'number' ? value.toFixed(2) : String(value).trim();
  const match = /^([+-])?(\d+)(?:\.(\d+))?$/.exec(raw);
  if (!match) {
    throw new Error(`Invalid monetary amount "${String(value)}".`);
  }
  const frac = match[3] ?? '';
  if (strictTwoDecimals && frac.length > 2) {
    throw new Error(`Monetary amount "${raw}" exceeds 2 decimal places.`);
  }
  return parseScaledBigInt(raw, 2);
}

/**
 * Formats exact BigInt minor units (cents) as a 2-decimal string (e.g. 11900n -> "119.00", -50n -> "-0.50").
 */
export function formatCentsBigInt(cents: bigint): string {
  const sign = cents < 0n ? '-' : '';
  const abs = cents < 0n ? -cents : cents;
  const euros = abs / 100n;
  const rem = abs % 100n;
  return `${sign}${euros.toString()}.${rem.toString().padStart(2, '0')}`;
}

export function formatScaledBigInt(scaled: bigint, scale: number, minDecimals = 2): string {
  const sign = scaled < 0n ? '-' : '';
  const abs = scaled < 0n ? -scaled : scaled;
  const factor = 10n ** BigInt(scale);
  const whole = abs / factor;
  const frac = (abs % factor).toString().padStart(scale, '0');
  let trimmed = frac.replace(/0+$/, '');
  if (trimmed.length < minDecimals) {
    trimmed = trimmed.padEnd(minDecimals, '0');
  }
  return trimmed.length > 0 ? `${sign}${whole.toString()}.${trimmed}` : `${sign}${whole.toString()}`;
}

/**
 * Computes exact line net total in BigInt cents:
 * round2(quantity * netUnitPrice) + sum(lineCharges) - sum(lineAllowances).
 */
export function computeLineTotalCentsBigInt(line: InvoiceLineInput): bigint {
  const qtyScaled6 = parseScaledBigInt(line.quantity, 6);
  const priceScaled6 = parseScaledBigInt(line.netUnitPrice, 6);
  // qty(10^-6) * price(10^-6) = 10^-12; divide by 10^10 -> 10^-2 (cents)
  let total = roundDivHalfAwayFromZero(qtyScaled6 * priceScaled6, 10n ** 10n);

  for (const ac of line.lineAllowancesCharges ?? []) {
    const amt = parseCentsBigInt(ac.amount);
    total += ac.isCharge ? amt : -amt;
  }
  return total;
}

/**
 * Computes exact VAT in BigInt cents from basisCents and ratePercent (up to 2 decimals, e.g. "19.00" or "7.70").
 */
export function computeVatCentsBigInt(basisCents: bigint, ratePercent: string | number): bigint {
  const rateBasisPoints = parseScaledBigInt(ratePercent, 2); // 19.00% -> 1900n
  // basisCents * rateBasisPoints / 10000n -> cents
  return roundDivHalfAwayFromZero(basisCents * rateBasisPoints, 10000n);
}

// ============================================================================
// Regulatory Checksums: KoSIT Leitweg-ID Mod 97-10, EU VAT, ISO Dates
// ============================================================================

/**
 * KoSIT German Leitweg-ID format and ISO 7064 Mod 97-10 checksum validation.
 * Pattern: <2..12 digits>(-<1..30 alphanum>)?-<2 check digits>
 */
export function isValidLeitwegId(value: string): boolean {
  const match = /^(\d{2,12})(?:-([A-Za-z0-9]{1,30}))?-(\d{2})$/.exec(value.trim());
  if (!match) return false;
  const gross = match[1]!;
  const fine = (match[2] ?? '').toUpperCase();
  const providedCheck = BigInt(match[3]!);

  const payload = gross + fine;
  let numeric = '';
  for (const ch of payload) {
    const code = ch.charCodeAt(0);
    numeric += code >= 65 && code <= 90 ? String(code - 55) : ch;
  }
  const expected = 98n - (BigInt(`${numeric}00`) % 97n);
  return providedCheck === expected;
}

/**
 * Computes a valid KoSIT German Leitweg-ID with exact ISO 7064 Mod 97-10 check digits.
 */
export function computeLeitwegId(grossRouting: string, fineRouting?: string): string {
  const gross = grossRouting.trim();
  const fine = (fineRouting ?? '').trim().toUpperCase();
  if (!/^\d{2,12}$/.test(gross)) {
    throw new Error('Gross routing segment must be 2 to 12 digits.');
  }
  if (fine && !/^[A-Z0-9]{1,30}$/.test(fine)) {
    throw new Error('Fine routing segment must be 1 to 30 alphanumeric characters.');
  }
  const payload = `${gross}${fine}`;
  let numeric = '';
  for (const ch of payload) {
    const code = ch.charCodeAt(0);
    numeric += code >= 65 && code <= 90 ? String(code - 55) : ch;
  }
  const check = (98n - (BigInt(`${numeric}00`) % 97n)).toString().padStart(2, '0');
  return fine ? `${gross}-${fine}-${check}` : `${gross}-${check}`;
}

export function validateEuVatId(rawVat: string): { valid: boolean; normalized: string; reason?: string } {
  const clean = rawVat.replace(/[\s.-]+/g, '').toUpperCase();
  const normalized = clean.startsWith('GR') ? `EL${clean.slice(2)}` : clean;
  const prefix = normalized.slice(0, 2);
  const pattern = EU_VAT_PATTERNS[prefix];
  if (!pattern) {
    return { valid: false, normalized, reason: `Unsupported EU VAT country prefix "${prefix}".` };
  }
  if (!pattern.test(normalized)) {
    return { valid: false, normalized, reason: `VAT ID "${normalized}" does not match ${prefix} syntax.` };
  }
  return { valid: true, normalized };
}

export function isValidIsoDate(value: string): boolean {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value.trim());
  if (!m) return false;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
}

export function isValidCiiDate102(value: string): boolean {
  const m = /^(\d{4})(\d{2})(\d{2})$/.exec(value.trim());
  if (!m) return false;
  return isValidIsoDate(`${m[1]}-${m[2]}-${m[3]}`);
}

export function toCiiDate102(isoOrCiiDate: string): string {
  const cleaned = isoOrCiiDate.trim();
  if (isValidCiiDate102(cleaned)) return cleaned;
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(cleaned);
  if (!m || !isValidIsoDate(cleaned)) {
    throw new Error(`Invalid ISO date "${isoOrCiiDate}" (expected YYYY-MM-DD).`);
  }
  return `${m[1]}${m[2]}${m[3]}`;
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function defaultExemptionForCategory(cat: VatCategoryCode): {
  reason?: string;
  reasonCode?: string;
} {
  switch (cat) {
    case 'AE':
      return {
        reason: 'Steuerschuldnerschaft des Leistungsempfängers (Reverse Charge, § 13b UStG / Art. 196 MwStSystRL)',
        reasonCode: 'VATEX-EU-AE',
      };
    case 'K':
      return {
        reason: 'Steuerfreie innergemeinschaftliche Lieferung (§ 4 Nr. 1b UStG / Art. 138 MwStSystRL)',
        reasonCode: 'VATEX-EU-IC',
      };
    case 'E':
      return {
        reason: 'Steuerfrei gemäß § 19 UStG (Kleinunternehmerregelung) / VAT exempt',
        reasonCode: 'VATEX-EU-O',
      };
    case 'G':
      return {
        reason: 'Steuerfreie Ausfuhrlieferung außerhalb der EU (§ 4 Nr. 1a UStG)',
        reasonCode: 'VATEX-EU-G',
      };
    default:
      return {};
  }
}

// ============================================================================
// XRechnung 3.0.2 / EN 16931 CII XML Generator
// ============================================================================

export function generateEn16931Invoice(input: InvoiceInput): GenerateEinvoiceResult {
  const profile: EinvoiceProfile = input.profile ?? 'XRECHNUNG_3_0';
  const guidelineId =
    profile === 'XRECHNUNG_3_0' ? XRECHNUNG_3_0_GUIDELINE_ID : EN16931_CII_GUIDELINE_ID;

  if (!Array.isArray(input.lines) || input.lines.length === 0) {
    throw new Error('Invoice must contain at least one line item (BG-25 / BR-16).');
  }

  // 1. Compute exact BigInt line totals & VAT buckets
  const computedLines: Array<{
    line: InvoiceLineInput;
    lineTotalCents: bigint;
    rateBasisPoints: bigint;
    rateFormatted: string;
    qtyFormatted: string;
    priceFormatted: string;
  }> = [];

  const buckets = new Map<
    string,
    {
      categoryCode: VatCategoryCode;
      rateBasisPoints: bigint;
      rateFormatted: string;
      basisCents: bigint;
    }
  >();

  const addBucket = (cat: VatCategoryCode, rateInput: string | number, deltaCents: bigint) => {
    const effectiveRateBp = cat === 'S' ? parseScaledBigInt(rateInput, 2) : 0n;
    const rateFormatted = formatCentsBigInt(effectiveRateBp);
    const key = `${cat}:${rateFormatted}`;
    const existing = buckets.get(key);
    if (existing) {
      existing.basisCents += deltaCents;
    } else {
      buckets.set(key, {
        categoryCode: cat,
        rateBasisPoints: effectiveRateBp,
        rateFormatted,
        basisCents: deltaCents,
      });
    }
  };

  let lineTotalCents = 0n;
  for (const line of input.lines) {
    const lineCents = computeLineTotalCentsBigInt(line);
    const effRateBp = line.vatCategoryCode === 'S' ? parseScaledBigInt(line.vatRatePercent, 2) : 0n;
    const rateFormatted = formatCentsBigInt(effRateBp);
    const qtyFormatted = formatScaledBigInt(parseScaledBigInt(line.quantity, 4), 4, 2);
    const priceFormatted = formatScaledBigInt(parseScaledBigInt(line.netUnitPrice, 4), 4, 2);
    computedLines.push({
      line,
      lineTotalCents: lineCents,
      rateBasisPoints: effRateBp,
      rateFormatted,
      qtyFormatted,
      priceFormatted,
    });
    lineTotalCents += lineCents;
    addBucket(line.vatCategoryCode, line.vatRatePercent, lineCents);
  }

  let allowanceTotalCents = 0n;
  const docAllowances = (input.documentAllowances ?? []).map((a) => {
    const amt = parseCentsBigInt(a.amount);
    const cat = a.vatCategoryCode ?? 'S';
    const rateBp = cat === 'S' ? parseScaledBigInt(a.vatRatePercent ?? 0, 2) : 0n;
    allowanceTotalCents += amt;
    addBucket(cat, formatCentsBigInt(rateBp), -amt);
    return { ...a, isCharge: false, amountCents: amt, vatCategoryCode: cat, rateFormatted: formatCentsBigInt(rateBp) };
  });

  let chargeTotalCents = 0n;
  const docCharges = (input.documentCharges ?? []).map((c) => {
    const amt = parseCentsBigInt(c.amount);
    const cat = c.vatCategoryCode ?? 'S';
    const rateBp = cat === 'S' ? parseScaledBigInt(c.vatRatePercent ?? 0, 2) : 0n;
    chargeTotalCents += amt;
    addBucket(cat, formatCentsBigInt(rateBp), amt);
    return { ...c, isCharge: true, amountCents: amt, vatCategoryCode: cat, rateFormatted: formatCentsBigInt(rateBp) };
  });

  const taxBreakdowns: ComputedTaxBreakdown[] = [];
  let taxTotalCents = 0n;
  for (const bucket of buckets.values()) {
    const taxCents = computeVatCentsBigInt(bucket.basisCents, bucket.rateFormatted);
    taxTotalCents += taxCents;
    const defaults = defaultExemptionForCategory(bucket.categoryCode);
    taxBreakdowns.push({
      categoryCode: bucket.categoryCode,
      ratePercent: bucket.rateFormatted,
      basisCents: bucket.basisCents,
      taxCents,
      basisAmount: formatCentsBigInt(bucket.basisCents),
      taxAmount: formatCentsBigInt(taxCents),
      exemptionReason: defaults.reason,
      exemptionReasonCode: defaults.reasonCode,
    });
  }

  const taxBasisTotalCents = lineTotalCents - allowanceTotalCents + chargeTotalCents;
  const grandTotalCents = taxBasisTotalCents + taxTotalCents;
  const prepaidCents = input.prepaidAmount !== undefined ? parseCentsBigInt(input.prepaidAmount) : 0n;
  const roundingCents = input.roundingAmount !== undefined ? parseCentsBigInt(input.roundingAmount) : 0n;
  const duePayableCents = grandTotalCents - prepaidCents + roundingCents;

  const totals: ComputedTotals = {
    lineTotalCents,
    allowanceTotalCents,
    chargeTotalCents,
    taxBasisTotalCents,
    taxTotalCents,
    grandTotalCents,
    prepaidCents,
    roundingCents,
    duePayableCents,
    lineTotalAmount: formatCentsBigInt(lineTotalCents),
    allowanceTotalAmount: formatCentsBigInt(allowanceTotalCents),
    chargeTotalAmount: formatCentsBigInt(chargeTotalCents),
    taxBasisTotalAmount: formatCentsBigInt(taxBasisTotalCents),
    taxTotalAmount: formatCentsBigInt(taxTotalCents),
    grandTotalAmount: formatCentsBigInt(grandTotalCents),
    prepaidAmount: formatCentsBigInt(prepaidCents),
    roundingAmount: formatCentsBigInt(roundingCents),
    duePayableAmount: formatCentsBigInt(duePayableCents),
  };

  // 2. Render UN/CEFACT CII D16B XML in strict XSD sequence order
  const xmlLines: string[] = [];
  xmlLines.push('<?xml version="1.0" encoding="UTF-8"?>');
  xmlLines.push(
    '<rsm:CrossIndustryInvoice xmlns:rsm="urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100" xmlns:qdt="urn:un:unece:uncefact:data:standard:QualifiedDataType:100" xmlns:ram="urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:100" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:udt="urn:un:unece:uncefact:data:standard:UnqualifiedDataType:100">',
  );

  // BG-2 ExchangedDocumentContext
  xmlLines.push('  <rsm:ExchangedDocumentContext>');
  if (profile === 'XRECHNUNG_3_0') {
    xmlLines.push('    <ram:BusinessProcessSpecifiedDocumentContextParameter>');
    xmlLines.push(`      <ram:ID>${PEPPOL_BUSINESS_PROCESS_ID}</ram:ID>`);
    xmlLines.push('    </ram:BusinessProcessSpecifiedDocumentContextParameter>');
  }
  xmlLines.push('    <ram:GuidelineSpecifiedDocumentContextParameter>');
  xmlLines.push(`      <ram:ID>${guidelineId}</ram:ID>`);
  xmlLines.push('    </ram:GuidelineSpecifiedDocumentContextParameter>');
  xmlLines.push('  </rsm:ExchangedDocumentContext>');

  // ExchangedDocument (BT-1, BT-2, BT-3, BG-1)
  xmlLines.push('  <rsm:ExchangedDocument>');
  xmlLines.push(`    <ram:ID>${escapeXml(input.invoiceNumber)}</ram:ID>`);
  xmlLines.push(`    <ram:TypeCode>${escapeXml(input.typeCode)}</ram:TypeCode>`);
  xmlLines.push('    <ram:IssueDateTime>');
  xmlLines.push(`      <udt:DateTimeString format="102">${toCiiDate102(input.issueDate)}</udt:DateTimeString>`);
  xmlLines.push('    </ram:IssueDateTime>');
  for (const note of input.notes ?? []) {
    xmlLines.push('    <ram:IncludedNote>');
    xmlLines.push(`      <ram:Content>${escapeXml(note.content)}</ram:Content>`);
    if (note.subjectCode) {
      xmlLines.push(`      <ram:SubjectCode>${escapeXml(note.subjectCode)}</ram:SubjectCode>`);
    }
    xmlLines.push('    </ram:IncludedNote>');
  }
  xmlLines.push('  </rsm:ExchangedDocument>');

  // SupplyChainTradeTransaction
  xmlLines.push('  <rsm:SupplyChainTradeTransaction>');

  // (a) Line Items (BG-25)
  for (const item of computedLines) {
    const { line } = item;
    xmlLines.push('    <ram:IncludedSupplyChainTradeLineItem>');
    xmlLines.push('      <ram:AssociatedDocumentLineDocument>');
    xmlLines.push(`        <ram:LineID>${escapeXml(line.id)}</ram:LineID>`);
    if (line.note) {
      xmlLines.push('        <ram:IncludedNote>');
      xmlLines.push(`          <ram:Content>${escapeXml(line.note)}</ram:Content>`);
      xmlLines.push('        </ram:IncludedNote>');
    }
    xmlLines.push('      </ram:AssociatedDocumentLineDocument>');

    xmlLines.push('      <ram:SpecifiedTradeProduct>');
    xmlLines.push(`        <ram:Name>${escapeXml(line.name)}</ram:Name>`);
    if (line.description) {
      xmlLines.push(`        <ram:Description>${escapeXml(line.description)}</ram:Description>`);
    }
    xmlLines.push('      </ram:SpecifiedTradeProduct>');

    xmlLines.push('      <ram:SpecifiedLineTradeAgreement>');
    xmlLines.push('        <ram:NetPriceProductTradePrice>');
    xmlLines.push(`          <ram:ChargeAmount>${item.priceFormatted}</ram:ChargeAmount>`);
    xmlLines.push('        </ram:NetPriceProductTradePrice>');
    xmlLines.push('      </ram:SpecifiedLineTradeAgreement>');

    xmlLines.push('      <ram:SpecifiedLineTradeDelivery>');
    xmlLines.push(
      `        <ram:BilledQuantity unitCode="${escapeXml(line.unitCode)}">${item.qtyFormatted}</ram:BilledQuantity>`,
    );
    xmlLines.push('      </ram:SpecifiedLineTradeDelivery>');

    xmlLines.push('      <ram:SpecifiedLineTradeSettlement>');
    xmlLines.push('        <ram:ApplicableTradeTax>');
    xmlLines.push('          <ram:TypeCode>VAT</ram:TypeCode>');
    xmlLines.push(`          <ram:CategoryCode>${escapeXml(line.vatCategoryCode)}</ram:CategoryCode>`);
    if (line.vatCategoryCode !== 'O') {
      xmlLines.push(`          <ram:RateApplicablePercent>${item.rateFormatted}</ram:RateApplicablePercent>`);
    }
    xmlLines.push('        </ram:ApplicableTradeTax>');
    for (const lac of line.lineAllowancesCharges ?? []) {
      const amt = formatCentsBigInt(parseCentsBigInt(lac.amount));
      xmlLines.push('        <ram:SpecifiedTradeAllowanceCharge>');
      xmlLines.push(`          <ram:ChargeIndicator><udt:Indicator>${lac.isCharge ? 'true' : 'false'}</udt:Indicator></ram:ChargeIndicator>`);
      xmlLines.push(`          <ram:ActualAmount>${amt}</ram:ActualAmount>`);
      if (lac.reasonCode) xmlLines.push(`          <ram:ReasonCode>${escapeXml(lac.reasonCode)}</ram:ReasonCode>`);
      if (lac.reason) xmlLines.push(`          <ram:Reason>${escapeXml(lac.reason)}</ram:Reason>`);
      xmlLines.push('        </ram:SpecifiedTradeAllowanceCharge>');
    }
    xmlLines.push('        <ram:SpecifiedTradeSettlementLineMonetarySummation>');
    xmlLines.push(`          <ram:LineTotalAmount>${formatCentsBigInt(item.lineTotalCents)}</ram:LineTotalAmount>`);
    xmlLines.push('        </ram:SpecifiedTradeSettlementLineMonetarySummation>');
    xmlLines.push('      </ram:SpecifiedLineTradeSettlement>');
    xmlLines.push('    </ram:IncludedSupplyChainTradeLineItem>');
  }

  // (b) ApplicableHeaderTradeAgreement
  const renderParty = (tag: 'SellerTradeParty' | 'BuyerTradeParty', party: PartyInput) => {
    xmlLines.push(`      <ram:${tag}>`);
    xmlLines.push(`        <ram:Name>${escapeXml(party.name)}</ram:Name>`);
    if (party.legalRegistrationId || party.tradingName) {
      xmlLines.push('        <ram:SpecifiedLegalOrganization>');
      if (party.legalRegistrationId) {
        xmlLines.push(`          <ram:ID>${escapeXml(party.legalRegistrationId)}</ram:ID>`);
      }
      if (party.tradingName) {
        xmlLines.push(`          <ram:TradingBusinessName>${escapeXml(party.tradingName)}</ram:TradingBusinessName>`);
      }
      xmlLines.push('        </ram:SpecifiedLegalOrganization>');
    }
    if (party.contact) {
      xmlLines.push('        <ram:DefinedTradeContact>');
      xmlLines.push(`          <ram:PersonName>${escapeXml(party.contact.name)}</ram:PersonName>`);
      xmlLines.push('          <ram:TelephoneUniversalCommunication>');
      xmlLines.push(`            <ram:CompleteNumber>${escapeXml(party.contact.phone)}</ram:CompleteNumber>`);
      xmlLines.push('          </ram:TelephoneUniversalCommunication>');
      xmlLines.push('          <ram:EmailURIUniversalCommunication>');
      xmlLines.push(`            <ram:URIID>${escapeXml(party.contact.email)}</ram:URIID>`);
      xmlLines.push('          </ram:EmailURIUniversalCommunication>');
      xmlLines.push('        </ram:DefinedTradeContact>');
    }
    xmlLines.push('        <ram:PostalTradeAddress>');
    xmlLines.push(`          <ram:PostcodeCode>${escapeXml(party.address.postalCode)}</ram:PostcodeCode>`);
    xmlLines.push(`          <ram:LineOne>${escapeXml(party.address.line1)}</ram:LineOne>`);
    if (party.address.line2) {
      xmlLines.push(`          <ram:LineTwo>${escapeXml(party.address.line2)}</ram:LineTwo>`);
    }
    xmlLines.push(`          <ram:CityName>${escapeXml(party.address.city)}</ram:CityName>`);
    xmlLines.push(`          <ram:CountryID>${escapeXml(party.address.countryCode.toUpperCase())}</ram:CountryID>`);
    if (party.address.subdivision) {
      xmlLines.push(`          <ram:CountrySubDivisionName>${escapeXml(party.address.subdivision)}</ram:CountrySubDivisionName>`);
    }
    xmlLines.push('        </ram:PostalTradeAddress>');
    if (party.electronicAddress) {
      xmlLines.push('        <ram:URIUniversalCommunication>');
      xmlLines.push(
        `          <ram:URIID schemeID="${escapeXml(party.electronicAddress.schemeId)}">${escapeXml(party.electronicAddress.value)}</ram:URIID>`,
      );
      xmlLines.push('        </ram:URIUniversalCommunication>');
    }
    if (party.vatId) {
      xmlLines.push('        <ram:SpecifiedTaxRegistration>');
      xmlLines.push(`          <ram:ID schemeID="VA">${escapeXml(party.vatId.replace(/\s+/g, '').toUpperCase())}</ram:ID>`);
      xmlLines.push('        </ram:SpecifiedTaxRegistration>');
    }
    if (party.taxRegistrationId) {
      xmlLines.push('        <ram:SpecifiedTaxRegistration>');
      xmlLines.push(`          <ram:ID schemeID="FC">${escapeXml(party.taxRegistrationId)}</ram:ID>`);
      xmlLines.push('        </ram:SpecifiedTaxRegistration>');
    }
    xmlLines.push(`      </ram:${tag}>`);
  };

  xmlLines.push('    <ram:ApplicableHeaderTradeAgreement>');
  if (input.buyerReference) {
    xmlLines.push(`      <ram:BuyerReference>${escapeXml(input.buyerReference)}</ram:BuyerReference>`);
  }
  renderParty('SellerTradeParty', input.seller);
  renderParty('BuyerTradeParty', input.buyer);
  if (input.orderReference) {
    xmlLines.push('      <ram:BuyerOrderReferencedDocument>');
    xmlLines.push(`        <ram:IssuerAssignedID>${escapeXml(input.orderReference)}</ram:IssuerAssignedID>`);
    xmlLines.push('      </ram:BuyerOrderReferencedDocument>');
  }
  if (input.contractReference) {
    xmlLines.push('      <ram:ContractReferencedDocument>');
    xmlLines.push(`        <ram:IssuerAssignedID>${escapeXml(input.contractReference)}</ram:IssuerAssignedID>`);
    xmlLines.push('      </ram:ContractReferencedDocument>');
  }
  xmlLines.push('    </ram:ApplicableHeaderTradeAgreement>');

  // (c) ApplicableHeaderTradeDelivery (BG-13)
  xmlLines.push('    <ram:ApplicableHeaderTradeDelivery>');
  xmlLines.push('      <ram:ActualDeliverySupplyChainEvent>');
  xmlLines.push('        <ram:OccurrenceDateTime>');
  xmlLines.push(`          <udt:DateTimeString format="102">${toCiiDate102(input.deliveryDate)}</udt:DateTimeString>`);
  xmlLines.push('        </ram:OccurrenceDateTime>');
  xmlLines.push('      </ram:ActualDeliverySupplyChainEvent>');
  xmlLines.push('    </ram:ApplicableHeaderTradeDelivery>');

  // (d) ApplicableHeaderTradeSettlement (BG-19)
  const currency = input.currencyCode.toUpperCase();
  xmlLines.push('    <ram:ApplicableHeaderTradeSettlement>');
  if (input.paymentMeans.paymentReference) {
    xmlLines.push(`      <ram:PaymentReference>${escapeXml(input.paymentMeans.paymentReference)}</ram:PaymentReference>`);
  }
  xmlLines.push(`      <ram:InvoiceCurrencyCode>${escapeXml(currency)}</ram:InvoiceCurrencyCode>`);

  // PaymentMeans (BG-16)
  xmlLines.push('      <ram:SpecifiedTradeSettlementPaymentMeans>');
  xmlLines.push(`        <ram:TypeCode>${escapeXml(input.paymentMeans.typeCode)}</ram:TypeCode>`);
  if (input.paymentMeans.information) {
    xmlLines.push(`        <ram:Information>${escapeXml(input.paymentMeans.information)}</ram:Information>`);
  }
  if (input.paymentMeans.iban) {
    xmlLines.push('        <ram:PayeePartyCreditorFinancialAccount>');
    xmlLines.push(
      `          <ram:IBANID>${escapeXml(input.paymentMeans.iban.replace(/\s+/g, '').toUpperCase())}</ram:IBANID>`,
    );
    if (input.paymentMeans.accountName) {
      xmlLines.push(`          <ram:AccountName>${escapeXml(input.paymentMeans.accountName)}</ram:AccountName>`);
    }
    xmlLines.push('        </ram:PayeePartyCreditorFinancialAccount>');
  }
  if (input.paymentMeans.bic) {
    xmlLines.push('        <ram:PayeeSpecifiedCreditorFinancialInstitution>');
    xmlLines.push(
      `          <ram:BICID>${escapeXml(input.paymentMeans.bic.replace(/\s+/g, '').toUpperCase())}</ram:BICID>`,
    );
    xmlLines.push('        </ram:PayeeSpecifiedCreditorFinancialInstitution>');
  }
  xmlLines.push('      </ram:SpecifiedTradeSettlementPaymentMeans>');

  // ApplicableTradeTax (BG-23)
  for (const tb of taxBreakdowns) {
    xmlLines.push('      <ram:ApplicableTradeTax>');
    xmlLines.push(`        <ram:CalculatedAmount>${tb.taxAmount}</ram:CalculatedAmount>`);
    xmlLines.push('        <ram:TypeCode>VAT</ram:TypeCode>');
    if (tb.exemptionReason) {
      xmlLines.push(`        <ram:ExemptionReason>${escapeXml(tb.exemptionReason)}</ram:ExemptionReason>`);
    }
    xmlLines.push(`        <ram:BasisAmount>${tb.basisAmount}</ram:BasisAmount>`);
    xmlLines.push(`        <ram:CategoryCode>${escapeXml(tb.categoryCode)}</ram:CategoryCode>`);
    if (tb.exemptionReasonCode) {
      xmlLines.push(`        <ram:ExemptionReasonCode>${escapeXml(tb.exemptionReasonCode)}</ram:ExemptionReasonCode>`);
    }
    if (tb.categoryCode !== 'O') {
      xmlLines.push(`        <ram:RateApplicablePercent>${tb.ratePercent}</ram:RateApplicablePercent>`);
    }
    xmlLines.push('      </ram:ApplicableTradeTax>');
  }

  // Document-level Allowances & Charges (BG-20 / BG-21)
  for (const ac of [...docAllowances, ...docCharges]) {
    xmlLines.push('      <ram:SpecifiedTradeAllowanceCharge>');
    xmlLines.push(`        <ram:ChargeIndicator><udt:Indicator>${ac.isCharge ? 'true' : 'false'}</udt:Indicator></ram:ChargeIndicator>`);
    xmlLines.push(`        <ram:ActualAmount>${formatCentsBigInt(ac.amountCents)}</ram:ActualAmount>`);
    if (ac.reasonCode) xmlLines.push(`        <ram:ReasonCode>${escapeXml(ac.reasonCode)}</ram:ReasonCode>`);
    if (ac.reason) xmlLines.push(`        <ram:Reason>${escapeXml(ac.reason)}</ram:Reason>`);
    xmlLines.push('        <ram:CategoryTradeTax>');
    xmlLines.push('          <ram:TypeCode>VAT</ram:TypeCode>');
    xmlLines.push(`          <ram:CategoryCode>${escapeXml(ac.vatCategoryCode)}</ram:CategoryCode>`);
    if (ac.vatCategoryCode !== 'O') {
      xmlLines.push(`          <ram:RateApplicablePercent>${ac.rateFormatted}</ram:RateApplicablePercent>`);
    }
    xmlLines.push('        </ram:CategoryTradeTax>');
    xmlLines.push('      </ram:SpecifiedTradeAllowanceCharge>');
  }

  // Payment Terms (BT-9 / BT-20)
  if (input.dueDate || input.paymentTermsDescription) {
    xmlLines.push('      <ram:SpecifiedTradePaymentTerms>');
    if (input.paymentTermsDescription) {
      xmlLines.push(`        <ram:Description>${escapeXml(input.paymentTermsDescription)}</ram:Description>`);
    }
    if (input.dueDate) {
      xmlLines.push('        <ram:DueDateDateTime>');
      xmlLines.push(`          <udt:DateTimeString format="102">${toCiiDate102(input.dueDate)}</udt:DateTimeString>`);
      xmlLines.push('        </ram:DueDateDateTime>');
    }
    xmlLines.push('      </ram:SpecifiedTradePaymentTerms>');
  }

  // Monetary Summation (BG-22: BT-106..BT-115)
  xmlLines.push('      <ram:SpecifiedTradeSettlementHeaderMonetarySummation>');
  xmlLines.push(`        <ram:LineTotalAmount>${totals.lineTotalAmount}</ram:LineTotalAmount>`);
  if (totals.chargeTotalCents !== 0n) {
    xmlLines.push(`        <ram:ChargeTotalAmount>${totals.chargeTotalAmount}</ram:ChargeTotalAmount>`);
  }
  if (totals.allowanceTotalCents !== 0n) {
    xmlLines.push(`        <ram:AllowanceTotalAmount>${totals.allowanceTotalAmount}</ram:AllowanceTotalAmount>`);
  }
  xmlLines.push(`        <ram:TaxBasisTotalAmount>${totals.taxBasisTotalAmount}</ram:TaxBasisTotalAmount>`);
  xmlLines.push(
    `        <ram:TaxTotalAmount currencyID="${escapeXml(currency)}">${totals.taxTotalAmount}</ram:TaxTotalAmount>`,
  );
  if (totals.roundingCents !== 0n) {
    xmlLines.push(`        <ram:RoundingAmount>${totals.roundingAmount}</ram:RoundingAmount>`);
  }
  xmlLines.push(`        <ram:GrandTotalAmount>${totals.grandTotalAmount}</ram:GrandTotalAmount>`);
  if (totals.prepaidCents !== 0n) {
    xmlLines.push(`        <ram:TotalPrepaidAmount>${totals.prepaidAmount}</ram:TotalPrepaidAmount>`);
  }
  xmlLines.push(`        <ram:DuePayableAmount>${totals.duePayableAmount}</ram:DuePayableAmount>`);
  xmlLines.push('      </ram:SpecifiedTradeSettlementHeaderMonetarySummation>');

  // Preceding Invoice Reference (BG-3: BT-25 / BT-26 — required for Credit Notes 381)
  for (const prev of input.precedingInvoices ?? []) {
    xmlLines.push('      <ram:InvoiceReferencedDocument>');
    xmlLines.push(`        <ram:IssuerAssignedID>${escapeXml(prev.invoiceNumber)}</ram:IssuerAssignedID>`);
    if (prev.issueDate) {
      xmlLines.push('        <ram:FormattedIssueDateTime>');
      xmlLines.push(`          <qdt:DateTimeString format="102">${toCiiDate102(prev.issueDate)}</qdt:DateTimeString>`);
      xmlLines.push('        </ram:FormattedIssueDateTime>');
    }
    xmlLines.push('      </ram:InvoiceReferencedDocument>');
  }

  xmlLines.push('    </ram:ApplicableHeaderTradeSettlement>');
  xmlLines.push('  </rsm:SupplyChainTradeTransaction>');
  xmlLines.push('</rsm:CrossIndustryInvoice>');

  const xml = xmlLines.join('\n');
  const validation = validateEn16931Xml(xml, { expectedProfile: profile });

  return {
    valid: validation.valid,
    profile,
    typeCode: input.typeCode,
    invoiceNumber: input.invoiceNumber,
    currencyCode: currency,
    totals: {
      lineTotalAmount: totals.lineTotalAmount,
      allowanceTotalAmount: totals.allowanceTotalAmount,
      chargeTotalAmount: totals.chargeTotalAmount,
      taxBasisTotalAmount: totals.taxBasisTotalAmount,
      taxTotalAmount: totals.taxTotalAmount,
      grandTotalAmount: totals.grandTotalAmount,
      prepaidAmount: totals.prepaidAmount,
      roundingAmount: totals.roundingAmount,
      duePayableAmount: totals.duePayableAmount,
    },
    taxBreakdowns: taxBreakdowns.map((tb) => ({
      categoryCode: tb.categoryCode,
      ratePercent: tb.ratePercent,
      basisAmount: tb.basisAmount,
      taxAmount: tb.taxAmount,
      exemptionReason: tb.exemptionReason,
      exemptionReasonCode: tb.exemptionReasonCode,
    })),
    xml,
    xmlSha256: validation.xmlSha256,
    validation,
  };
}

// ============================================================================
// Strict Independent EN 16931 / XRechnung 3.0.2 CII XML Validator
// ============================================================================

export interface ValidateXmlOptions {
  expectedProfile?: EinvoiceProfile | 'AUTO';
  requireLeitwegId?: boolean;
}

export function validateEn16931Xml(
  rawXml: string,
  options: ValidateXmlOptions = {},
): XmlValidationResult {
  const xmlSha256 = createHash('sha256').update(rawXml ?? '', 'utf8').digest('hex');
  const violations: ValidationViolation[] = [];
  const warnings: ValidationViolation[] = [];
  let checkedRulesCount = 0;

  const fail = (code: string, field: string, message: string, bt?: string) => {
    violations.push({ code, severity: 'ERROR', field, bt, message });
  };
  const warn = (code: string, field: string, message: string, bt?: string) => {
    warnings.push({ code, severity: 'WARNING', field, bt, message });
  };
  const check = () => {
    checkedRulesCount += 1;
  };

  const emptySummary: XmlValidationResult['summary'] = {
    invoiceNumber: null,
    typeCode: null,
    issueDate: null,
    currencyCode: null,
    buyerReference: null,
    sellerName: null,
    buyerName: null,
    lineCount: 0,
    taxBasisTotal: null,
    taxTotal: null,
    grandTotal: null,
    duePayable: null,
  };

  let root;
  try {
    root = parseXmlStrict(rawXml);
  } catch (err) {
    const code = err instanceof XmlParseError ? err.code : 'XML_SYNTAX_ERROR';
    fail(code, 'xml', err instanceof Error ? err.message : String(err));
    return {
      valid: false,
      verdict: 'INVALID',
      profileDetected: 'UNKNOWN',
      summary: emptySummary,
      errorCount: violations.length,
      warningCount: warnings.length,
      checkedRulesCount: 1,
      violatedRuleCodes: violations.map((v) => v.code),
      violations,
      warnings,
      xmlSha256,
    };
  }

  check();
  if (root.localName !== 'CrossIndustryInvoice') {
    fail(
      'CII-ROOT-01',
      'root',
      `Expected UN/CEFACT CII root element "CrossIndustryInvoice", got "${root.name}".`,
    );
    return {
      valid: false,
      verdict: 'INVALID',
      profileDetected: 'UNKNOWN',
      summary: emptySummary,
      errorCount: violations.length,
      warningCount: warnings.length,
      checkedRulesCount,
      violatedRuleCodes: violations.map((v) => v.code),
      violations,
      warnings,
      xmlSha256,
    };
  }

  // 1. Specification / Profile (BT-24 / BR-01 / BR-DE-21)
  const guidelineId = textByPath(root, [
    'ExchangedDocumentContext',
    'GuidelineSpecifiedDocumentContextParameter',
    'ID',
  ]);
  check();
  if (!guidelineId) {
    fail('BR-01', 'GuidelineSpecifiedDocumentContextParameter.ID', 'Specification identifier (BT-24) is mandatory.', 'BT-24');
  }

  let profileDetected: EinvoiceProfile | 'UNKNOWN' = 'UNKNOWN';
  if (guidelineId?.includes('xrechnung_3.0')) {
    profileDetected = 'XRECHNUNG_3_0';
  } else if (guidelineId?.startsWith('urn:cen.eu:en16931:2017')) {
    profileDetected = 'EN16931_CII';
  }

  const enforceXRechnung =
    options.expectedProfile === 'XRECHNUNG_3_0' ||
    (options.expectedProfile !== 'EN16931_CII' && profileDetected === 'XRECHNUNG_3_0');

  if (options.expectedProfile === 'XRECHNUNG_3_0') {
    check();
    if (guidelineId !== XRECHNUNG_3_0_GUIDELINE_ID) {
      fail(
        'BR-DE-21',
        'GuidelineSpecifiedDocumentContextParameter.ID',
        `XRechnung 3.0.2 requires Specification ID "${XRECHNUNG_3_0_GUIDELINE_ID}", got "${guidelineId ?? ''}".`,
        'BT-24',
      );
    }
  }

  // 2. ExchangedDocument (BT-1, BT-2, BT-3)
  const docEl = findChild(root, 'ExchangedDocument');
  const invoiceNumber = textByPath(docEl, ['ID']) ?? null;
  const typeCode = textByPath(docEl, ['TypeCode']) ?? null;
  const issueDate102 = textByPath(docEl, ['IssueDateTime', 'DateTimeString']) ?? null;

  check();
  if (!invoiceNumber) {
    fail('BR-02', 'ExchangedDocument.ID', 'Invoice number (BT-1) must not be empty.', 'BT-1');
  }
  check();
  if (!issueDate102 || !isValidCiiDate102(issueDate102)) {
    fail('BR-03', 'ExchangedDocument.IssueDateTime', `Issue date (BT-2) "${issueDate102 ?? ''}" must be a valid YYYYMMDD CII format 102 date.`, 'BT-2');
  }
  check();
  if (!typeCode || !ALLOWED_TYPE_CODES.has(typeCode)) {
    fail('BR-04', 'ExchangedDocument.TypeCode', `Invoice TypeCode (BT-3) "${typeCode ?? ''}" is invalid.`, 'BT-3');
  }

  // 3. Transaction branches
  const txEl = findChild(root, 'SupplyChainTradeTransaction');
  const agreementEl = findChild(txEl, 'ApplicableHeaderTradeAgreement');
  const deliveryEl = findChild(txEl, 'ApplicableHeaderTradeDelivery');
  const settlementEl = findChild(txEl, 'ApplicableHeaderTradeSettlement');

  const buyerReference = textByPath(agreementEl, ['BuyerReference']) ?? null;
  const sellerEl = findChild(agreementEl, 'SellerTradeParty');
  const buyerEl = findChild(agreementEl, 'BuyerTradeParty');
  const sellerName = textByPath(sellerEl, ['Name']) ?? null;
  const buyerName = textByPath(buyerEl, ['Name']) ?? null;
  const currencyCode = textByPath(settlementEl, ['InvoiceCurrencyCode']) ?? null;

  check();
  if (!currencyCode || !ISO_4217_CURRENCIES.has(currencyCode.toUpperCase())) {
    fail('BR-05', 'InvoiceCurrencyCode', `Currency code (BT-5) "${currencyCode ?? ''}" is not a valid ISO 4217 code.`, 'BT-5');
  }

  // 4. Seller & Buyer parties (BR-06..BR-11, BR-DE-2, BR-DE-3, BR-DE-8, PEPPOL-EN16931-R010/R020)
  check();
  if (!sellerName) fail('BR-06', 'SellerTradeParty.Name', 'Seller name (BT-27) is mandatory.', 'BT-27');
  check();
  if (!buyerName) fail('BR-07', 'BuyerTradeParty.Name', 'Buyer name (BT-44) is mandatory.', 'BT-44');

  const sellerAddr = findChild(sellerEl, 'PostalTradeAddress');
  const buyerAddr = findChild(buyerEl, 'PostalTradeAddress');
  const sellerCountry = textByPath(sellerAddr, ['CountryID'])?.toUpperCase();
  const buyerCountry = textByPath(buyerAddr, ['CountryID'])?.toUpperCase();

  check();
  if (!sellerCountry || !ISO_3166_ALPHA2.has(sellerCountry)) {
    fail('BR-09', 'SellerTradeParty.PostalTradeAddress.CountryID', `Seller country (BT-40) "${sellerCountry ?? ''}" is invalid ISO 3166-1 alpha-2.`, 'BT-40');
  }
  check();
  if (!buyerCountry || !ISO_3166_ALPHA2.has(buyerCountry)) {
    fail('BR-11', 'BuyerTradeParty.PostalTradeAddress.CountryID', `Buyer country (BT-55) "${buyerCountry ?? ''}" is invalid ISO 3166-1 alpha-2.`, 'BT-55');
  }

  const sellerCity = textByPath(sellerAddr, ['CityName']);
  const sellerPostcode = textByPath(sellerAddr, ['PostcodeCode']);
  const buyerCity = textByPath(buyerAddr, ['CityName']);
  const buyerPostcode = textByPath(buyerAddr, ['PostcodeCode']);

  if (enforceXRechnung) {
    check();
    if (!sellerCity || !sellerPostcode) {
      fail('BR-DE-3', 'SellerTradeParty.PostalTradeAddress', 'XRechnung requires Seller city (BT-37) and postcode (BT-38).', 'BT-37/BT-38');
    }
    check();
    if (!buyerCity || !buyerPostcode) {
      fail('BR-DE-8', 'BuyerTradeParty.PostalTradeAddress', 'XRechnung requires Buyer city (BT-52) and postcode (BT-53).', 'BT-52/BT-53');
    }
  }

  // Seller VAT / Tax Registration
  const sellerTaxRegs = findChildren(sellerEl, 'SpecifiedTaxRegistration');
  let sellerVatId: string | undefined;
  let sellerTaxId: string | undefined;
  for (const reg of sellerTaxRegs) {
    const idEl = findChild(reg, 'ID');
    const scheme = idEl?.attributes['schemeID'];
    const val = idEl?.text.trim();
    if (!val) continue;
    if (scheme === 'VA') sellerVatId = val;
    else if (scheme === 'FC') sellerTaxId = val;
  }

  const buyerTaxRegs = findChildren(buyerEl, 'SpecifiedTaxRegistration');
  let buyerVatId: string | undefined;
  for (const reg of buyerTaxRegs) {
    const idEl = findChild(reg, 'ID');
    if (idEl?.attributes['schemeID'] === 'VA' && idEl.text.trim()) {
      buyerVatId = idEl.text.trim();
    }
  }

  if (sellerVatId) {
    check();
    const res = validateEuVatId(sellerVatId);
    if (!res.valid) {
      fail('BR-CO-09', 'SellerTradeParty.SpecifiedTaxRegistration', `Seller VAT ID (BT-31) "${sellerVatId}" is invalid: ${res.reason}`, 'BT-31');
    }
  } else if (!sellerTaxId) {
    check();
    fail('BR-S-02', 'SellerTradeParty.SpecifiedTaxRegistration', 'Seller must provide VAT ID (BT-31) or Tax Registration ID (BT-32).', 'BT-31/BT-32');
  }

  if (buyerVatId) {
    check();
    const res = validateEuVatId(buyerVatId);
    if (!res.valid) {
      fail('BR-CO-09-BUYER', 'BuyerTradeParty.SpecifiedTaxRegistration', `Buyer VAT ID (BT-48) "${buyerVatId}" is invalid: ${res.reason}`, 'BT-48');
    }
  }

  // Delivery date check
  const deliveryDate102 = textByPath(deliveryEl, [
    'ActualDeliverySupplyChainEvent',
    'OccurrenceDateTime',
    'DateTimeString',
  ]);
  if (deliveryDate102) {
    check();
    if (!isValidCiiDate102(deliveryDate102)) {
      fail('BR-DE-DELIVERY', 'ActualDeliverySupplyChainEvent', `Delivery date (BT-72) "${deliveryDate102}" is not a valid YYYYMMDD date.`, 'BT-72');
    }
  }

  // 5. German XRechnung 3.0.2 Rules (BR-DE-1, BR-DE-2, BR-DE-15, BR-DE-19, PEPPOL R010/R020)
  const paymentMeansEl = findChild(settlementEl, 'SpecifiedTradeSettlementPaymentMeans');
  const paymentTypeCode = textByPath(paymentMeansEl, ['TypeCode']);
  const paymentIban = textByPath(paymentMeansEl, ['PayeePartyCreditorFinancialAccount', 'IBANID']);

  if (enforceXRechnung) {
    check();
    if (!buyerReference) {
      fail('BR-DE-15', 'BuyerReference', 'XRechnung 3.0.2 requires BuyerReference / Leitweg-ID (BT-10).', 'BT-10');
    } else if (options.requireLeitwegId || /^\d{2,12}-/.test(buyerReference)) {
      check();
      if (!isValidLeitwegId(buyerReference)) {
        fail(
          'BR-DE-15-LEITWEG',
          'BuyerReference',
          `BuyerReference "${buyerReference}" fails KoSIT Leitweg-ID format or ISO 7064 Mod 97-10 check digit.`,
          'BT-10',
        );
      }
    }

    check();
    const contactEl = findChild(sellerEl, 'DefinedTradeContact');
    const contactName = textByPath(contactEl, ['PersonName']);
    const contactPhone = textByPath(contactEl, ['TelephoneUniversalCommunication', 'CompleteNumber']);
    const contactEmail = textByPath(contactEl, ['EmailURIUniversalCommunication', 'URIID']);
    if (!contactName || !contactPhone || !contactEmail) {
      fail('BR-DE-2', 'SellerTradeParty.DefinedTradeContact', 'XRechnung requires Seller Contact (BG-6: name, phone, email).', 'BG-6');
    }

    check();
    const sellerUriEl = findByPath(sellerEl, ['URIUniversalCommunication', 'URIID']);
    if (!sellerUriEl?.text.trim() || !sellerUriEl.attributes['schemeID']) {
      fail('PEPPOL-EN16931-R020', 'SellerTradeParty.URIUniversalCommunication', 'XRechnung 3.0.2 requires Seller Electronic Address (BT-34) with schemeID.', 'BT-34');
    }

    check();
    const buyerUriEl = findByPath(buyerEl, ['URIUniversalCommunication', 'URIID']);
    if (!buyerUriEl?.text.trim() || !buyerUriEl.attributes['schemeID']) {
      fail('PEPPOL-EN16931-R010', 'BuyerTradeParty.URIUniversalCommunication', 'XRechnung 3.0.2 requires Buyer Electronic Address (BT-49) with schemeID.', 'BT-49');
    }

    check();
    if (!paymentTypeCode) {
      fail('BR-DE-1', 'SpecifiedTradeSettlementPaymentMeans', 'XRechnung requires Payment Instructions (BG-16).', 'BG-16');
    }

    if (paymentTypeCode === '58' || paymentTypeCode === '30') {
      check();
      if (!paymentIban || !isValidIban(paymentIban)) {
        fail('BR-DE-19', 'PayeePartyCreditorFinancialAccount.IBANID', `SEPA/Credit Transfer (${paymentTypeCode}) requires a valid ISO 13616 Mod-97 IBAN (BT-84); got "${paymentIban ?? ''}".`, 'BT-84');
      }
    }
  } else if (paymentIban) {
    check();
    if (!isValidIban(paymentIban)) {
      fail('BR-IBAN', 'PayeePartyCreditorFinancialAccount.IBANID', `Invalid ISO 13616 Mod-97 IBAN "${paymentIban}".`, 'BT-84');
    }
  }

  // 6. Line Items & Exact BigInt Line Summation (BR-16, BR-21, BR-25, BR-CO-10)
  const lineEls = findChildren(txEl, 'IncludedSupplyChainTradeLineItem');
  check();
  if (lineEls.length === 0) {
    fail('BR-16', 'IncludedSupplyChainTradeLineItem', 'Invoice must contain at least one invoice line (BG-25).', 'BG-25');
  }

  const expectedBuckets = new Map<string, bigint>();
  const addExpBucket = (cat: string, rateRaw: string | undefined, delta: bigint) => {
    const rateBp = cat === 'S' && rateRaw ? parseScaledBigInt(rateRaw, 2) : 0n;
    const key = `${cat}:${formatCentsBigInt(rateBp)}`;
    expectedBuckets.set(key, (expectedBuckets.get(key) ?? 0n) + delta);
  };

  let sumLineTotalCents = 0n;
  const seenLineIds = new Set<string>();

  for (let idx = 0; idx < lineEls.length; idx += 1) {
    const lineEl = lineEls[idx]!;
    const lineId = textByPath(lineEl, ['AssociatedDocumentLineDocument', 'LineID']);
    const itemName = textByPath(lineEl, ['SpecifiedTradeProduct', 'Name']);
    const lineCat = textByPath(lineEl, ['SpecifiedLineTradeSettlement', 'ApplicableTradeTax', 'CategoryCode']);
    const lineRate = textByPath(lineEl, ['SpecifiedLineTradeSettlement', 'ApplicableTradeTax', 'RateApplicablePercent']);
    const lineTotalStr = textByPath(lineEl, [
      'SpecifiedLineTradeSettlement',
      'SpecifiedTradeSettlementLineMonetarySummation',
      'LineTotalAmount',
    ]);

    check();
    if (!lineId) {
      fail('BR-21', `lines[${idx}].LineID`, 'Line ID (BT-126) is mandatory.', 'BT-126');
    } else if (seenLineIds.has(lineId)) {
      fail('BR-21-DUP', `lines[${idx}].LineID`, `Duplicate Line ID "${lineId}".`, 'BT-126');
    } else {
      seenLineIds.add(lineId);
    }

    check();
    if (!itemName) {
      fail('BR-25', `lines[${idx}].Name`, 'Item name (BT-153) is mandatory.', 'BT-153');
    }

    check();
    if (!lineCat || !ALLOWED_VAT_CATEGORIES.has(lineCat)) {
      fail('BR-CO-04', `lines[${idx}].CategoryCode`, `Invalid line VAT category code "${lineCat ?? ''}".`, 'BT-151');
    }

    check();
    if (!lineTotalStr) {
      fail('BR-24', `lines[${idx}].LineTotalAmount`, 'Line net amount (BT-131) is mandatory.', 'BT-131');
    } else {
      try {
        const lineCents = parseCentsBigInt(lineTotalStr, true);
        sumLineTotalCents += lineCents;
        if (lineCat) addExpBucket(lineCat, lineRate, lineCents);
      } catch (err) {
        fail('BR-24-FMT', `lines[${idx}].LineTotalAmount`, err instanceof Error ? err.message : String(err), 'BT-131');
      }
    }
  }

  // Document-level Allowances & Charges (BG-20 / BG-21)
  const docAcEls = findChildren(settlementEl, 'SpecifiedTradeAllowanceCharge');
  let sumDocAllowancesCents = 0n;
  let sumDocChargesCents = 0n;
  for (let idx = 0; idx < docAcEls.length; idx += 1) {
    const acEl = docAcEls[idx]!;
    const indicator = textByPath(acEl, ['ChargeIndicator', 'Indicator'])?.toLowerCase();
    const amtStr = textByPath(acEl, ['ActualAmount']);
    const cat = textByPath(acEl, ['CategoryTradeTax', 'CategoryCode']) ?? 'S';
    const rate = textByPath(acEl, ['CategoryTradeTax', 'RateApplicablePercent']);
    if (!amtStr) continue;
    try {
      const amtCents = parseCentsBigInt(amtStr, true);
      if (indicator === 'true') {
        sumDocChargesCents += amtCents;
        addExpBucket(cat, rate, amtCents);
      } else {
        sumDocAllowancesCents += amtCents;
        addExpBucket(cat, rate, -amtCents);
      }
    } catch (err) {
      fail('BR-AC-FMT', `documentAllowanceCharge[${idx}]`, err instanceof Error ? err.message : String(err));
    }
  }

  // 7. VAT Breakdowns (BG-23: BR-CO-17, BR-CO-18, BR-S, BR-AE, BR-IC, BR-E, BR-G)
  const taxEls = findChildren(settlementEl, 'ApplicableTradeTax');
  check();
  if (taxEls.length === 0) {
    fail('BR-CO-18', 'ApplicableTradeTax', 'Invoice must contain at least one VAT breakdown (BG-23).', 'BG-23');
  }

  let sumTaxBreakdownTaxCents = 0n;
  let sumTaxBreakdownBasisCents = 0n;
  const seenBuckets = new Set<string>();

  for (let idx = 0; idx < taxEls.length; idx += 1) {
    const taxEl = taxEls[idx]!;
    const cat = textByPath(taxEl, ['CategoryCode']) ?? '';
    const rateStr = textByPath(taxEl, ['RateApplicablePercent']) ?? '0.00';
    const basisStr = textByPath(taxEl, ['BasisAmount']);
    const calcStr = textByPath(taxEl, ['CalculatedAmount']);
    const exemptReason = textByPath(taxEl, ['ExemptionReason']);
    const exemptCode = textByPath(taxEl, ['ExemptionReasonCode']);

    if (!ALLOWED_VAT_CATEGORIES.has(cat)) {
      fail('BR-CO-04', `ApplicableTradeTax[${idx}].CategoryCode`, `Invalid VAT category "${cat}".`, 'BT-118');
      continue;
    }

    let basisCents = 0n;
    let calcCents = 0n;
    let rateBp = 0n;
    try {
      basisCents = parseCentsBigInt(basisStr ?? '', true);
      calcCents = parseCentsBigInt(calcStr ?? '', true);
      rateBp = cat === 'O' ? 0n : parseScaledBigInt(rateStr, 2);
    } catch (err) {
      fail('BR-CO-17-FMT', `ApplicableTradeTax[${idx}]`, err instanceof Error ? err.message : String(err));
      continue;
    }

    const bucketKey = `${cat}:${formatCentsBigInt(cat === 'S' ? rateBp : 0n)}`;
    if (seenBuckets.has(bucketKey)) {
      fail('BR-CO-17-DUP', `ApplicableTradeTax[${idx}]`, `Duplicate VAT breakdown for ${bucketKey}.`, 'BG-23');
    }
    seenBuckets.add(bucketKey);

    // Check basis matches lines + charges - allowances
    check();
    const expectedBasis = expectedBuckets.get(bucketKey) ?? 0n;
    if (basisCents !== expectedBasis) {
      fail(
        'BR-S-08',
        `ApplicableTradeTax[${idx}].BasisAmount`,
        `VAT breakdown ${bucketKey} BasisAmount (${formatCentsBigInt(basisCents)}) != sum of matching lines/charges/allowances (${formatCentsBigInt(expectedBasis)}).`,
        'BT-116',
      );
    }

    // Check calculated tax exact cent math (BR-CO-17)
    check();
    const expectedTax = computeVatCentsBigInt(basisCents, formatCentsBigInt(rateBp));
    if (calcCents !== expectedTax) {
      fail(
        'BR-CO-17',
        `ApplicableTradeTax[${idx}].CalculatedAmount`,
        `VAT breakdown ${bucketKey} CalculatedAmount (${formatCentsBigInt(calcCents)}) != round2(BasisAmount * Rate / 100) (${formatCentsBigInt(expectedTax)}).`,
        'BT-117',
      );
    }

    // Category-specific rules
    check();
    if (cat === 'S') {
      if (rateBp <= 0n) {
        fail('BR-S-05', `ApplicableTradeTax[${idx}].RateApplicablePercent`, 'Standard VAT (Category S) must have RateApplicablePercent > 0.', 'BT-119');
      }
    } else if (cat === 'AE') {
      if (rateBp !== 0n || calcCents !== 0n) {
        fail('BR-AE-05', `ApplicableTradeTax[${idx}]`, 'Reverse Charge (Category AE) must have 0.00% rate and 0.00 CalculatedAmount.', 'BT-117/BT-119');
      }
      if (!sellerVatId || !buyerVatId) {
        fail('BR-AE-02', 'BuyerTradeParty.SpecifiedTaxRegistration', 'Reverse Charge (Category AE) requires BOTH Seller VAT ID (BT-31) and Buyer VAT ID (BT-48).', 'BT-31/BT-48');
      }
      if (!exemptReason && !exemptCode) {
        fail('BR-AE-10', `ApplicableTradeTax[${idx}].ExemptionReason`, 'Reverse Charge (Category AE) requires ExemptionReason (BT-120) or ExemptionReasonCode (BT-121).', 'BT-120/BT-121');
      }
    } else if (cat === 'K') {
      if (rateBp !== 0n || calcCents !== 0n) {
        fail('BR-IC-05', `ApplicableTradeTax[${idx}]`, 'Intra-Community supply (Category K) must have 0.00% rate and 0.00 tax.', 'BT-117/BT-119');
      }
      if (!sellerVatId || !buyerVatId) {
        fail('BR-IC-02', 'BuyerTradeParty.SpecifiedTaxRegistration', 'Intra-Community supply (Category K) requires BOTH Seller and Buyer VAT IDs.', 'BT-31/BT-48');
      }
      if (
        !sellerCountry ||
        !buyerCountry ||
        !EU_MEMBER_STATES.has(sellerCountry) ||
        !EU_MEMBER_STATES.has(buyerCountry) ||
        sellerCountry === buyerCountry
      ) {
        fail('BR-IC-11', 'BuyerTradeParty.PostalTradeAddress.CountryID', 'Intra-Community supply (Category K) requires two different EU member states.', 'BT-40/BT-55');
      }
      if (!exemptReason && !exemptCode) {
        fail('BR-IC-10', `ApplicableTradeTax[${idx}].ExemptionReason`, 'Intra-Community supply (Category K) requires VAT exemption reason.', 'BT-120/BT-121');
      }
    } else if (cat === 'E') {
      if (rateBp !== 0n || calcCents !== 0n) {
        fail('BR-E-05', `ApplicableTradeTax[${idx}]`, 'VAT Exempt (Category E) must have 0.00% rate and 0.00 tax.', 'BT-117/BT-119');
      }
      if (!exemptReason && !exemptCode) {
        fail('BR-E-10', `ApplicableTradeTax[${idx}].ExemptionReason`, 'VAT Exempt (Category E) requires VAT exemption reason.', 'BT-120/BT-121');
      }
    } else if (cat === 'G') {
      if (rateBp !== 0n || calcCents !== 0n) {
        fail('BR-G-05', `ApplicableTradeTax[${idx}]`, 'Export outside EU (Category G) must have 0.00% rate and 0.00 tax.', 'BT-117/BT-119');
      }
      if (!exemptReason && !exemptCode) {
        fail('BR-G-10', `ApplicableTradeTax[${idx}].ExemptionReason`, 'Export (Category G) requires VAT exemption reason.', 'BT-120/BT-121');
      }
    }

    sumTaxBreakdownTaxCents += calcCents;
    sumTaxBreakdownBasisCents += basisCents;
  }

  // 8. Monetary Summation Exact BigInt Cent Verification (BR-CO-10..BR-CO-16)
  const monEl = findChild(settlementEl, 'SpecifiedTradeSettlementHeaderMonetarySummation');
  const xmlLineTotal = textByPath(monEl, ['LineTotalAmount']);
  const xmlAllowanceTotal = textByPath(monEl, ['AllowanceTotalAmount']) ?? '0.00';
  const xmlChargeTotal = textByPath(monEl, ['ChargeTotalAmount']) ?? '0.00';
  const xmlTaxBasisTotal = textByPath(monEl, ['TaxBasisTotalAmount']);
  const xmlTaxTotal = textByPath(monEl, ['TaxTotalAmount']);
  const xmlGrandTotal = textByPath(monEl, ['GrandTotalAmount']);
  const xmlPrepaidTotal = textByPath(monEl, ['TotalPrepaidAmount']) ?? '0.00';
  const xmlRoundingTotal = textByPath(monEl, ['RoundingAmount']) ?? '0.00';
  const xmlDuePayable = textByPath(monEl, ['DuePayableAmount']);

  const parseSafeCents = (val: string | undefined, rule: string, field: string, bt: string): bigint | null => {
    if (val === undefined) {
      fail(rule, field, `Mandatory monetary field ${field} (${bt}) is missing.`, bt);
      return null;
    }
    try {
      return parseCentsBigInt(val, true);
    } catch (err) {
      fail(rule, field, err instanceof Error ? err.message : String(err), bt);
      return null;
    }
  };

  const cLineTotal = parseSafeCents(xmlLineTotal, 'BR-12', 'LineTotalAmount', 'BT-106');
  const cAllowanceTotal = parseSafeCents(xmlAllowanceTotal, 'BR-CO-11', 'AllowanceTotalAmount', 'BT-107') ?? 0n;
  const cChargeTotal = parseSafeCents(xmlChargeTotal, 'BR-CO-12', 'ChargeTotalAmount', 'BT-108') ?? 0n;
  const cTaxBasis = parseSafeCents(xmlTaxBasisTotal, 'BR-13', 'TaxBasisTotalAmount', 'BT-109');
  const cTaxTotal = parseSafeCents(xmlTaxTotal, 'BR-CO-14', 'TaxTotalAmount', 'BT-110');
  const cGrandTotal = parseSafeCents(xmlGrandTotal, 'BR-14', 'GrandTotalAmount', 'BT-112');
  const cPrepaid = parseSafeCents(xmlPrepaidTotal, 'BR-CO-16', 'TotalPrepaidAmount', 'BT-113') ?? 0n;
  const cRounding = parseSafeCents(xmlRoundingTotal, 'BR-CO-16', 'RoundingAmount', 'BT-114') ?? 0n;
  const cDuePayable = parseSafeCents(xmlDuePayable, 'BR-15', 'DuePayableAmount', 'BT-115');

  if (cLineTotal !== null) {
    check();
    if (cLineTotal !== sumLineTotalCents) {
      fail(
        'BR-CO-10',
        'LineTotalAmount',
        `BT-106 LineTotalAmount (${formatCentsBigInt(cLineTotal)}) != sum of line totals (${formatCentsBigInt(sumLineTotalCents)}).`,
        'BT-106',
      );
    }
  }

  check();
  if (cAllowanceTotal !== sumDocAllowancesCents) {
    fail(
      'BR-CO-11',
      'AllowanceTotalAmount',
      `BT-107 AllowanceTotalAmount (${formatCentsBigInt(cAllowanceTotal)}) != sum of document allowances (${formatCentsBigInt(sumDocAllowancesCents)}).`,
      'BT-107',
    );
  }

  check();
  if (cChargeTotal !== sumDocChargesCents) {
    fail(
      'BR-CO-12',
      'ChargeTotalAmount',
      `BT-108 ChargeTotalAmount (${formatCentsBigInt(cChargeTotal)}) != sum of document charges (${formatCentsBigInt(sumDocChargesCents)}).`,
      'BT-108',
    );
  }

  if (cLineTotal !== null && cTaxBasis !== null) {
    check();
    const expectedTaxBasis = cLineTotal - cAllowanceTotal + cChargeTotal;
    if (cTaxBasis !== expectedTaxBasis) {
      fail(
        'BR-CO-13',
        'TaxBasisTotalAmount',
        `BT-109 TaxBasisTotalAmount (${formatCentsBigInt(cTaxBasis)}) != BT-106 - BT-107 + BT-108 (${formatCentsBigInt(expectedTaxBasis)}).`,
        'BT-109',
      );
    }
    if (taxEls.length > 0 && cTaxBasis !== sumTaxBreakdownBasisCents) {
      fail(
        'BR-CO-13-BG23',
        'TaxBasisTotalAmount',
        `BT-109 TaxBasisTotalAmount (${formatCentsBigInt(cTaxBasis)}) != sum of BG-23 BasisAmounts (${formatCentsBigInt(sumTaxBreakdownBasisCents)}).`,
        'BT-109',
      );
    }
  }

  if (cTaxTotal !== null) {
    check();
    if (cTaxTotal !== sumTaxBreakdownTaxCents) {
      fail(
        'BR-CO-14',
        'TaxTotalAmount',
        `BT-110 TaxTotalAmount (${formatCentsBigInt(cTaxTotal)}) != sum of BG-23 CalculatedAmounts (${formatCentsBigInt(sumTaxBreakdownTaxCents)}).`,
        'BT-110',
      );
    }
  }

  // BR-CO-15: GrandTotalAmount (BT-112) == TaxBasisTotalAmount (BT-109) + TaxTotalAmount (BT-110)
  if (cTaxBasis !== null && cTaxTotal !== null && cGrandTotal !== null) {
    check();
    const expectedGrand = cTaxBasis + cTaxTotal;
    if (cGrandTotal !== expectedGrand) {
      fail(
        'BR-CO-15',
        'GrandTotalAmount',
        `BT-112 GrandTotalAmount (${formatCentsBigInt(cGrandTotal)}) != BT-109 + BT-110 (${formatCentsBigInt(expectedGrand)}).`,
        'BT-112',
      );
    }
  }

  // BR-CO-16: DuePayableAmount (BT-115) == GrandTotalAmount (BT-112) - Prepaid (BT-113) + Rounding (BT-114)
  if (cGrandTotal !== null && cDuePayable !== null) {
    check();
    const expectedDue = cGrandTotal - cPrepaid + cRounding;
    if (cDuePayable !== expectedDue) {
      fail(
        'BR-CO-16',
        'DuePayableAmount',
        `BT-115 DuePayableAmount (${formatCentsBigInt(cDuePayable)}) != BT-112 - BT-113 + BT-114 (${formatCentsBigInt(expectedDue)}).`,
        'BT-115',
      );
    }
  }

  // BR-CO-25: Payment due date (BT-9) or payment terms (BT-20) when DuePayable > 0
  const paymentTermsEl = findChild(settlementEl, 'SpecifiedTradePaymentTerms');
  const dueDate102 = textByPath(paymentTermsEl, ['DueDateDateTime', 'DateTimeString']);
  const paymentTermsDesc = textByPath(paymentTermsEl, ['Description']);
  if (cDuePayable !== null && cDuePayable > 0n) {
    check();
    if (!dueDate102 && !paymentTermsDesc) {
      fail(
        'BR-CO-25',
        'SpecifiedTradePaymentTerms',
        'When DuePayableAmount (BT-115) > 0, either DueDate (BT-9) or PaymentTerms (BT-20) must be provided.',
        'BT-9/BT-20',
      );
    }
  }

  // Credit Note (381) preceding invoice reference check
  if (typeCode === '381') {
    check();
    const prevRefs = findChildren(settlementEl, 'InvoiceReferencedDocument');
    if (prevRefs.length === 0) {
      warn(
        'BR-CN-REF',
        'InvoiceReferencedDocument',
        'Credit Note (TypeCode 381) should reference the original invoice (BG-3 / BT-25).',
        'BT-25',
      );
    } else {
      for (const ref of prevRefs) {
        if (!textByPath(ref, ['IssuerAssignedID'])) {
          fail('BR-55', 'InvoiceReferencedDocument.IssuerAssignedID', 'Preceding invoice number (BT-25) must not be empty.', 'BT-25');
        }
      }
    }
  }

  const valid = violations.length === 0;
  return {
    valid,
    verdict: valid ? 'VALID' : 'INVALID',
    profileDetected,
    summary: {
      invoiceNumber,
      typeCode,
      issueDate: issueDate102,
      currencyCode,
      buyerReference,
      sellerName,
      buyerName,
      lineCount: lineEls.length,
      taxBasisTotal: xmlTaxBasisTotal ?? null,
      taxTotal: xmlTaxTotal ?? null,
      grandTotal: xmlGrandTotal ?? null,
      duePayable: xmlDuePayable ?? null,
    },
    errorCount: violations.length,
    warningCount: warnings.length,
    checkedRulesCount,
    violatedRuleCodes: Array.from(new Set(violations.map((v) => v.code))),
    violations,
    warnings,
    xmlSha256,
  };
}
