import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  computeLeitwegId,
  GenerateEinvoiceResult,
  InvoiceInput,
  isValidLeitwegId,
  validateEn16931Xml,
  XmlValidationResult,
} from '../src/core/en16931';
import { En16931EInvoice } from '../src/nodes/En16931EInvoice/En16931EInvoice.node';
import { NodeOperationError } from '../src/types/n8n';
import { executeNodeWithMock } from './mock-n8n-harness';

function buildValidGermanInvoice(overrides: Partial<InvoiceInput> = {}): InvoiceInput {
  const validLeitweg = computeLeitwegId('04011000', '12345');
  return {
    profile: 'XRECHNUNG_3_0',
    invoiceNumber: 'RE-2027-0001',
    typeCode: '380',
    issueDate: '2027-01-15',
    deliveryDate: '2027-01-15',
    dueDate: '2027-02-14',
    currencyCode: 'EUR',
    buyerReference: validLeitweg,
    paymentTermsDescription: 'Zahlbar innerhalb von 30 Tagen netto.',
    seller: {
      name: 'VeriStack Automation GmbH',
      vatId: 'DE123456789',
      address: {
        line1: 'Friedrichstrasse 120',
        city: 'Berlin',
        postalCode: '10117',
        countryCode: 'DE',
      },
      contact: {
        name: 'Anna Weber',
        phone: '+49 30 5550100',
        email: 'billing@veristack-automation.de',
      },
      electronicAddress: {
        schemeId: 'EM',
        value: 'billing@veristack-automation.de',
      },
    },
    buyer: {
      name: 'Senatsverwaltung Berlin',
      vatId: 'DE987654321',
      address: {
        line1: 'Klosterstrasse 47',
        city: 'Berlin',
        postalCode: '10179',
        countryCode: 'DE',
      },
      electronicAddress: {
        schemeId: '0204',
        value: validLeitweg,
      },
    },
    paymentMeans: {
      typeCode: '58',
      paymentReference: 'RE-2027-0001',
      iban: 'DE89370400440532013000',
      bic: 'COBADEFFXXX',
      accountName: 'VeriStack Automation GmbH',
    },
    lines: [
      {
        id: '1',
        name: 'n8n Compliance Pipeline Implementation',
        quantity: '3',
        unitCode: 'HUR',
        netUnitPrice: '33.3333', // BigInt exact -> 100.00 EUR
        vatCategoryCode: 'S',
        vatRatePercent: '19',
      },
      {
        id: '2',
        name: 'Technical Compliance Manual (Print/Digital)',
        quantity: '2',
        unitCode: 'C62',
        netUnitPrice: '50.00', // 100.00 EUR @ 7%
        vatCategoryCode: 'S',
        vatRatePercent: '7',
      },
    ],
    ...overrides,
  };
}

describe('En16931EInvoice — XRechnung 3.0.2 & EN 16931 CII Node', () => {
  it('computes and validates KoSIT Leitweg-ID ISO 7064 Mod 97-10 check digits accurately', () => {
    const leitweg = computeLeitwegId('04011000', '12345');
    assert.equal(isValidLeitwegId(leitweg), true);

    const alphaLeitweg = computeLeitwegId('991', 'AB12CD');
    assert.equal(isValidLeitwegId(alphaLeitweg), true);

    // Tamper last check digit by 1
    const lastTwo = Number(leitweg.slice(-2));
    const wrongCheck = String((lastTwo + 1) % 97).padStart(2, '0');
    const badLeitweg = `${leitweg.slice(0, -2)}${wrongCheck}`;
    assert.equal(isValidLeitwegId(badLeitweg), false);
  });

  it('generates and independently validates XRechnung 3.0.2 Invoice (380) with BigInt cent-exact multi-rate VAT', async () => {
    const node = new En16931EInvoice();
    assert.equal(node.description.usableAsTool, true);

    const invoice = buildValidGermanInvoice({
      documentAllowances: [
        { isCharge: false, amount: '10.00', reason: 'Early adopter discount', vatCategoryCode: 'S', vatRatePercent: '19' },
      ],
      documentCharges: [
        { isCharge: true, amount: '5.00', reason: 'Onboarding setup', vatCategoryCode: 'S', vatRatePercent: '19' },
      ],
    });

    const genOutputs = await executeNodeWithMock(node, [{ json: invoice as never }], {
      operation: 'generate',
      profile: 'XRECHNUNG_3_0',
      invoiceJson: invoice,
      strictMode: true,
    });

    assert.equal(genOutputs.length, 1);
    const gen = genOutputs[0]!.json as unknown as GenerateEinvoiceResult;
    assert.equal(gen.valid, true);
    assert.equal(gen.typeCode, '380');
    // Line 1: 3 * 33.3333 = 100.00; Line 2: 2 * 50.00 = 100.00 -> LineTotal = 200.00
    // Allowance: 10.00, Charge: 5.00 -> TaxBasis = 195.00
    // 19% bucket: 100.00 - 10.00 + 5.00 = 95.00 -> tax = 18.05
    // 7% bucket: 100.00 -> tax = 7.00
    // TaxTotal = 25.05, GrandTotal = 220.05, DuePayable = 220.05
    assert.equal(gen.totals.lineTotalAmount, '200.00');
    assert.equal(gen.totals.allowanceTotalAmount, '10.00');
    assert.equal(gen.totals.chargeTotalAmount, '5.00');
    assert.equal(gen.totals.taxBasisTotalAmount, '195.00');
    assert.equal(gen.totals.taxTotalAmount, '25.05');
    assert.equal(gen.totals.grandTotalAmount, '220.05');
    assert.equal(gen.totals.duePayableAmount, '220.05');
    assert.match(gen.xml, /<ram:TypeCode>380<\/ram:TypeCode>/);
    assert.match(gen.xml, /urn:xeinkauf\.de:kosit:xrechnung_3\.0/);

    // Validate generated XML with independent validate operation + requireLeitwegId=true
    const valOutputs = await executeNodeWithMock(node, [{ json: { xml: gen.xml } }], {
      operation: 'validate',
      xmlInput: gen.xml,
      expectedProfile: 'XRECHNUNG_3_0',
      requireLeitwegId: true,
    });
    const val = valOutputs[0]!.json as unknown as XmlValidationResult;
    assert.equal(val.valid, true);
    assert.equal(val.verdict, 'VALID');
    assert.equal(val.errorCount, 0);
    assert.equal(val.summary.grandTotal, '220.05');
  });

  it('generates and validates XRechnung 3.0.2 Credit Note (381) referencing preceding invoice (BT-25)', async () => {
    const node = new En16931EInvoice();
    const creditNote = buildValidGermanInvoice({
      invoiceNumber: 'GS-2027-0001',
      typeCode: '381',
      precedingInvoices: [{ invoiceNumber: 'RE-2027-0001', issueDate: '2027-01-15' }],
      lines: [
        {
          id: '1',
          name: 'Partial Service Credit',
          quantity: '1',
          unitCode: 'C62',
          netUnitPrice: '100.00',
          vatCategoryCode: 'S',
          vatRatePercent: '19',
        },
      ],
    });

    const outputs = await executeNodeWithMock(node, [{ json: {} }], {
      operation: 'generate',
      profile: 'XRECHNUNG_3_0',
      invoiceJson: creditNote,
      strictMode: true,
    });
    const gen = outputs[0]!.json as unknown as GenerateEinvoiceResult;
    assert.equal(gen.valid, true);
    assert.equal(gen.typeCode, '381');
    assert.equal(gen.totals.grandTotalAmount, '119.00');
    assert.match(gen.xml, /<ram:TypeCode>381<\/ram:TypeCode>/);
    assert.match(gen.xml, /<ram:InvoiceReferencedDocument>/);
    assert.match(gen.xml, /<ram:IssuerAssignedID>RE-2027-0001<\/ram:IssuerAssignedID>/);
  });

  it('supports EU Reverse Charge (AE) with automatic VATEX-EU-AE exemption and rejects missing Buyer VAT ID (BR-AE-02)', async () => {
    const node = new En16931EInvoice();
    const rcInvoice = buildValidGermanInvoice({
      invoiceNumber: 'RE-2027-RC-01',
      buyerReference: 'PO-FR-2027-88',
      buyer: {
        name: 'Atelier Automatisierung SAS',
        vatId: 'FR40303265045',
        address: {
          line1: '10 Rue de Rivoli',
          city: 'Paris',
          postalCode: '75004',
          countryCode: 'FR',
        },
        electronicAddress: {
          schemeId: 'EM',
          value: 'ap@atelier-fr.example',
        },
      },
      lines: [
        {
          id: '1',
          name: 'Cross-Border SaaS Engineering Consulting',
          quantity: '10',
          unitCode: 'HUR',
          netUnitPrice: '150.00',
          vatCategoryCode: 'AE',
          vatRatePercent: '0',
        },
      ],
    });

    const outputs = await executeNodeWithMock(node, [{ json: {} }], {
      operation: 'generate',
      profile: 'XRECHNUNG_3_0',
      invoiceJson: rcInvoice,
      strictMode: true,
    });
    const gen = outputs[0]!.json as unknown as GenerateEinvoiceResult;
    assert.equal(gen.valid, true);
    assert.equal(gen.totals.taxBasisTotalAmount, '1500.00');
    assert.equal(gen.totals.taxTotalAmount, '0.00');
    assert.equal(gen.totals.grandTotalAmount, '1500.00');
    assert.equal(gen.taxBreakdowns[0]!.categoryCode, 'AE');
    assert.equal(gen.taxBreakdowns[0]!.exemptionReasonCode, 'VATEX-EU-AE');
    assert.match(gen.xml, /<ram:ExemptionReasonCode>VATEX-EU-AE<\/ram:ExemptionReasonCode>/);

    // Missing Buyer VAT ID for Reverse Charge must fail BR-AE-02
    const invalidRc = buildValidGermanInvoice({
      buyerReference: 'PO-FR-MISSING-VAT',
      buyer: {
        ...rcInvoice.buyer,
        vatId: undefined,
      },
      lines: rcInvoice.lines,
    });
    const invalidOut = await executeNodeWithMock(node, [{ json: {} }], {
      operation: 'generate',
      profile: 'XRECHNUNG_3_0',
      invoiceJson: invalidRc,
      strictMode: false,
    });
    const invalidRes = invalidOut[0]!.json as unknown as GenerateEinvoiceResult;
    assert.equal(invalidRes.valid, false);
    assert.ok(invalidRes.validation.violatedRuleCodes.includes('BR-AE-02'));
  });

  it('detects 1-cent tamper in GrandTotalAmount (BR-CO-15), DuePayable (BR-CO-16), and TaxTotal (BR-CO-14/BR-CO-17)', async () => {
    const node = new En16931EInvoice();
    const baseInvoice = buildValidGermanInvoice({
      lines: [
        {
          id: '1',
          name: 'Annual License',
          quantity: '1',
          unitCode: 'C62',
          netUnitPrice: '100.00',
          vatCategoryCode: 'S',
          vatRatePercent: '19',
        },
      ],
    });
    const genOut = await executeNodeWithMock(node, [{ json: {} }], {
      operation: 'generate',
      profile: 'XRECHNUNG_3_0',
      invoiceJson: baseInvoice,
    });
    const validXml = (genOut[0]!.json as unknown as GenerateEinvoiceResult).xml;

    // 1. Tamper GrandTotalAmount by +0.01 EUR (119.00 -> 119.01) AND keep DuePayable at 119.01 -> triggers BR-CO-15!
    const tamperedGrandXml = validXml
      .replace('<ram:GrandTotalAmount>119.00</ram:GrandTotalAmount>', '<ram:GrandTotalAmount>119.01</ram:GrandTotalAmount>')
      .replace('<ram:DuePayableAmount>119.00</ram:DuePayableAmount>', '<ram:DuePayableAmount>119.01</ram:DuePayableAmount>');

    const valOut1 = await executeNodeWithMock(node, [{ json: {} }], {
      operation: 'validate',
      xmlInput: tamperedGrandXml,
      expectedProfile: 'XRECHNUNG_3_0',
    });
    const val1 = valOut1[0]!.json as unknown as XmlValidationResult;
    assert.equal(val1.valid, false);
    assert.equal(val1.verdict, 'INVALID');
    assert.ok(val1.violatedRuleCodes.includes('BR-CO-15'), `Expected BR-CO-15, got ${val1.violatedRuleCodes.join(', ')}`);

    // 2. Tamper CalculatedAmount by +0.01 EUR (19.00 -> 19.01) -> triggers BR-CO-17 and BR-CO-14!
    const tamperedTaxXml = validXml.replace(
      '<ram:CalculatedAmount>19.00</ram:CalculatedAmount>',
      '<ram:CalculatedAmount>19.01</ram:CalculatedAmount>',
    );
    const val2 = validateEn16931Xml(tamperedTaxXml, { expectedProfile: 'XRECHNUNG_3_0' });
    assert.equal(val2.valid, false);
    assert.ok(val2.violatedRuleCodes.includes('BR-CO-17'));
    assert.ok(val2.violatedRuleCodes.includes('BR-CO-14'));

    // 3. Tamper DuePayableAmount by -0.01 EUR (119.00 -> 118.99) -> triggers BR-CO-16!
    const tamperedDueXml = validXml.replace(
      '<ram:DuePayableAmount>119.00</ram:DuePayableAmount>',
      '<ram:DuePayableAmount>118.99</ram:DuePayableAmount>',
    );
    const val3 = validateEn16931Xml(tamperedDueXml, { expectedProfile: 'XRECHNUNG_3_0' });
    assert.equal(val3.valid, false);
    assert.ok(val3.violatedRuleCodes.includes('BR-CO-16'));
  });

  it('flags German BR-DE rule violations (bad Leitweg-ID, missing Seller Contact, bad IBAN) and blocks XXE DOCTYPE', async () => {
    const node = new En16931EInvoice();
    const brokenInvoice = buildValidGermanInvoice({
      buyerReference: '04011000-12345-00', // Invalid Mod 97-10 check digit
      seller: {
        ...buildValidGermanInvoice().seller,
        contact: undefined, // Violates BR-DE-2
      },
      paymentMeans: {
        typeCode: '58',
        iban: 'DE89370400440532013001', // Invalid IBAN -> violates BR-DE-19
      },
    });

    const genOut = await executeNodeWithMock(node, [{ json: {} }], {
      operation: 'generate',
      profile: 'XRECHNUNG_3_0',
      invoiceJson: brokenInvoice,
      strictMode: false,
    });
    const res = genOut[0]!.json as unknown as GenerateEinvoiceResult;
    assert.equal(res.valid, false);
    assert.ok(res.validation.violatedRuleCodes.includes('BR-DE-15-LEITWEG'));
    assert.ok(res.validation.violatedRuleCodes.includes('BR-DE-2'));
    assert.ok(res.validation.violatedRuleCodes.includes('BR-DE-19'));

    // XXE attack XML must be unconditionally rejected
    const xxePayload = `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><rsm:CrossIndustryInvoice>&xxe;</rsm:CrossIndustryInvoice>`;
    const xxeResult = validateEn16931Xml(xxePayload);
    assert.equal(xxeResult.valid, false);
    assert.ok(xxeResult.violatedRuleCodes.includes('XML_XXE_PROHIBITED'));

    // failOnInvalid=true must throw NodeOperationError
    await assert.rejects(
      () =>
        executeNodeWithMock(node, [{ json: {} }], {
          operation: 'validate',
          xmlInput: xxePayload,
          failOnInvalid: true,
        }),
      (err: unknown) => err instanceof NodeOperationError,
    );
  });

  it('prevents IEEE-754 floating-point drift (0.10 + 0.20 = 0.30 exact) and catches 1-cent LineTotal (BR-CO-10) & TaxBasis (BR-CO-13) tampers', async () => {
    const node = new En16931EInvoice();
    const floatTrapInvoice = buildValidGermanInvoice({
      profile: 'EN16931_CII',
      lines: [
        { id: '1', name: 'Micro API Call Tier A', quantity: '1', unitCode: 'C62', netUnitPrice: '0.10', vatCategoryCode: 'S', vatRatePercent: '19' },
        { id: '2', name: 'Micro API Call Tier B', quantity: '1', unitCode: 'C62', netUnitPrice: '0.20', vatCategoryCode: 'S', vatRatePercent: '19' },
      ],
    });
    const out = await executeNodeWithMock(node, [{ json: {} }], {
      operation: 'generate',
      profile: 'EN16931_CII',
      invoiceJson: floatTrapInvoice,
      strictMode: true,
    });
    const gen = out[0]!.json as unknown as GenerateEinvoiceResult;
    assert.equal(gen.valid, true);
    assert.equal(gen.totals.lineTotalAmount, '0.30');
    assert.equal(gen.totals.taxBasisTotalAmount, '0.30');
    assert.equal(gen.totals.taxTotalAmount, '0.06'); // round2(0.30 * 0.19 = 0.057) = 0.06
    assert.equal(gen.totals.grandTotalAmount, '0.36');

    // Tamper LineTotalAmount by +0.01 (0.30 -> 0.31) -> triggers BR-CO-10 and BR-CO-13
    const tamperedLine = gen.xml.replace(
      '<ram:SpecifiedTradeSettlementHeaderMonetarySummation>\n        <ram:LineTotalAmount>0.30</ram:LineTotalAmount>',
      '<ram:SpecifiedTradeSettlementHeaderMonetarySummation>\n        <ram:LineTotalAmount>0.31</ram:LineTotalAmount>',
    );
    const val = validateEn16931Xml(tamperedLine, { expectedProfile: 'EN16931_CII' });
    assert.equal(val.valid, false);
    assert.ok(val.violatedRuleCodes.includes('BR-CO-10'));
    assert.ok(val.violatedRuleCodes.includes('BR-CO-13'));
  });
});
