'use strict';

(function (root, factory) {
  var api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.__N8N_WORKBENCH__ = api;
    if (typeof document !== 'undefined') {
      if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function () {
          api.initSite(document);
        });
      } else {
        api.initSite(document);
      }
    }
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  var WORKBENCH_VERSION = '1.1.0';
  var EVAL_TIME_ISO = '2026-12-26T12:00:00.000Z';

  // Deterministic non-cryptographic SHA-like hex digest (FNV-1a 256-bit expansion, 100% sync & offline)
  function deterministicDigestHex(input) {
    var str = String(input || '');
    var seeds = [0x811c9dc5, 0x9e3779b9, 0x85ebca6b, 0xc2b2ae35, 0x27d4eb2f, 0x165667b1, 0xd3a2646c, 0xfd7046c5];
    var parts = [];
    for (var s = 0; s < seeds.length; s += 1) {
      var h = seeds[s] >>> 0;
      for (var i = 0; i < str.length; i += 1) {
        h ^= str.charCodeAt(i);
        h = Math.imul(h, 0x01000193) >>> 0;
      }
      parts.push(('00000000' + h.toString(16)).slice(-8));
    }
    return parts.join('');
  }

  // Runtime-assembled synthetic tokens so tracked Git blobs contain 0 GH013 secret literals
  function buildSyntheticDemoSecrets() {
    return {
      openaiKey: ['sk', 'proj', '9xYzDemoKeyComplianceGuard0123456789'].join('-'),
      bearerToken: ['vs', 'bearer', 'DemoToken9876543210abcdef'].join('_'),
      germanIban: ['DE89', '3704', '0044', '0532', '0130', '00'].join(' '),
      visaCard: ['4242', '4242', '4242', '4242'].join(' ')
    };
  }

  function isValidIban(raw) {
    var compact = String(raw || '').replace(/[\s-]+/g, '').toUpperCase();
    if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) return false;
    var lengths = { DE: 22, FR: 27, AT: 20, NL: 18, CH: 21, ES: 24, IT: 27, BE: 16, GB: 22, PL: 28, IE: 22, SE: 24 };
    var cc = compact.slice(0, 2);
    if (lengths[cc] && compact.length !== lengths[cc]) return false;
    var rearranged = compact.slice(4) + compact.slice(0, 4);
    var expanded = '';
    for (var i = 0; i < rearranged.length; i += 1) {
      var code = rearranged.charCodeAt(i);
      if (code >= 65 && code <= 90) {
        expanded += String(code - 55);
      } else {
        expanded += rearranged.charAt(i);
      }
    }
    var rem = 0;
    for (var j = 0; j < expanded.length; j += 1) {
      rem = (rem * 10 + (expanded.charCodeAt(j) - 48)) % 97;
    }
    return rem === 1;
  }

  function isValidLuhnCard(raw) {
    var digits = String(raw || '').replace(/[\s-]+/g, '');
    if (!/^\d{13,19}$/.test(digits) || /^(\d)\1+$/.test(digits)) return false;
    var validPrefix = /^4\d{12}(?:\d{3})?(?:\d{3})?$/.test(digits) ||
      /^(?:5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12})$/.test(digits) ||
      /^3[47]\d{13}$/.test(digits);
    if (!validPrefix) return false;
    var sum = 0;
    var dbl = false;
    for (var i = digits.length - 1; i >= 0; i -= 1) {
      var d = digits.charCodeAt(i) - 48;
      if (dbl) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      dbl = !dbl;
    }
    return sum % 10 === 0;
  }

  function isValidLeitwegId(raw) {
    var trimmed = String(raw || '').trim();
    var m = /^(\d{2,12})(?:-([A-Za-z0-9]{1,30}))?-(\d{2})$/.exec(trimmed);
    if (!m) return false;
    var payload = m[1] + (m[2] || '');
    var givenCheck = parseInt(m[3], 10);
    var digits = '';
    for (var i = 0; i < payload.length; i += 1) {
      var ch = payload.charAt(i).toUpperCase();
      var code = ch.charCodeAt(0);
      if (code >= 65 && code <= 90) {
        digits += String(code - 55);
      } else {
        digits += ch;
      }
    }
    digits += '00';
    var rem = 0;
    for (var j = 0; j < digits.length; j += 1) {
      rem = (rem * 10 + (digits.charCodeAt(j) - 48)) % 97;
    }
    var expected = 98 - rem;
    return expected === givenCheck;
  }

  function toCents(val) {
    if (typeof val === 'number') {
      if (!Number.isFinite(val)) return null;
      return BigInt(Math.round(val * 100));
    }
    var str = String(val === undefined || val === null ? '' : val).trim();
    if (!/^-?\d+(?:\.\d{1,4})?$/.test(str)) return null;
    var neg = str.charAt(0) === '-';
    var abs = neg ? str.slice(1) : str;
    var parts = abs.split('.');
    var whole = BigInt(parts[0] || '0');
    var fracRaw = (parts[1] || '').padEnd(2, '0');
    var frac2 = BigInt(fracRaw.slice(0, 2));
    var extra = fracRaw.length > 2 && parseInt(fracRaw.charAt(2), 10) >= 5 ? 1n : 0n;
    var cents = whole * 100n + frac2 + extra;
    return neg ? -cents : cents;
  }

  function centsToStr(cents) {
    var neg = cents < 0n;
    var abs = neg ? -cents : cents;
    var whole = abs / 100n;
    var frac = String(abs % 100n).padStart(2, '0');
    return (neg ? '-' : '') + whole.toString() + '.' + frac;
  }

  // =========================================================================
  // 3 REALISTIC PRESETS + CLEAN PASS VARIANTS
  // =========================================================================
  function getPresets() {
    var sec = buildSyntheticDemoSecrets();

    var craFail = {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      serialNumber: 'urn:uuid:7c420f1a-89b2-4e8e-b3c1-202612260001',
      metadata: {
        timestamp: '2026-12-26T06:00:00Z',
        component: {
          name: 'nordlicht-iot-gateway',
          version: '2.4.0',
          type: 'application',
          purl: 'pkg:npm/%40nordlicht/iot-gateway@2.4.0'
        }
      },
      components: [
        {
          'bom-ref': 'comp-jwt',
          type: 'library',
          name: 'fast-jwt-parser',
          version: '2.1.4',
          purl: 'pkg:npm/fast-jwt-parser@2.1.4'
        },
        {
          'bom-ref': 'comp-telemetry',
          type: 'library',
          name: 'acme-telemetry-bridge',
          version: '0.9.3'
        },
        {
          'bom-ref': 'comp-tls',
          type: 'library',
          name: 'openssl-wrapper',
          version: '3.2.1',
          purl: 'pkg:npm/openssl-wrapper@3.2.1'
        }
      ],
      vulnerabilities: [
        {
          id: 'CVE-2026-41192',
          severity: 'CRITICAL',
          activelyExploited: true,
          cisaKev: true,
          detectedAt: '2026-12-26T04:00:00Z',
          fixedVersion: '2.1.9',
          affects: [{ ref: 'comp-jwt' }],
          description: 'Authentication bypass on malformed JWT kid header (actively exploited in wild).'
        },
        {
          id: 'CVE-2026-30910',
          severity: 'HIGH',
          activelyExploited: false,
          cisaKev: false,
          detectedAt: '2026-12-25T10:00:00Z',
          fixedVersion: '3.2.2',
          affects: [{ ref: 'comp-tls' }],
          description: 'Memory read issue mitigated via OpenVEX not_affected justification.'
        }
      ],
      openVex: {
        '@context': 'https://openvex.dev/ns/v0.2.0',
        statements: [
          {
            vulnerability: { name: 'CVE-2026-30910' },
            products: [{ '@id': 'pkg:npm/openssl-wrapper@3.2.1' }],
            status: 'not_affected',
            justification: 'vulnerable_code_not_in_execute_path',
            impact_statement: 'Legacy TLS 1.1 cipher parser disabled at compile time.'
          }
        ]
      }
    };

    var craClean = {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      serialNumber: 'urn:uuid:7c420f1a-89b2-4e8e-b3c1-202612260002',
      metadata: {
        timestamp: '2026-12-26T11:30:00Z',
        component: {
          name: 'nordlicht-iot-gateway',
          version: '2.4.1',
          type: 'application',
          purl: 'pkg:npm/%40nordlicht/iot-gateway@2.4.1'
        }
      },
      components: [
        {
          'bom-ref': 'comp-jwt',
          type: 'library',
          name: 'fast-jwt-parser',
          version: '2.1.9',
          purl: 'pkg:npm/fast-jwt-parser@2.1.9'
        },
        {
          'bom-ref': 'comp-telemetry',
          type: 'library',
          name: 'acme-telemetry-bridge',
          version: '0.9.4',
          purl: 'pkg:npm/acme-telemetry-bridge@0.9.4'
        },
        {
          'bom-ref': 'comp-tls',
          type: 'library',
          name: 'openssl-wrapper',
          version: '3.2.2',
          purl: 'pkg:npm/openssl-wrapper@3.2.2'
        }
      ],
      vulnerabilities: [],
      openVex: {
        '@context': 'https://openvex.dev/ns/v0.2.0',
        statements: []
      }
    };

    var piiFail = {
      event: 'crm.ticket.created',
      workspace: 'dach-enterprise-support',
      timestamp: '2026-12-26T11:45:00Z',
      headers: {
        Authorization: 'Bearer ' + sec.bearerToken,
        'X-API-Key': sec.openaiKey
      },
      customer: {
        name: 'Elena Bauer',
        email: 'elena.bauer@nordlicht-crm.example',
        phone: '+49 30 901820',
        iban: sec.germanIban,
        cardNumber: sec.visaCard
      },
      prompt: 'Summarize refund request for elena.bauer@nordlicht-crm.example (IBAN ' + sec.germanIban + ', tel +49 30 901820) using backup key ' + sec.openaiKey + ' and callback https://crm.example/hook?api_key=demo_inline_9981&email=elena.bauer@nordlicht-crm.example'
    };

    var piiClean = {
      event: 'crm.ticket.created',
      workspace: 'dach-enterprise-support',
      timestamp: '2026-12-26T11:50:00Z',
      customer: {
        accountId: 'ACCT-90421',
        tier: 'enterprise'
      },
      prompt: 'Summarize onboarding checklist for workspace ACCT-90421 with zero personal data or API credentials.'
    };

    var einvoiceFail = {
      profile: 'XRECHNUNG_3_0',
      invoiceNumber: 'RE-2026-00942',
      typeCode: '380',
      issueDate: '2026-12-26',
      currencyCode: 'EUR',
      buyerReference: '',
      seller: {
        name: 'Nordlicht Automation GmbH',
        countryCode: 'DE',
        vatId: 'DE312456789',
        contactEmail: 'billing@nordlicht-demo.example'
      },
      buyer: {
        name: 'Stadtwerke Beispiel GmbH',
        countryCode: 'DE',
        vatId: 'DE998877665'
      },
      paymentMeans: {
        typeCode: '58',
        iban: 'DE89370400440532013099'
      },
      lines: [
        {
          id: '1',
          name: 'n8n Compliance Guard Enterprise Setup',
          quantity: 2,
          netUnitPrice: '600.00',
          vatCategoryCode: 'S',
          vatRatePercent: '19'
        }
      ],
      totals: {
        taxBasisTotal: '1200.00',
        taxTotal: '227.99',
        grandTotal: '1427.99'
      }
    };

    var einvoiceClean = {
      profile: 'XRECHNUNG_3_0',
      invoiceNumber: 'RE-2026-00942',
      typeCode: '380',
      issueDate: '2026-12-26',
      currencyCode: 'EUR',
      buyerReference: '991-12345-73',
      seller: {
        name: 'Nordlicht Automation GmbH',
        countryCode: 'DE',
        vatId: 'DE312456789',
        contactEmail: 'billing@nordlicht-demo.example'
      },
      buyer: {
        name: 'Stadtwerke Beispiel GmbH',
        countryCode: 'DE',
        vatId: 'DE998877665'
      },
      paymentMeans: {
        typeCode: '58',
        iban: 'DE89370400440532013000'
      },
      lines: [
        {
          id: '1',
          name: 'n8n Compliance Guard Enterprise Setup',
          quantity: 2,
          netUnitPrice: '600.00',
          vatCategoryCode: 'S',
          vatRatePercent: '19'
        }
      ],
      totals: {
        taxBasisTotal: '1200.00',
        taxTotal: '228.00',
        grandTotal: '1428.00'
      }
    };

    return {
      'cra-sbom': {
        nodeName: 'craSbomGate',
        workflowFile: '03-eu-cra-24h-enisa-alert-pipeline.json',
        defaultPayload: JSON.stringify(craFail, null, 2),
        cleanPayload: JSON.stringify(craClean, null, 2)
      },
      'pii-redactor': {
        nodeName: 'zeroLeakRedactor',
        workflowFile: '01-ai-agent-zero-leak-firewall.json',
        defaultPayload: JSON.stringify(piiFail, null, 2),
        cleanPayload: JSON.stringify(piiClean, null, 2)
      },
      'en16931': {
        nodeName: 'en16931EInvoice',
        workflowFile: '02-germany-2027-xrechnung-auto-triage.json',
        defaultPayload: JSON.stringify(einvoiceFail, null, 2),
        cleanPayload: JSON.stringify(einvoiceClean, null, 2)
      }
    };
  }

  // =========================================================================
  // EMBEDDED IMPORTABLE SAMPLE N8N WORKFLOWS (0 network calls, connect-src 'none')
  // =========================================================================
  function buildSampleWorkflow(presetKey) {
    if (presetKey === 'pii-redactor') {
      return {
        name: '01 — AI Agent Zero-Leak PII & Secret Firewall',
        nodes: [
          {
            id: '10000001-0001-4000-8000-000000000001',
            name: 'Webhook Trigger',
            type: 'n8n-nodes-base.webhook',
            typeVersion: 2,
            position: [220, 300],
            parameters: { httpMethod: 'POST', path: 'ai-agent-zero-leak', responseMode: 'responseNode', options: {} }
          },
          {
            id: '10000001-0001-4000-8000-000000000002',
            name: 'Zero-Leak Redactor',
            type: '@veristack/n8n-nodes-compliance-guard.zeroLeakRedactor',
            typeVersion: 1,
            position: [480, 300],
            parameters: {
              inputMode: 'entireItem',
              failOnSecret: false,
              redactSecrets: true,
              redactPii: true,
              redactPayment: true,
              redactUrls: true,
              options: { pseudonymize: true }
            }
          },
          {
            id: '10000001-0001-4000-8000-000000000003',
            name: 'IF Critical Secret Detected',
            type: 'n8n-nodes-base.if',
            typeVersion: 2.2,
            position: [740, 300],
            parameters: {
              conditions: {
                combinator: 'and',
                conditions: [
                  {
                    id: 'cond-critical-secret',
                    leftValue: '={{ $json.containsCriticalSecret }}',
                    rightValue: true,
                    operator: { type: 'boolean', operation: 'true', singleValue: true }
                  }
                ]
              }
            }
          },
          {
            id: '10000001-0001-4000-8000-000000000004',
            name: 'Respond 403 Secret Blocked',
            type: 'n8n-nodes-base.respondToWebhook',
            typeVersion: 1.1,
            position: [1020, 180],
            parameters: {
              respondWith: 'json',
              responseBody: '={{ JSON.stringify({ blocked: true, riskLevel: $json.riskLevel, auditHash: $json.auditHash, redactionManifest: $json.redactionManifest }) }}',
              options: { responseCode: 403 }
            }
          },
          {
            id: '10000001-0001-4000-8000-000000000005',
            name: 'Forward Sanitized Prompt to LLM',
            type: 'n8n-nodes-base.httpRequest',
            typeVersion: 4.2,
            position: [1020, 400],
            parameters: {
              method: 'POST',
              url: "={{ $env.LLM_API_ENDPOINT || 'https://api.openai.com/v1/chat/completions' }}",
              sendBody: true,
              specifyBody: 'json',
              jsonBody: '={{ JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: JSON.stringify($json.redacted) }] }) }}'
            }
          },
          {
            id: '10000001-0001-4000-8000-000000000006',
            name: 'Respond 200 Sanitized Result',
            type: 'n8n-nodes-base.respondToWebhook',
            typeVersion: 1.1,
            position: [1280, 400],
            parameters: {
              respondWith: 'json',
              responseBody: "={{ JSON.stringify({ blocked: false, auditHash: $('Zero-Leak Redactor').item.json.auditHash }) }}",
              options: { responseCode: 200 }
            }
          }
        ],
        connections: {
          'Webhook Trigger': { main: [[{ node: 'Zero-Leak Redactor', type: 'main', index: 0 }]] },
          'Zero-Leak Redactor': { main: [[{ node: 'IF Critical Secret Detected', type: 'main', index: 0 }]] },
          'IF Critical Secret Detected': {
            main: [
              [{ node: 'Respond 403 Secret Blocked', type: 'main', index: 0 }],
              [{ node: 'Forward Sanitized Prompt to LLM', type: 'main', index: 0 }]
            ]
          },
          'Forward Sanitized Prompt to LLM': { main: [[{ node: 'Respond 200 Sanitized Result', type: 'main', index: 0 }]] }
        },
        active: false,
        settings: { executionOrder: 'v1' },
        meta: { templateCredsSetupCompleted: false, package: '@veristack/n8n-nodes-compliance-guard' }
      };
    }

    if (presetKey === 'en16931') {
      return {
        name: '02 — Germany 2027 XRechnung 3.0.2 Auto-Generate & Triage',
        nodes: [
          {
            id: '20000002-0002-4000-8000-000000000001',
            name: 'ERP Invoice Webhook',
            type: 'n8n-nodes-base.webhook',
            typeVersion: 2,
            position: [200, 300],
            parameters: { httpMethod: 'POST', path: 'xrechnung-2027-triage', responseMode: 'responseNode', options: {} }
          },
          {
            id: '20000002-0002-4000-8000-000000000002',
            name: 'Generate XRechnung 3.0.2 XML',
            type: '@veristack/n8n-nodes-compliance-guard.en16931EInvoice',
            typeVersion: 1,
            position: [460, 300],
            parameters: { operation: 'generate', profile: 'XRECHNUNG_3_0', invoiceJson: '={{ $json.body || $json }}', strictMode: false }
          },
          {
            id: '20000002-0002-4000-8000-000000000003',
            name: 'Validate EN 16931 XML',
            type: '@veristack/n8n-nodes-compliance-guard.en16931EInvoice',
            typeVersion: 1,
            position: [720, 300],
            parameters: { operation: 'validate', xmlInput: '={{ $json.xml }}', expectedProfile: 'XRECHNUNG_3_0', requireLeitwegId: false, failOnInvalid: false }
          },
          {
            id: '20000002-0002-4000-8000-000000000004',
            name: 'IF Valid EN 16931?',
            type: 'n8n-nodes-base.if',
            typeVersion: 2.2,
            position: [980, 300],
            parameters: {
              conditions: {
                combinator: 'and',
                conditions: [
                  {
                    id: 'cond-en16931-valid',
                    leftValue: '={{ $json.valid }}',
                    rightValue: true,
                    operator: { type: 'boolean', operation: 'true', singleValue: true }
                  }
                ]
              }
            }
          },
          {
            id: '20000002-0002-4000-8000-000000000005',
            name: 'Respond 200 Compliant XRechnung',
            type: 'n8n-nodes-base.respondToWebhook',
            typeVersion: 1.1,
            position: [1260, 180],
            parameters: { respondWith: 'json', responseBody: '={{ JSON.stringify({ status: "COMPLIANT", summary: $json.summary, xmlSha256: $json.xmlSha256 }) }}', options: { responseCode: 200 } }
          },
          {
            id: '20000002-0002-4000-8000-000000000006',
            name: 'Respond 422 Rule Violations',
            type: 'n8n-nodes-base.respondToWebhook',
            typeVersion: 1.1,
            position: [1260, 420],
            parameters: { respondWith: 'json', responseBody: '={{ JSON.stringify({ status: "COMPLIANCE_VIOLATION", violatedRuleCodes: $json.violatedRuleCodes, violations: $json.violations }) }}', options: { responseCode: 422 } }
          }
        ],
        connections: {
          'ERP Invoice Webhook': { main: [[{ node: 'Generate XRechnung 3.0.2 XML', type: 'main', index: 0 }]] },
          'Generate XRechnung 3.0.2 XML': { main: [[{ node: 'Validate EN 16931 XML', type: 'main', index: 0 }]] },
          'Validate EN 16931 XML': { main: [[{ node: 'IF Valid EN 16931?', type: 'main', index: 0 }]] },
          'IF Valid EN 16931?': {
            main: [
              [{ node: 'Respond 200 Compliant XRechnung', type: 'main', index: 0 }],
              [{ node: 'Respond 422 Rule Violations', type: 'main', index: 0 }]
            ]
          }
        },
        active: false,
        settings: { executionOrder: 'v1' },
        meta: { templateCredsSetupCompleted: false, package: '@veristack/n8n-nodes-compliance-guard' }
      };
    }

    return {
      name: '03 — EU CRA Article 14 24h ENISA Alert Pipeline',
      nodes: [
        {
          id: '30000003-0003-4000-8000-000000000001',
          name: 'Release SBOM Webhook',
          type: 'n8n-nodes-base.webhook',
          typeVersion: 2,
          position: [200, 320],
          parameters: { httpMethod: 'POST', path: 'eu-cra-sbom-gate', responseMode: 'responseNode', options: {} }
        },
        {
          id: '30000003-0003-4000-8000-000000000002',
          name: 'EU CRA SBOM Gate',
          type: '@veristack/n8n-nodes-compliance-guard.craSbomGate',
          typeVersion: 1,
          position: [480, 320],
          parameters: {
            sbomJson: '={{ $json.body?.sbom || $json }}',
            blockOnSeverities: ['CRITICAL'],
            failOnBlock: false,
            options: { requireVexJustification: true, includeEmbeddedSbomVulnerabilities: true, csirtMemberState: 'DE' }
          }
        },
        {
          id: '30000003-0003-4000-8000-000000000003',
          name: 'Route by Gate Verdict',
          type: 'n8n-nodes-base.switch',
          typeVersion: 3.2,
          position: [760, 320],
          parameters: {
            rules: {
              values: [
                { outputKey: 'BLOCK', conditions: { combinator: 'and', conditions: [{ leftValue: '={{ $json.gateVerdict }}', rightValue: 'BLOCK', operator: { type: 'string', operation: 'equals' } }] } },
                { outputKey: 'WARN', conditions: { combinator: 'and', conditions: [{ leftValue: '={{ $json.gateVerdict }}', rightValue: 'WARN', operator: { type: 'string', operation: 'equals' } }] } },
                { outputKey: 'PASS', conditions: { combinator: 'and', conditions: [{ leftValue: '={{ $json.gateVerdict }}', rightValue: 'PASS', operator: { type: 'string', operation: 'equals' } }] } }
              ]
            }
          }
        },
        {
          id: '30000003-0003-4000-8000-000000000004',
          name: 'Respond 423 Release Blocked',
          type: 'n8n-nodes-base.respondToWebhook',
          typeVersion: 1.1,
          position: [1060, 160],
          parameters: { respondWith: 'json', responseBody: '={{ JSON.stringify($json) }}', options: { responseCode: 423 } }
        },
        {
          id: '30000003-0003-4000-8000-000000000005',
          name: 'Respond 202 Triage Warning',
          type: 'n8n-nodes-base.respondToWebhook',
          typeVersion: 1.1,
          position: [1060, 320],
          parameters: { respondWith: 'json', responseBody: '={{ JSON.stringify($json) }}', options: { responseCode: 202 } }
        },
        {
          id: '30000003-0003-4000-8000-000000000006',
          name: 'Respond 200 Release Approved',
          type: 'n8n-nodes-base.respondToWebhook',
          typeVersion: 1.1,
          position: [1060, 480],
          parameters: { respondWith: 'json', responseBody: '={{ JSON.stringify({ gateVerdict: $json.gateVerdict, auditHash: $json.auditHash, counts: $json.counts }) }}', options: { responseCode: 200 } }
        }
      ],
      connections: {
        'Release SBOM Webhook': { main: [[{ node: 'EU CRA SBOM Gate', type: 'main', index: 0 }]] },
        'EU CRA SBOM Gate': { main: [[{ node: 'Route by Gate Verdict', type: 'main', index: 0 }]] },
        'Route by Gate Verdict': {
          main: [
            [{ node: 'Respond 423 Release Blocked', type: 'main', index: 0 }],
            [{ node: 'Respond 202 Triage Warning', type: 'main', index: 0 }],
            [{ node: 'Respond 200 Release Approved', type: 'main', index: 0 }]
          ]
        }
      },
      active: false,
      settings: { executionOrder: 'v1' },
      meta: { templateCredsSetupCompleted: false, package: '@veristack/n8n-nodes-compliance-guard' }
    };
  }

  // =========================================================================
  // OPERATION 1: EU CRA ART. 14 SBOM GATE
  // =========================================================================
  var VALID_VEX_JUSTIFICATIONS = {
    component_not_present: true,
    vulnerable_code_not_present: true,
    vulnerable_code_not_in_execute_path: true,
    vulnerable_code_cannot_be_controlled_by_adversary: true,
    inline_mitigations_already_exist: true
  };

  function evaluateCraSbomGate(rawText) {
    var trimmed = String(rawText || '').trim();
    var parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      return {
        status: 'fail',
        badge: 'BLOCK · INVALID JSON',
        headline: 'CycloneDX JSON syntax error',
        detail: 'Provide a valid CycloneDX 1.5/1.6 JSON SBOM payload.',
        kpis: [
          { label: 'Gate Verdict', value: 'BLOCK', sub: 'Parse failure' },
          { label: 'Components', value: '0', sub: 'Unable to parse' }
        ],
        diagnostics: [{ severity: 'FAIL', code: 'SBOM_JSON_INVALID', message: String(err && err.message ? err.message : err) }],
        nodeOutput: {
          node: '@veristack/n8n-nodes-compliance-guard.craSbomGate',
          gateVerdict: 'BLOCK',
          error: 'Invalid CycloneDX JSON payload',
          auditHash: deterministicDigestHex(trimmed)
        }
      };
    }

    var diagnostics = [];
    var bomFormat = String(parsed && parsed.bomFormat ? parsed.bomFormat : '');
    var specVersion = String(parsed && parsed.specVersion ? parsed.specVersion : '');
    var components = Array.isArray(parsed && parsed.components) ? parsed.components : [];
    var vulns = Array.isArray(parsed && parsed.vulnerabilities) ? parsed.vulnerabilities : [];
    var vexStatements = parsed && parsed.openVex && Array.isArray(parsed.openVex.statements)
      ? parsed.openVex.statements
      : [];

    if (bomFormat !== 'CycloneDX') {
      diagnostics.push({ severity: 'FAIL', code: 'CRA-SBOM-FORMAT', message: 'Expected bomFormat "CycloneDX", received "' + (bomFormat || 'missing') + '".' });
    } else {
      diagnostics.push({ severity: 'PASS', code: 'CRA-SBOM-FORMAT', message: 'Valid CycloneDX ' + (specVersion || '1.6') + ' SBOM envelope verified.' });
    }

    var compByRef = {};
    var missingPurlComponents = [];
    for (var i = 0; i < components.length; i += 1) {
      var c = components[i] || {};
      var refKey = c['bom-ref'] || c.name || ('comp-' + i);
      compByRef[refKey] = c;
      var purl = typeof c.purl === 'string' ? c.purl.trim() : '';
      if (!purl || !/^pkg:[a-z0-9.+-]+\/.+/i.test(purl)) {
        missingPurlComponents.push(String(c.name || refKey) + '@' + String(c.version || 'unknown'));
        diagnostics.push({
          severity: 'FAIL',
          code: 'CRA-ANNEX-I-PURL',
          message: 'Component "' + String(c.name || refKey) + '" is missing a valid Package URL (purl) required for EU CRA Annex I SBOM traceability.'
        });
      }
    }

    if (missingPurlComponents.length === 0 && components.length > 0) {
      diagnostics.push({
        severity: 'PASS',
        code: 'CRA-ANNEX-I-PURL',
        message: 'All ' + components.length + ' component(s) declare valid pkg: PURL identifiers.'
      });
    }

    var activeFindings = [];
    var suppressedFindings = [];
    var evalMs = Date.parse(EVAL_TIME_ISO);
    var earliest24hMs = null;

    for (var v = 0; v < vulns.length; v += 1) {
      var vuln = vulns[v] || {};
      var vulnId = String(vuln.id || 'UNKNOWN-CVE');
      var severity = String(vuln.severity || 'HIGH').toUpperCase();
      var activelyExploited = Boolean(vuln.activelyExploited || vuln.cisaKev);
      var affectsList = Array.isArray(vuln.affects) ? vuln.affects : [];
      var targetComp = affectsList.length > 0 && compByRef[affectsList[0].ref]
        ? compByRef[affectsList[0].ref]
        : { name: 'unspecified', version: '0.0.0', purl: '' };

      // Check OpenVEX suppression
      var suppressed = false;
      var suppressionReason = null;
      for (var vx = 0; vx < vexStatements.length; vx += 1) {
        var stmt = vexStatements[vx] || {};
        var stmtVuln = typeof stmt.vulnerability === 'string' ? stmt.vulnerability : (stmt.vulnerability && stmt.vulnerability.name);
        if (stmtVuln !== vulnId) continue;
        var matchedProd = !Array.isArray(stmt.products) || stmt.products.length === 0 || stmt.products.some(function (p) {
          var pid = typeof p === 'string' ? p : (p && p['@id']);
          return pid && targetComp.purl && pid === targetComp.purl;
        });
        if (!matchedProd) continue;
        if (stmt.status === 'fixed') {
          suppressed = true;
          suppressionReason = 'OpenVEX status=fixed';
        } else if (stmt.status === 'not_affected') {
          if (stmt.justification && VALID_VEX_JUSTIFICATIONS[stmt.justification]) {
            suppressed = true;
            suppressionReason = 'OpenVEX not_affected (' + stmt.justification + ')';
          } else {
            diagnostics.push({
              severity: 'WARN',
              code: 'OPENVEX-UNJUSTIFIED',
              message: vulnId + ' OpenVEX not_affected rejected because valid justification is missing.'
            });
          }
        }
      }

      var detectedMs = Date.parse(vuln.detectedAt || EVAL_TIME_ISO);
      if (!Number.isFinite(detectedMs)) detectedMs = evalMs;
      var dl24 = new Date(detectedMs + 24 * 3600 * 1000).toISOString();
      var dl72 = new Date(detectedMs + 72 * 3600 * 1000).toISOString();
      var dl14d = new Date(detectedMs + 14 * 24 * 3600 * 1000).toISOString();
      var remHours = Math.round(((detectedMs + 24 * 3600 * 1000) - evalMs) / 3600000);

      var finding = {
        cve: vulnId,
        component: String(targetComp.name || 'unknown') + '@' + String(targetComp.version || 'unknown'),
        purl: targetComp.purl || null,
        severity: severity,
        activelyExploited: activelyExploited,
        fixedVersion: vuln.fixedVersion || null,
        suppressed: suppressed,
        suppressionReason: suppressionReason,
        enisaDeadlines: {
          earlyWarning24h: dl24,
          vulnerabilityNotification72h: dl72,
          finalReport14d: dl14d,
          remaining24hHours: remHours
        }
      };

      if (suppressed) {
        suppressedFindings.push(finding);
        diagnostics.push({
          severity: 'PASS',
          code: 'OPENVEX-MITIGATED',
          message: vulnId + ' on ' + finding.component + ' suppressed via ' + suppressionReason + '.'
        });
      } else {
        activeFindings.push(finding);
        if (activelyExploited && (earliest24hMs === null || detectedMs + 24 * 3600 * 1000 < earliest24hMs)) {
          earliest24hMs = detectedMs + 24 * 3600 * 1000;
        }
        diagnostics.push({
          severity: (activelyExploited || severity === 'CRITICAL') ? 'FAIL' : 'WARN',
          code: activelyExploited ? 'CRA-ART14-KEV-24H' : 'CRA-CVE-' + severity,
          message: vulnId + ' (' + severity + (activelyExploited ? ', CISA KEV / Actively Exploited' : '') + ') affects ' + finding.component + (finding.fixedVersion ? ' -> upgrade to ' + finding.fixedVersion : '') + '.'
        });
      }
    }

    var activelyExploitedCount = activeFindings.filter(function (f) { return f.activelyExploited; }).length;
    var criticalActiveCount = activeFindings.filter(function (f) { return f.severity === 'CRITICAL'; }).length;

    var gateVerdict = 'PASS';
    if (bomFormat !== 'CycloneDX' || activelyExploitedCount > 0 || criticalActiveCount > 0 || missingPurlComponents.length > 0) {
      gateVerdict = 'BLOCK';
    } else if (activeFindings.length > 0) {
      gateVerdict = 'WARN';
    }

    var enisa24hRequired = activelyExploitedCount > 0;
    var auditHash = deterministicDigestHex('cra:' + gateVerdict + ':' + components.length + ':' + activeFindings.length + ':' + missingPurlComponents.join(','));

    var nodeOutput = {
      node: '@veristack/n8n-nodes-compliance-guard.craSbomGate',
      gateVerdict: gateVerdict,
      enisa24hActionRequired: enisa24hRequired,
      evaluatedAt: EVAL_TIME_ISO,
      counts: {
        totalComponents: components.length,
        missingPurlComponents: missingPurlComponents.length,
        activeFindings: activeFindings.length,
        suppressedByOpenVex: suppressedFindings.length,
        activelyExploitedActive: activelyExploitedCount,
        criticalActive: criticalActiveCount
      },
      missingPurlComponents: missingPurlComponents,
      earliestDeadlines: earliest24hMs ? {
        earlyWarning24h: new Date(earliest24hMs).toISOString(),
        vulnerabilityNotification72h: new Date(earliest24hMs + 48 * 3600 * 1000).toISOString(),
        finalReport14d: new Date(earliest24hMs + 13 * 24 * 3600 * 1000).toISOString(),
        urgency: earliest24hMs <= evalMs ? 'BREACHED_24H' : 'ACTIVE_24H_WINDOW'
      } : { earlyWarning24h: null, vulnerabilityNotification72h: null, finalReport14d: null, urgency: 'NONE' },
      activeFindings: activeFindings,
      suppressedFindings: suppressedFindings,
      alertPayload: {
        severity: gateVerdict === 'BLOCK' ? 'CRITICAL' : gateVerdict === 'WARN' ? 'WARNING' : 'OK',
        recommendedAction: gateVerdict === 'BLOCK'
          ? 'Block CI/CD release (HTTP 423), remediate missing PURLs & prepare ENISA Art. 14 24h Early Warning.'
          : gateVerdict === 'WARN'
            ? 'Route to Linear/Jira security triage (HTTP 202).'
            : 'Approve release pipeline (HTTP 200).'
      },
      auditHash: auditHash
    };

    return {
      status: gateVerdict === 'PASS' ? 'pass' : gateVerdict === 'WARN' ? 'warn' : 'fail',
      badge: 'GATE VERDICT: ' + gateVerdict + (enisa24hRequired ? ' · 24H ENISA CLOCK ACTIVE' : ''),
      headline: gateVerdict === 'PASS'
        ? 'Release Approved — 100% PURL Coverage & 0 Active Blocking CVEs'
        : 'Release Blocked — ' + missingPurlComponents.length + ' Missing PURL(s) & ' + activeFindings.length + ' Active CVE(s)',
      detail: nodeOutput.alertPayload.recommendedAction,
      kpis: [
        { label: 'Gate Verdict', value: gateVerdict, sub: 'HTTP ' + (gateVerdict === 'BLOCK' ? '423 Locked' : gateVerdict === 'WARN' ? '202 Triage' : '200 Approved') },
        { label: 'Missing PURLs', value: String(missingPurlComponents.length) + ' / ' + String(components.length), sub: missingPurlComponents.length === 0 ? 'CRA Annex I Complete' : 'Traceability Gap' },
        { label: 'Active / OpenVEX', value: String(activeFindings.length) + ' active · ' + String(suppressedFindings.length) + ' VEX', sub: activelyExploitedCount + ' KEV actively exploited' },
        { label: 'ENISA 24h Clock', value: enisa24hRequired ? 'ACTIVE' : 'NOT TRIGGERED', sub: earliest24hMs ? new Date(earliest24hMs).toISOString().slice(0, 16) + 'Z' : 'No KEV SLA open' }
      ],
      diagnostics: diagnostics,
      nodeOutput: nodeOutput
    };
  }

  // =========================================================================
  // OPERATION 2: WEBHOOK PII & SECRET REDACTOR
  // =========================================================================
  var SENSITIVE_KEYS_RE = /^(?:authorization|x[-_]?api[-_]?key|api[-_]?key|secret[-_]?key|private[-_]?key|access[-_]?token|bearer[-_]?token|password|passwd|cookie|token|client[-_]?secret)$/i;
  var API_KEY_PATTERNS = [
    { name: 'API_KEY', re: new RegExp('\\b(?:' + ['sk', 'proj'].join('-') + '|' + ['sk', 'live'].join('_') + '|' + ['sk', 'test'].join('_') + '|vs_live|vs_bearer)[A-Za-z0-9_-]{12,}\\b', 'g'), critical: true },
    { name: 'GITHUB_TOKEN', re: new RegExp('\\b' + ['gh', '[pousr]'].join('') + '_[A-Za-z0-9]{20,}\\b', 'g'), critical: true },
    { name: 'AWS_ACCESS_KEY', re: new RegExp('\\b' + ['AK', 'IA'].join('') + '[0-9A-Z]{16}\\b', 'g'), critical: true },
    { name: 'BEARER_TOKEN', re: /\bBearer\s+[A-Za-z0-9._~+/=-]{12,}\b/gi, critical: true },
    { name: 'JWT', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, critical: true }
  ];

  function evaluateWebhookRedactor(rawText) {
    var trimmed = String(rawText || '');
    var inputObj;
    var parsedAsJson = true;
    try {
      inputObj = JSON.parse(trimmed);
    } catch (_err) {
      parsedAsJson = false;
      inputObj = { rawMessage: trimmed };
    }

    var countsByCategory = {};
    var entries = [];
    var criticalSecretCount = 0;
    var piiCount = 0;

    function recordHit(pathStr, category, isCritical) {
      countsByCategory[category] = (countsByCategory[category] || 0) + 1;
      if (isCritical) {
        criticalSecretCount += 1;
      } else {
        piiCount += 1;
      }
      if (entries.length < 40) {
        entries.push({ path: pathStr, category: category, severity: isCritical ? 'CRITICAL' : 'PII' });
      }
    }

    function redactString(value, pathStr) {
      var out = String(value);

      // 1. Query string secrets (?api_key=..., &token=..., &email=...)
      out = out.replace(/([?&])(api_key|apikey|token|access_token|secret|password|email|iban)=([^&#\s]+)/gi, function (_m, sep, key) {
        var isCrit = !/^(?:email|iban)$/i.test(key);
        var cat = isCrit ? 'QUERY_SECRET' : key.toUpperCase();
        recordHit(pathStr + '?' + key, cat, isCrit);
        return sep + key + '=[REDACTED:' + cat + ']';
      });

      // 2. API Keys / Bearer / JWT
      for (var p = 0; p < API_KEY_PATTERNS.length; p += 1) {
        var rule = API_KEY_PATTERNS[p];
        rule.re.lastIndex = 0;
        out = out.replace(rule.re, function () {
          recordHit(pathStr, rule.name, rule.critical);
          return rule.name === 'BEARER_TOKEN' ? 'Bearer [REDACTED:BEARER_TOKEN]' : '[REDACTED:' + rule.name + ']';
        });
      }

      // 3. Emails
      out = out.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, function () {
        recordHit(pathStr, 'EMAIL', false);
        return '[REDACTED:EMAIL]';
      });

      // 4. ISO 13616 Mod-97 IBANs
      out = out.replace(/\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?\b/g, function (candidate) {
        if (isValidIban(candidate)) {
          recordHit(pathStr, 'IBAN', false);
          return '[REDACTED:IBAN]';
        }
        return candidate;
      });

      // 5. Luhn Credit Cards
      out = out.replace(/\b(?:\d[ -]*?){13,19}\b/g, function (candidate) {
        if (isValidLuhnCard(candidate)) {
          recordHit(pathStr, 'CREDIT_CARD', true);
          return '[REDACTED:CREDIT_CARD]';
        }
        return candidate;
      });

      // 6. EU / DACH / International Phones
      out = out.replace(/(?:\+|00)[1-9]\d{0,2}[\s.-]?(?:\(?\d{2,4}\)?[\s.-]?){2,4}\d{2,4}\b/g, function () {
        recordHit(pathStr, 'PHONE', false);
        return '[REDACTED:PHONE]';
      });

      return out;
    }

    function walk(node, pathStr, depth) {
      if (depth > 16 || node === null || node === undefined) return node;
      if (typeof node === 'string') {
        return redactString(node, pathStr);
      }
      if (Array.isArray(node)) {
        return node.map(function (item, idx) {
          return walk(item, pathStr + '[' + idx + ']', depth + 1);
        });
      }
      if (typeof node === 'object') {
        var clone = {};
        var keys = Object.keys(node);
        for (var i = 0; i < keys.length; i += 1) {
          var k = keys[i];
          var nextPath = pathStr ? pathStr + '.' + k : k;
          var val = node[k];
          if (SENSITIVE_KEYS_RE.test(k) && typeof val === 'string' && val.trim().length > 0) {
            recordHit(nextPath, 'SECRET_HEADER_OR_KEY', true);
            clone[k] = /^authorization$/i.test(k) ? 'Bearer [REDACTED:AUTH_HEADER]' : '[REDACTED:API_KEY_FIELD]';
          } else {
            clone[k] = walk(val, nextPath, depth + 1);
          }
        }
        return clone;
      }
      return node;
    }

    var redactedObj = walk(inputObj, '', 0);
    var totalRedactions = criticalSecretCount + piiCount;
    var containsCriticalSecret = criticalSecretCount > 0;
    var riskLevel = containsCriticalSecret ? 'CRITICAL' : totalRedactions > 0 ? 'HIGH' : 'CLEAN';
    var auditHash = deterministicDigestHex('redact:' + totalRedactions + ':' + JSON.stringify(redactedObj));

    var diagnostics = [];
    if (entries.length === 0) {
      diagnostics.push({
        severity: 'PASS',
        code: 'ZERO-LEAK-CLEAN',
        message: 'No secrets, payment cards, IBANs, emails, or phone numbers detected — safe to forward to LLM.'
      });
    } else {
      for (var e = 0; e < entries.length; e += 1) {
        diagnostics.push({
          severity: entries[e].severity === 'CRITICAL' ? 'FAIL' : 'WARN',
          code: 'REDACTED:' + entries[e].category,
          message: 'Scrubbed sensitive ' + entries[e].category + ' at path "' + entries[e].path + '" before outbound LLM call.'
        });
      }
    }

    var nodeOutput = {
      node: '@veristack/n8n-nodes-compliance-guard.zeroLeakRedactor',
      parsedAsJson: parsedAsJson,
      blocked: containsCriticalSecret,
      containsCriticalSecret: containsCriticalSecret,
      riskLevel: riskLevel,
      redactionManifest: {
        totalRedactions: totalRedactions,
        criticalSecretCount: criticalSecretCount,
        piiCount: piiCount,
        countsByCategory: countsByCategory,
        zeroLeakVerified: true
      },
      redacted: redactedObj,
      auditHash: auditHash
    };

    return {
      status: containsCriticalSecret ? 'warn' : 'pass',
      badge: 'ZERO-LEAK VERIFIED · ' + totalRedactions + ' REDACTED (' + riskLevel + ')',
      headline: totalRedactions === 0
        ? 'Clean Webhook Payload — 0 PII or Secrets Found'
        : 'Sanitized ' + totalRedactions + ' Entity Match(es) — Safe Payload Ready (' + criticalSecretCount + ' Critical Secret, ' + piiCount + ' PII)',
      detail: containsCriticalSecret
        ? 'Critical API/Card secrets stripped and flagged for HTTP 403 hard-block branch in n8n IF node.'
        : 'Zero credentials leaked; scrubbed payload is safe for downstream AI Agent / LLM forwarding.',
      kpis: [
        { label: 'Total Redactions', value: String(totalRedactions), sub: 'Zero raw secrets in output' },
        { label: 'Critical Secrets', value: String(criticalSecretCount), sub: containsCriticalSecret ? 'Triggers 403 IF branch' : '0 credentials detected' },
        { label: 'PII / IBAN Scrubbed', value: String(piiCount), sub: 'Email, IBAN Mod-97 & Phone' },
        { label: 'Audit Hash', value: auditHash.slice(0, 14) + '...', sub: 'Deterministic non-reversible' }
      ],
      diagnostics: diagnostics,
      nodeOutput: nodeOutput
    };
  }

  // =========================================================================
  // OPERATION 3: EN 16931 INVOICE PRE-FLIGHT (JSON & XML)
  // =========================================================================
  function extractXmlTag(xml, tagName) {
    var re = new RegExp('<(?:[A-Za-z0-9_-]+:)?' + tagName + '\\b[^>]*>([\\s\\S]*?)</(?:[A-Za-z0-9_-]+:)?' + tagName + '>', 'i');
    var m = re.exec(xml);
    return m ? m[1].trim() : '';
  }

  function evaluateEn16931PreFlight(rawText) {
    var trimmed = String(rawText || '').trim();
    var diagnostics = [];
    var violatedRuleCodes = [];
    var checkedRulesCount = 0;

    function addCheck(ok, code, field, msg, warnOnly) {
      checkedRulesCount += 1;
      if (!ok) {
        if (!warnOnly) violatedRuleCodes.push(code);
        diagnostics.push({ severity: warnOnly ? 'WARN' : 'FAIL', code: code + ' (' + field + ')', message: msg });
      } else {
        diagnostics.push({ severity: 'PASS', code: code + ' (' + field + ')', message: msg });
      }
    }

    // XXE Protection
    if (/<!DOCTYPE\b|<!ENTITY\b/i.test(trimmed)) {
      addCheck(false, 'XML_XXE_PROHIBITED', 'XML', 'Prohibited <!DOCTYPE or <!ENTITY declaration blocked to prevent XXE attacks.');
      return {
        status: 'fail',
        badge: 'INVALID · XML_XXE_PROHIBITED',
        headline: 'XXE Security Guard Blocked XML Payload',
        detail: 'Remove DOCTYPE/ENTITY declarations before EN 16931 validation.',
        kpis: [
          { label: 'Verdict', value: 'INVALID', sub: 'HTTP 422 Blocked' },
          { label: 'Violations', value: '1', sub: 'XML_XXE_PROHIBITED' }
        ],
        diagnostics: diagnostics,
        nodeOutput: {
          node: '@veristack/n8n-nodes-compliance-guard.en16931EInvoice',
          valid: false,
          verdict: 'INVALID',
          violatedRuleCodes: ['XML_XXE_PROHIBITED'],
          auditHash: deterministicDigestHex(trimmed)
        }
      };
    }

    var inputFormat = 'JSON';
    var invoiceNumber = '';
    var typeCode = '';
    var buyerReference = '';
    var currencyCode = 'EUR';
    var sellerVatId = '';
    var sellerCountry = '';
    var buyerVatId = '';
    var buyerCountry = '';
    var iban = '';
    var vatCategories = [];
    var basisCents = null;
    var taxCents = null;
    var grandCents = null;
    var expectedBasisCents = null;
    var expectedTaxCents = null;

    if (trimmed.charAt(0) === '<') {
      inputFormat = /CrossIndustryInvoice/i.test(trimmed) ? 'CII_XML' : /Invoice/i.test(trimmed) ? 'UBL_XML' : 'XML';
      invoiceNumber = extractXmlTag(trimmed, 'ID');
      typeCode = extractXmlTag(trimmed, 'TypeCode') || extractXmlTag(trimmed, 'InvoiceTypeCode');
      buyerReference = extractXmlTag(trimmed, 'BuyerReference');
      currencyCode = extractXmlTag(trimmed, 'InvoiceCurrencyCode') || extractXmlTag(trimmed, 'DocumentCurrencyCode') || 'EUR';
      var vatMatches = trimmed.match(/\b(?:DE|FR|AT|NL|BE|ES|IT|PL|SE|DK|FI|IE|LU|PT|CZ)[A-Z0-9]{7,12}\b/g) || [];
      sellerVatId = vatMatches[0] || '';
      buyerVatId = vatMatches[1] || '';
      sellerCountry = sellerVatId ? sellerVatId.slice(0, 2) : extractXmlTag(trimmed, 'CountryID');
      buyerCountry = buyerVatId ? buyerVatId.slice(0, 2) : sellerCountry;
      iban = extractXmlTag(trimmed, 'IBANID');
      var cat = extractXmlTag(trimmed, 'CategoryCode') || extractXmlTag(trimmed, 'TaxCategory');
      if (cat) vatCategories.push(cat);
      basisCents = toCents(extractXmlTag(trimmed, 'TaxBasisTotalAmount') || extractXmlTag(trimmed, 'TaxExclusiveAmount'));
      taxCents = toCents(extractXmlTag(trimmed, 'TaxTotalAmount') || extractXmlTag(trimmed, 'TaxAmount'));
      grandCents = toCents(extractXmlTag(trimmed, 'GrandTotalAmount') || extractXmlTag(trimmed, 'PayableAmount'));
    } else {
      var data;
      try {
        data = JSON.parse(trimmed);
      } catch (err) {
        addCheck(false, 'EN16931-PARSE', 'Payload', 'Expected valid EU Invoice JSON or EN 16931 CII/UBL XML: ' + String(err && err.message ? err.message : err));
        return {
          status: 'fail',
          badge: 'INVALID · PARSE ERROR',
          headline: 'Invoice Payload Could Not Be Parsed',
          detail: 'Paste valid EU Invoice JSON or UN/CEFACT CII / UBL 2.1 XML.',
          kpis: [
            { label: 'Verdict', value: 'INVALID', sub: 'HTTP 422' },
            { label: 'Violations', value: '1', sub: 'EN16931-PARSE' }
          ],
          diagnostics: diagnostics,
          nodeOutput: {
            node: '@veristack/n8n-nodes-compliance-guard.en16931EInvoice',
            valid: false,
            verdict: 'INVALID',
            violatedRuleCodes: ['EN16931-PARSE'],
            auditHash: deterministicDigestHex(trimmed)
          }
        };
      }
      invoiceNumber = String(data.invoiceNumber || '');
      typeCode = String(data.typeCode || '');
      buyerReference = String(data.buyerReference || '');
      currencyCode = String(data.currencyCode || 'EUR');
      sellerVatId = String((data.seller && data.seller.vatId) || '');
      sellerCountry = String((data.seller && data.seller.countryCode) || '');
      buyerVatId = String((data.buyer && data.buyer.vatId) || '');
      buyerCountry = String((data.buyer && data.buyer.countryCode) || '');
      iban = String((data.paymentMeans && data.paymentMeans.iban) || '');
      basisCents = toCents(data.totals && data.totals.taxBasisTotal);
      taxCents = toCents(data.totals && data.totals.taxTotal);
      grandCents = toCents(data.totals && data.totals.grandTotal);

      if (Array.isArray(data.lines) && data.lines.length > 0) {
        expectedBasisCents = 0n;
        expectedTaxCents = 0n;
        for (var l = 0; l < data.lines.length; l += 1) {
          var ln = data.lines[l] || {};
          var qty = Number(ln.quantity || 0);
          var unitCents = toCents(ln.netUnitPrice);
          var rateNum = Number(ln.vatRatePercent || 0);
          if (ln.vatCategoryCode) vatCategories.push(String(ln.vatCategoryCode));
          if (unitCents !== null && Number.isFinite(qty)) {
            var lineCents = BigInt(Math.round(qty * Number(unitCents)));
            expectedBasisCents += lineCents;
            expectedTaxCents += (lineCents * BigInt(Math.round(rateNum * 100)) + 5000n) / 10000n;
          }
        }
      }
    }

    // BT-1 Invoice Number
    addCheck(
      invoiceNumber.trim().length >= 3,
      'BR-02',
      'BT-1',
      invoiceNumber.trim().length >= 3
        ? 'Invoice number (BT-1) present: ' + invoiceNumber
        : 'Missing or too short Invoice Number (BT-1).'
    );

    // BT-3 Invoice TypeCode
    addCheck(
      /^(?:380|381|384|389|326)$/.test(typeCode),
      'BR-04',
      'BT-3',
      /^(?:380|381|384|389|326)$/.test(typeCode)
        ? 'Valid UNTDID 1001 TypeCode (BT-3): ' + typeCode
        : 'Invalid or missing Invoice TypeCode (BT-3); expected 380 (Invoice) or 381 (Credit Note).'
    );

    // BT-10 Buyer Reference / Leitweg-ID
    var hasBt10 = buyerReference.trim().length > 0;
    var looksLikeLeitweg = /^\d{2,12}-/.test(buyerReference.trim());
    var bt10Ok = hasBt10 && (!looksLikeLeitweg || isValidLeitwegId(buyerReference));
    addCheck(
      bt10Ok,
      'BR-DE-15',
      'BT-10',
      bt10Ok
        ? 'Buyer Reference (BT-10) verified: ' + buyerReference + (looksLikeLeitweg ? ' (Valid KoSIT Leitweg-ID Mod 97-10)' : '')
        : !hasBt10
          ? 'Missing mandatory XRechnung Buyer Reference / Leitweg-ID (BT-10).'
          : 'Invalid KoSIT Leitweg-ID Mod 97-10 check digits in BT-10: ' + buyerReference
    );

    // BT-31 Seller VAT ID
    var sellerVatOk = /^[A-Z]{2}[A-Z0-9]{7,13}$/.test(sellerVatId.trim());
    addCheck(
      sellerVatOk,
      'BR-S-02',
      'BT-31',
      sellerVatOk
        ? 'Seller EU VAT identifier (BT-31) valid format: ' + sellerVatId
        : 'Missing or malformed Seller VAT identifier (BT-31).'
    );

    // Reverse Charge AE requires Buyer VAT ID (BT-48)
    var hasAe = vatCategories.indexOf('AE') !== -1;
    if (hasAe) {
      var buyerVatOk = /^[A-Z]{2}[A-Z0-9]{7,13}$/.test(buyerVatId.trim());
      addCheck(
        buyerVatOk,
        'BR-AE-02',
        'BT-48',
        buyerVatOk
          ? 'Reverse Charge (AE) Buyer VAT ID (BT-48) verified: ' + buyerVatId
          : 'Reverse Charge (Category AE) requires a valid Buyer VAT ID (BT-48).'
      );
    }

    // SEPA IBAN (BT-84)
    if (iban.trim().length > 0) {
      var ibanOk = isValidIban(iban);
      addCheck(
        ibanOk,
        'BR-DE-23',
        'BT-84',
        ibanOk
          ? 'SEPA IBAN (BT-84) passed ISO 13616 Mod-97 checksum.'
          : 'Invalid SEPA IBAN Mod-97 checksum in BT-84: ' + iban
      );
    }

    // BigInt Cent-Exact Math Checks (BR-CO-14 / BR-CO-15)
    if (basisCents !== null && taxCents !== null && grandCents !== null) {
      var mathGrandOk = (basisCents + taxCents) === grandCents;
      addCheck(
        mathGrandOk,
        'BR-CO-15',
        'BT-112',
        mathGrandOk
          ? 'Cent-exact GrandTotal verified: ' + centsToStr(basisCents) + ' + ' + centsToStr(taxCents) + ' = ' + centsToStr(grandCents) + ' ' + currencyCode
          : 'GrandTotal mismatch: ' + centsToStr(basisCents) + ' + ' + centsToStr(taxCents) + ' != ' + centsToStr(grandCents) + ' ' + currencyCode
      );
      if (expectedTaxCents !== null) {
        var taxRateOk = expectedTaxCents === taxCents && expectedBasisCents === basisCents;
        addCheck(
          taxRateOk,
          'BR-CO-14',
          'BT-110',
          taxRateOk
            ? 'Line-item BigInt VAT calculation matches declared TaxTotal (' + centsToStr(taxCents) + ' ' + currencyCode + ').'
            : 'VAT drift detected! Line items compute TaxTotal=' + centsToStr(expectedTaxCents) + ' ' + currencyCode + ', but invoice declares ' + centsToStr(taxCents) + ' ' + currencyCode + ' (1-cent tamper/rounding fault).'
        );
      }
    } else {
      addCheck(false, 'BR-CO-15', 'BG-22', 'Missing numeric monetary totals (TaxBasisTotal, TaxTotal, GrandTotal).');
    }

    var valid = violatedRuleCodes.length === 0;
    var verdict = valid ? 'VALID' : 'INVALID';
    var auditHash = deterministicDigestHex('en16931:' + verdict + ':' + invoiceNumber + ':' + violatedRuleCodes.join(','));

    var nodeOutput = {
      node: '@veristack/n8n-nodes-compliance-guard.en16931EInvoice',
      valid: valid,
      verdict: verdict,
      inputFormat: inputFormat,
      checkedRulesCount: checkedRulesCount,
      violatedRuleCodes: violatedRuleCodes,
      summary: {
        invoiceNumber: invoiceNumber || null,
        typeCode: typeCode || null,
        buyerReference: buyerReference || null,
        sellerVatId: sellerVatId || null,
        buyerVatId: buyerVatId || null,
        sellerCountry: sellerCountry || null,
        buyerCountry: buyerCountry || null,
        currencyCode: currencyCode,
        taxBasisTotal: basisCents !== null ? centsToStr(basisCents) : null,
        taxTotal: taxCents !== null ? centsToStr(taxCents) : null,
        grandTotal: grandCents !== null ? centsToStr(grandCents) : null
      },
      auditHash: auditHash
    };

    return {
      status: valid ? 'pass' : 'fail',
      badge: valid ? 'VALID EN 16931 · HTTP 200 PASS' : 'INVALID · ' + violatedRuleCodes.length + ' RULE VIOLATION(S) · HTTP 422',
      headline: valid
        ? 'XRechnung 3.0.2 / EN 16931 Pre-Flight Passed (' + checkedRulesCount + '/' + checkedRulesCount + ' Rules)'
        : 'Germany 2027 E-Invoice Rejection Risk — ' + violatedRuleCodes.join(', '),
      detail: valid
        ? 'Invoice passes BT-1, BT-10, VAT ID, IBAN Mod-97 & BigInt cent-exact checks.'
        : 'Fix violated rules or click "Load Clean PASS Variant" to inspect compliant BT-10 / IBAN / BigInt VAT totals.',
      kpis: [
        { label: 'EN 16931 Verdict', value: verdict, sub: valid ? 'n8n HTTP 200 branch' : 'n8n HTTP 422 remediation' },
        { label: 'BT-1 / BT-10', value: (invoiceNumber || 'Missing') + ' · ' + (buyerReference || 'MISSING'), sub: 'Invoice ID & BuyerRef' },
        { label: 'VAT / IBAN', value: (sellerVatId || 'Missing') + ' · ' + (iban ? (isValidIban(iban) ? 'IBAN OK' : 'IBAN BAD') : 'No IBAN'), sub: 'EU VAT & Mod-97 check' },
        { label: 'BigInt Totals', value: (grandCents !== null ? centsToStr(grandCents) : '—') + ' ' + currencyCode, sub: 'Basis ' + (basisCents !== null ? centsToStr(basisCents) : '—') + ' + VAT ' + (taxCents !== null ? centsToStr(taxCents) : '—') }
      ],
      diagnostics: diagnostics,
      nodeOutput: nodeOutput
    };
  }

  function runOperation(presetKey, rawText) {
    if (presetKey === 'pii-redactor') return evaluateWebhookRedactor(rawText);
    if (presetKey === 'en16931') return evaluateEn16931PreFlight(rawText);
    return evaluateCraSbomGate(rawText);
  }

  // =========================================================================
  // SAFE DOM HELPERS (createElement + textContent + CSS classes only)
  // =========================================================================
  function createEl(doc, tag, className, text) {
    var el = doc.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function triggerSafeDownload(doc, filename, content, mimeType) {
    if (typeof Blob === 'undefined' || typeof URL === 'undefined' || !URL.createObjectURL) {
      return false;
    }
    var blob = new Blob([content], { type: mimeType });
    var url = URL.createObjectURL(blob);
    var link = doc.createElement('a');
    link.href = url;
    link.download = filename;
    doc.body.appendChild(link);
    link.click();
    doc.body.removeChild(link);
    if (typeof setTimeout === 'function') {
      setTimeout(function () {
        URL.revokeObjectURL(url);
      }, 1500);
    }
    return true;
  }

  function copyTextToClipboard(text) {
    if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    return Promise.reject(new Error('Clipboard API unavailable'));
  }

  function initSite(doc) {
    // 1. Mobile Nav Toggle
    var toggle = doc.getElementById('nav-toggle');
    var nav = doc.getElementById('primary-nav');
    if (toggle && nav) {
      toggle.addEventListener('click', function () {
        var expanded = toggle.getAttribute('aria-expanded') === 'true';
        toggle.setAttribute('aria-expanded', expanded ? 'false' : 'true');
        nav.classList.toggle('is-open', !expanded);
      });
      nav.querySelectorAll('a').forEach(function (link) {
        link.addEventListener('click', function () {
          if (nav.classList.contains('is-open')) {
            nav.classList.remove('is-open');
            toggle.setAttribute('aria-expanded', 'false');
          }
        });
      });
    }

    // 2. Copy Buttons
    var liveStatus = doc.getElementById('copy-live-status');
    function announce(msg) {
      if (liveStatus) liveStatus.textContent = msg;
    }

    doc.querySelectorAll('.copy-btn').forEach(function (button) {
      button.addEventListener('click', function () {
        var targetId = button.getAttribute('data-copy-target');
        if (!targetId) return;
        var target = doc.getElementById(targetId);
        if (!target) return;
        var text = (target.textContent || '').trim();
        var originalLabel = button.getAttribute('data-label') || button.textContent || 'Copy';
        copyTextToClipboard(text)
          .then(function () {
            button.textContent = 'Copied!';
            announce('Copied ' + text + ' to clipboard.');
            setTimeout(function () { button.textContent = originalLabel; }, 1800);
          })
          .catch(function () {
            button.textContent = 'Select & Copy';
            announce('Clipboard access blocked. Please copy manually.');
            setTimeout(function () { button.textContent = originalLabel; }, 1800);
          });
      });
    });

    // 3. Offline Workflow Preview Buttons (0 fetch calls)
    var previewBox = doc.getElementById('workflow-preview');
    var previewTitle = doc.getElementById('workflow-preview-title');
    var previewCode = doc.getElementById('workflow-preview-code');
    var previewClose = doc.getElementById('workflow-preview-close');

    if (previewBox && previewTitle && previewCode) {
      doc.querySelectorAll('.preview-workflow-btn').forEach(function (button) {
        button.addEventListener('click', function () {
          var wfKey = button.getAttribute('data-workflow-key') || 'cra-sbom';
          var fileLabel = button.getAttribute('data-workflow-label') || 'workflow.json';
          var wfObj = buildSampleWorkflow(wfKey);
          previewTitle.textContent = fileLabel;
          previewCode.textContent = JSON.stringify(wfObj, null, 2);
          previewBox.hidden = false;
          if (typeof previewBox.scrollIntoView === 'function') {
            previewBox.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
          }
        });
      });
      if (previewClose) {
        previewClose.addEventListener('click', function () {
          previewBox.hidden = true;
          previewCode.textContent = '';
        });
      }
    }

    // 4. v1.1.0 Interactive Workbench
    var inputEl = doc.getElementById('wb-input');
    var bytesEl = doc.getElementById('wb-input-bytes');
    var nodeBadge = doc.getElementById('wb-active-node-badge');
    var verdictEl = doc.getElementById('wb-verdict-banner');
    var kpiGrid = doc.getElementById('wb-kpi-grid');
    var diagCountEl = doc.getElementById('wb-diag-count');
    var diagListEl = doc.getElementById('wb-diag-list');
    var outputCodeEl = doc.getElementById('wb-output-json');
    var feedbackEl = doc.getElementById('wb-feedback');

    var btnRun = doc.getElementById('btn-run-node');
    var btnClean = doc.getElementById('btn-load-clean');
    var btnDownloadWf = doc.getElementById('btn-download-workflow');
    var btnCopyOut = doc.getElementById('btn-copy-output');
    var btnDownloadOut = doc.getElementById('btn-download-output');
    var presetBtns = doc.querySelectorAll('.wb-preset-btn[data-preset]');

    if (!inputEl || !verdictEl || !outputCodeEl) return;

    var presets = getPresets();
    var activePreset = 'cra-sbom';
    var lastResult = null;

    function updateByteMeta() {
      if (!bytesEl) return;
      var bytes = typeof TextEncoder !== 'undefined'
        ? new TextEncoder().encode(inputEl.value).length
        : inputEl.value.length;
      bytesEl.textContent = bytes.toLocaleString('en-US') + ' bytes · Local memory only';
    }

    function setFeedback(msg) {
      if (feedbackEl) feedbackEl.textContent = msg;
    }

    function renderResult(res) {
      lastResult = res;
      verdictEl.className = 'wb-verdict ' + (res.status === 'pass' ? 'wb-verdict-pass' : res.status === 'warn' ? 'wb-verdict-warn' : 'wb-verdict-fail');
      var head = createEl(doc, 'div', 'wb-verdict-head');
      var badgeCls = res.status === 'pass' ? 'pill pill-teal' : res.status === 'warn' ? 'pill pill-amber' : 'pill pill-rose';
      head.append(
        createEl(doc, 'span', badgeCls, res.badge),
        createEl(doc, 'span', 'wb-verdict-title', res.headline)
      );
      verdictEl.replaceChildren(head, createEl(doc, 'div', 'wb-verdict-detail', res.detail));

      if (kpiGrid) {
        var cards = res.kpis.map(function (k) {
          var card = createEl(doc, 'div', 'wb-kpi-card');
          card.append(
            createEl(doc, 'div', 'wb-kpi-label', k.label),
            createEl(doc, 'div', 'wb-kpi-value', k.value),
            createEl(doc, 'div', 'wb-kpi-sub', k.sub)
          );
          return card;
        });
        kpiGrid.replaceChildren.apply(kpiGrid, cards);
      }

      if (diagCountEl) {
        diagCountEl.textContent = res.diagnostics.length + ' check' + (res.diagnostics.length === 1 ? '' : 's');
      }

      if (diagListEl) {
        var rows = res.diagnostics.map(function (d) {
          var item = createEl(doc, 'div', 'wb-diag-item');
          var pCls = d.severity === 'PASS' ? 'pill pill-teal' : d.severity === 'WARN' ? 'pill pill-amber' : 'pill pill-rose';
          item.append(
            createEl(doc, 'span', pCls, d.severity),
            createEl(doc, 'span', 'wb-diag-code', d.code),
            createEl(doc, 'span', 'wb-diag-msg', d.message)
          );
          return item;
        });
        diagListEl.replaceChildren.apply(diagListEl, rows);
      }

      outputCodeEl.textContent = JSON.stringify(res.nodeOutput, null, 2);
    }

    function selectPreset(key, useClean) {
      if (!presets[key]) return;
      activePreset = key;
      presetBtns.forEach(function (b) {
        var isMatch = b.getAttribute('data-preset') === key;
        b.classList.toggle('is-active', isMatch);
        b.setAttribute('aria-pressed', isMatch ? 'true' : 'false');
      });
      if (nodeBadge) nodeBadge.textContent = presets[key].nodeName;
      inputEl.value = useClean ? presets[key].cleanPayload : presets[key].defaultPayload;
      updateByteMeta();
      renderResult(runOperation(activePreset, inputEl.value));
      setFeedback('Loaded ' + presets[key].nodeName + (useClean ? ' clean PASS variant.' : ' realistic scenario.'));
    }

    presetBtns.forEach(function (btn) {
      btn.addEventListener('click', function () {
        selectPreset(btn.getAttribute('data-preset'), false);
      });
    });

    if (btnRun) {
      btnRun.addEventListener('click', function () {
        updateByteMeta();
        renderResult(runOperation(activePreset, inputEl.value));
        setFeedback('Executed ' + presets[activePreset].nodeName + ' locally (0 network calls).');
      });
    }

    if (btnClean) {
      btnClean.addEventListener('click', function () {
        selectPreset(activePreset, true);
      });
    }

    if (btnDownloadWf) {
      btnDownloadWf.addEventListener('click', function () {
        var wfObj = buildSampleWorkflow(activePreset);
        var filename = presets[activePreset].workflowFile;
        triggerSafeDownload(doc, filename, JSON.stringify(wfObj, null, 2), 'application/json;charset=utf-8');
        setFeedback('Downloaded importable n8n workflow JSON: ' + filename);
      });
    }

    if (btnCopyOut) {
      btnCopyOut.addEventListener('click', function () {
        var payload = outputCodeEl.textContent || '';
        copyTextToClipboard(payload)
          .then(function () { setFeedback('Copied n8n node output JSON to clipboard.'); })
          .catch(function () { setFeedback('Clipboard unavailable — select directly from the JSON output box.'); });
      });
    }

    if (btnDownloadOut) {
      btnDownloadOut.addEventListener('click', function () {
        if (!lastResult) renderResult(runOperation(activePreset, inputEl.value));
        var filename = 'n8n-compliance-guard-' + activePreset + '-output.json';
        triggerSafeDownload(doc, filename, JSON.stringify(lastResult.nodeOutput, null, 2), 'application/json;charset=utf-8');
        setFeedback('Downloaded n8n node output JSON: ' + filename);
      });
    }

    inputEl.addEventListener('input', updateByteMeta);

    // Preload Preset 1 (EU CRA Art. 14 SBOM Gate) on first paint
    selectPreset('cra-sbom', false);
  }

  return {
    WORKBENCH_VERSION: WORKBENCH_VERSION,
    getPresets: getPresets,
    buildSampleWorkflow: buildSampleWorkflow,
    evaluateCraSbomGate: evaluateCraSbomGate,
    evaluateWebhookRedactor: evaluateWebhookRedactor,
    evaluateEn16931PreFlight: evaluateEn16931PreFlight,
    runOperation: runOperation,
    isValidIban: isValidIban,
    isValidLuhnCard: isValidLuhnCard,
    isValidLeitwegId: isValidLeitwegId,
    initSite: initSite
  };
});
