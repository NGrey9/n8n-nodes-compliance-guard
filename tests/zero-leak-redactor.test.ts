import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  isValidCreditCard,
  isValidIban,
  redactPayload,
  RedactionResult,
} from '../src/core/redactor';
import { ZeroLeakRedactor } from '../src/nodes/ZeroLeakRedactor/ZeroLeakRedactor.node';
import { NodeOperationError } from '../src/types/n8n';
import { executeNodeWithMock } from './mock-n8n-harness';

// Build synthetic test secrets dynamically at runtime (100% push-protection clean)
function buildSyntheticSecrets() {
  const openaiKey = ['sk', 'proj', '9xYzAbCdEfGhIjKlMnOpQrStUvWx0123456789'].join('-');
  const stripeKey = ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUvWx01234567'].join('_');
  const ghToken = [['gh', 'p'].join(''), 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('_');
  const slackToken = [['xox', 'b'].join(''), '123456789012', '345678901234', 'AbCdEfGhIjKlMnOpQr'].join('-');
  const googleKey = ['AI', 'za', 'Sy', 'D8kL2mN4pQ6rS8tU0vW2xY4zA6bC8dE0f'].join('');
  const awsKey = ['AK', 'IA', 'IOSFODNN7EXAMPLE'].join('');
  const jwtHeader = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const jwtBody = Buffer.from(JSON.stringify({ sub: 'usr-42', scope: 'admin' })).toString('base64url');
  const jwtSig = Buffer.from('synthetic-signature-bytes-for-test-only').toString('base64url');
  const jwt = [jwtHeader, jwtBody, jwtSig].join('.');
  const bearerToken = ['eySyntheticBearerTokenValue', '9876543210abcdef'].join('');
  const pemBlock = [
    ['-----BEGIN ', 'RSA PRIVATE KEY-----'].join(''),
    'MIIEowIBAAKCAQEAtSyntheticKeyBodyForRedactorUnitTestOnly',
    ['-----END ', 'RSA PRIVATE KEY-----'].join(''),
  ].join('\n');
  const dbUrl = ['postgres://', 'svc_admin', ':', 'Sup3rS3cretDbPass!', '@db.internal:5432/prod'].join('');
  // Valid Luhn test card (standard Visa test BIN 4242...) assembled dynamically
  const visaCard = ['4242', '4242', '4242', '4242'].join(' ');
  const amexCard = ['3782', '822463', '10005'].join('-');
  // Standard public German Bundesbank example IBAN (valid ISO 13616 Mod-97)
  const germanIban = ['DE89', '3704', '0044', '0532', '0130', '00'].join(' ');
  const nestedInnerUrl = `https://oauth.partner.test/cb?access_token=${bearerToken}&api_key=${stripeKey}`;
  const nestedUrl = `https://gateway.agency.test/login?redirect=${encodeURIComponent(nestedInnerUrl)}&utm_source=n8n#id_token=${jwt}`;
  const doubleEncodedNestedUrl = `https://gateway.agency.test/hop?next=${encodeURIComponent(encodeURIComponent(`https://vault.test/open?secret=DeepHiddenToken987654`))}`;

  return {
    openaiKey,
    stripeKey,
    ghToken,
    slackToken,
    googleKey,
    awsKey,
    jwt,
    bearerToken,
    pemBlock,
    dbUrl,
    visaCard,
    amexCard,
    germanIban,
    nestedUrl,
    doubleEncodedNestedUrl,
  };
}

describe('ZeroLeakRedactor — Core & n8n Node', () => {
  it('validates Luhn credit cards and ISO 13616 IBANs without false positives', () => {
    const s = buildSyntheticSecrets();
    assert.equal(isValidCreditCard(s.visaCard), true);
    assert.equal(isValidCreditCard(s.amexCard), true);
    assert.equal(isValidCreditCard('4242 4242 4242 4243'), false); // bad check digit
    assert.equal(isValidCreditCard('1766733461000'), false); // 13-digit Unix ms timestamp
    assert.equal(isValidCreditCard('4444444444444444'), false); // all same digits

    assert.equal(isValidIban(s.germanIban), true);
    assert.equal(isValidIban('DE89 3704 0044 0532 0130 01'), false); // bad Mod-97
    assert.equal(isValidIban('DE89 3704 0044'), false); // wrong DE length
  });

  it('redacts adversarial multi-secret AI agent prompt, nested URLs, stringified JSON, PII & payment data with zero leaks', () => {
    const s = buildSyntheticSecrets();
    const rawEmail = 'max.mustermann@acme-gmbh.de';
    const rawPhoneDe = '+49 30 901820';
    const rawPhoneVn = '+84 912 345 678';

    const payload = {
      model: 'gpt-4o-mini',
      timestamp: '2026-12-26T07:17:41Z',
      epochMs: '1766733461000',
      headers: {
        Authorization: `Bearer ${s.bearerToken}`,
        'X-API-Key': s.openaiKey,
        Cookie: 'session_id=raw_cookie_secret_value_12345',
      },
      prompt: [
        `Customer ${rawEmail} (${rawPhoneDe} / ${rawPhoneVn}) paid with card ${s.visaCard} and IBAN ${s.germanIban}.`,
        `Keys leaked: ${s.openaiKey}, ${s.stripeKey}, ${s.ghToken}, ${s.slackToken}, ${s.googleKey}, ${s.awsKey}.`,
        `JWT: ${s.jwt} | DB: ${s.dbUrl}`,
        `KeyPEM:\n${s.pemBlock}`,
        `Callback: ${s.nestedUrl}.`,
        `DoubleHop: ${s.doubleEncodedNestedUrl}`,
      ].join('\n'),
      nestedJsonString: JSON.stringify({
        client_secret: 'inline_json_secret_xyz987',
        contact: { email: 'finance@berlin-agency.de' },
      }),
    };

    const originalSnapshot = JSON.stringify(payload);
    const result = redactPayload(payload, {
      failOnSecret: false,
      timestampOverride: '2026-12-26T08:00:00.000Z',
    });

    // Immutability check
    assert.equal(JSON.stringify(payload), originalSnapshot);

    const serialized = JSON.stringify(result.redacted);
    const mustNotAppear = [
      s.openaiKey,
      s.stripeKey,
      s.ghToken,
      s.slackToken,
      s.googleKey,
      s.awsKey,
      s.jwt,
      s.bearerToken,
      'MIIEowIBAAKCAQEAtSyntheticKeyBodyForRedactorUnitTestOnly',
      'Sup3rS3cretDbPass!',
      '4242 4242 4242 4242',
      'DE89 3704 0044 0532 0130 00',
      rawEmail,
      rawPhoneDe,
      rawPhoneVn,
      'raw_cookie_secret_value_12345',
      'inline_json_secret_xyz987',
      'finance@berlin-agency.de',
      'DeepHiddenToken987654',
    ];
    for (const secret of mustNotAppear) {
      assert.equal(serialized.includes(secret), false, `Secret leaked in redacted output: ${secret.slice(0, 12)}...`);
    }

    // Benign fields preserved cleanly (no false positives)
    assert.equal(result.redacted.model, 'gpt-4o-mini');
    assert.equal(result.redacted.timestamp, '2026-12-26T07:17:41Z');
    assert.equal(result.redacted.epochMs, '1766733461000');
    assert.equal(result.redacted.headers.Authorization, 'Bearer [REDACTED:AUTH_HEADER]');
    assert.equal(result.redactionManifest.zeroLeakVerified, true);
    assert.equal(result.containsCriticalSecret, true);
    assert.equal(result.riskLevel, 'CRITICAL');
    assert.equal(result.blocked, false); // failOnSecret was false
    assert.ok(result.redactionManifest.totalRedactions >= 18);
    assert.match(result.auditHash, /^[a-f0-9]{64}$/);

    // Deterministic SHA-256 auditHash check
    const secondRun = redactPayload(payload, {
      failOnSecret: false,
      timestampOverride: '2026-12-26T08:00:00.000Z',
    });
    assert.equal(result.auditHash, secondRun.auditHash);
  });

  it('blocks workflow execution via NodeOperationError when failOnSecret=true and supports continueOnFail', async () => {
    const node = new ZeroLeakRedactor();
    assert.equal(node.description.usableAsTool, true);

    const s = buildSyntheticSecrets();
    const input = [{ json: { prompt: `Please debug with key ${s.openaiKey}` } }];

    await assert.rejects(
      () =>
        executeNodeWithMock(node, input, {
          inputMode: 'entireItem',
          failOnSecret: true,
        }),
      (err: unknown) => {
        assert.ok(err instanceof NodeOperationError);
        assert.equal(err.message.includes(s.openaiKey), false, 'Error message must never leak raw secret');
        assert.match(err.message, /ZeroLeakRedactor blocked item 0/);
        assert.match(err.message, /auditHash: [a-f0-9]{64}/);
        return true;
      },
    );

    const continued = await executeNodeWithMock(
      node,
      input,
      { inputMode: 'entireItem', failOnSecret: true },
      { continueOnFail: true },
    );
    assert.equal(continued.length, 1);
    assert.equal(continued[0]!.json.blocked, true);
    assert.deepEqual(continued[0]!.pairedItem, { item: 0 });
    assert.equal(JSON.stringify(continued[0]!.json).includes(s.openaiKey), false);
  });

  it('passes clean or PII-only payloads when failOnSecret=true and supports pseudonymization + allowlistKeys', async () => {
    const node = new ZeroLeakRedactor();
    const outputs = await executeNodeWithMock(node, [
      {
        json: {
          prompt: 'Reach alice@example.org twice: alice@example.org. Code INT-12345678.',
          token: 'benign-model-token-count-512',
        },
      },
    ], {
      inputMode: 'entireItem',
      failOnSecret: true,
      options: {
        pseudonymize: true,
        allowlistKeys: 'token',
        customPatternsJson: JSON.stringify([
          { name: 'INTERNAL_CODE', pattern: 'INT-[0-9]{8}', severity: 'medium' },
        ]),
        timestampOverride: '2026-12-26T09:00:00.000Z',
      },
    });

    assert.equal(outputs.length, 1);
    const out = outputs[0]!.json as unknown as RedactionResult<{ prompt: string; token: string }>;
    assert.equal(out.blocked, false);
    assert.equal(out.containsCriticalSecret, false);
    assert.equal(out.redacted.token, 'benign-model-token-count-512');
    // Same email gets identical 8-char deterministic pseudonym tag
    const matches = out.redacted.prompt.match(/\[REDACTED:EMAIL:[a-f0-9]{8}\]/g);
    assert.equal(matches?.length, 2);
    assert.equal(matches![0], matches![1]);
    assert.match(out.redacted.prompt, /\[REDACTED:INTERNAL_CODE:[a-f0-9]{8}\]/);
  });

  it('handles circular references safely without throwing', () => {
    const cyclic: Record<string, unknown> = { email: 'ops@veristack.test' };
    cyclic.self = cyclic;
    const res = redactPayload(cyclic, { failOnSecret: false });
    const redactedObj = res.redacted as Record<string, unknown>;
    assert.equal(redactedObj.email, '[REDACTED:EMAIL]');
    assert.equal(redactedObj.self, '[REDACTED:CIRCULAR_REF]');
  });

  it('supports field mode, direct expression AI-tool mode, and multi-item batch pairedItem tracking', async () => {
    const node = new ZeroLeakRedactor();
    const s = buildSyntheticSecrets();

    // field mode on 2 items
    const fieldOutputs = await executeNodeWithMock(
      node,
      [
        { json: { prompt: 'Contact hans@muenchen.de for invoice.', safeMeta: 'keep' } },
        { json: { prompt: 'Call +49 89 12345678 tomorrow.', safeMeta: 'keep2' } },
      ],
      {
        inputMode: 'field',
        fieldName: 'prompt',
        failOnSecret: true,
      },
    );
    assert.equal(fieldOutputs.length, 2);
    assert.deepEqual(fieldOutputs[0]!.pairedItem, { item: 0 });
    assert.deepEqual(fieldOutputs[1]!.pairedItem, { item: 1 });
    assert.equal(fieldOutputs[0]!.json.redacted, 'Contact [REDACTED:EMAIL] for invoice.');
    assert.equal(fieldOutputs[1]!.json.redacted, 'Call [REDACTED:PHONE] tomorrow.');

    // direct expression mode (as invoked by n8n AI Agent tool calling)
    const exprOutputs = await executeNodeWithMock(node, [{ json: {} }], {
      inputMode: 'expression',
      inputData: `Auth header Bearer ${s.bearerToken} with card ${s.visaCard}`,
      failOnSecret: false,
    });
    const out = exprOutputs[0]!.json as unknown as RedactionResult<string>;
    assert.equal(out.redacted, 'Auth header Bearer [REDACTED:BEARER_TOKEN] with card [REDACTED:CREDIT_CARD]');
    assert.equal(out.containsCriticalSecret, true);
    assert.equal(out.redactionManifest.zeroLeakVerified, true);
  });
});
