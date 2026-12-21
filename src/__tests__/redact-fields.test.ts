import { describe, expect, it } from 'vitest';
import { isSecretField, projectFields, REDACTED, redactText } from '../redact.js';

const SECRET_NAMES = [
  'authKey', 'auth_key', 'AUTH_KEY', 'encryptionKey', 'encKey', 'enc_key', 'ikeKey', 'ike_key',
  'keyData', 'key_data', 'md5Key', 'md5', 'pwd', 'adminPwd', 'hash', 'passwordHash', 'bindPw',
  'bind_pw', 'cert', 'certificate', 'cookie', 'session', 'sessionId', 'key', 'KEY', '_key_',
  'privKey', 'priv_key', 'sslKey', 'ssl_key', 'secKey', 'sec_key', 'keyFile', 'key_file', 'pem', 'certPem',
  'x509', 'x509Cert', 'ntHashes', 'bypassPassword', 'certificateExpiryKey', 'sessionTimeoutToken',
  // existing matches still apply
  'password', 'sharedSecret', 'psk', 'pre_shared_key', 'privateKey', 'token', 'apiKey', 'community',
];

const SAFE_NAMES = ['name', 'zone', 'comment', 'interface', 'enabled', 'uuid', 'description', 'sessions', 'ssl_vpn_sessions',
  // harmless metadata next to the broad cert/session/hash/pass matches
  'hashAlgorithm', 'hash_algorithm', 'certificateExpiry', 'certExpiry', 'sessionTimeout', 'session_timeout', 'bypass', 'bypassMode'];

// Built from parts so the source never holds a literal PEM header (gitleaks private-key rule).
const DASHES = '-'.repeat(5);
const pemBlock = (type: string) =>
  `${DASHES}BEGIN ${type}PRIVATE KEY${DASHES}\nnot-a-real-key-fixture\n${DASHES}END ${type}PRIVATE KEY${DASHES}`;
const PEM_VARIANTS = [
  pemBlock('RSA '),
  pemBlock(''),
  pemBlock('ENCRYPTED '),
  `prefix text ${DASHES}BEGIN EC PRIVATE KEY${DASHES} trailing`,
];

describe('secret field projection', () => {
  it.each(SECRET_NAMES)('flags %s as secret', (key) => {
    expect(isSecretField(key)).toBe(true);
  });

  it.each(SAFE_NAMES)('keeps %s', (key) => {
    expect(isSecretField(key)).toBe(false);
  });

  it('removes secret fields at the top level, nested, and inside arrays', () => {
    const secrets = Object.fromEntries(SECRET_NAMES.map((k) => [k, 'SENSITIVE']));
    const safe = { name: 'wan-tunnel', zone: 'WAN', comment: 'site to site' };
    const input = {
      ...safe,
      ...secrets,
      nested: { ...safe, ...secrets, deeper: { ...secrets, ...safe } },
      list: [{ ...safe, ...secrets }, [{ ...secrets, ...safe }]],
    };
    const output = projectFields(input);
    expect(JSON.stringify(output)).not.toContain('SENSITIVE');
    expect(output).toEqual({
      ...safe,
      nested: { ...safe, deeper: { ...safe } },
      list: [{ ...safe }, [{ ...safe }]],
    });
  });

  it.each(PEM_VARIANTS)('replaces a string value holding a PEM private key: %#', (pem) => {
    const output = projectFields({ name: 'vpn', blob: pem, nested: { note: pem }, list: [pem, { text: pem }] });
    expect(output).toEqual({ name: 'vpn', blob: REDACTED, nested: { note: REDACTED }, list: [REDACTED, { text: REDACTED }] });
    expect(redactText(`log line ${pem}`)).toBe(REDACTED);
  });

  it('keeps public certificates and ordinary strings', () => {
    const publicCert = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----';
    expect(projectFields({ comment: publicCert, name: 'PRIVATE KEY rotation' }))
      .toEqual({ comment: publicCert, name: 'PRIVATE KEY rotation' });
  });

  it('applies a per-tool keep exemption only where the tool allows it', () => {
    const keep = (key: string, value: unknown) => key === 'hash' && typeof value === 'string' && /^[0-9a-f]{7,64}$/i.test(value);
    expect(projectFields([{ hash: 'abc1234', name: 'v1' }, { hash: 'p@ss', name: 'v2' }], keep))
      .toEqual([{ hash: 'abc1234', name: 'v1' }, { name: 'v2' }]);
    expect(projectFields({ hash: 'abc1234', password: 'abc1234' }, keep)).toEqual({ hash: 'abc1234' });
    expect(projectFields({ hash: 'abc1234' })).toEqual({});
  });
});
