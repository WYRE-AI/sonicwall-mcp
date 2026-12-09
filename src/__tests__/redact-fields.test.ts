import { describe, expect, it } from 'vitest';
import { isSecretField, projectFields } from '../redact.js';

const SECRET_NAMES = [
  'authKey', 'auth_key', 'AUTH_KEY', 'encryptionKey', 'encKey', 'enc_key', 'ikeKey', 'ike_key',
  'keyData', 'key_data', 'md5Key', 'md5', 'pwd', 'adminPwd', 'hash', 'passwordHash', 'bindPw',
  'bind_pw', 'cert', 'certificate', 'cookie', 'session', 'sessionId', 'key', 'KEY', '_key_',
  // existing matches still apply
  'password', 'sharedSecret', 'psk', 'pre_shared_key', 'privateKey', 'token', 'apiKey', 'community',
];

const SAFE_NAMES = ['name', 'zone', 'comment', 'interface', 'enabled', 'uuid', 'description', 'sessions', 'ssl_vpn_sessions'];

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
});
