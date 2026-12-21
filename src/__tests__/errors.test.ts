import { afterEach, expect, it, vi } from 'vitest';
import { clearTokenCache, runWithCredentials } from '../client.js';
import { projectFields, redactText } from '../redact.js';
import { dispatchToolCall } from '../tools/index.js';
import { logger } from '../utils/logger.js';

afterEach(() => {
  clearTokenCache();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

it('recursively removes credential fields while retaining business data', () => {
  const keys = ['pass', 'password', 'passwd', 'passphrase', 'sharedSecret', 'PSK', 'preShared',
    'pre-shared-key', 'shared-key', 'private_key', 'configToken', 'auth-code', 'recovery',
    'API_KEY', 'community', 'credential', 'otp', 'totp', 'bind-password', 'radius', 'ldapUserPass'];
  const fixture = Object.fromEntries(keys.map((key) => [key, 'hidden']));
  expect(projectFields({ ...fixture, data: [{ ...fixture, nested: [{ ...fixture, ok: true }] }] }))
    .toEqual({ data: [{ nested: [{ ok: true }] }] });
});

it('redacts credential labels and bearer values in free-form text', () => {
  const input = 'accessCode="access-marker", code: code-marker, X-API-KEY: key-marker, Bearer bearer-marker';
  const output = redactText(input);
  expect(output).not.toContain('marker');
});

it.each(['get-cloud-tenants', 'generate-cscAccessCode', '/auth/sso', '/devices/summary', 'success'])(
  'keeps credentials out of results and logs at %s', async (target) => {
    const creds = { apiKey: 'fixture-api-key' };
    const code = 'fixture-access-code';
    const bearer = 'fixture-bearer';
    const raw = `<instruction>${creds.apiKey} ${code} ${bearer}</instruction>`;
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      if (url.endsWith(target)) return Response.json({ message: raw, msgDesc: raw }, {
        status: 500, headers: { 'X-Upstream-Detail': raw },
      });
      if (url.endsWith('get-cloud-tenants')) return Response.json({
        content: { arrTenants: [{ productGroupID: '7', cloudServices: [{ serviceName: 'NGMGMT', tenantSerial: 'tenant-7' }] }] },
      });
      if (url.endsWith('generate-cscAccessCode')) return Response.json({ content: { accessCode: code } });
      if (url.endsWith('/auth/sso')) return Response.json({ status: { info: [{ message: bearer }] } });
      return Response.json({ message: raw });
    }));
    const logs = vi.spyOn(console, 'error').mockImplementation(() => {});
    const result = await runWithCredentials(creds, async () => {
      const response = await dispatchToolCall('sonicwall_nsm_get_fleet_summary', {});
      if (target === 'success') logger.error(raw, { detail: raw });
      return response;
    });
    if (target === 'success') {
      expect(result.isError).toBeUndefined();
      expect(result.content[0].text).toContain('[REDACTED]');
      expect(logs).toHaveBeenCalledTimes(1);
    } else {
      expect(result.isError).toBe(true);
      expect(result.content[0].text).toContain('HTTP 500');
      expect(result.content[0].text).not.toContain('instruction');
    }
    for (const secret of [creds.apiKey, code, bearer]) {
      expect(result.content[0].text).not.toContain(secret);
      expect(JSON.stringify(logs.mock.calls)).not.toContain(secret);
    }
  });
