import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  clearTokenCache, DEFAULT_NSM_HOST, envCredentials, getCredentials, normalizeNsmHost, setGatewayMode, sonicwallRequest,
} from '../client.js';

const creds = { apiKey: 'fixture-api-key' };
const request = { method: 'GET', path: '/devices/summary' };
const discovery = 'https://api.mysonicwall.com/api/hgms/get-cloud-tenants';
const access = 'https://api.mysonicwall.com/api/generate-cscAccessCode';
const sso = DEFAULT_NSM_HOST + '/api/manager/auth/sso';
const reads = DEFAULT_NSM_HOST + '/api/manager/devices/summary';
const nsmTenant = { name: 'Primary', productGroupID: '1', cloudServices: [{ serviceName: 'NGMGMT', tenantSerial: 'tenant-1' }] };
const otherTenant = { name: 'Secondary', productGroupID: 2,
  cloudServices: [{ serviceNameDisp: 'Network Security Manager', tenantSerial: 'tenant-2' }] };

const json = (data: unknown, status = 200) => Response.json(data, { status });
const tenantList = (...entries: unknown[]) => json({ content: { arrTenants: entries } });
const fetchMock = vi.fn(async (url: string, _init: RequestInit) => {
  if (url === discovery) return tenantList(nsmTenant, { name: 'No NSM', productGroupID: '3' });
  if (url === access) return json({ content: { accessCode: 'fixture-access-code' } });
  if (url === sso) return json({ status: { info: [{ message: 'fixture-bearer' }] } });
  return json({ status: 'OK' });
});

beforeEach(() => {
  clearTokenCache();
  setGatewayMode(false);
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

const callsTo = (url: string) => fetchMock.mock.calls.filter(([called]) => called === url);

describe('SonicWall authentication', () => {
  it('uses the exact discovery and SSO chain, and reuses the bearer', async () => {
    await sonicwallRequest(creds, { ...request, deviceId: 'ABC123' });
    await sonicwallRequest(creds, request);
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([discovery, access, sso, reads, reads]);
    const [, discoveryInit] = callsTo(discovery)[0];
    expect(discoveryInit).toMatchObject({ method: 'GET', redirect: 'manual', headers: { 'X-API-KEY': creds.apiKey } });
    const [, accessInit] = callsTo(access)[0];
    expect(accessInit).toMatchObject({ method: 'POST', headers: { 'X-API-KEY': creds.apiKey } });
    expect(JSON.parse(String(accessInit.body))).toEqual({ tenantId: '1', tileName: 'ISNSMSAFEENABLED' });
    const [, ssoInit] = callsTo(sso)[0];
    expect(ssoInit).toMatchObject({ method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' } });
    expect(ssoInit.headers).not.toHaveProperty('Authorization');
    expect(ssoInit.headers).not.toHaveProperty('X-API-KEY');
    expect(JSON.parse(String(ssoInit.body))).toEqual({
      tenantserial: 'tenant-1', tenantSerial: 'tenant-1', code: 'fixture-access-code', client: 'nsm-api',
    });
    expect(callsTo(reads)[0][1]).toMatchObject({ method: 'GET',
      headers: { Authorization: 'Bearer fixture-bearer', Accept: 'application/json', 'X-Device-ID': 'ABC123' } });
  });

  it('shares tenant discovery and auth between concurrent requests', async () => {
    await Promise.all([sonicwallRequest(creds, request), sonicwallRequest(creds, request)]);
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([discovery, access, sso, reads, reads]);
  });

  it('rejects ambiguous selection and resolves case-insensitive names or exact IDs', async () => {
    fetchMock.mockResolvedValueOnce(tenantList(nsmTenant, otherTenant));
    await expect(sonicwallRequest(creds, request)).rejects.toThrow(/Pass tenant/);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await sonicwallRequest(creds, request, 'SECOND');
    await sonicwallRequest(creds, request, '1');
    expect(callsTo(discovery)).toHaveLength(1);
    expect(callsTo(access).map(([, init]) => JSON.parse(String(init.body)).tenantId)).toEqual(['2', '1']);
  });

  it('refreshes discovery after five minutes and the bearer after 13 idle minutes', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(0);
    await sonicwallRequest(creds, request);
    vi.setSystemTime(5 * 60_000 + 1);
    await sonicwallRequest(creds, request);
    expect(callsTo(discovery)).toHaveLength(2);
    expect(callsTo(sso)).toHaveLength(1);
    vi.setSystemTime(18 * 60_000 + 2);
    await sonicwallRequest(creds, request);
    expect(callsTo(sso)).toHaveLength(2);
  });

  it.each([401, 403])('invalidates the token on HTTP %i and retries exactly once', async (status) => {
    await sonicwallRequest(creds, request);
    fetchMock.mockResolvedValueOnce(json({}, status))
      .mockResolvedValueOnce(json({ content: { accessCode: 'replacement-code' } }))
      .mockResolvedValueOnce(json({ status: { info: [{ message: 'replacement-bearer' }] } }))
      .mockResolvedValueOnce(json({}, status));
    await expect(sonicwallRequest(creds, request)).rejects.toThrow(`HTTP ${status}`);
    expect(callsTo(reads)).toHaveLength(3);
    expect(callsTo(sso)).toHaveLength(2);
    expect(callsTo(reads)[2][1].headers).toMatchObject({ Authorization: 'Bearer replacement-bearer' });
  });

  it.each(['POST', 'PUT', 'PATCH', 'DELETE', 'get'])('refuses %s before any I/O', async (method) => {
    await expect(sonicwallRequest(creds, { ...request, method })).rejects.toThrow('must use GET');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([discovery, access, sso, reads])('rejects a redirect at %s without following it', async (target) => {
    const steps = [discovery, access, sso, reads];
    const priorResponses = [
      tenantList(nsmTenant),
      json({ content: { accessCode: 'fixture-access-code' } }),
      json({ status: { info: [{ message: 'fixture-bearer' }] } }),
    ];
    const index = steps.indexOf(target);
    for (const response of priorResponses.slice(0, index)) fetchMock.mockResolvedValueOnce(response);
    fetchMock.mockResolvedValueOnce(new Response(null, {
      status: 302, headers: { Location: 'https://redirect.example/' },
    }));
    await expect(sonicwallRequest(creds, request)).rejects.toThrow('unexpected redirect');
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual(steps.slice(0, index + 1));
    expect(callsTo(target)).toHaveLength(1);
    expect(callsTo(target)[0][1].redirect).toBe('manual');
  });

  it('rejects an opaque redirect without following it', async () => {
    const response = Response.error();
    Object.defineProperty(response, 'type', { value: 'opaqueredirect' });
    fetchMock.mockResolvedValueOnce(response);
    await expect(sonicwallRequest(creds, request)).rejects.toThrow('unexpected redirect');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('validates origins before discovery and refuses env fallback in gateway mode', async () => {
    expect(normalizeNsmHost('https://nsm-eucentral.sonicwall.com/')).toBe('https://nsm-eucentral.sonicwall.com');
    expect(normalizeNsmHost(DEFAULT_NSM_HOST)).toBe(DEFAULT_NSM_HOST);
    for (const nsmHost of ['', 'https://x@nsm-uswest.sonicwall.com', 'https://nsm-uswest.sonicwall.com.evil.tld',
      DEFAULT_NSM_HOST + '/\n','http://nsm-uswest.sonicwall.com', 'https://nsm-uswest.sonicwall.com:443',
      'https://nsm-uswest.sonicwall.com/path', 'https://NSM-uswest.sonicwall.com', 'https://nsm-uswest.sonicwall.com//']) {
      expect(() => envCredentials({ SONICWALL_MSW_API_KEY: creds.apiKey, SONICWALL_NSM_HOST: nsmHost }))
        .toThrow('Invalid SonicWall NSM host');
      await expect(sonicwallRequest({ ...creds, nsmHost }, request)).rejects.toThrow('Invalid SonicWall NSM host');
    }
    expect(fetchMock).not.toHaveBeenCalled();
    const env = { SONICWALL_MSW_API_KEY: creds.apiKey, SONICWALL_TENANT: 'Primary' };
    expect(getCredentials(env)?.tenant).toBe('Primary');
    setGatewayMode(true);
    expect(getCredentials(env)).toBeNull();
  });
});
