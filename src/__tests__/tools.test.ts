import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { clearTokenCache, runWithCredentials } from '../client.js';
import { MAX_CONCURRENT_UPSTREAM, runInRequestScope } from '../scope.js';
import { dispatchToolCall, TOOLS } from '../tools/index.js';
import { unwrapToolText } from './unwrap.js';

const creds = { apiKey: 'fixture-api-key' };
const call = (name: string, args: Record<string, unknown> = {}) =>
  runWithCredentials(creds, () => dispatchToolCall(`sonicwall_nsm_${name}`, args));
const output = async (name: string, args?: Record<string, unknown>) => {
  const result = await call(name, args);
  expect(result.isError).toBeUndefined();
  return JSON.parse(unwrapToolText(result.content[0].text));
};
const build = (name: string, args: Record<string, unknown>) =>
  TOOLS.find((tool) => tool.name === `sonicwall_nsm_${name}`)!.build(args).requests;
const inventory = [
  { serialNumber: 'ABC123', friendlyName: 'Lab', liveStatus: false, lastSeen: 42,
    attributes: { firmware_version: '7.1' }, highAvailability: { active: true }, vulnerability: true, passwd: 'strip-me' },
  { serialNumber: 'ABC124', friendlyName: 'Lab Two', liveStatus: true, firmwareVersion: '7.1' },
];
const privateTenantFields = {
  email: 'fixture@example.invalid', address: { street: 'fixture' }, phone: 'fixture', billing: {},
  user: { name: 'fixture' }, users: [], contact: { email: 'fixture@example.invalid' },
};
const tenants = [{
  name: 'Lab', productGroupID: '123', productCount: '2', managedCount: 1, ...privateTenantFields,
  cloudServices: [
    { serviceName: 'NGMGMT', serviceNameDisp: 'Network Security Manager', tenantSerial: 'tenant-1',
      enabled: true, isActive: false, ...privateTenantFields },
    { serviceName: 'Other', enabled: 'yes', active: true, unknownFlag: true },
  ],
}];
const fetchMock = vi.fn(async (url: string, _init: RequestInit) => {
  if (url.endsWith('get-cloud-tenants')) return Response.json({ content: { arrTenants: tenants } });
  if (url.endsWith('generate-cscAccessCode')) return Response.json({ content: { accessCode: 'fixture-code' } });
  if (url.endsWith('/auth/sso')) return Response.json({ status: { info: [{ message: 'fixture-bearer' }] } });
  if (url.endsWith('/devices/tenant')) return Response.json(inventory);
  if (url.endsWith('/availableVersions/ABC123')) return Response.json(['7.2']);
  if (url.includes('/configaudit/diff')) return Response.json({ diff: JSON.stringify([
    { op: 'replace', path: '/system/password', value: 'do-not-return' },
    { network: { dns: { old: 'old-value', new: 'new-value' } } },
  ]) });
  return Response.json({ password: 'hidden', nested: { API_KEY: 'hidden', otpSeed: 'hidden', name: 'kept' } });
});

beforeEach(() => {
  clearTokenCache();
  fetchMock.mockClear();
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

it('shares the upstream limit across env dispatches in a signal-only request scope', async () => {
  vi.stubEnv('AUTH_MODE', 'env');
  vi.stubEnv('CONDUIT_S2S_SECRET', undefined);
  vi.stubEnv('SONICWALL_MSW_API_KEY', creds.apiKey);
  vi.stubEnv('SONICWALL_NSM_HOST', undefined);
  vi.stubEnv('SONICWALL_TENANT', undefined);
  const releases: Array<() => void> = [];
  let peak = 0;
  const blocked = vi.fn(async () => {
    await new Promise<void>((resolve) => {
      releases.push(resolve);
      peak = Math.max(peak, releases.length);
    });
    return Response.json(inventory);
  });
  const dispatch = () => dispatchToolCall('sonicwall_nsm_list_devices', {});
  try {
    // Warm discovery and authentication so only device requests block.
    expect((await dispatch()).isError).toBeUndefined();
    vi.stubGlobal('fetch', blocked);
    const calls = runInRequestScope({ signal: new AbortController().signal }, () =>
      Array.from({ length: 5 }, dispatch));
    await new Promise<void>((resolve) => setImmediate(resolve));
    expect(blocked).toHaveBeenCalledTimes(MAX_CONCURRENT_UPSTREAM);
    releases.shift()!();
    await Promise.race(calls);
    await new Promise<void>((resolve) => setImmediate(resolve));
    expect(blocked).toHaveBeenCalledTimes(5);
    expect(peak).toBeLessThanOrEqual(MAX_CONCURRENT_UPSTREAM);
    releases.splice(0).forEach((release) => release());
    for (const result of await Promise.all(calls)) expect(result.isError).toBeUndefined();
  } finally {
    releases.forEach((release) => release());
    vi.unstubAllEnvs();
  }
});

it('reports HTTP-only management exposure alongside disabled protocols', async () => {
  const management = { https: false, http: true, ssh: false, ping: false, snmp: false };
  fetchMock.mockResolvedValueOnce(Response.json({ content: { arrTenants: tenants } }))
    .mockResolvedValueOnce(Response.json({ content: { accessCode: 'fixture-code' } }))
    .mockResolvedValueOnce(Response.json({ status: { info: [{ message: 'fixture-bearer' }] } }))
    .mockResolvedValueOnce(Response.json({ administration: {} }))
    .mockResolvedValueOnce(Response.json({ interfaces: [{ ipv4: { name: 'X0', management } }] }));
  expect(await output('get_management_exposure', { serial_number: 'ABC123' })).toEqual({
    global: {}, interfaces: [{ name: 'X0', management }],
  });
});

it('returns only allowlisted tenant and service fields for list and get', async () => {
  const projected = {
    name: 'Lab', productGroupID: '123', tenantSerial: 'tenant-1', productCount: '2', managedCount: 1,
    cloudServices: [
      { serviceName: 'NGMGMT', serviceNameDisp: 'Network Security Manager', enabled: true, isActive: false },
      { serviceName: 'Other', active: true },
    ],
  };
  expect(await output('list_tenants')).toEqual([projected]);
  expect((await call('get_tenant')).isError).toBe(true);
  expect(await output('get_tenant', { tenant: '123' })).toEqual(projected);
  expect(fetchMock).toHaveBeenCalledTimes(1);
});

it.each([
  { name: 'list_alerts', collection: 'alerts', args: {}, specific: { alertId: 1 } },
  { name: 'get_alert', collection: 'alerts', args: { timestamp: 1 }, specific: { alertId: 2 } },
  { name: 'list_system_events', collection: 'events', args: {}, specific: { srcPort: 443 } },
  { name: 'get_attack_summary', collection: 'initiators', args: {}, specific: { count: 2 } },
  { name: 'get_traffic_report', collection: 'reports', args: { serial_number: 'ABC123' }, specific: { bytes: 1024 } },
  { name: 'get_threat_report', collection: 'reports', args: { serial_number: 'ABC123' }, specific: { threatName: 'fixture' } },
  { name: 'list_audit_logs', collection: 'auditLogs', args: { start_ts: 1, end_ts: 2 }, specific: { policyName: 'fixture' } },
  { name: 'list_ssl_vpn_sessions', collection: 'ssl_vpn_sessions', args: { serial_number: 'ABC123' }, specific: { user_name: 'operator' } },
  { name: 'list_connected_hosts', collection: 'arp_caches', args: { serial_number: 'ABC123' }, specific: { ip_address: '10.0.0.2' } },
])('allowlist-projects $name records', async ({ name, collection, args, specific }) => {
  const row = { id: 1, timestamp: 123, userName: 'operator', srcIp: '10.0.0.1', ...specific };
  fetchMock.mockImplementationOnce(async () => Response.json({ content: { arrTenants: tenants } }))
    .mockResolvedValueOnce(Response.json({ content: { accessCode: 'fixture-code' } }))
    .mockResolvedValueOnce(Response.json({ status: { info: [{ message: 'fixture-bearer' }] } }))
    .mockResolvedValueOnce(Response.json({
      data: { [collection]: [{ ...row, message: { password: 'hidden', arbitrary: 'hidden' },
        apiKey: 'hidden', unknownField: 'hidden' }], envelopeMetadata: 'hidden' },
      unknownCollection: [row],
    }));
  expect(await output(name, args)).toEqual({ data: { [collection]: [row] } });
});

it('projects offline inventory and HA status and aggregates firmware versions', async () => {
  expect(await output('list_offline_devices')).toEqual({
    count: 1, devices: [{ serialNumber: 'ABC123', friendlyName: 'Lab', lastSeen: 42 }],
  });
  expect(await output('list_ha_pairs')).toEqual([
    { serialNumber: 'ABC123', friendlyName: 'Lab', highAvailability: { active: true } },
  ]);
  expect(await output('get_firmware_report')).toEqual({
    firmwareVersionCounts: { '7.1': 2 }, vulnerableDevices: [{ serialNumber: 'ABC123', friendlyName: 'Lab', firmwareVersion: '7.1' }],
  });
  expect(await output('get_firmware_report', { serial_number: 'ABC123', page: 1 })).toEqual(['7.2']);
});

it('validates serials before I/O and uses X-Device-ID on both service object requests', async () => {
  for (const serial_number of ['../token', 'abc', 'ABC%123', 'ABC123\n']) {
    expect((await call('list_service_objects', { serial_number })).isError).toBe(true);
  }
  expect(fetchMock).not.toHaveBeenCalled();
  expect(await output('list_service_objects', { serial_number: 'ABC123' })).toEqual({
    objects: { nested: { name: 'kept' } }, groups: { nested: { name: 'kept' } },
  });
  const deviceReads = fetchMock.mock.calls.slice(-2);
  expect(deviceReads.map(([url]) => new URL(url).pathname)).toEqual([
    '/api/manager/firewall/service-objects', '/api/manager/firewall/service-groups',
  ]);
  for (const [, init] of deviceReads) expect(init).toMatchObject({ method: 'GET', headers: { 'X-Device-ID': 'ABC123' } });
});

it('returns changed config paths and drops old and new values', async () => {
  expect(await output('get_config_diff', { sn1: 'ABC123', h1: 'old', sn2: 'ABC123', h2: 'new' }))
    .toEqual({ changedKeys: ['/system/password', '/network/dns'] });
});

it('keeps the config hash from history so it chains into get_config_diff', async () => {
  const hash = '3f2a9c1be47d5e8f0a6b2c4d9e1f7a3b5c8d0e2f';
  fetchMock.mockImplementationOnce(async () => Response.json({ content: { arrTenants: tenants } }))
    .mockResolvedValueOnce(Response.json({ content: { accessCode: 'fixture-code' } }))
    .mockResolvedValueOnce(Response.json({ status: { info: [{ message: 'fixture-bearer' }] } }))
    .mockResolvedValueOnce(Response.json([
      { hash, commitID: 'c-1', name: 'v1', time: 1, type: 'SYNCED', config: 'raw-config-hidden' },
      { hash: 'not a hex digest!', commitID: 'c-2', name: 'v2' },
    ]));
  const history = await output('list_config_history', { sn: 'ABC123' });
  expect(history).toEqual([
    { hash, commitID: 'c-1', name: 'v1', time: 1, type: 'SYNCED' },
    { commitID: 'c-2', name: 'v2' },
  ]);
  await output('get_config_diff', { sn1: 'ABC123', h1: history[0].hash, sn2: 'ABC123', h2: history[0].hash });
  const [url] = fetchMock.mock.calls.at(-1)!;
  expect(new URL(url).searchParams.get('h1')).toBe(hash);
  expect(new URL(url).searchParams.get('h2')).toBe(hash);
});

it('maps tool arguments to Swagger query parameters', () => {
  const [threat] = build('get_threat_report', { serial_number: 'ABC123', end_ts: 100_000 });
  expect(Object.fromEntries(threat.query!)).toEqual({
    tableType: '14', serialnum: 'ABC123', start_ts: '13600', end_ts: '100000', limit: 'true', limitCount: '50',
  });
  const [attack] = build('get_attack_summary', { serial_number: 'ABC123' });
  expect(attack.deviceId).toBe('ABC123');
  expect(attack.query?.get('type')).toBe('attacks');
  expect(build('list_system_events', {})[0].query?.get('sortBy')).toBe('timestamp');
  expect(build('get_license_posture', {})[0].path).toBe('/devices/licenses/summary/expiration/90');
  expect(build('get_license_posture', { serial_number: 'ABC123' })[0].path).toBe('/devices/licenses/status/services/ABC123');
  expect(build('list_security_services', { serial_numbers: 'ABC123, ABC124' })[0].query?.get('deviceIDs')).toBe('ABC123,ABC124');
  expect(() => build('list_audit_logs', { end_ts: 100 })).toThrow('start_ts');
  expect(() => build('list_system_events', { start_ts: 200, end_ts: 100 })).toThrow('start_ts');
  expect(() => build('list_devices', { limit: 501 })).toThrow('limit');
});
