import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import { record, records, SERIAL, SonicWallApiError, type SonicWallRequest } from '../client.js';
import type { ToolTier } from '../config.js';
import type { KeepField } from '../redact.js';
import { bool, integer, parseArg, serial, str, type Arg } from './args.js';

type Inputs = Record<string, string | undefined>;
type Projection = (data: unknown, requests: SonicWallRequest[]) => unknown;

export interface ToolDef {
  name: string;
  title: string;
  description: string;
  tier: ToolTier;
  paths: readonly string[];
  inputSchema: Tool['inputSchema'] & { properties: Record<string, unknown> };
  build: (args: Record<string, unknown>) => { tenant?: string; requests: SonicWallRequest[] };
  tenantAction?: 'list' | 'get';
  project?: Projection;
  /** Narrow exemption from secret-field projection; see redact.ts KeepField. */
  keep?: KeepField;
  combine?: (data: unknown[]) => unknown;
}

interface Options {
  args?: Record<string, Arg>;
  tier?: ToolTier;
  serial?: 'path' | 'header' | 'optional-header' | 'query' | 'alternate';
  tenantAction?: ToolDef['tenantAction'];
  project?: Projection;
  keep?: KeepField;
  combine?: ToolDef['combine'];
  window?: 'default' | 'required';
  query?: (query: URLSearchParams, inputs: Inputs) => void;
}

const timestamp = integer(0, Number.MAX_SAFE_INTEGER);
const windowArgs = { start_ts: timestamp, end_ts: timestamp, limit: integer(1, 500, 50) };

function get(name: string, title: string, description: string, path: string | string[], options: Options = {}): ToolDef {
  const paths = typeof path === 'string' ? [path] : path;
  const specs: Record<string, Arg> = { tenant: str(128, options.tenantAction === 'get'), ...options.args };
  if (options.serial) {
    specs.serial_number = { ...serial, required: !['optional-header', 'alternate'].includes(options.serial) };
  }
  if (options.window) {
    Object.assign(specs, windowArgs);
    if (options.window === 'required') {
      specs.start_ts = { ...timestamp, required: true };
      specs.end_ts = { ...timestamp, required: true };
    }
  }
  const properties = Object.fromEntries(Object.entries(specs).map(([key, { required: _required, ...schema }]) => [key, schema]));
  const required = Object.keys(specs).filter((key) => specs[key].required);
  return {
    name: `sonicwall_nsm_${name}`,
    title,
    description: options.tier === 'admin' ? `Sensitive: ${description}` : description,
    tier: options.tier ?? 'read',
    paths,
    inputSchema: { type: 'object', properties, required, additionalProperties: false },
    tenantAction: options.tenantAction,
    project: options.project,
    keep: options.keep,
    combine: options.combine,
    build(args) {
      const values = Object.fromEntries(Object.entries(specs).map(([key, spec]) => [key, parseArg(key, spec, args[key])]));
      const { tenant, serial_number: serialNumber, ...inputs } = values;
      const query = new URLSearchParams();
      for (const [key, value] of Object.entries(inputs)) {
        if (value !== undefined) query.set(key, value);
      }
      if (options.window) {
        const end = Number(inputs.end_ts ?? Math.floor(Date.now() / 1000));
        const start = Number(inputs.start_ts ?? Math.max(0, end - 86400));
        if (start > end) throw new SonicWallApiError('start_ts must be at or before end_ts.');
        query.set('start_ts', String(start));
        query.set('end_ts', String(end));
        query.set('limit', 'true');
        query.set('limitCount', inputs.limit!);
      }
      if (options.serial === 'query') query.set('serialnum', serialNumber!);
      const deviceId = options.serial === 'header' || options.serial === 'optional-header' ? serialNumber : undefined;
      const selected = options.serial === 'alternate' ? [paths[serialNumber ? 1 : 0]] : paths;
      options.query?.(query, values);
      const requests = selected.map((template) => ({
        method: 'GET',
        path: template.replace('{serialNumber}', serialNumber ?? '').replace('{numberOfDays}', inputs.days ?? ''),
        query,
        deviceId,
      }));
      return { tenant, requests };
    },
  };
}

function pick(data: unknown, keys: readonly string[]) {
  const source = record(data);
  return Object.fromEntries(keys.filter((key) => Object.hasOwn(source, key)).map((key) => [key, source[key]]));
}

const eventFields = ['id', 'timestamp', 'time', 'severity', 'category', 'message',
  'serial', 'serialNumber', 'deviceName', 'friendlyName', 'action'];
const networkFields = ['srcIp', 'dstIp', 'sourceIp', 'destinationIp', 'src_ip', 'dst_ip', 'srcPort', 'dstPort',
  'sourcePort', 'destinationPort', 'src_port', 'dst_port', 'user', 'userName', 'username',
  'app', 'appName', 'application', 'country', 'sourceCountry', 'destinationCountry', 'ruleName', 'policyName'];
const metrics = ['count', 'total', 'totalCount', 'eventCount', 'bytes', 'totalBytes', 'bytesIn', 'bytesOut', 'bytesSent', 'bytesReceived'];

function projectRecords(fields: readonly string[], collections: readonly string[]): Projection {
  const envelopes = ['data', 'content', 'records', 'items', 'rows', 'results', ...collections];
  function project(data: unknown, depth = 0): unknown {
    if (depth > 64) return null;
    if (Array.isArray(data)) return records(data).map((item) => project(item, depth + 1));
    const row = Object.fromEntries(Object.entries(pick(data, fields)).filter(([, value]) =>
      typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean' || value === null));
    for (const [key, value] of Object.entries(pick(data, envelopes))) {
      if (value && typeof value === 'object') row[key] = project(value, depth + 1);
    }
    return row;
  }
  return (data) => project(data);
}

const identity = ['serialNumber', 'serial', 'friendlyName', 'model', 'ipAddress', 'deviceGroupName'];
const lastSeen = ['lastSeen', 'lastSeenAt', 'lastSeenTime', 'lastOnline', 'lastOnlineTime', 'lastContactTime', 'lastSeenTimestamp'];
const health = ['liveStatus', 'synchronized', 'configModified', 'deployPending', 'vulnerability', 'fwUpgradeStatus',
  'highAvailability', 'expiringcount', 'licenses', 'licenseSummary', 'licensesSummary', 'services'];

function devices(data: unknown) {
  return records(Array.isArray(data) ? data : record(data).devices);
}

function deviceIdentity(device: Record<string, unknown>) {
  const info = pick(device, identity);
  const model = record(device.attributes).model;
  if (info.model === undefined && typeof model === 'string') info.model = model;
  return info;
}

function offlineDevices(data: unknown) {
  const offline = devices(data).filter((device) => (device.liveStatus ?? device.online) === false)
    .map((device) => ({ ...deviceIdentity(device), ...pick(device, lastSeen) }));
  return { count: offline.length, devices: offline };
}

function hasVulnerability(value: unknown): boolean {
  if (Array.isArray(value)) return value.length > 0;
  if (typeof value === 'string') return !['', 'false', 'none', '0'].includes(value.toLowerCase());
  return value === true || (typeof value === 'number' ? value > 0 : Object.keys(record(value)).length > 0);
}

function firmwareReport(data: unknown) {
  const versions = new Map<string, number>();
  const vulnerableDevices = [];
  for (const device of devices(data)) {
    const firmwareVersion = record(device.attributes).firmware_version ?? device.firmwareVersion;
    if (typeof firmwareVersion === 'string' && firmwareVersion) {
      versions.set(firmwareVersion, (versions.get(firmwareVersion) ?? 0) + 1);
    }
    if (hasVulnerability(device.vulnerability ?? device.vulnerable ?? device.vulnList)) {
      vulnerableDevices.push({ ...deviceIdentity(device), firmwareVersion });
    }
  }
  return { firmwareVersionCounts: Object.fromEntries(versions), vulnerableDevices };
}

function managementExposure([global, interfaces]: unknown[]) {
  return {
    global: pick(record(global).administration, ['http_port', 'https_port', 'ssh_port', 'idle_logout_time',
      'enforce_http_host_check', 'enhanced_audit_logging', 'local_user_lockout', 'max_login_attempts_cli',
      'multiple_admin', 'out_of_band_management']),
    interfaces: records(record(interfaces).interfaces).map((entry) => {
      const ipv4 = record(entry.ipv4);
      const management = pick(ipv4.management, ['https', 'http', 'ssh', 'ping', 'snmp']);
      return { ...pick(ipv4, ['name']), ...pick(ipv4.ip_assignment, ['zone']),
        management: Object.fromEntries(Object.entries(management).filter(([, value]) => typeof value === 'boolean')) };
    }),
  };
}

function configDiff(data: unknown) {
  let diff = record(data).diff ?? data;
  if (typeof diff === 'string') {
    if (!diff.trim()) return { changedKeys: [] };
    try {
      diff = JSON.parse(diff) as unknown;
    } catch {
      throw new SonicWallApiError('SonicWall returned a configuration diff in an unsupported format.');
    }
  }
  const keys = new Set<string>();
  const valueFields = new Set(['old', 'new', 'before', 'after', 'from', 'value', 'values', 'oldValue', 'newValue', 'left', 'right']);
  function walk(node: unknown, path: string, depth: number): void {
    if (depth > 64 || keys.size >= 5000) return;
    if (Array.isArray(node)) {
      for (const child of node) walk(child, path, depth + 1);
      if (path) keys.add(path);
      return;
    }
    const fields = record(node);
    if (typeof fields.op === 'string' && typeof fields.path === 'string' &&
        /^\/(?:[^~]|~[01])*$/.test(fields.path)) {
      keys.add(fields.path);
      return;
    }
    for (const [key, value] of Object.entries(fields)) {
      if (valueFields.has(key)) {
        if (path) keys.add(path);
      } else {
        const next = `${path}/${key.replace(/~/g, '~0').replace(/\//g, '~1')}`;
        if (value !== null && typeof value === 'object' && Object.keys(value).length) walk(value, next, depth + 1);
        else keys.add(next);
      }
      if (keys.size >= 5000) break;
    }
  }
  walk(diff, '', 0);
  return { changedKeys: [...keys] };
}

const paging = { page: integer(0, 100_000), limit: integer(1, 500) };
const deviceList = '/devices/tenant';
const deviceDetails = '/devices/{serialNumber}';
const interfaces = '/firewall/interfaces/ipv4';
const reports = '/aar/api/v1/reports';
const admin = { tier: 'admin' } as const;
const live = { ...admin, serial: 'header' } as const;

const TABLE_TYPES = new Map(Object.entries({
  app: 1, users: 2, source_addresses: 3, virus: 4, intrusions: 5, spyware: 6, source_locations: 7,
  botnet: 8, web_categories: 9, bandwidth_management: 10, destination_addresses: 11,
  destination_locations: 12, blocked: 13, threat: 14, monitor_applications: 91, monitor_users: 92,
  monitor_addresses: 93, monitor_viruses: 94, monitor_intrusions: 95, monitor_spyware: 96,
  monitor_web_categories: 99, monitor_locations: 912, observed_threats: 100, top_users: 101,
  infected_hosts: 102, critical_attacks: 102, top_devices: 103,
}));

function reportOptions(defaultTable: 'app' | 'threat'): Options {
  return {
    window: 'default', serial: 'query',
    project: projectRecords(defaultTable === 'app'
      ? [...eventFields, ...networkFields, ...metrics]
      : [...eventFields, ...networkFields, ...metrics, 'threatName', 'attackName'], ['reports', 'reportData']),
    args: { tableType: { ...str(32), pattern: '^[A-Za-z_]{1,32}$', default: defaultTable } },
    query: (query, inputs) => {
      const table = TABLE_TYPES.get(inputs.tableType!.toLowerCase());
      if (table === undefined) throw new SonicWallApiError('Unknown tableType. Use a documented report table name.');
      query.set('tableType', String(table));
    },
  };
}

export const TOOLS: readonly ToolDef[] = [
  get('list_tenants', 'MySonicWall tenants', 'List tenants accessible to the MySonicWall API key.', '/api/hgms/get-cloud-tenants',
    { tenantAction: 'list' }),
  get('get_tenant', 'Tenant details', 'Get projected MySonicWall tenant metadata.', '/api/hgms/get-cloud-tenants',
    { tenantAction: 'get' }),
  get('list_devices', 'Tenant devices', 'List tenant firewalls with optional paging and status filters.', deviceList, {
    args: { ...paging, sortField: str(64), sortOrder: str(16), configModified: bool, deployPending: bool, expired: bool },
  }),
  get('get_device', 'Device details', 'Get the NSM record for one firewall.', deviceDetails, { serial: 'path' }),
  get('list_offline_devices', 'Offline devices', 'List firewalls explicitly marked offline in the selected inventory page.', deviceList,
    { args: paging, project: offlineDevices }),
  get('get_device_health', 'Device health', 'Get operational flags and license information for one firewall.', deviceDetails,
    { serial: 'path', project: (data) => ({ ...deviceIdentity(record(data)), ...pick(data, health) }) }),
  get('list_ha_pairs', 'High availability pairs', 'List high availability information from the selected inventory page.', deviceList, {
    args: paging,
    project: (data) => devices(data).filter((device) => device.highAvailability != null && device.highAvailability !== false)
      .map((device) => pick(device, [...identity, 'highAvailability'])),
  }),
  get('get_fleet_summary', 'Fleet summary', 'Get fleet device counts and state summaries.', '/devices/summary'),
  get('get_site_status', 'Site status', 'Get the online status for one firewall.', '/devices/online-status/{serialNumber}', { serial: 'path' }),
  get('get_firmware_report', 'Firmware report', 'Summarize installed firmware or check available versions for one firewall.',
    [deviceList, '/devices/availableVersions/{serialNumber}'], {
      args: paging, serial: 'alternate',
      query: (query, inputs) => { if (inputs.serial_number) { query.delete('page'); query.delete('limit'); } },
      project: (data, [request]) => request.path === deviceList ? firmwareReport(data) : data,
    }),
  get('list_firmware_upgrades', 'Firmware upgrades', 'List firmware upgrade history.', '/firmware/upgrade/history'),
  get('list_vulnerable_devices', 'Vulnerable devices', 'List firewalls flagged as vulnerable by NSM.', '/devices/vulnerable'),
  get('get_license_posture', 'License posture', 'Get expiring licenses or service license status for one firewall.',
    ['/devices/licenses/summary/expiration/{numberOfDays}', '/devices/licenses/status/services/{serialNumber}'],
    { args: { days: integer(1, 3650, 90) }, serial: 'alternate', query: (query) => { query.delete('days'); } }),
  get('list_security_services', 'Security services', 'Get security service status, optionally scoped to comma-separated serial numbers.',
    '/security-services/status', { args: { serial_numbers: str(2100) }, query: (query, inputs) => {
      if (!inputs.serial_numbers) return;
      const serials = inputs.serial_numbers.split(',').map((value) => value.trim());
      if (serials.some((value) => !SERIAL.test(value))) throw new SonicWallApiError('Invalid serial_numbers.');
      query.delete('serial_numbers');
      query.set('deviceIDs', serials.join(','));
    } }),
  get('list_alerts', 'Alerts', 'List NSM alerts.', '/alert/data',
    { project: projectRecords([...eventFields, 'alertId', ...networkFields], ['alerts']) }),
  get('get_alert', 'Alert details', 'Get alerts using an NSM cursor timestamp in epoch milliseconds.', '/get/alerts',
    { project: projectRecords([...eventFields, 'alertId', ...networkFields], ['alerts']),
      args: { timestamp: { ...timestamp, required: true } } }),
  get('list_system_events', 'System events', 'List firewall events within a time window.', '/systemevent/logs', {
    project: projectRecords([...eventFields, ...networkFields], ['events', 'logs']),
    serial: 'optional-header', window: 'default', args: { sort: { ...str(64), pattern: '^[a-z_]+$', default: 'time' }, searchStr: str() },
    query: (query, inputs) => { query.set('sort', 'true'); query.set('sortBy', inputs.sort === 'time' ? 'timestamp' : inputs.sort!); },
  }),
  get('get_attack_summary', 'Attack summary', 'Summarize attack events by initiator for defensive monitoring.', '/systemevent/analytics/initiators', {
    project: projectRecords([...eventFields, ...networkFields, ...metrics, 'initiator', 'attackName'], ['initiators', 'attacks']),
    serial: 'optional-header', window: 'default',
    args: { type: { ...str(32), enum: ['attack', 'attacks', 'all', 'flood-protection'], default: 'attack' } },
    query: (query, inputs) => { query.set('sort', 'true'); query.set('type', inputs.type === 'attack' ? 'attacks' : inputs.type!); },
  }),
  get('get_traffic_report', 'Traffic report', 'Get a traffic report for one firewall.', reports, reportOptions('app')),
  get('get_threat_report', 'Threat report', 'Get a threat report for one firewall.', reports, reportOptions('threat')),
  get('list_interfaces', 'IPv4 interfaces', 'List IPv4 firewall interfaces.', interfaces, live),
  get('list_zones', 'Zones', 'List firewall zones.', '/firewall/zones', live),
  get('list_access_rules', 'IPv4 access rules', 'List IPv4 access rules.', '/firewall/access-rules/ipv4', live),
  get('list_security_policies', 'IPv4 security policies', 'List IPv4 security policies.', '/firewall/security-policies/ipv4', live),
  get('list_nat_policies', 'IPv4 NAT policies', 'List IPv4 NAT policies.', '/firewall/nat-policies/ipv4', live),
  get('list_address_objects', 'IPv4 address objects', 'List IPv4 address objects.', '/firewall/address-objects/ipv4', live),
  get('list_address_groups', 'IPv4 address groups', 'List IPv4 address groups.', '/firewall/address-groups/ipv4', live),
  get('list_service_objects', 'Service objects and groups', 'List firewall service objects and groups.',
    ['/firewall/service-objects', '/firewall/service-groups'], { ...live, combine: ([objects, groups]) => ({ objects, groups }) }),
  get('list_vpn_tunnels', 'VPN tunnel status', 'List monitored VPN tunnel status.', '/v2/vpn-topology/monitor/tunnels', { ...admin, args: paging }),
  get('get_ssl_vpn_config', 'SSL VPN configuration', 'Read SSL VPN server and portal settings.',
    ['/firewall/ssl-vpn/server/base', '/firewall/ssl-vpn/portal'], { ...live, combine: ([server, portal]) => ({ server, portal }) }),
  get('list_ssl_vpn_sessions', 'SSL VPN sessions', 'List SSL VPN sessions, including personal data.', '/firewall/reporting/ssl-vpn/sessions',
    { ...live, project: projectRecords([...eventFields, ...networkFields, ...metrics, 'ipAddress',
      'ip_address', 'user_name', 'loginTime', 'duration'], ['sessions', 'ssl_vpn_sessions']) }),
  get('list_users', 'Local firewall users', 'List firewall user accounts, including personal data.', '/firewall/user/local/users', live),
  get('list_connected_hosts', 'Connected hosts', 'List hosts from the firewall ARP cache. DHCP leases are outside this tool’s scope.',
    '/firewall/reporting/arp/caches', { ...live, project: projectRecords([...eventFields, ...networkFields,
      'ipAddress', 'ip_address', 'hostName', 'hostname'], ['hosts', 'arp', 'arp_caches', 'caches']) }),
  get('get_management_exposure', 'Management exposure', 'Show management protocols enabled on interfaces and selected global settings.',
    ['/firewall/administration/global', interfaces], { ...live, combine: managementExposure }),
  get('list_audit_logs', 'Audit logs', 'List firewall audit logs within a required time window.', '/ang/audit/logs',
    { ...admin, project: projectRecords([...eventFields, ...networkFields], ['logs', 'auditLogs']),
      args: { serial_number: serial }, window: 'required', query: (query, inputs) => {
      query.delete('serial_number');
      if (inputs.serial_number) query.set('serialnum', inputs.serial_number);
    } }),
  get('list_config_history', 'Configuration history', 'List configuration version metadata. timeLimit is in minutes.', '/configaudit/listconfigs', {
    ...admin, args: { sn: serial, timeLimit: integer(1, Number.MAX_SAFE_INTEGER), ...paging },
    project: (data) => records(data).map((item) => pick(item, ['comment', 'commitID', 'hash', 'name', 'role', 'time', 'type', 'user'])),
    // NSM's /configaudit/diff takes this config hash as h1/h2, so it is the chaining id.
    // Kept only when it looks like a hex digest; anything else is still dropped.
    keep: (key, value) => key === 'hash' && typeof value === 'string' && /^[0-9a-f]{7,64}$/i.test(value),
  }),
  get('get_config_diff', 'Configuration diff', 'Show changed configuration key paths.', '/configaudit/diff', {
    ...admin, project: configDiff, args: { sn1: { ...serial, required: true }, h1: str(256, true),
      sn2: { ...serial, required: true }, h2: str(256, true) },
  }),
];
