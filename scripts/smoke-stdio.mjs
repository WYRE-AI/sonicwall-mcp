#!/usr/bin/env node
// Spawns the built stdio server (dist/index.js) and checks the tool surface
// and input guards. Makes no network call: the only tool calls made here are
// ones the server must refuse before signing in to SonicWall (a traversal
// id, and write or delete tool names that do not exist). Upstream round-trips are covered by
// the mocked tests in src/__tests__.
// Usage: npm run build && npm run smoke
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const EXPECTED = [
  'sonicwall_nsm_list_tenants',
  'sonicwall_nsm_get_tenant',
  'sonicwall_nsm_list_devices',
  'sonicwall_nsm_get_device',
  'sonicwall_nsm_list_offline_devices',
  'sonicwall_nsm_get_device_health',
  'sonicwall_nsm_list_ha_pairs',
  'sonicwall_nsm_get_fleet_summary',
  'sonicwall_nsm_get_site_status',
  'sonicwall_nsm_get_firmware_report',
  'sonicwall_nsm_list_firmware_upgrades',
  'sonicwall_nsm_list_vulnerable_devices',
  'sonicwall_nsm_get_license_posture',
  'sonicwall_nsm_list_security_services',
  'sonicwall_nsm_list_alerts',
  'sonicwall_nsm_get_alert',
  'sonicwall_nsm_list_system_events',
  'sonicwall_nsm_get_attack_summary',
  'sonicwall_nsm_get_traffic_report',
  'sonicwall_nsm_get_threat_report',
  'sonicwall_nsm_list_interfaces',
  'sonicwall_nsm_list_zones',
  'sonicwall_nsm_list_access_rules',
  'sonicwall_nsm_list_security_policies',
  'sonicwall_nsm_list_nat_policies',
  'sonicwall_nsm_list_address_objects',
  'sonicwall_nsm_list_address_groups',
  'sonicwall_nsm_list_service_objects',
  'sonicwall_nsm_list_vpn_tunnels',
  'sonicwall_nsm_get_ssl_vpn_config',
  'sonicwall_nsm_list_ssl_vpn_sessions',
  'sonicwall_nsm_list_users',
  'sonicwall_nsm_list_connected_hosts',
  'sonicwall_nsm_get_management_exposure',
  'sonicwall_nsm_list_audit_logs',
  'sonicwall_nsm_list_config_history',
  'sonicwall_nsm_get_config_diff',
].sort();

function fail(message) {
  console.error(`smoke-stdio: FAIL - ${message}`);
  process.exitCode = 1;
}

const transport = new StdioClientTransport({
  command: process.execPath,
  args: ['dist/index.js'],
  env: {
    PATH: process.env.PATH ?? '',
    LOG_LEVEL: 'error',
  },
});
const client = new Client({ name: 'smoke', version: '0.0.0' });

try {
  await client.connect(transport);
  const { tools } = await client.listTools();
  const names = tools.map((t) => t.name).sort();
  if (tools.length !== EXPECTED.length) fail(`expected ${EXPECTED.length} tools, got ${tools.length}`);
  if (JSON.stringify(names) !== JSON.stringify(EXPECTED)) fail(`tool names differ: ${names.join(', ')}`);
  if (!tools.every((t) => t.annotations?.readOnlyHint === true && t.annotations?.destructiveHint === false)) fail('a tool is not annotated read-only');

  const traversal = await client.callTool({ name: 'sonicwall_nsm_get_device', arguments: { serial_number: '../token' } });
  const text = traversal.content?.[0]?.text ?? '';
  if (!traversal.isError || !/serial_number/.test(text)) fail(`traversal id was not refused: ${text.slice(0, 200)}`);

  for (const name of ['sonicwall_nsm_create_note', 'sonicwall_nsm_delete_device']) {
    const unknown = await client.callTool({ name, arguments: { serial_number: 'c1', note: 'x' } });
    if (!unknown.isError || unknown.content?.[0]?.text !== `Error: Unknown tool: ${name}`) fail(`${name} was not refused as unknown`);
  }

  if (!process.exitCode) console.log(`smoke-stdio: OK (${tools.length} read-only tools; traversal id and unknown write/delete tools refused without a network call)`);
} catch (err) {
  fail(err instanceof Error ? err.message : String(err));
} finally {
  await client.close().catch(() => {});
}
