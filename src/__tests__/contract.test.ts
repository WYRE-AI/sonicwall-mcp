import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { expect, it } from 'vitest';
import { configuredTiers, narrowTiers } from '../config.js';
import { createServer } from '../server.js';
import { listTools } from '../tools/index.js';

const EXPECTED = [
  'list_tenants',
  'get_tenant',
  'list_devices',
  'get_device',
  'list_offline_devices',
  'get_device_health',
  'list_ha_pairs',
  'get_fleet_summary',
  'get_site_status',
  'get_firmware_report',
  'list_firmware_upgrades',
  'list_vulnerable_devices',
  'get_license_posture',
  'list_security_services',
  'list_alerts',
  'get_alert',
  'list_system_events',
  'get_attack_summary',
  'get_traffic_report',
  'get_threat_report',
  'list_interfaces',
  'list_zones',
  'list_access_rules',
  'list_security_policies',
  'list_nat_policies',
  'list_address_objects',
  'list_address_groups',
  'list_service_objects',
  'list_vpn_tunnels',
  'get_ssl_vpn_config',
  'list_ssl_vpn_sessions',
  'list_users',
  'list_connected_hosts',
  'get_management_exposure',
  'list_audit_logs',
  'list_config_history',
  'get_config_diff',
].map((name) => `sonicwall_nsm_${name}`);

it('lists the exact wire names and annotations over MCP', async () => {
  const client = new Client({ name: 'contract-test', version: '0.0.0' });
  const server = createServer();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  try {
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name).sort()).toEqual([...EXPECTED].sort());
    for (const tool of tools) {
      expect(tool.annotations).toEqual({
        title: tool.title, readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true,
      });
      expect(tool.inputSchema.properties?.tenant).toMatchObject({ type: 'string', maxLength: 128 });
    }
  } finally {
    await client.close();
    await server.close();
  }
});

it('assigns the first 20 tools to read and the remaining 17 to admin', () => {
  const tiers = configuredTiers();
  expect(listTools(narrowTiers(tiers, 'read')).map((tool) => tool.name)).toEqual(EXPECTED.slice(0, 20));
  const admin = listTools(narrowTiers(tiers, 'admin'));
  expect(admin.map((tool) => tool.name)).toEqual(EXPECTED.slice(20));
  expect(admin.every((tool) => tool.description?.startsWith('Sensitive:'))).toBe(true);
  expect(listTools(narrowTiers(tiers, ''))).toEqual([]);
  expect([...narrowTiers(new Set(['read']), 'read,admin,unknown')]).toEqual(['read']);
});
