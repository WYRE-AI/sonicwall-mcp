# SonicWall NSM MCP server

`@wyre-ai/sonicwall-mcp` is a read-only Model Context Protocol connector for SonicWall Network Security Manager (NSM) SaaS and its managed firewalls. It supports stdio and stateless HTTP. In a WYRE AI gateway deployment, the server runs as a sidecar. The gateway signs each request with `X-Gateway-S2S` and supplies SonicWall credentials for that request.

## MySonicWall API key

1. Sign in to MySonicWall as a dedicated service user. Use the NSM **ReadOnly** role.
2. Open **My Workspace → User Groups → User List**. For MSSP monthly accounts, open **Monthly Billing → Access Management → Users**.
3. Select **Generate My API Key**. Add a description and set its validity. The maximum and default validity are one year.
4. Leave **Source IP** blank unless you intend to allowlist the gateway egress IP. Copy the key when it is displayed and store it securely.

If **Generate My API Key** is missing, ask SonicWall to enable MySonicWall API permission for the service user.

## Credentials and tenant selection

| Environment variable | Purpose |
| --- | --- |
| `SONICWALL_MSW_API_KEY` | Required MySonicWall API key for stdio or standalone HTTP |
| `SONICWALL_NSM_HOST` | Optional allowlisted NSM origin. Defaults to US West |
| `SONICWALL_TENANT` | Optional default tenant selector for stdio or standalone HTTP |

HTTP defaults to gateway mode. A configured `CONDUIT_S2S_SECRET` also forces gateway mode. The two SonicWall gateway headers are:

| Header | Purpose |
| --- | --- |
| `X-SonicWall-Api-Key` | Required MySonicWall API key. Missing credentials return HTTP 401 |
| `X-SonicWall-Nsm-Host` | Optional NSM origin. A disallowed value returns HTTP 400 |

Allowed origins are `https://nsm-uswest.sonicwall.com` and `https://nsm-eucentral.sonicwall.com`. The server accepts one optional trailing slash. Gateway credentials come exclusively from the request.

Each tool accepts a `tenant` selector of up to 128 characters. Use an exact `productGroupID` or a case-insensitive tenant name substring. If no selector is supplied, NSM tools use the only NSM-enabled tenant when exactly one is available. Ambiguous selections return tenant names and request a selector. `sonicwall_nsm_list_tenants` lists available tenants directly from MySonicWall and can filter its output using `tenant`. `sonicwall_nsm_get_tenant` requires an explicit selector.

The server discovers tenants with `GET /api/hgms/get-cloud-tenants` and identifies the NSM cloud service. It exchanges the MySonicWall API key for an access code using `POST /api/generate-cscAccessCode`, then exchanges the code and selected tenant serial for an NSM bearer through `POST /api/manager/auth/sso`. Tenant discovery is cached for five minutes. Bearers are reused for up to eight hours, refreshed after 13 idle minutes and refreshed once on HTTP 401 or 403. [MySonicWall Swagger](https://api.mysonicwall.com/swagger/v1/swagger.json) · [NSM Swagger](https://nsm-uswest.sonicwall.com/api/docs/nsm)

## Tools

Both tiers are configured by default. Conduit can narrow the exposed and callable tools using `X-Conduit-Tool-Tiers` with comma-separated `read` and `admin` values. An empty header exposes zero tools. Admin tools perform sensitive reads, including policy, configuration, and activity inspection.

| Tool | Tier | Purpose |
| --- | --- | --- |
| `sonicwall_nsm_list_tenants` | read | List tenants accessible to the MySonicWall API key. |
| `sonicwall_nsm_get_tenant` | read | Get tenant metadata and, when authorized, NSM tenant details. |
| `sonicwall_nsm_list_devices` | read | List tenant firewalls with optional paging and status filters. |
| `sonicwall_nsm_get_device` | read | Get the NSM record for one firewall. |
| `sonicwall_nsm_list_offline_devices` | read | List firewalls explicitly marked offline in the selected inventory page. |
| `sonicwall_nsm_get_device_health` | read | Get operational flags and license information for one firewall. |
| `sonicwall_nsm_list_ha_pairs` | read | List high availability information from the selected inventory page. |
| `sonicwall_nsm_get_fleet_summary` | read | Get fleet device counts and state summaries. |
| `sonicwall_nsm_get_site_status` | read | Get the online status for one firewall. |
| `sonicwall_nsm_get_firmware_report` | read | Summarize installed firmware or check available versions for one firewall. |
| `sonicwall_nsm_list_firmware_upgrades` | read | List firmware upgrade history. |
| `sonicwall_nsm_list_vulnerable_devices` | read | List firewalls flagged as vulnerable by NSM. |
| `sonicwall_nsm_get_license_posture` | read | Get expiring licenses or service license status for one firewall. |
| `sonicwall_nsm_list_security_services` | read | Get security service status, optionally scoped to comma-separated serial numbers. |
| `sonicwall_nsm_list_alerts` | read | List NSM alerts. |
| `sonicwall_nsm_get_alert` | read | Get alerts using an NSM cursor timestamp in epoch milliseconds. |
| `sonicwall_nsm_list_system_events` | read | List firewall events within a time window. |
| `sonicwall_nsm_get_attack_summary` | read | Summarize attack events by initiator for defensive monitoring. |
| `sonicwall_nsm_get_traffic_report` | read | Get a traffic report for one firewall. |
| `sonicwall_nsm_get_threat_report` | read | Get a threat report for one firewall. |
| `sonicwall_nsm_list_interfaces` | admin | List IPv4 firewall interfaces. |
| `sonicwall_nsm_list_zones` | admin | List firewall zones. |
| `sonicwall_nsm_list_access_rules` | admin | List IPv4 access rules. |
| `sonicwall_nsm_list_security_policies` | admin | List IPv4 security policies. |
| `sonicwall_nsm_list_nat_policies` | admin | List IPv4 NAT policies. |
| `sonicwall_nsm_list_address_objects` | admin | List IPv4 address objects. |
| `sonicwall_nsm_list_address_groups` | admin | List IPv4 address groups. |
| `sonicwall_nsm_list_service_objects` | admin | List firewall service objects and groups. |
| `sonicwall_nsm_list_vpn_tunnels` | admin | List monitored VPN tunnel status. |
| `sonicwall_nsm_get_ssl_vpn_config` | admin | Read SSL VPN server and portal settings. |
| `sonicwall_nsm_list_ssl_vpn_sessions` | admin | List SSL VPN sessions, including personal data. |
| `sonicwall_nsm_list_users` | admin | List firewall user accounts, including personal data. |
| `sonicwall_nsm_list_connected_hosts` | admin | List hosts from the firewall ARP cache. DHCP leases are outside this tool’s scope. |
| `sonicwall_nsm_get_management_exposure` | admin | Show management protocols enabled on interfaces and selected global settings. |
| `sonicwall_nsm_list_audit_logs` | admin | List firewall audit logs within a required time window. |
| `sonicwall_nsm_list_config_history` | admin | List configuration version metadata. timeLimit is in minutes. |
| `sonicwall_nsm_get_config_diff` | admin | Show changed configuration key paths. |

The windowed tools accept epoch seconds in `start_ts` and `end_ts` and a `limit` from 1 to 500, defaulting to 50 results. The default window ends now and spans 24 hours. Audit logs require both timestamps. The alert cursor `timestamp` uses epoch milliseconds. Inventory projections and aggregates operate on the returned inventory page.

For traffic and threat reports, `tableType` accepts the names below. The connector translates them to the numerical IDs documented in NSM Swagger. Traffic defaults to `app` and threats default to `threat`.

| Report tables | Accepted names and NSM IDs |
| --- | --- |
| Traffic | `app` (1), `users` (2), `source_addresses` (3), `source_locations` (7), `web_categories` (9), `bandwidth_management` (10), `destination_addresses` (11), `destination_locations` (12) |
| Security | `virus` (4), `intrusions` (5), `spyware` (6), `botnet` (8), `blocked` (13), `threat` (14) |
| NSM Monitor | `monitor_applications` (91), `monitor_users` (92), `monitor_addresses` (93), `monitor_viruses` (94), `monitor_intrusions` (95), `monitor_spyware` (96), `monitor_web_categories` (99), `monitor_locations` (912) |
| NSM Summary | `observed_threats` (100), `top_users` (101), `infected_hosts` or `critical_attacks` (102), `top_devices` (103) |

System events map `sort=time` to the NSM `timestamp` column. Attack analytics map `type=attack` to NSM's `attacks` enum value. The other accepted attack analytics types are `all` and `flood-protection`.

## Not exposed, by design

- Device export (`/devices/export`), certificate export/import, system settings export (`/system/settings/export`), and backup export.
- Full device configuration dumps (`/configs/device/*`) and the full VPN topology (`/v2/vpn-topology/all`), which can contain pre-shared keys.
- Temporary or privileged credential endpoints, including `/auth/tempToken`, `/system/cluster/k8s-dashboard/token`, and `/system/licenses/getNSMAuthCode`.
- Non-GET tool operations. The two fixed authentication exchanges are the only upstream POSTs.
- DHCP leases. Connected hosts are sourced from the firewall ARP cache.

## Security

The tool client refuses methods other than GET before network I/O. Use a ReadOnly NSM service role to enforce read-only permissions upstream. The server recursively strips secret-named fields from tool output, replaces any value containing a PEM private key, redacts known API keys and auth tokens, and wraps upstream content in an untrusted-data envelope. Configuration diffs return key paths from structured diffs. Unsupported diff formats return an error. Requests and responses are bounded, and upstream requests have a timeout and honor caller cancellation.

Gateway HTTP requires a valid `CONDUIT_S2S_SECRET` and a signed `X-Gateway-S2S` header. Startup rejects weak or placeholder secrets. `GET /health` is unauthenticated and performs no upstream calls. Set `MCP_ALLOWED_HOSTS` to restrict accepted `Host` values on `/mcp`.

Standalone HTTP defaults to loopback (`localhost`, `127.0.0.1`, `[::1]`) and rejects non-loopback origins by default. If present, `Origin` must be a valid URL whose hostname is on the same allowlist. A configured list replaces the defaults.

## Local development and Docker

Build with `npm run build`. Set the stdio environment variables and configure your MCP client to run `node dist/index.js`. For local standalone HTTP, use `NODE_ENV=development MCP_ALLOW_INSECURE_DEV=1 AUTH_MODE=env npm run start:http`. The bypass binds to `127.0.0.1` and expects `CONDUIT_S2S_SECRET` to be unset.

For gateway HTTP deployment, set `CONDUIT_S2S_SECRET` in the deployment environment and run `docker compose up --build`. Compose binds the published port to loopback. The image defaults to HTTP gateway mode. For containerized stdio, pass `MCP_TRANSPORT=stdio`, `AUTH_MODE=env`, and the SonicWall environment variables.

Untested against a live tenant. The unit tests use mocked upstream responses.
