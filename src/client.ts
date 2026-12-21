import { createHash } from 'node:crypto';
import { callerSignal, rememberToken, scopedCredentials, withUpstreamSlot } from './scope.js';
import type { SonicWallCredentials } from './types.js';

export { runInRequestScope, runWithCredentials } from './scope.js';

const MSW = 'https://api.mysonicwall.com';
export const DEFAULT_NSM_HOST = 'https://nsm-uswest.sonicwall.com';
const NSM_HOSTS = new Set([DEFAULT_NSM_HOST, 'https://nsm-eucentral.sonicwall.com']);
const TENANT_LIST_PATH = '/api/hgms/get-cloud-tenants';
const MANAGER = '/api/manager';
const ID = /^[A-Za-z0-9-]{1,64}$/;
export const SERIAL = /^[A-Za-z0-9]{6,20}$/;
const TIMEOUT = 30_000;
const IDLE = 13 * 60_000;
const LIFETIME = 8 * 60 * 60_000;
const CACHE_LIMIT = 200;
export const MAX_UPSTREAM_BYTES = 4 * 1024 * 1024;
const SMALL_BODY_BYTES = 64 * 1024;

export class SonicWallError extends Error {}
export class SonicWallAuthError extends SonicWallError {}
export class SonicWallApiError extends SonicWallError {
  constructor(message: string, readonly status?: number) {
    super(message);
  }
}

let gatewayMode = false;

export function setGatewayMode(on: boolean): void {
  gatewayMode = on;
}

export function normalizeNsmHost(host: string = DEFAULT_NSM_HOST): string {
  const origin = host.endsWith('/') ? host.slice(0, -1) : host;
  if (!NSM_HOSTS.has(origin)) {
    throw new SonicWallAuthError('Invalid SonicWall NSM host. Use an allowed NSM origin.');
  }
  return origin;
}

export function envCredentials(env: NodeJS.ProcessEnv): SonicWallCredentials | null {
  const nsmHost = normalizeNsmHost(env.SONICWALL_NSM_HOST);
  const apiKey = env.SONICWALL_MSW_API_KEY?.trim();
  if (!apiKey) return null;
  const tenant = env.SONICWALL_TENANT?.trim() || undefined;
  if (tenant && tenant.length > 128) throw new SonicWallAuthError('SONICWALL_TENANT must be at most 128 characters.');
  return { apiKey, nsmHost, tenant };
}

export function getCredentials(env: NodeJS.ProcessEnv = process.env): SonicWallCredentials | null {
  const scoped = scopedCredentials();
  if (scoped) return scoped;
  const mode = env.AUTH_MODE?.trim();
  if (gatewayMode || env.CONDUIT_S2S_SECRET?.trim() || (mode && mode !== 'env')) return null;
  return envCredentials(env);
}

interface Tenant {
  name: string;
  productGroupID: string;
  hasNsm: boolean;
  tenantSerial: string;
  productCount?: number | string;
  managedCount?: number | string;
  managedProductCount?: number | string;
  cloudServices: JsonRecord[];
}
type TenantList = { entries: Tenant[]; expires: number };
type Token = { value: string; code: string; issued: number; used: number };
type Flight<T> = { controller: AbortController; promise: Promise<T>; callers: number };
const tenants = new Map<string, TenantList>();
const tokens = new Map<string, Token>();
const discovering = new Map<string, Flight<TenantList>>();
const authenticating = new Map<string, Flight<Token>>();

function hash(parts: string[]): string {
  return createHash('sha256').update(JSON.stringify(parts)).digest('hex');
}

function cache<T>(map: Map<string, T>, key: string, value: T): T {
  map.delete(key);
  map.set(key, value);
  if (map.size > CACHE_LIMIT) {
    const oldest = map.keys().next();
    if (!oldest.done) map.delete(oldest.value);
  }
  return value;
}

export function clearTokenCache(): void {
  tokens.clear();
  tenants.clear();
}

/** Share authentication across callers while allowing each caller to disconnect independently. */
async function share<T>(
  flights: Map<string, Flight<T>>,
  key: string,
  signal: AbortSignal | undefined,
  work: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  signal?.throwIfAborted();
  let flight = flights.get(key);
  if (!flight) {
    if (flights.size >= CACHE_LIMIT) throw new SonicWallApiError('Too many SonicWall authentication requests in progress.');
    const controller = new AbortController();
    const promise = work(controller.signal).finally(() => {
      if (flights.get(key)?.controller === controller) flights.delete(key);
    });
    flight = { controller, promise, callers: 0 };
    flights.set(key, flight);
  }
  flight.callers++;
  let onAbort: (() => void) | undefined;
  try {
    if (!signal) return await flight.promise;
    const aborted = new Promise<never>((_, reject) => {
      onAbort = () => reject(signal.reason);
      signal.addEventListener('abort', onAbort, { once: true });
      if (signal.aborted) onAbort();
    });
    return await Promise.race([flight.promise, aborted]);
  } finally {
    if (onAbort) signal?.removeEventListener('abort', onAbort);
    if (--flight.callers === 0 && flights.get(key) === flight) {
      flights.delete(key);
      flight.controller.abort();
    }
  }
}

type JsonRecord = Record<string, unknown>;

export function record(value: unknown): JsonRecord {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as JsonRecord : {};
}

export function records(value: unknown): JsonRecord[] {
  return Array.isArray(value) ? value.map(record) : [];
}

function string(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

async function readBoundedText(res: Response, maxBytes: number, signal?: AbortSignal): Promise<string> {
  const tooLarge = () =>
    new SonicWallApiError(
      `SonicWall's response exceeded ${maxBytes} bytes. Narrow the request: use filters, a smaller page size, or fewer records.`,
    );
  const declared = Number.parseInt(res.headers.get('content-length') ?? '', 10);
  if (Number.isFinite(declared) && declared > maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    throw tooLarge();
  }
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  let onAbort: (() => void) | undefined;
  const aborted = new Promise<never>((_, reject) => {
    if (!signal) return;
    onAbort = () => reject(signal.reason);
    if (signal.aborted) onAbort();
    else signal.addEventListener('abort', onAbort, { once: true });
  });
  aborted.catch(() => undefined); // never an unhandled rejection when the read wins
  try {
    for (;;) {
      const { done, value } = await Promise.race([reader.read(), aborted]);
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) throw tooLarge();
      chunks.push(value);
    }
  } catch (err) {
    await reader.cancel().catch(() => undefined);
    throw err;
  } finally {
    if (onAbort) signal?.removeEventListener('abort', onAbort);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function fetchJson(url: string, init: RequestInit, maxBytes: number, caller?: AbortSignal): Promise<{ status: number; data: unknown }> {
  const timeout = AbortSignal.timeout(TIMEOUT);
  const signal = caller ? AbortSignal.any([caller, timeout]) : timeout;
  try {
    signal.throwIfAborted();
    const response = await fetch(url, { ...init, redirect: 'manual', signal });
    if (response.type === 'opaqueredirect' || (response.status >= 300 && response.status < 400)) {
      await response.body?.cancel().catch(() => undefined);
      throw new SonicWallApiError('SonicWall returned an unexpected redirect.', response.status);
    }
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      return { status: response.status, data: null };
    }
    const body = await readBoundedText(response, maxBytes, signal);
    if (!body) return { status: response.status, data: null };
    try {
      return { status: response.status, data: JSON.parse(body) as unknown };
    } catch {
      throw new SonicWallApiError('SonicWall returned a response that was not JSON.');
    }
  } catch (error) {
    if (error instanceof SonicWallError) throw error;
    throw new SonicWallApiError(caller?.aborted ? 'SonicWall request cancelled.' : 'Could not reach SonicWall or read its response.');
  }
}

function count(value: unknown): number | string | undefined {
  if (typeof value === 'number' || (typeof value === 'string' && /^[0-9]+$/.test(value))) return value;
}

function publicCloudService(service: JsonRecord): JsonRecord {
  const result: JsonRecord = {};
  for (const key of ['serviceName', 'serviceNameDisp']) {
    if (typeof service[key] === 'string') result[key] = service[key];
  }
  for (const key of ['enabled', 'active', 'isEnabled', 'isActive', 'serviceEnabled', 'serviceActive']) {
    if (typeof service[key] === 'boolean') result[key] = service[key];
  }
  return result;
}

function ok(status: number): boolean {
  return status >= 200 && status < 300;
}

async function discoverTenants(creds: SonicWallCredentials, signal = callerSignal()): Promise<Tenant[]> {
  const key = hash([creds.apiKey]);
  const existing = tenants.get(key);
  if (existing && Date.now() < existing.expires) return cache(tenants, key, existing).entries;
  const result = await share(discovering, key, signal, async (authSignal) => {
    const { status, data } = await fetchJson(MSW + TENANT_LIST_PATH, {
      method: 'GET',
      headers: { 'X-API-KEY': creds.apiKey, Accept: 'application/json' },
    }, MAX_UPSTREAM_BYTES, authSignal);
    const body = record(data);
    if (!ok(status) || body.operationStatus === 'FAILURE') {
      throw new SonicWallAuthError(`SonicWall tenant discovery failed (HTTP ${status}).`);
    }

    const entries = records(record(body.content).arrTenants).map((tenant): Tenant => {
      const services = records(tenant.cloudServices);
      const service = services.find((item) => item.serviceName === 'NGMGMT') ??
        services.find((item) => string(item.serviceNameDisp).toLowerCase().includes('network security manager'));
      const group = tenant.productGroupID;
      return {
        name: string(tenant.name),
        productGroupID: typeof group === 'number' && Number.isSafeInteger(group) ? String(group) : string(group),
        hasNsm: service !== undefined,
        tenantSerial: string(service?.tenantSerial),
        productCount: count(tenant.productCount),
        managedCount: count(tenant.managedCount),
        managedProductCount: count(tenant.managedProductCount),
        cloudServices: services.map(publicCloudService),
      };
    });
    const list = { entries, expires: Date.now() + 5 * 60_000 };
    if (!authSignal.aborted) cache(tenants, key, list);
    return list;
  });
  return result.entries;
}

function publicTenant(tenant: Tenant) {
  return {
    productGroupID: tenant.productGroupID,
    name: tenant.name,
    tenantSerial: tenant.tenantSerial || undefined,
    productCount: tenant.productCount,
    managedCount: tenant.managedCount,
    managedProductCount: tenant.managedProductCount,
    cloudServices: tenant.cloudServices,
  };
}

function selectTenant(entries: Tenant[], selector: string | undefined): Tenant {
  const exact = selector ? entries.filter((tenant) => tenant.productGroupID === selector) : [];
  const matches = exact.length ? exact : selector
    ? entries.filter((tenant) => tenant.name.toLowerCase().includes(selector.toLowerCase()))
    : entries.filter((tenant) => tenant.hasNsm);
  if (matches.length === 1) return matches[0];
  throw new SonicWallAuthError(`Could not select one SonicWall tenant. Pass tenant as a name substring or exact productGroupID.`);
}

export async function listTenants(creds: SonicWallCredentials, selector?: string): Promise<unknown> {
  normalizeNsmHost(creds.nsmHost);
  return withUpstreamSlot(async () => {
    const entries = await discoverTenants(creds);
    const needle = selector?.toLowerCase();
    return entries.filter((tenant) => !needle || tenant.productGroupID === selector ||
      tenant.name.toLowerCase().includes(needle)).map(publicTenant);
  });
}

export async function getTenant(creds: SonicWallCredentials, selector: string): Promise<unknown> {
  normalizeNsmHost(creds.nsmHost);
  const entries = await withUpstreamSlot(() => discoverTenants(creds));
  return publicTenant(selectTenant(entries, selector));
}

async function authenticate(
  creds: SonicWallCredentials, tenant: Tenant, base: string, signal: AbortSignal,
): Promise<Token> {
  const headers = { 'Content-Type': 'application/json', Accept: 'application/json' };
  const access = await fetchJson(`${MSW}/api/generate-cscAccessCode`, {
    method: 'POST',
    headers: { ...headers, 'X-API-KEY': creds.apiKey },
    body: JSON.stringify({ tenantId: tenant.productGroupID, tileName: 'ISNSMSAFEENABLED' }),
  }, SMALL_BODY_BYTES, signal);
  const body = record(access.data);
  const code = string(record(body.content).accessCode);
  if (!ok(access.status) || body.operationStatus === 'FAILURE' || !code) {
    throw new SonicWallAuthError(`SonicWall access code request failed (HTTP ${access.status}).`);
  }

  const sso = await fetchJson(`${base}${MANAGER}/auth/sso`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ tenantserial: tenant.tenantSerial, tenantSerial: tenant.tenantSerial, code, client: 'nsm-api' }),
  }, SMALL_BODY_BYTES, signal);
  const status = record(record(sso.data).status);
  const value = string(records(status.info)[0]?.message);
  if (!ok(sso.status) || records(status.error).length || !/^[A-Za-z0-9._~+/-]+=*$/.test(value)) {
    throw new SonicWallAuthError(`SonicWall NSM sign-in failed (HTTP ${sso.status}).`);
  }

  const now = Date.now();
  return { value, issued: now, used: now, code };
}

async function getToken(
  creds: SonicWallCredentials, tenant: Tenant, base: string, key: string, signal?: AbortSignal,
): Promise<Token> {
  const current = tokens.get(key);
  const now = Date.now();
  if (current && now - current.used <= IDLE && now - current.issued < LIFETIME) {
    current.used = now;
    return cache(tokens, key, current);
  }
  return share(authenticating, key, signal, async (authSignal) => {
    const token = await authenticate(creds, tenant, base, authSignal);
    if (!authSignal.aborted) cache(tokens, key, token);
    return token;
  });
}

export interface SonicWallRequest {
  method: string;
  path: string;
  query?: URLSearchParams;
  deviceId?: string;
}

export async function sonicwallRequest(
  creds: SonicWallCredentials, request: SonicWallRequest,
  selector = creds.tenant,
): Promise<unknown> {
  if (request.method !== 'GET') throw new SonicWallApiError('SonicWall tool requests must use GET.');
  const base = normalizeNsmHost(creds.nsmHost);
  const path = MANAGER + request.path;
  const url = new URL(base + path);
  if (!/^\/[A-Za-z0-9/-]+$/.test(request.path) || url.origin !== base || url.pathname !== path) {
    throw new SonicWallApiError('Invalid SonicWall request path.');
  }
  if (request.deviceId !== undefined && !SERIAL.test(request.deviceId)) {
    throw new SonicWallApiError('Invalid serial_number.');
  }
  if (request.query) url.search = request.query.toString();

  return withUpstreamSlot(async () => {
    const signal = callerSignal();
    const tenant = selectTenant(await discoverTenants(creds, signal), selector);
    if (!ID.test(tenant.productGroupID) || !ID.test(tenant.tenantSerial)) {
      throw new SonicWallAuthError('The selected SonicWall tenant has no usable NSM identifiers.');
    }
    const key = hash([creds.apiKey, base, tenant.tenantSerial]);
    for (let attempt = 0; attempt < 2; attempt++) {
      const token = await getToken(creds, tenant, base, key, signal);
      rememberToken(token.value);
      rememberToken(token.code);
      const response = await fetchJson(url.toString(), {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${token.value}`,
          Accept: 'application/json',
          ...(request.deviceId === undefined ? {} : { 'X-Device-ID': request.deviceId }),
        },
      }, MAX_UPSTREAM_BYTES, signal);

      if (response.status === 401 || response.status === 403) {
        if (tokens.get(key) === token) tokens.delete(key);
        if (attempt === 0) {
          continue;
        }
      }
      if (!ok(response.status)) {
        throw new SonicWallApiError(`SonicWall request failed (HTTP ${response.status}).`, response.status);
      }
      return response.data;
    }
    throw new SonicWallApiError('SonicWall request could not be completed.');
  });
}
