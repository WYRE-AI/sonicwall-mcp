/** HTTP transport authentication, credential isolation and request limits. */
import { createHmac } from 'node:crypto';
import { request as httpRequest, Server } from 'node:http';
import { connect as netConnect, type AddressInfo } from 'node:net';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import * as client from '../client.js';
import { startHttpServer } from '../http.js';
import { dispatchToolCall } from '../tools/index.js';
import { MAX_REQUEST_BODY_BYTES } from '../input-limits.js';

const S2S_SECRET = 's2s-do-not-log-7f3a-0123456789abcdef';
const ENV_API_KEY = 'env-sonicwall-key-must-not-be-used';
const HEADER_API_KEY = 'header-sonicwall-key';
const PLACEHOLDER = 'replace-with-a-real-secret';

const PLACEHOLDERS = [
  'replace-with-a-real-secret',
  'your-s2s-secret',
  'your-secret',
  'changeme',
  'change-me',
  'placeholder',
  'secret',
  'example',
  'replace-me',
  's2s-secret',
] as const;

const ENV_KEYS = [
  'CONDUIT_S2S_SECRET',
  'MCP_ALLOW_INSECURE_DEV',
  'MCP_HTTP_PORT',
  'MCP_HTTP_HOST',
  'AUTH_MODE',
  'NODE_ENV',
  'SONICWALL_MSW_API_KEY',
  'SONICWALL_NSM_HOST',
  'LOG_LEVEL',
  'MCP_TRANSPORT',
  'MCP_ALLOWED_HOSTS',
] as const;

const savedEnv = new Map<string, string | undefined>();
const servers: Server[] = [];

function mintS2sHeader(secret: string, unixSeconds = Math.floor(Date.now() / 1000)): string {
  const message = `t=${unixSeconds}`;
  const hex = createHmac('sha256', secret).update(message).digest('hex');
  return `${message},v1=${hex}`;
}

function captureStderr(): { text: () => string; restore: () => void } {
  const lines: string[] = [];
  const spy = vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => {
    lines.push(args.map((arg) => (typeof arg === 'string' ? arg : JSON.stringify(arg))).join(' '));
  });
  return {
    text: () => lines.join('\n'),
    restore: () => spy.mockRestore(),
  };
}

interface HttpResult {
  status: number;
  body: string;
  headers: Record<string, string | string[] | undefined>;
}

function sendHttp(options: {
  port: number;
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: string;
  /** Send the body in pieces with Transfer-Encoding: chunked and no Content-Length. */
  chunked?: boolean;
}): Promise<HttpResult> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        hostname: '127.0.0.1',
        port: options.port,
        method: options.method,
        path: options.path,
        headers: options.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString('utf8'),
            headers: res.headers,
          });
        });
      },
    );
    req.setTimeout(5000, () => {
      req.destroy(new Error(`timeout ${options.method} ${options.path}`));
    });
    req.on('error', reject);
    if (options.body !== undefined) {
      if (options.chunked) {
        const piece = 16 * 1024;
        for (let at = 0; at < options.body.length; at += piece) req.write(options.body.slice(at, at + piece));
      } else {
        req.write(options.body);
      }
    }
    req.end();
  });
}

/** Raw HTTP/1.1 over a socket, so the test controls the Host header byte-for-byte. */
function sendRaw(port: number, head: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = netConnect(port, '127.0.0.1', () => socket.write(head));
    const chunks: Buffer[] = [];
    socket.setTimeout(5000, () => socket.destroy(new Error('raw request timeout')));
    socket.on('data', (c: Buffer) => chunks.push(c));
    socket.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    socket.on('error', reject);
  });
}

async function listen(): Promise<{ port: number; address: string; server: Server }> {
  const server = await startHttpServer();
  servers.push(server);
  const bound = server.address() as AddressInfo | null;
  if (!bound || typeof bound === 'string') {
    throw new Error('HTTP server did not bind a TCP port');
  }
  return { port: bound.port, address: bound.address, server };
}

function mcpHeaders(extra?: Record<string, string>): Record<string, string> {
  return {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    ...extra,
  };
}

const gatewayHeaders = (extra: Record<string, string> = {}) =>
  mcpHeaders({
    'x-gateway-s2s': mintS2sHeader(S2S_SECRET),
    'x-sonicwall-api-key': HEADER_API_KEY,
    ...extra,
  });

function configureStandalone() {
  delete process.env.CONDUIT_S2S_SECRET;
  process.env.AUTH_MODE = 'env';
  process.env.NODE_ENV = 'development';
  process.env.MCP_ALLOW_INSECURE_DEV = '1';
  process.env.SONICWALL_MSW_API_KEY = ENV_API_KEY;
}

async function modeHeaders(mode: 'gateway' | 'env', port: number) {
  if (mode === 'gateway') return gatewayHeaders();
  const health = await sendHttp({ port, method: 'GET', path: '/health' });
  expect(JSON.parse(health.body).mode).toBe('standalone');
  return mcpHeaders();
}

const tenantCall = JSON.stringify({
  jsonrpc: '2.0',
  id: 1,
  method: 'tools/call',
  params: { name: 'sonicwall_nsm_list_tenants', arguments: {} },
});

function mockExit() {
  return vi.spyOn(process, 'exit').mockImplementation(((code?: number) => {
    throw new Error(`process.exit:${String(code)}`);
  }) as typeof process.exit);
}

function assertNoSecrets(text: string): void {
  expect(text).not.toContain(S2S_SECRET);
  expect(text).not.toContain(ENV_API_KEY);
  expect(text).not.toContain(HEADER_API_KEY);
  expect(text).not.toContain(PLACEHOLDER);
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

beforeAll(() => {
  for (const key of ENV_KEYS) savedEnv.set(key, process.env[key]);
});

afterAll(() => {
  for (const key of ENV_KEYS) {
    const value = savedEnv.get(key);
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

beforeEach(() => {
  process.env.MCP_HTTP_PORT = '0';
  process.env.MCP_HTTP_HOST = '127.0.0.1';
  process.env.LOG_LEVEL = 'info';
  delete process.env.CONDUIT_S2S_SECRET;
  delete process.env.MCP_ALLOW_INSECURE_DEV;
  delete process.env.AUTH_MODE;
  process.env.NODE_ENV = 'test';
  delete process.env.SONICWALL_MSW_API_KEY;
  delete process.env.SONICWALL_NSM_HOST;
  delete process.env.MCP_TRANSPORT;
  delete process.env.MCP_ALLOWED_HOSTS;
});

afterEach(async () => {
  vi.restoreAllMocks();
  client.clearTokenCache();
  vi.unstubAllGlobals();
  while (servers.length > 0) {
    const server = servers.pop();
    if (!server) continue;
    await new Promise<void>((resolve, reject) => {
      if (!server.listening) {
        resolve();
        return;
      }
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
});

describe('HTTP startup', () => {
  it('refuses to start when CONDUIT_S2S_SECRET is empty', async () => {
    const logs = captureStderr();
    const exitSpy = mockExit();

    try {
      await expect(startHttpServer()).rejects.toThrow('process.exit:1');
      expect(exitSpy).toHaveBeenCalledWith(1);
      const text = logs.text();
      expect(text).toContain('Refusing to start HTTP transport');
      expect(text).toContain('CONDUIT_S2S_SECRET');
      assertNoSecrets(text);
    } finally {
      logs.restore();
    }
  });

  it('still refuses when MCP_ALLOW_INSECURE_DEV is not exactly 1', async () => {
    process.env.MCP_ALLOW_INSECURE_DEV = 'true';
    process.env.NODE_ENV = 'development';
    process.env.CONDUIT_S2S_SECRET = '   ';
    const logs = captureStderr();
    mockExit();

    try {
      await expect(startHttpServer()).rejects.toThrow('process.exit:1');
      expect(logs.text()).toContain('Refusing to start HTTP transport');
      assertNoSecrets(logs.text());
    } finally {
      logs.restore();
    }
  });

  it.each(PLACEHOLDERS)('refuses known placeholder %j and does not log it', async (placeholder) => {
    const configured = `  ${placeholder.toUpperCase()}  `;
    process.env.CONDUIT_S2S_SECRET = configured;
    process.env.MCP_ALLOW_INSECURE_DEV = '1';
    process.env.NODE_ENV = 'development';
    const logs = captureStderr();
    const exitSpy = mockExit();

    try {
      await expect(startHttpServer()).rejects.toThrow('process.exit:1');
      expect(exitSpy).toHaveBeenCalledWith(1);
      const text = logs.text();
      expect(text).toContain('known placeholder');
      expect(text).toContain('Refusing to start HTTP transport');
      expect(text).toContain('MCP_ALLOW_INSECURE_DEV does not bypass a placeholder secret');
      expect(text).not.toContain(configured);
      expect(text).not.toContain(`CONDUIT_S2S_SECRET=${placeholder}`);
      assertNoSecrets(text);
    } finally {
      logs.restore();
    }
  });

  it('allows startup with a warning when MCP_ALLOW_INSECURE_DEV=1 and binds 127.0.0.1', async () => {
    process.env.MCP_ALLOW_INSECURE_DEV = '1';
    process.env.NODE_ENV = 'development';
    delete process.env.MCP_HTTP_HOST;
    const logs = captureStderr();
    const exitSpy = mockExit();

    try {
      const server = await listen();
      expect(exitSpy).not.toHaveBeenCalled();
      expect(server.address).toBe('127.0.0.1');
      const text = logs.text();
      expect(text).toContain('SECURITY WARNING');
      expect(text).toContain('CONDUIT_S2S_SECRET');
      expect(text).toContain('MCP_ALLOW_INSECURE_DEV');
      expect(text).toContain('127.0.0.1');
      expect(text).not.toContain('not a loopback address');
      assertNoSecrets(text);
    } finally {
      logs.restore();
    }
  });

  it.each(['0.0.0.0', '10.1.2.3'])(
    'overrides non-loopback MCP_HTTP_HOST=%s when the dev bypass is on',
    async (host) => {
      process.env.MCP_ALLOW_INSECURE_DEV = '1';
      process.env.NODE_ENV = 'development';
      process.env.MCP_HTTP_HOST = host;
      const logs = captureStderr();
      const exitSpy = mockExit();

      try {
        const server = await listen();
        expect(exitSpy).not.toHaveBeenCalled();
        expect(server.address).toBe('127.0.0.1');
        const text = logs.text();
        expect(text).toContain(`MCP_HTTP_HOST=${host} is not a loopback address`);
        expect(text).toContain('Binding 127.0.0.1 only');
        assertNoSecrets(text);
      } finally {
        logs.restore();
      }
    },
  );

  it('forces 127.0.0.1 when the dev bypass host is localhost', async () => {
    process.env.MCP_ALLOW_INSECURE_DEV = '1';
    process.env.NODE_ENV = 'development';
    process.env.MCP_HTTP_HOST = 'localhost';
    const logs = captureStderr();

    try {
      const server = await listen();
      expect(server.address).toBe('127.0.0.1');
      expect(logs.text()).toContain('SECURITY WARNING');
      expect(logs.text()).not.toContain('not a loopback address');
    } finally {
      logs.restore();
    }
  });

  it('honors a non-loopback MCP_HTTP_HOST when CONDUIT_S2S_SECRET is set', async () => {
    process.env.CONDUIT_S2S_SECRET = S2S_SECRET;
    process.env.MCP_HTTP_HOST = '0.0.0.0';
    const logs = captureStderr();

    try {
      const server = await listen();
      expect(server.address).toBe('0.0.0.0');
      expect(logs.text()).not.toContain('not a loopback address');
      assertNoSecrets(logs.text());
    } finally {
      logs.restore();
    }
  });

  it('refuses a 31-character secret without logging it', async () => {
    const short = 'a1b2c3d4'.repeat(3) + 'e5f6g7h';
    expect(short).toHaveLength(31);
    process.env.CONDUIT_S2S_SECRET = short;
    const logs = captureStderr();
    const exitSpy = mockExit();
    try {
      await expect(startHttpServer()).rejects.toThrow('process.exit:1');
      expect(exitSpy).toHaveBeenCalledWith(1);
      expect(logs.text()).toContain('CONDUIT_S2S_SECRET must be at least 32 characters.');
      expect(logs.text()).not.toContain(short);
    } finally {
      logs.restore();
    }
  });

  it('starts with a 32-character secret', async () => {
    process.env.CONDUIT_S2S_SECRET = 'Zq8vN2kLw5Rt1Yx7Hc4Mb9Pd3Gf6Js0A';
    const exitSpy = mockExit();
    await listen();
    expect(exitSpy).not.toHaveBeenCalled();
  });

  it.each(['Gateway', 'foo', 'ENV'])('refuses unknown AUTH_MODE %j', async (mode) => {
    process.env.CONDUIT_S2S_SECRET = S2S_SECRET;
    process.env.AUTH_MODE = mode;
    const logs = captureStderr();
    mockExit();
    try {
      await expect(startHttpServer()).rejects.toThrow('process.exit:1');
      expect(logs.text()).toContain("AUTH_MODE must be 'gateway' or 'env'.");
      assertNoSecrets(logs.text());
    } finally {
      logs.restore();
    }
  });

  it.each([
    ['production', '1'],
    ['production', 'true'],
    [undefined, '1'],
    ['Staging', '1'],
  ])('with NODE_ENV=%s refuses MCP_ALLOW_INSECURE_DEV=%s, even with an empty secret', async (nodeEnv, flag) => {
    if (nodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = nodeEnv;
    process.env.MCP_ALLOW_INSECURE_DEV = flag;
    const logs = captureStderr();
    const exitSpy = mockExit();
    try {
      await expect(startHttpServer()).rejects.toThrow('process.exit:1');
      expect(exitSpy).toHaveBeenCalledWith(1);
      expect(logs.text()).toContain('MCP_ALLOW_INSECURE_DEV requires NODE_ENV=development.');
    } finally {
      logs.restore();
    }
  });

  it.each(['0', 'false', ''])('ignores MCP_ALLOW_INSECURE_DEV=%j outside development', async (flag) => {
    process.env.NODE_ENV = 'production';
    process.env.MCP_ALLOW_INSECURE_DEV = flag;
    process.env.CONDUIT_S2S_SECRET = S2S_SECRET;
    mockExit();
    await listen();
  });

  it('binds 0.0.0.0 when a secret is set and MCP_HTTP_HOST is unset', async () => {
    delete process.env.MCP_HTTP_HOST;
    process.env.CONDUIT_S2S_SECRET = S2S_SECRET;
    const server = await listen();
    expect(server.address).toBe('0.0.0.0');
  });
});

describe('HTTP /mcp authentication', () => {
  const fetchMock = vi.fn();
  beforeEach(() => {
    process.env.CONDUIT_S2S_SECRET = S2S_SECRET;
    process.env.AUTH_MODE = 'gateway';
    process.env.SONICWALL_MSW_API_KEY = ENV_API_KEY;
    process.env.MCP_HTTP_HOST = '127.0.0.1';
    fetchMock.mockReset();
    fetchMock.mockImplementation(async () => jsonResponse({ content: { arrTenants: [] } }));
    vi.stubGlobal('fetch', fetchMock);
  });

  it('returns 401 when the S2S header is missing or invalid and does not log secrets', async () => {
    const logs = captureStderr();
    const credsSpy = vi.spyOn(client, 'getCredentials');
    const server = await listen();
    try {
      const { ['x-gateway-s2s']: _drop, ...noS2s } = gatewayHeaders();
      const missing = await sendHttp({ port: server.port, method: 'POST', path: '/mcp', headers: noS2s, body: tenantCall });
      const invalid = await sendHttp({
        port: server.port,
        method: 'POST',
        path: '/mcp',
        headers: gatewayHeaders({ 'x-gateway-s2s': mintS2sHeader('wrong-secret') }),
        body: tenantCall,
      });
      expect(missing.status).toBe(401);
      expect(invalid.status).toBe(401);
      expect(missing.body).toContain('X-Gateway-S2S');
      assertNoSecrets(missing.body);
      assertNoSecrets(invalid.body);
      assertNoSecrets(logs.text());
      expect(credsSpy).not.toHaveBeenCalled();
      expect(fetchMock).not.toHaveBeenCalled();
    } finally {
      logs.restore();
    }
  });

  describe('request body cap', () => {
    const oversized = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping', params: { pad: 'x'.repeat(MAX_REQUEST_BODY_BYTES + 1) } });

    it('returns 401, not 413, for an oversized declared body without a valid S2S header', async () => {
      const server = await listen();
      const { ['x-gateway-s2s']: _drop, ...noS2s } = gatewayHeaders();
      const response = await sendHttp({ port: server.port, method: 'POST', path: '/mcp', headers: { ...noS2s, 'content-length': String(Buffer.byteLength(oversized)) }, body: oversized });
      expect(response.status).toBe(401);
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it('returns 413 with a JSON-RPC error for an oversized declared body and never calls SonicWall', async () => {
      const server = await listen();
      const response = await sendHttp({
        port: server.port,
        method: 'POST',
        path: '/mcp',
        headers: gatewayHeaders({ 'content-length': String(Buffer.byteLength(oversized)) }),
        body: oversized,
      });
      expect(response.status).toBe(413);
      const body = JSON.parse(response.body);
      expect(body.jsonrpc).toBe('2.0');
      expect(body.error.code).toBe(-32600);
      expect(body.error.message).toContain(String(MAX_REQUEST_BODY_BYTES));
      expect(body.id).toBeNull();
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it('returns 413 for an oversized chunked body with no Content-Length', async () => {
      const server = await listen();
      const response = await sendHttp({
        port: server.port,
        method: 'POST',
        path: '/mcp',
        headers: gatewayHeaders({ 'transfer-encoding': 'chunked' }),
        body: oversized,
        chunked: true,
      });
      expect(response.status).toBe(413);
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it('still serves a normal-size request', async () => {
      const server = await listen();
      const response = await sendHttp({ port: server.port, method: 'POST', path: '/mcp', headers: gatewayHeaders(), body: tenantCall });
      expect(response.status).toBe(200);
      expect(fetchMock).toHaveBeenCalled();
    });
  });

  it('serves /health without authentication and without returning credentials', async () => {
    const server = await listen();
    const response = await sendHttp({ port: server.port, method: 'GET', path: '/health' });
    expect(response.status).toBe(200);
    const body = JSON.parse(response.body);
    expect(body.status).toBe('ok');
    expect(body.mode).toBe('gateway');
    assertNoSecrets(response.body);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each(['bad host[', 'exa mple.com:99999', '%%%'])(
    'routes by path and does not crash when the Host header is invalid (%s)',
    async (host) => {
      const server = await listen();
      const health = await sendRaw(
        server.port,
        `GET /health HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`,
      );
      expect(health).toMatch(/^HTTP\/1\.1 200 /);
      expect(health).toContain('"status":"ok"');
      const unauth = await sendRaw(
        server.port,
        `POST /mcp HTTP/1.1\r\nHost: ${host}\r\nContent-Type: application/json\r\n` +
          `Content-Length: ${Buffer.byteLength(tenantCall)}\r\nConnection: close\r\n\r\n${tenantCall}`,
      );
      expect(unauth).toMatch(/^HTTP\/1\.1 401 /);
      // The server is still up after the bad Host.
      const again = await sendHttp({ port: server.port, method: 'GET', path: '/health' });
      expect(again.status).toBe(200);
      expect(fetchMock).not.toHaveBeenCalled();
    },
  );

  it.each(['//h:99999/', '//[/', '//a b/'])(
    'answers 400 and stays up when the request target is not a valid URL (%s)',
    async (target) => {
      const server = await listen();
      const bad = await sendRaw(server.port, `GET ${target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n`);
      expect(bad).toMatch(/^HTTP\/1\.1 400 /);
      const again = await sendHttp({ port: server.port, method: 'GET', path: '/health' });
      expect(again.status).toBe(200);
      expect(fetchMock).not.toHaveBeenCalled();
    },
  );

  it.each(['gateway', 'env'] as const)(
    'AUTH_MODE=%s: aborts the SonicWall fetch when the client disconnects',
    async (mode) => {
      if (mode === 'env') configureStandalone();
      let upstream: AbortSignal | undefined;
      fetchMock.mockImplementation(async (_url: string, init: RequestInit) => {
        upstream = init.signal ?? undefined;
        return new Promise((_resolve, reject) => init.signal?.addEventListener('abort', () => reject(init.signal?.reason)));
      });
      const server = await listen();
      const headers = await modeHeaders(mode, server.port);
      const req = httpRequest({ hostname: '127.0.0.1', port: server.port, method: 'POST', path: '/mcp', headers });
      req.on('error', () => undefined);
      req.end(tenantCall);
      await vi.waitFor(() => expect(upstream).toBeDefined());
      expect(upstream?.aborted).toBe(false);
      req.destroy();
      await vi.waitFor(() => expect(upstream?.aborted).toBe(true));
    },
  );

  describe('method, Host allowlist and caching', () => {
    it.each(['GET', 'DELETE', 'PUT', 'OPTIONS'])('a signed %s /mcp gets 405 with Allow: POST and never opens a stream', async (method) => {
      const server = await listen();
      const response = await sendHttp({
        port: server.port,
        method,
        path: '/mcp',
        headers: gatewayHeaders({ accept: 'text/event-stream' }),
      });
      expect(response.status).toBe(405);
      expect(response.headers.allow).toBe('POST');
      expect(JSON.parse(response.body)).toMatchObject({ jsonrpc: '2.0', error: { code: -32000 }, id: null });
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it('an unsigned GET /mcp is still 401, not 405', async () => {
      const server = await listen();
      const { ['x-gateway-s2s']: _drop, ...noS2s } = gatewayHeaders();
      const response = await sendHttp({ port: server.port, method: 'GET', path: '/mcp', headers: noS2s });
      expect(response.status).toBe(401);
    });

    it('an unsigned CORS preflight (OPTIONS with Origin) is 401 and grants no CORS access', async () => {
      const server = await listen();
      const { ['x-gateway-s2s']: _drop, ...noS2s } = gatewayHeaders();
      const response = await sendHttp({
        port: server.port,
        method: 'OPTIONS',
        path: '/mcp',
        headers: { ...noS2s, origin: 'https://evil.example', 'access-control-request-method': 'POST' },
      });
      expect(response.status).toBe(401);
      expect(Object.keys(response.headers).filter((h) => h.startsWith('access-control-'))).toEqual([]);
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it('MCP_ALLOWED_HOSTS rejects other Host headers with 403 before S2S, and accepts a listed host with or without a port', async () => {
      process.env.MCP_ALLOWED_HOSTS = 'sonicwall-mcp, Sidecar.internal';
      const server = await listen();
      const send = (host: string) =>
        sendHttp({ port: server.port, method: 'POST', path: '/mcp', headers: gatewayHeaders({ host }), body: tenantCall });
      const evil = await send('evil.example');
      expect(evil.status).toBe(403);
      expect(evil.body).toContain('MCP_ALLOWED_HOSTS');
      expect(fetchMock).not.toHaveBeenCalled();
      expect((await send('sonicwall-mcp:8080')).status).toBe(200);
      expect((await send('sidecar.internal')).status).toBe(200);
      // /health is liveness and ignores the allowlist.
      const health = await sendHttp({ port: server.port, method: 'GET', path: '/health', headers: { host: 'evil.example' } });
      expect(health.status).toBe(200);
    });

    it('MCP_ALLOWED_HOSTS matches an IPv6 Host with a port, rejects a different host and a malformed one', async () => {
      process.env.MCP_ALLOWED_HOSTS = '[::1], Sidecar.internal:9000';
      const server = await listen();
      const send = (host: string) =>
        sendHttp({ port: server.port, method: 'POST', path: '/mcp', headers: gatewayHeaders({ host }), body: tenantCall });
      expect((await send('[::1]:8080')).status).toBe(200);
      expect((await send('[::1]')).status).toBe(200);
      expect((await send('SIDECAR.internal:8080')).status).toBe(200);
      expect((await send('[::2]:8080')).status).toBe(403);
      expect((await send('evil.example')).status).toBe(403);
      for (const malformed of ['[::1', 'sidecar.internal:notaport', 'sidecar.internal/path', 'user@sidecar.internal', 'a b']) {
        expect((await send(malformed)).status, malformed).toBe(403);
      }
    });

    it('every response carries Cache-Control: no-store', async () => {
      const server = await listen();
      const { ['x-gateway-s2s']: _drop, ...noS2s } = gatewayHeaders();
      const responses = [
        await sendHttp({ port: server.port, method: 'GET', path: '/health' }),
        await sendHttp({ port: server.port, method: 'GET', path: '/nope' }),
        await sendHttp({ port: server.port, method: 'POST', path: '/mcp', headers: noS2s, body: tenantCall }),
        await sendHttp({ port: server.port, method: 'GET', path: '/mcp', headers: gatewayHeaders() }),
        await sendHttp({ port: server.port, method: 'POST', path: '/mcp', headers: gatewayHeaders(), body: tenantCall }),
      ];
      expect(responses.map((r) => r.status)).toEqual([200, 404, 401, 405, 200]);
      for (const r of responses) expect(r.headers['cache-control'], String(r.status)).toBe('no-store');
    });
  });
});

describe('HTTP /mcp default (unset AUTH_MODE) is gateway', () => {
  it('returns 401 for a signed request with no credential headers, even with env credentials set', async () => {
    process.env.CONDUIT_S2S_SECRET = S2S_SECRET;
    process.env.SONICWALL_MSW_API_KEY = ENV_API_KEY;
    const fetchMock = vi.fn(async () => jsonResponse([]));
    vi.stubGlobal('fetch', fetchMock);
    const server = await listen();
    const response = await sendHttp({
      port: server.port,
      method: 'POST',
      path: '/mcp',
      headers: mcpHeaders({ 'x-gateway-s2s': mintS2sHeader(S2S_SECRET) }),
      body: tenantCall,
    });
    expect(response.status).toBe(401);
    expect(fetchMock).not.toHaveBeenCalled();
    const health = await sendHttp({ port: server.port, method: 'GET', path: '/health' });
    expect(JSON.parse(health.body)).toMatchObject({ mode: 'gateway', credentials: { configured: false } });
  });
});

describe('HTTP /mcp env mode', () => {
  beforeEach(configureStandalone);

  it('rejects a non-loopback Host by default', async () => {
    const { port } = await listen();
    const response = await sendRaw(port, 'POST /mcp HTTP/1.1\r\nHost: evil.example\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
    expect(response).toMatch(/^HTTP\/1\.1 403/);
  });

  it('uses env credentials in loopback development', async () => {
    const fetchMock = vi.fn(async () => jsonResponse({ content: { arrTenants: [] } }));
    vi.stubGlobal('fetch', fetchMock);
    const server = await listen();
    const response = await sendHttp({ port: server.port, method: 'POST', path: '/mcp', headers: mcpHeaders(), body: tenantCall });
    expect(response.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledWith(expect.any(String),
      expect.objectContaining({ headers: expect.objectContaining({ 'X-API-KEY': ENV_API_KEY }) }));
  });
});

describe('HTTP startup refuses weak S2S secrets', () => {
  it.each([
    ['a'.repeat(64), 'repeated'],
    ['abcd'.repeat(10), 'repeated'],
    ['replace-with-openssl-rand-hex-32-0123456789', 'placeholder'],
    ['0101010101010101010101010101010122', 'too few distinct'],
  ])('refuses %j (%s) without logging it', async (secret, why) => {
    process.env.CONDUIT_S2S_SECRET = secret;
    const logs = captureStderr();
    const exitSpy = mockExit();
    try {
      await expect(startHttpServer()).rejects.toThrow('process.exit:1');
      expect(exitSpy).toHaveBeenCalledWith(1);
      expect(logs.text()).toContain(why);
      expect(logs.text()).not.toContain(secret);
    } finally {
      logs.restore();
    }
  });
});

describe('X-Conduit-Tool-Tiers (reduce-only)', () => {
  const fetchMock = vi.fn(async () => jsonResponse({ content: { arrTenants: [] } }));
  const listCall = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
  const headers = (extra: Record<string, string> = {}) =>
    mcpHeaders({
      'x-gateway-s2s': mintS2sHeader(S2S_SECRET),
      'x-sonicwall-api-key': HEADER_API_KEY,
      ...extra,
    });

  beforeEach(() => {
    process.env.CONDUIT_S2S_SECRET = S2S_SECRET;
    process.env.AUTH_MODE = 'gateway';
    fetchMock.mockClear();
    vi.stubGlobal('fetch', fetchMock);
  });

  async function toolNames(port: number, extra: Record<string, string>): Promise<string[]> {
    const res = await sendHttp({ port, method: 'POST', path: '/mcp', headers: headers(extra), body: listCall });
    expect(res.status).toBe(200);
    return (JSON.parse(res.body) as { result: { tools: Array<{ name: string }> } }).result.tools.map((t) => t.name);
  }

  it('defaults to both tiers and supports narrowing to either tier', async () => {
    const server = await listen();
    expect(await toolNames(server.port, {})).toHaveLength(37);
    expect(await toolNames(server.port, { 'x-conduit-tool-tiers': 'read' })).toHaveLength(20);
    expect(await toolNames(server.port, { 'x-conduit-tool-tiers': 'admin' })).toHaveLength(17);
    expect(await toolNames(server.port, { 'x-conduit-tool-tiers': 'read,write,admin' })).toHaveLength(37);
  });

  it('an empty header exposes zero tools and a call is an unknown tool with no upstream request', async () => {
    const server = await listen();
    expect(await toolNames(server.port, { 'x-conduit-tool-tiers': '' })).toEqual([]);
    const res = await sendHttp({ port: server.port, method: 'POST', path: '/mcp', headers: headers({ 'x-conduit-tool-tiers': '' }), body: tenantCall });
    const body = JSON.parse(res.body) as { result: { isError: boolean; content: Array<{ text: string }> } };
    expect(body.result.isError).toBe(true);
    expect(body.result.content[0].text).toBe('Error: Unknown tool: sonicwall_nsm_list_tenants');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('an unknown tier exposes no tools', async () => {
    const server = await listen();
    expect(await toolNames(server.port, { 'x-conduit-tool-tiers': 'write' })).toEqual([]);
  });

});

describe('request handler failures', () => {
  const listCall = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' });

  it.each(['gateway', 'env'] as const)(
    'AUTH_MODE=%s: a throw inside the MCP handler becomes a JSON-RPC 500, logs only the error type, and the server keeps serving',
    async (mode) => {
      if (mode === 'env') configureStandalone();
      else {
        process.env.CONDUIT_S2S_SECRET = S2S_SECRET;
        process.env.AUTH_MODE = 'gateway';
        process.env.SONICWALL_MSW_API_KEY = ENV_API_KEY;
      }
      const spy = vi
        .spyOn(StreamableHTTPServerTransport.prototype, 'handleRequest')
        .mockRejectedValueOnce(new Error(`boom ${HEADER_API_KEY}`));
      const logs = captureStderr();
      const server = await listen();
      const headers = await modeHeaders(mode, server.port);

      const failed = await sendHttp({ port: server.port, method: 'POST', path: '/mcp', headers, body: listCall });
      expect(failed.status).toBe(500);
      expect(JSON.parse(failed.body)).toEqual({ jsonrpc: '2.0', error: { code: -32603, message: 'Internal error' }, id: null });
      expect(logs.text()).toContain('"error":"Error"');
      expect(logs.text()).not.toContain('boom');
      assertNoSecrets(logs.text() + failed.body);
      logs.restore();

      spy.mockRestore();
      const ok = await sendHttp({ port: server.port, method: 'POST', path: '/mcp', headers, body: listCall });
      expect(ok.status).toBe(200);
    },
  );
});

describe('socket-free gateway route checks', () => {
  async function request(path: string, headers: Record<string, string | string[] | undefined>,
    options: { allowedHost?: string; envHost?: string } = {}) {
    if (options.envHost === undefined) {
      process.env.CONDUIT_S2S_SECRET = S2S_SECRET;
    } else {
      configureStandalone();
      headers = { host: '127.0.0.1', ...headers };
      process.env.SONICWALL_NSM_HOST = options.envHost;
    }
    process.env.SONICWALL_MSW_API_KEY = ENV_API_KEY;
    const fetchMock = vi.fn(async () => jsonResponse({ content: { arrTenants: [] } }));
    if (options.allowedHost) {
      vi.spyOn(StreamableHTTPServerTransport.prototype, 'handleRequest').mockImplementation(async (_req, res) => {
        expect(client.getCredentials()?.nsmHost).toBe(options.allowedHost);
        const result = await dispatchToolCall('sonicwall_nsm_list_tenants', {});
        res.writeHead(200);
        res.end(JSON.stringify(result));
      });
    }
    vi.stubGlobal('fetch', fetchMock);
    vi.spyOn(Server.prototype, 'listen').mockImplementation(function (
      this: Server, _port: number, _host: string, ready: () => void,
    ) {
      ready();
      return this;
    } as typeof Server.prototype.listen);
    const server = await startHttpServer();
    const response = { setHeader: vi.fn(), writeHead: vi.fn(), end: vi.fn(), on: vi.fn() };
    await server.listeners('request')[0]({ url: path, method: 'POST', headers }, response);
    expect(fetchMock).toHaveBeenCalledTimes(options.allowedHost ? 1 : 0);
    return { status: response.writeHead.mock.calls[0][0], body: String(response.end.mock.calls[0][0]) };
  }

  it('rejects a standalone Host outside the default allowlist before fetch', async () => {
    const response = await request('/mcp', { host: 'evil.example' }, { envHost: client.DEFAULT_NSM_HOST });
    expect(response.status).toBe(403);
    expect(response.body).toContain('MCP_ALLOWED_HOSTS');
  });

  it.each(['https://evil.example', 'null', 'malformed', ''])('rejects standalone Origin %s before fetch', async (origin) => {
    const response = await request('/mcp', { origin }, { envHost: client.DEFAULT_NSM_HOST });
    expect(response.status).toBe(403);
    expect(JSON.parse(response.body)).toEqual({ error: 'Forbidden: Origin is not allowed.' });
  });

  it.each([
    { host: '127.0.0.1', origin: undefined },
    { host: '[::1]:8080', origin: 'http://localhost' },
    { host: 'localhost', origin: 'http://[::1]:8080' },
    { host: 'sidecar.internal', origin: 'https://sidecar.internal:8080', allowed: 'sidecar.internal' },
  ])('accepts standalone Host $host and Origin $origin', async ({ host, origin, allowed }) => {
    if (allowed) process.env.MCP_ALLOWED_HOSTS = allowed;
    const response = await request('/mcp', { host, origin }, {
      envHost: client.DEFAULT_NSM_HOST, allowedHost: client.DEFAULT_NSM_HOST,
    });
    expect(response.status).toBe(200);
  });

  it('still requires S2S for a gateway request with an Origin', async () => {
    const response = await request('/mcp', { origin: 'https://evil.example' });
    expect(response.status).toBe(401);
  });

  it('returns 401 for a missing signature and for missing gateway credentials', async () => {
    const unsigned = await request('/mcp', { 'x-sonicwall-api-key': HEADER_API_KEY });
    expect(unsigned.status).toBe(401);
    expect(unsigned.body).toContain('X-Gateway-S2S');
    const missing = await request('/mcp', { 'x-gateway-s2s': mintS2sHeader(S2S_SECRET) });
    expect(missing.status).toBe(401);
    expect(missing.body).toContain('x-sonicwall-api-key');
    assertNoSecrets(unsigned.body + missing.body);
  });

  const signedHeaders = () => ({
    'x-gateway-s2s': mintS2sHeader(S2S_SECRET), 'x-sonicwall-api-key': HEADER_API_KEY,
  });

  it.each(['', 'https://NSM-uswest.sonicwall.com', 'https://nsm-uswest.sonicwall.com:443',
    'http://nsm-uswest.sonicwall.com', 'https://nsm-uswest.sonicwall.com//',
    'https://nsm-uswest.sonicwall.com/api', 'https://user@nsm-uswest.sonicwall.com',
    'https://nsm-uswest.sonicwall.com?query', 'https://nsm-uswest.sonicwall.com.evil.tld',
    ['https://nsm-uswest.sonicwall.com', 'https://nsm-eucentral.sonicwall.com']].map((host) => ({ host })))('rejects disallowed NSM host $host without an upstream call', async ({ host }) => {
    const response = await request('/mcp', { ...signedHeaders(), 'x-sonicwall-nsm-host': host });
    expect(response.status).toBe(400);
  });

  it.each([undefined, 'https://nsm-uswest.sonicwall.com', 'https://nsm-eucentral.sonicwall.com/'])(
    'accepts a signed request with host %s', async (host) => {
      const response = await request('/mcp', { ...signedHeaders(), 'x-sonicwall-nsm-host': host }, {
        allowedHost: host?.replace(/\/$/, '') ?? client.DEFAULT_NSM_HOST,
      });
      expect(response.status).toBe(200);
      expect(JSON.parse(response.body).isError).toBeUndefined();
      assertNoSecrets(response.body);
    });

  it('returns 400 for an empty environment NSM host before discovery', async () => {
    const response = await request('/mcp', {}, { envHost: '' });
    expect(response.status).toBe(400);
  });

  it('serves unauthenticated liveness', async () => {
    const health = await request('/health', {});
    expect(health.status).toBe(200);
    expect(JSON.parse(health.body)).toMatchObject({ status: 'ok', credentials: { configured: false } });
    assertNoSecrets(health.body);
  });
});
