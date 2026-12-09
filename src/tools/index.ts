import type { Tool, ToolAnnotations } from '@modelcontextprotocol/sdk/types.js';
import { getCredentials, getTenant, listTenants, SonicWallError, sonicwallRequest } from '../client.js';
import { configuredTiers, type ToolTier } from '../config.js';
import { projectFields, redactText, redactValue } from '../redact.js';
import { callerSignal, runInRequestScope, scopedCredentials, scopedTokens } from '../scope.js';
import { wrapUntrusted } from '../untrusted.js';
import { logger } from '../utils/logger.js';
import { TOOLS, type ToolDef } from './definitions.js';

export { TOOLS } from './definitions.js';

export interface CallToolResult {
  [key: string]: unknown;
  content: Array<{ type: 'text'; text: string }>;
  isError?: boolean;
}

const BY_NAME = new Map<string, ToolDef>(TOOLS.map((tool) => [tool.name, tool]));
const READ_ONLY: ToolAnnotations = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true };

export function listTools(tiers: ReadonlySet<ToolTier> = configuredTiers()): Tool[] {
  return TOOLS.filter((tool) => tiers.has(tool.tier)).map((tool) => ({
    name: tool.name,
    title: tool.title,
    description: tool.description,
    inputSchema: tool.inputSchema,
    annotations: { ...READ_ONLY, title: tool.title },
  }));
}

function errorResult(message: string): CallToolResult {
  return { content: [{ type: 'text', text: `Error: ${message}` }], isError: true };
}

export async function dispatchToolCall(
  name: string,
  args: Record<string, unknown>,
  env: NodeJS.ProcessEnv = process.env,
  tiers: ReadonlySet<ToolTier> = configuredTiers(),
): Promise<CallToolResult> {
  const tool = BY_NAME.get(name);
  try {
    const creds = getCredentials(env);
    if (!tool || !tiers.has(tool.tier)) return errorResult(`Unknown tool: ${redactText(name, [creds?.apiKey])}`);
    const { tenant, requests } = tool.build(args);
    if (!creds) return errorResult('SonicWall credentials are not configured. Set SONICWALL_MSW_API_KEY or send x-sonicwall-api-key in gateway mode.');
    const execute = async () => {
      let data: unknown;
      if (tool.tenantAction === 'list') data = await listTenants(creds, tenant);
      else if (tool.tenantAction === 'get') data = await getTenant(creds, tenant!);
      else {
        const results = [];
        for (const request of requests) results.push(await sonicwallRequest(creds, request, tenant));
        data = tool.combine ? tool.combine(results) : results[0];
      }
      const projected = projectFields(tool.project ? tool.project(data, requests) : data, tool.keep);
      const text = JSON.stringify(redactValue(projected, [creds.apiKey, ...scopedTokens()]), null, 2);
      return { content: [{ type: 'text' as const, text: wrapUntrusted(text) }] };
    };
    return await (scopedCredentials() ? execute() : runInRequestScope({ creds, signal: callerSignal() }, execute));
  } catch (error) {
    if (error instanceof SonicWallError) return errorResult(error.message);
    logger.error('Unexpected error in tool call', { name: (error as Error)?.name });
    return errorResult('Unexpected internal error');
  }
}
