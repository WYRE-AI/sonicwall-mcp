import { expect, it, vi } from 'vitest';
import { REDACTED } from '../redact.js';
import { logger } from '../utils/logger.js';

it('redacts JSON-escaped API keys in log context', () => {
  const secret = 'fixture"key\\value';
  vi.stubEnv('SONICWALL_MSW_API_KEY', secret);
  const stderr = vi.spyOn(console, 'error').mockImplementation(() => {});
  try {
    logger.error('x', { detail: secret });
    const line = stderr.mock.calls[0][0];
    expect(line).not.toContain(secret);
    expect(line).not.toContain(JSON.stringify(secret).slice(1, -1));
    expect(line).toContain(REDACTED);
  } finally {
    stderr.mockRestore();
    vi.unstubAllEnvs();
  }
});
