import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, it } from 'vitest';

const script = fileURLToPath(new URL('../../scripts/lint-destructive-warnings.mjs', import.meta.url));
const safeguards = "description: '⚠ DESTRUCTIVE', annotations: { destructiveHint: true }";

function lint(source: string) {
  const dir = mkdtempSync(join(tmpdir(), 'lint-destructive-'));
  try {
    writeFileSync(join(dir, 'tools.ts'), source);
    execFileSync(process.execPath, [script, dir], { stdio: 'ignore' });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

it('does not borrow safeguards from a compliant neighbour', () => {
  expect(() => lint(`const tools = [
    { name: 'delete_bad', title: '{' /* { */ },
    { name: 'delete_good', ${safeguards} },
  ];`)).toThrow(expect.objectContaining({ status: 1 }));
});

it('finds safeguards beyond 1200 characters in the same object', () => {
  expect(() => lint(`const tool = { name: 'delete_good', title: \`}${'x'.repeat(1300)}\`, // }
    ${safeguards} };`)).not.toThrow();
});
