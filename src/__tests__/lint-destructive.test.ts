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

const fails = expect.objectContaining({ status: 1 });

it('does not borrow safeguards from a compliant neighbour', () => {
  expect(() => lint(`const tools = [
    { name: 'delete_bad', title: '{' /* { */ },
    { name: 'delete_good', ${safeguards} },
  ];`)).toThrow(fails);
});

it('finds safeguards beyond 1200 characters in the same object', () => {
  expect(() => lint(`const tool = { name: 'delete_good', title: \`}${'x'.repeat(1300)}\`, // }
    ${safeguards} };`)).not.toThrow();
});

it('accepts a tool whose own description and annotations carry the safeguards', () => {
  expect(() => lint(`const tool = { name: 'delete_good', title: 'Remove', description: "⚠ DESTRUCTIVE, removes it",
    annotations: { readOnlyHint: false, destructiveHint: true } };`)).not.toThrow();
});

it('does not accept a warning in title or destructiveHint outside annotations', () => {
  expect(() => lint(`const tool = { name: 'delete_bad', title: '⚠ DESTRUCTIVE', description: 'Deletes a device',
    destructiveHint: true, annotations: { destructiveHint: false } };`)).toThrow(fails);
});

it('requires the warning at the start of the description', () => {
  expect(() => lint(`const tool = { name: 'delete_bad', description: 'Deletes a device ⚠ DESTRUCTIVE',
    annotations: { destructiveHint: true } };`)).toThrow(fails);
});

it('does not accept annotations.destructiveHint from a nested object', () => {
  expect(() => lint(`const tool = { name: 'delete_bad', description: '⚠ HIGH-IMPACT Deletes',
    meta: { annotations: { destructiveHint: true } } };`)).toThrow(fails);
});

it('skips leading comments before description, annotations and destructiveHint', () => {
  expect(() => lint(`const tool = { name: 'delete_good',
    description: /* warning */ '⚠ DESTRUCTIVE',
    annotations: /* MCP hints */ { destructiveHint: // flagged
      true } };`)).not.toThrow();
});
