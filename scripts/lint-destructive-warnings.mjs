#!/usr/bin/env node
// Lint MCP tool definitions for missing destructive-action warnings.
// Usage: node scripts/lint-destructive-warnings.mjs [path ...]
// Exits 1 if any tool whose name matches a destructive verb lacks both
// (a) a "⚠ DESTRUCTIVE" or "⚠ HIGH-IMPACT" prefix in its description, AND
// (b) annotations.destructiveHint: true.
//
// Convention: see ~/.claude/skills/mcp-vendor-scaffolding/SKILL.md §2.7b.

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';

const DESTRUCTIVE_VERBS = [
  'delete', 'remove', 'destroy', 'wipe', 'purge', 'drop',
  'disable', 'deactivate', 'suspend',
  'revoke', 'reset_password', 'reset_mfa',
  'offboard', 'terminate',
  'archive', 'unarchive',
  'quarantine_delete', 'quarantine_release',
];

const SKIP_PATTERNS = [
  /_dropdown\b/, /_list\b/, /_search\b/, /_get\b/,
  /quarantine_list/, /quarantine_search/,
  /messages_blocked/, /clicks_blocked/,
];

const SKIP_DIRS = new Set(['node_modules', 'dist', '__tests__', '.git', 'docs', 'docs-repo']);

function* walk(dir) {
  let entries;
  try { entries = readdirSync(dir); } catch { return; }
  for (const entry of entries) {
    const full = join(dir, entry);
    let st;
    try { st = statSync(full); } catch { continue; }
    if (st.isDirectory()) {
      if (SKIP_DIRS.has(entry)) continue;
      yield* walk(full);
    } else if (
      entry.endsWith('.ts') &&
      !entry.endsWith('.d.ts') &&
      !entry.endsWith('.test.ts')
    ) {
      yield full;
    }
  }
}

// Keep unmatched opening braces on a stack so each name belongs to its
// innermost object. Ignore braces inside comments and quoted text.
function* toolObjects(src) {
  const tokens = /\/\/[^\r\n]*|\/\*[\s\S]*?\*\/|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|`(?:\\[\s\S]|[^`\\])*`|[{}]|name:\s*['"]([a-zA-Z0-9_]+)['"]/g;
  const stack = [];
  for (const match of src.matchAll(tokens)) {
    if (match[0] === '{') {
      stack.push({ start: match.index, names: [] });
    } else if (match[0] === '}') {
      const object = stack.pop();
      if (!object) continue;
      for (const name of object.names) {
        yield { match: name, definition: src.slice(object.start, match.index + 1) };
      }
    } else if (match[1]) {
      stack.at(-1)?.names.push(match);
    }
  }
}

const roots = process.argv.slice(2);
if (roots.length === 0) roots.push('.');

let violations = 0;

for (const root of roots) {
  for (const file of walk(resolve(root))) {
    const src = readFileSync(file, 'utf8');
    for (const { match, definition } of toolObjects(src)) {
      const toolName = match[1];
      const lower = toolName.toLowerCase();

      if (SKIP_PATTERNS.some(p => p.test(lower))) continue;
      if (!DESTRUCTIVE_VERBS.some(v => lower.includes(v))) continue;

      const hasWarningPrefix = /⚠\s*(DESTRUCTIVE|HIGH-IMPACT)/.test(definition);
      const hasDestructiveHint = /destructiveHint\s*:\s*true/.test(definition);

      if (!hasWarningPrefix || !hasDestructiveHint) {
        violations++;
        const lineNum = src.slice(0, match.index).split('\n').length;
        const missing = [
          !hasWarningPrefix && 'description prefix (⚠ DESTRUCTIVE/HIGH-IMPACT)',
          !hasDestructiveHint && 'annotations.destructiveHint: true',
        ].filter(Boolean).join(' + ');
        console.error(`${file}:${lineNum}  ${toolName}  missing: ${missing}`);
      }
    }
  }
}

if (violations > 0) {
  console.error(`\n${violations} destructive tool(s) missing warnings.`);
  console.error('See ~/.claude/skills/mcp-vendor-scaffolding/SKILL.md §2.7b for the convention.');
  process.exit(1);
}
console.log('All destructive tools carry the required warnings.');
