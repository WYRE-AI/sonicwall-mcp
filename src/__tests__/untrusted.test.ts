import { expect, it } from 'vitest';
import { MAX_RESPONSE_CHARS } from '../input-limits.js';
import { UNTRUSTED_NOTICE, wrapUntrusted } from '../untrusted.js';
import { unwrapToolText } from './unwrap.js';

it('preserves short text and escapes the body', () => {
  const result = wrapUntrusted('<a&b>');
  expect(result.startsWith(UNTRUSTED_NOTICE)).toBe(true);
  expect(result).toContain('&lt;a&amp;b&gt;');
  expect(unwrapToolText(result)).toBe('<a&b>');
});

it('caps the whole frame without splitting escaped entities', () => {
  const limit = 512;
  const result = wrapUntrusted('&'.repeat(limit), limit);
  expect(result.length).toBeLessThanOrEqual(limit);
  expect(result).toMatch(/\n(?:&amp;)+\[truncated \d+ chars\]\n<\/untrusted-content/);
  const body = unwrapToolText(result);
  const included = body.indexOf('[');
  expect(body).toBe('&'.repeat(included) + `[truncated ${limit - included} chars]`);
});

it('caps the full response at the default limit', () => {
  const result = wrapUntrusted('a'.repeat(MAX_RESPONSE_CHARS + 10));
  expect(result.length).toBeLessThanOrEqual(MAX_RESPONSE_CHARS);
  expect(unwrapToolText(result)).toContain('[truncated');
});

it('keeps framing at tiny limits and never cuts a surrogate pair', () => {
  expect(unwrapToolText(wrapUntrusted('abc', 1))).toBe('');
  const limit = wrapUntrusted('').length + '[truncated 100 chars]'.length + 1;
  expect(unwrapToolText(wrapUntrusted('😀'.repeat(50), limit))).toBe('[truncated 100 chars]');
});
