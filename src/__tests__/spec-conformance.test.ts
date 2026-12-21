import { readFileSync } from 'node:fs';
import { expect, it } from 'vitest';
import { TOOLS } from '../tools/index.js';

const paths = JSON.parse(readFileSync(new URL('./fixtures/sonicwall-get-paths.json', import.meta.url), 'utf8')) as string[];

it('uses exactly the supported GET paths verified in the SonicWall Swagger files', () => {
  expect([...new Set(TOOLS.flatMap((tool) => tool.paths))].sort()).toEqual(paths);
});

it.each(TOOLS)('$name builds GET requests for every declared route', (tool) => {
  const args = Object.fromEntries(tool.inputSchema.required?.map((key) =>
    [key, ['start_ts', 'end_ts', 'timestamp'].includes(key) ? 10 : 'ABC123']) ?? []);
  const actual = [...tool.build(args).requests];
  if (tool.inputSchema.properties.serial_number && !Object.hasOwn(args, 'serial_number')) {
    actual.push(...tool.build({ ...args, serial_number: 'ABC123' }).requests);
  }
  expect(actual.every((request) => request.method === 'GET')).toBe(true);
  expect([...new Set(actual.map((request) => request.path))].sort()).toEqual(
    tool.paths.map((path) => path.replace('{serialNumber}', 'ABC123').replace('{numberOfDays}', '90')).sort(),
  );
});
