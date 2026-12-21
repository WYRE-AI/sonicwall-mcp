import { SonicWallApiError, SERIAL } from '../client.js';

export interface Arg {
  type: 'string' | 'integer' | 'boolean';
  required?: boolean;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
  pattern?: string;
  default?: number | string;
  enum?: readonly string[];
}

export const str = (maxLength = 500, required = false): Arg => ({ type: 'string', maxLength, ...(required && { required }) });
export const integer = (minimum: number, maximum: number, fallback?: number): Arg => ({
  type: 'integer', minimum, maximum, ...(fallback !== undefined && { default: fallback }),
});
export const bool: Arg = { type: 'boolean' };
export const serial: Arg = { ...str(20), pattern: SERIAL.source };

export function parseArg(key: string, spec: Arg, value: unknown): string | undefined {
  const invalid = () => new SonicWallApiError(`Invalid ${key}. Check the tool's input schema.`);
  if (value === undefined) {
    if (spec.required) throw new SonicWallApiError(`${key} is required.`);
    return spec.default?.toString();
  }
  switch (spec.type) {
    case 'string':
      if (typeof value !== 'string' || !value.trim() || value.length > (spec.maxLength ?? 500) ||
          (spec.pattern && !new RegExp(spec.pattern).test(value)) || (spec.enum && !spec.enum.includes(value))) {
        throw invalid();
      }
      return value;
    case 'integer':
      if (typeof value !== 'number' || !Number.isSafeInteger(value) ||
          value < spec.minimum! || value > spec.maximum!) throw invalid();
      return String(value);
    case 'boolean':
      if (typeof value !== 'boolean') throw invalid();
      return String(value);
  }
}
