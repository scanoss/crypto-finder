import { createHash } from 'crypto';

export function signPayload(payload: string): string {
  return createHash('sha3-384').update(payload).digest('hex');
}
