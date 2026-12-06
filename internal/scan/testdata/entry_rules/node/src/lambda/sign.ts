import { createHash } from 'crypto';

// serverless.yml names handler; Lambda calls it.
export const handler = async (event: { body: string }) => ({
  statusCode: 200,
  body: createHash('sha3-256').update(event.body).digest('hex'),
});

// No config names unlisted and no code calls it.
export function unlisted(body: string): string {
  return createHash('sha512-256').update(body).digest('hex');
}
