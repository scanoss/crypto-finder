import { signPayload } from '@/security/sign';

export async function POST(): Promise<Response> {
  return new Response(signPayload('payload'));
}
