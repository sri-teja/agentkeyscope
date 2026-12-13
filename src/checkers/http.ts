// Every network call goes through here. Only these hosts can be reached, so a
// bug can't send a credential anywhere else.

import type { FetchLike } from './types.ts';

export const ALLOWED_HOSTS = [
  'api.cloudflare.com',
  'api.github.com',
  'sts.amazonaws.com',
  'iam.amazonaws.com',
  'oauth2.googleapis.com',
  'openidconnect.googleapis.com',
  'cloudresourcemanager.googleapis.com',
  'api.supabase.com',
];

/** Supabase projects live at <ref>.supabase.co. */
const SUPABASE_PROJECT = /^[a-z0-9]{20}\.supabase\.co$/;

export function isAllowed(url: string): boolean {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  return u.protocol === 'https:' && (ALLOWED_HOSTS.includes(u.hostname) || SUPABASE_PROJECT.test(u.hostname));
}

export interface Reply {
  status: number;
  headers: Headers;
  text: string;
  json: any;
}

export async function request(fetchFn: FetchLike, url: string, init: RequestInit = {}): Promise<Reply> {
  if (!isAllowed(url)) throw new Error(`blocked: ${new URL(url).hostname} is not on the allowlist`);
  const res = await fetchFn(url, {
    ...init,
    redirect: 'error',
    signal: AbortSignal.timeout(10_000),
    headers: { 'user-agent': 'agentkeyscope', ...(init.headers as Record<string, string>) },
  });
  const text = await res.text();
  let json: any = null;
  try {
    json = JSON.parse(text);
  } catch {
    /* not JSON */
  }
  return { status: res.status, headers: res.headers, text, json };
}

export const form = (o: Record<string, string>) => new URLSearchParams(o).toString();
