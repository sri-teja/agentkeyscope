// Cloudflare: verify the token, read its own policy when allowed, otherwise
// probe read-only list endpoints. Wrangler logins are read from the config
// file's scopes with no network call.

import { request } from './http.ts';
import { result, type Checker, type CheckResult } from './types.ts';

const API = 'https://api.cloudflare.com/client/v4';
const DESTRUCTIVE = /(write|edit)$/i;

function fromPermissionGroups(names: string[], r: CheckResult) {
  for (const n of names) (DESTRUCTIVE.test(n) ? r.canDestroy : r.canRead).push(n);
}

export const checkCloudflareToken: Checker = async (_f, secret, ctx) => {
  const headers = { authorization: `Bearer ${secret}` };
  const verify = await request(ctx.fetch, `${API}/user/tokens/verify`, { headers });
  let tokenPath: string | null = null;
  if (verify.json?.success) {
    tokenPath = `${API}/user/tokens/${verify.json.result.id}`;
  } else {
    // Account-owned tokens verify under their account.
    const accounts = await request(ctx.fetch, `${API}/accounts`, { headers });
    const acc = accounts.json?.result?.[0];
    if (!acc) return result({ status: 'invalid', notes: ['Cloudflare rejected the token.'] });
    const v2 = await request(ctx.fetch, `${API}/accounts/${acc.id}/tokens/verify`, { headers });
    if (!v2.json?.success) return result({ status: 'invalid', notes: ['Cloudflare rejected the token.'] });
    tokenPath = `${API}/accounts/${acc.id}/tokens/${v2.json.result.id}`;
  }

  const r = result({ status: 'valid', identity: 'Cloudflare API token' });
  const self = await request(ctx.fetch, tokenPath, { headers });
  if (self.json?.success) {
    const names: string[] = (self.json.result.policies ?? []).flatMap((p: any) =>
      (p.permission_groups ?? []).map((g: any) => g.name as string),
    );
    fromPermissionGroups([...new Set(names)], r);
    return r;
  }

  // The token can't read its own policy: probe what it can list.
  r.notes.push("Write access unknown: this token can't read its own permissions.");
  const accounts = await request(ctx.fetch, `${API}/accounts`, { headers });
  const accs: any[] = accounts.json?.result ?? [];
  if (accs.length) r.canRead.push(`Accounts: ${accs.map((a) => a.name).join(', ')}`);
  const acc = accs[0];
  if (acc) {
    const probes: Array<[string, string]> = [
      ['workers/scripts', 'Workers'],
      ['d1/database', 'D1 databases'],
      ['r2/buckets', 'R2 buckets'],
    ];
    for (const [path, label] of probes) {
      const p = await request(ctx.fetch, `${API}/accounts/${acc.id}/${path}`, { headers });
      if (p.json?.success) {
        const list = p.json.result?.buckets ?? p.json.result ?? [];
        r.canRead.push(`${label}: ${Array.isArray(list) ? list.length : 'some'}`);
      }
    }
  }
  const zones = await request(ctx.fetch, `${API}/zones?per_page=50`, { headers });
  if (zones.json?.success) r.canRead.push(`Zones: ${zones.json.result.length}`);
  return r;
};

export const checkCloudflareGlobalKey: Checker = async (f, secret, ctx) => {
  const r = result({
    status: 'unknown',
    canDestroy: ['Everything in every account you own: global keys cannot be limited'],
    notes: ['Replace it with a scoped API token.'],
  });
  const text = f.places.map((p) => ctx.readFile(p.file) ?? '').join('\n');
  const email = text.match(/\b(?:CLOUDFLARE_EMAIL|CF_API_EMAIL|CLOUDFLARE_API_EMAIL)["']?\s*[=:]\s*["']?([^\s"']+@[^\s"']+)/)?.[1];
  if (!email) {
    r.notes.push('No account email found next to the key, so it was not verified.');
    return r;
  }
  const me = await request(ctx.fetch, `${API}/user`, { headers: { 'x-auth-email': email, 'x-auth-key': secret } });
  r.status = me.json?.success ? 'valid' : 'invalid';
  if (me.json?.success) r.identity = `Cloudflare user ${email}`;
  return r;
};

/** Wrangler stores its OAuth scopes next to the token; no network call needed. */
export const checkWranglerLogin: Checker = async (f, _secret, ctx) => {
  const text = ctx.readFile(f.places[0]!.file) ?? '';
  const scopes = [...(text.match(/scopes\s*=\s*\[([^\]]*)\]/)?.[1] ?? '').matchAll(/"([^"]+)"/g)].map((m) => m[1]!);
  const expires = text.match(/expiration_time\s*=\s*"([^"]+)"/)?.[1];
  const hasRefresh = /refresh_token\s*=\s*"[^"]+"/.test(text);
  const r = result({ status: 'unknown', identity: 'Wrangler login (your Cloudflare user)' });
  for (const s of scopes) (s.endsWith(':write') ? r.canDestroy : r.canRead).push(s);
  if (expires && new Date(expires) < ctx.now()) {
    r.notes.push(hasRefresh ? 'Access token expired, but the refresh token beside it can mint a new one.' : 'Access token expired.');
  }
  r.notes.push('Acts with your full user role in every account you belong to, limited by these scopes.');
  return r;
};
