// Supabase: service-role and secret keys bypass row-level security on one
// project; personal access tokens manage every project. Read-only GETs only.

import { request } from './http.ts';
import { result, type Checker, type CheckContext, type CheckResult } from './types.ts';

function jwtRef(token: string): string | null {
  try {
    const payload = JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8'));
    return typeof payload.ref === 'string' ? payload.ref : null;
  } catch {
    return null;
  }
}

async function listTables(ctx: CheckContext, ref: string, headers: Record<string, string>, r: CheckResult) {
  const res = await request(ctx.fetch, `https://${ref}.supabase.co/rest/v1/`, { headers });
  if (res.status === 401 || res.status === 403) {
    r.status = 'invalid';
    r.notes.push('Supabase rejected the key.');
    return;
  }
  if (res.status !== 200) {
    r.status = 'error';
    r.notes.push(`Supabase answered ${res.status}.`);
    return;
  }
  const tables = Object.keys(res.json?.paths ?? {})
    .filter((p) => p !== '/' && !p.startsWith('/rpc/'))
    .map((p) => p.slice(1));
  r.status = 'valid';
  r.identity = `Supabase project ${ref}`;
  r.canDestroy.push(
    `Read, change and delete every row in ${tables.length} table${tables.length === 1 ? '' : 's'}, ignoring row-level security` +
      (tables.length ? `: ${tables.slice(0, 5).join(', ')}${tables.length > 5 ? ` and ${tables.length - 5} more` : ''}` : ''),
  );
  r.canDestroy.push('Read and delete files in Storage');
}

export const checkSupabaseServiceRole: Checker = async (_f, secret, ctx) => {
  const ref = jwtRef(secret);
  const r = result({ status: 'unknown' });
  if (!ref) {
    r.notes.push('No project reference in the key, so it was not checked.');
    return r;
  }
  await listTables(ctx, ref, { apikey: secret, authorization: `Bearer ${secret}` }, r);
  return r;
};

export const checkSupabaseSecretKey: Checker = async (f, secret, ctx) => {
  const r = result({ status: 'unknown' });
  let ref: string | undefined;
  for (const p of f.places) {
    ref ??= (ctx.readFile(p.file) ?? '').match(/https:\/\/([a-z0-9]{20})\.supabase\.co/)?.[1];
  }
  if (!ref) {
    r.canDestroy.push('Full access to one project, ignoring row-level security');
    r.notes.push('No project URL found beside the key, so it was not checked.');
    return r;
  }
  await listTables(ctx, ref, { apikey: secret }, r);
  return r;
};

export const checkSupabaseAccessToken: Checker = async (_f, secret, ctx) => {
  const res = await request(ctx.fetch, 'https://api.supabase.com/v1/projects', { headers: { authorization: `Bearer ${secret}` } });
  if (res.status === 401) return result({ status: 'invalid', notes: ['Supabase rejected the token.'] });
  if (res.status !== 200 || !Array.isArray(res.json)) return result({ status: 'error', notes: [`Supabase answered ${res.status}.`] });
  const names = res.json.map((p: any) => p.name);
  return result({
    status: 'valid',
    identity: 'Supabase personal access token',
    canDestroy: names.length
      ? [`Delete, pause or reconfigure ${names.length} project${names.length === 1 ? '' : 's'}: ${names.slice(0, 5).join(', ')}${names.length > 5 ? ' and more' : ''}`]
      : [],
    notes: ['Works across every organization you belong to.'],
  });
};
