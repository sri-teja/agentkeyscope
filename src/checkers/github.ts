// GitHub: who the token is, its scopes (classic and OAuth tokens), and which
// repos it can push to or administer. Read-only GET calls only.

import { request } from './http.ts';
import { result, type Checker } from './types.ts';

const DANGEROUS_SCOPES: Record<string, string> = {
  repo: 'write to every repo you can access, including private ones',
  delete_repo: 'delete repositories',
  'admin:org': 'manage your organizations (members, settings, teams)',
  workflow: 'change GitHub Actions workflows (and so run code with repo secrets)',
  'write:packages': 'publish packages',
  'delete:packages': 'delete packages',
  'admin:repo_hook': 'add or remove repo webhooks',
  'admin:public_key': 'add SSH keys to your account',
  user: 'change your profile and email settings',
};

export const checkGitHub: Checker = async (_f, secret, ctx) => {
  const headers = { authorization: `Bearer ${secret}`, accept: 'application/vnd.github+json' };
  const me = await request(ctx.fetch, 'https://api.github.com/user', { headers });
  if (me.status === 401) return result({ status: 'invalid', notes: ['GitHub rejected the token (revoked or expired).'] });
  if (me.status !== 200) return result({ status: 'error', notes: [`GitHub answered ${me.status}.`] });

  const r = result({ status: 'valid', identity: `GitHub user ${me.json?.login}` });
  const scopeHeader = me.headers.get('x-oauth-scopes');
  if (scopeHeader !== null) {
    const scopes = scopeHeader.split(',').map((s) => s.trim()).filter(Boolean);
    for (const s of scopes) if (DANGEROUS_SCOPES[s]) r.canDestroy.push(`Can ${DANGEROUS_SCOPES[s]} (scope: ${s})`);
    r.canRead.push(scopes.length ? `Scopes: ${scopes.join(', ')}` : 'No scopes: public data only');
  } else {
    r.notes.push('Fine-grained token: permissions are per repo, shown below.');
  }

  const repos = await request(ctx.fetch, 'https://api.github.com/user/repos?per_page=100&sort=pushed', { headers });
  if (repos.status === 200 && Array.isArray(repos.json)) {
    const admin = repos.json.filter((x: any) => x.permissions?.admin);
    const push = repos.json.filter((x: any) => x.permissions?.push);
    const names = (list: any[]) =>
      list.slice(0, 3).map((x) => x.full_name).join(', ') + (list.length > 3 ? ` and ${list.length - 3} more` : '');
    if (admin.length) r.canDestroy.push(`Admin on ${admin.length} repo${admin.length > 1 ? 's' : ''} (settings, secrets, deletion): ${names(admin)}`);
    if (push.length) r.canDestroy.push(`Push to ${push.length} repo${push.length > 1 ? 's' : ''}: ${names(push)}`);
    r.canRead.push(`Can see ${repos.json.length}${repos.json.length === 100 ? '+' : ''} repos`);
  }
  return r;
};
