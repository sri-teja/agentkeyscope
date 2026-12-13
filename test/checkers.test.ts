import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { SECRET, type Finding } from '../src/finder/scan.ts';
import { check } from '../src/checkers/index.ts';
import { isAllowed, request } from '../src/checkers/http.ts';
import { signedHeaders } from '../src/checkers/sigv4.ts';
import { pairAwsCreds, simulatableArn } from '../src/checkers/aws.ts';
import type { CheckContext } from '../src/checkers/types.ts';

const rep = (c: string, n: number) => c.repeat(n);

type Route = { match: (url: string, init?: RequestInit) => boolean; status?: number; body: unknown; headers?: Record<string, string> };

function ctxWith(routes: Route[], files: Record<string, string> = {}): CheckContext & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    fetch: async (url, init) => {
      calls.push(`${init?.method ?? 'GET'} ${url}`);
      const r = routes.find((x) => x.match(url, init));
      if (!r) return new Response('{"success":false}', { status: 404 });
      const body = typeof r.body === 'string' ? r.body : JSON.stringify(r.body);
      return new Response(body, { status: r.status ?? 200, headers: r.headers });
    },
    readFile: (p) => files[p] ?? null,
    now: () => new Date('2026-12-13T00:00:00Z'),
  };
}

const finding = (detector: string, secret: string, file = '/p/.env'): Finding => ({
  detector,
  provider: 'x',
  label: 'x',
  masked: 'x',
  fingerprint: 'x',
  checkable: true,
  places: [{ file, line: 1 }],
  [SECRET]: secret,
});

const url = (s: string) => (u: string) => u.startsWith(s);

test('allowlist: only provider hosts over https', () => {
  assert.ok(isAllowed('https://api.github.com/user'));
  assert.ok(isAllowed('https://abcdefghijklmnopqrst.supabase.co/rest/v1/'));
  assert.ok(!isAllowed('http://api.github.com/user'));
  assert.ok(!isAllowed('https://evil.example.com/'));
  assert.ok(!isAllowed('https://api.github.com.evil.com/'));
});

test('request refuses hosts outside the allowlist', async () => {
  const ctx = ctxWith([]);
  await assert.rejects(request(ctx.fetch, 'https://evil.example.com/'), /allowlist/);
  assert.equal(ctx.calls.length, 0);
});

test('SigV4 matches the AWS documentation example', () => {
  const h = signedHeaders({
    method: 'GET',
    host: 'iam.amazonaws.com',
    region: 'us-east-1',
    service: 'iam',
    query: 'Action=ListUsers&Version=2010-05-08',
    creds: { accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY' },
    date: new Date('2015-08-30T12:36:00Z'),
  });
  assert.match(h.authorization!, /Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7$/);
});

test('GitHub: classic token with repo and delete_repo scopes', async () => {
  const ctx = ctxWith([
    { match: url('https://api.github.com/user/repos'), body: [{ full_name: 'me/app', permissions: { admin: true, push: true } }] },
    { match: url('https://api.github.com/user'), body: { login: 'me' }, headers: { 'x-oauth-scopes': 'repo, delete_repo, read:org' } },
  ]);
  const r = (await check(finding('github-pat-classic', 'ghp' + '_' + rep('A', 36)), ctx))!;
  assert.equal(r.status, 'valid');
  assert.equal(r.identity, 'GitHub user me');
  assert.ok(r.canDestroy.some((d) => d.includes('delete repositories')));
  assert.ok(r.canDestroy.some((d) => d.startsWith('Admin on 1 repo')));
});

test('GitHub: revoked token is reported invalid', async () => {
  const ctx = ctxWith([{ match: url('https://api.github.com/user'), status: 401, body: {} }]);
  assert.equal((await check(finding('github-oauth', 'x'), ctx))!.status, 'invalid');
});

test('Cloudflare: token that can read its own policy', async () => {
  const ctx = ctxWith([
    { match: url('https://api.cloudflare.com/client/v4/user/tokens/verify'), body: { success: true, result: { id: 't1' } } },
    {
      match: url('https://api.cloudflare.com/client/v4/user/tokens/t1'),
      body: { success: true, result: { policies: [{ permission_groups: [{ name: 'Workers Scripts Write' }, { name: 'Zone Read' }] }] } },
    },
  ]);
  const r = (await check(finding('cloudflare-api-token', rep('a', 40)), ctx))!;
  assert.deepEqual(r.canDestroy, ['Workers Scripts Write']);
  assert.deepEqual(r.canRead, ['Zone Read']);
});

test('Cloudflare: Wrangler login is read from the config, no network', async () => {
  const file = '/h/.wrangler/config/default.toml';
  const ctx = ctxWith([], {
    [file]: `oauth_token = "x"\nrefresh_token = "y"\nexpiration_time = "2026-01-01T00:00:00Z"\nscopes = [ "account:read", "workers:write", "d1:write" ]`,
  });
  const r = (await check(finding('cloudflare-wrangler-oauth', 'x', file), ctx))!;
  assert.deepEqual(r.canDestroy, ['workers:write', 'd1:write']);
  assert.ok(r.notes.some((n) => n.includes('refresh token')));
  assert.equal(ctx.calls.length, 0);
});

test('AWS: pairs key ID with its secret in an INI profile', () => {
  const id = 'AKIA' + rep('Q', 16);
  const secret = rep('s', 40);
  const creds = pairAwsCreds(`[default]\naws_access_key_id = ${id}\naws_secret_access_key = ${secret}\n`, id);
  assert.equal(creds?.secretAccessKey, secret);
});

test('AWS: assumed-role ARN becomes a role ARN', () => {
  assert.equal(simulatableArn('arn:aws:sts::123:assumed-role/Dev/me'), 'arn:aws:iam::123:role/Dev');
});

test('AWS: identity plus simulated destructive actions', async () => {
  const id = 'AKIA' + rep('Q', 16);
  const ctx = ctxWith(
    [
      { match: url('https://sts.amazonaws.com/'), body: '<GetCallerIdentityResult><Arn>arn:aws:iam::123:user/dev</Arn></GetCallerIdentityResult>' },
      {
        match: (u, i) => u.startsWith('https://iam.amazonaws.com/') && String(i?.body).includes('s3%3ADeleteBucket'),
        body: '<EvalActionName>s3:DeleteBucket</EvalActionName><EvalDecision>allowed</EvalDecision>',
      },
      { match: url('https://iam.amazonaws.com/'), body: '<EvalDecision>implicitDeny</EvalDecision>' },
    ],
    { '/p/.env': `AWS_ACCESS_KEY_ID=${id}\nAWS_SECRET_ACCESS_KEY=${rep('s', 40)}\n` },
  );
  const r = (await check(finding('aws-access-key-id', id), ctx))!;
  assert.equal(r.identity, 'arn:aws:iam::123:user/dev');
  assert.deepEqual(r.canDestroy, ['Can delete S3 buckets (s3:DeleteBucket)']);
});

test('Google Cloud: service account key gets a token and tests permissions', async () => {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const keyFile = '/p/sa.json';
  const ctx = ctxWith(
    [
      { match: url('https://oauth2.googleapis.com/token'), body: { access_token: 'at' } },
      {
        match: url('https://cloudresourcemanager.googleapis.com/v1/projects/demo:testIamPermissions'),
        body: { permissions: ['storage.buckets.delete'] },
      },
    ],
    {
      [keyFile]: JSON.stringify({
        type: 'service_account',
        project_id: 'demo',
        client_email: 'sa@demo.iam.gserviceaccount.com',
        private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }),
      }),
    },
  );
  const r = (await check(finding('gcp-service-account', rep('f', 40), keyFile), ctx))!;
  assert.equal(r.status, 'valid');
  assert.deepEqual(r.canDestroy, ['demo: can delete Cloud Storage buckets']);
});

test('Supabase: service role key lists tables it can wipe', async () => {
  const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const ref = rep('a', 20);
  const jwt = `${b64({ alg: 'HS256' })}.${b64({ iss: 'supabase', role: 'service_role', ref })}.${rep('s', 43)}`;
  const ctx = ctxWith([{ match: url(`https://${ref}.supabase.co/rest/v1/`), body: { paths: { '/': {}, '/users': {}, '/orders': {}, '/rpc/fn': {} } } }]);
  const r = (await check(finding('supabase-service-role', jwt), ctx))!;
  assert.equal(r.status, 'valid');
  assert.match(r.canDestroy[0]!, /every row in 2 tables.*users, orders/);
});

test('a checker that throws becomes an error result, not a crash', async () => {
  const ctx = ctxWith([]);
  ctx.fetch = async () => {
    throw new Error('offline');
  };
  const r = (await check(finding('github-oauth', 'x'), ctx))!;
  assert.equal(r.status, 'error');
});

test('JSON output never includes the secret', async () => {
  const secret = 'gho' + '_' + rep('K', 36);
  assert.ok(!JSON.stringify(finding('github-oauth', secret)).includes(secret));
});
