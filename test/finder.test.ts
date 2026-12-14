import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanText, scanFiles, mask, envText, ENV_SOURCE } from '../src/finder/scan.ts';
import { projectFiles } from '../src/finder/locations.ts';

// Fake credentials are assembled at runtime so no real-looking secret is
// committed to the repo (and push protection stays quiet).
const rep = (c: string, n: number) => c.repeat(n);
const b64url = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
const fakeJwt = (payload: object) => `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url(payload)}.${rep('s', 43)}`;

const samples: Record<string, string> = {
  'cloudflare-api-token': `CLOUDFLARE_API_TOKEN=${rep('a', 40)}`,
  'cloudflare-global-key': `CLOUDFLARE_API_KEY="${rep('b', 37)}"`,
  'github-pat-classic': 'ghp' + '_' + rep('A', 36),
  'github-pat-fine-grained': 'github' + '_pat_' + rep('B', 82),
  'github-oauth': 'gho' + '_' + rep('C', 36),
  'aws-access-key-id': 'AKIA' + rep('Q', 16),
  'aws-secret-access-key': `aws_secret_access_key = ${rep('x', 40)}`,
  'gcp-service-account': `{"type": "service_account", "private_key_id": "${rep('f', 40)}"}`,
  'google-api-key': 'AIza' + rep('D', 35),
  'supabase-service-role': fakeJwt({ iss: 'supabase', role: 'service_role' }),
  'supabase-access-token': 'sbp' + '_' + rep('e', 40),
  'stripe-live': 'sk' + '_live_' + rep('Z', 24),
};

for (const [id, text] of Object.entries(samples)) {
  test(`detects ${id}`, () => {
    const hits = scanText(text, '/project/.env');
    assert.ok(hits.some((h) => h.detector === id), `expected ${id} in ${JSON.stringify(hits.map((h) => h.detector))}`);
  });
}

test('v1 providers are checkable, others are not', () => {
  assert.equal(scanText(samples['github-oauth']!, 'x')[0]!.checkable, true);
  assert.equal(scanText(samples['stripe-live']!, 'x')[0]!.checkable, false);
});

test('Supabase anon key is ignored (it is public by design)', () => {
  const hits = scanText(fakeJwt({ iss: 'supabase', role: 'anon' }), 'x');
  assert.equal(hits.length, 0);
});

test('Wrangler OAuth token only matches in a wrangler config path', () => {
  const text = `oauth_token = "${rep('w', 30)}"`;
  assert.equal(scanText(text, '/home/u/.wrangler/config/default.toml').length, 1);
  assert.equal(scanText(text, '/project/other.toml').length, 0);
});

test('mask keeps only the first and last 4 characters', () => {
  const secret = 'ghp' + '_' + rep('A', 32) + 'WXYZ';
  assert.equal(mask(secret), 'ghp_…WXYZ');
});

test('findings never contain the full secret', () => {
  const dir = mkdtempSync(join(tmpdir(), 'aks-'));
  const secret = 'gho' + '_' + rep('K', 36);
  writeFileSync(join(dir, '.env'), `GH_TOKEN=${secret}\n`);
  const out = JSON.stringify(scanFiles([join(dir, '.env')]));
  assert.ok(!out.includes(secret));
});

test('the same key in two files is one finding with two places', () => {
  const dir = mkdtempSync(join(tmpdir(), 'aks-'));
  const secret = 'ghp' + '_' + rep('M', 36);
  writeFileSync(join(dir, 'a.env'), `\n\nTOKEN=${secret}\n`);
  writeFileSync(join(dir, 'b.sh'), `export TOKEN=${secret}\n`);
  const findings = scanFiles([join(dir, 'a.env'), join(dir, 'b.sh')]);
  assert.equal(findings.length, 1);
  assert.deepEqual(findings[0]!.places.map((p) => p.line), [3, 1]);
});

test('project walk skips node_modules and .git', () => {
  const dir = mkdtempSync(join(tmpdir(), 'aks-'));
  mkdirSync(join(dir, 'node_modules', 'pkg'), { recursive: true });
  mkdirSync(join(dir, '.git'));
  writeFileSync(join(dir, 'node_modules', 'pkg', 'index.js'), 'x');
  writeFileSync(join(dir, '.git', 'config'), 'x');
  writeFileSync(join(dir, '.env'), 'x');
  const files = projectFiles(dir).map((f) => f.slice(dir.length + 1));
  assert.deepEqual(files, ['.env']);
});

test('no committed file contains a real-looking secret', () => {
  // Guard against our own test data: scan this repo's sources.
  const root = join(import.meta.dirname, '..');
  const files = projectFiles(root).filter((f) => !f.includes('/test/'));
  for (const f of files) readFileSync(f, 'utf8');
  assert.equal(scanFiles(files).length, 0);
});

test('environment: finds a key and names its variable', () => {
  const env = { HOME: '/h', GITHUB_TOKEN: 'ghp' + '_' + rep('E', 36), EMPTY: '' };
  const [f] = scanFiles([], undefined, env);
  assert.equal(f!.detector, 'github-pat-classic');
  assert.deepEqual(f!.places, [{ file: ENV_SOURCE, line: 0, variable: 'GITHUB_TOKEN' }]);
  assert.ok(!JSON.stringify(f).includes(rep('E', 36)));
});

test('environment: name-keyed detectors work and multi-line values keep variables aligned', () => {
  const env = { A_PEM: 'line1\nline2\nline3', AWS_SECRET_ACCESS_KEY: rep('x', 40), Z: 'gho' + '_' + rep('Z', 36) };
  const hits = scanFiles([], undefined, env);
  const by = (id: string) => hits.find((h) => h.detector === id)!.places[0]!.variable;
  assert.equal(by('aws-secret-access-key'), 'AWS_SECRET_ACCESS_KEY');
  assert.equal(by('github-oauth'), 'Z');
  assert.equal(envText(env).text.split('\n').length, 3);
});

test('environment: the same key in a file and the environment is one finding', () => {
  const dir = mkdtempSync(join(tmpdir(), 'aks-'));
  const secret = 'gho' + '_' + rep('M', 36);
  writeFileSync(join(dir, '.env'), `GH=${secret}\n`);
  const found = scanFiles([join(dir, '.env')], undefined, { GH_TOKEN: secret });
  assert.equal(found.length, 1);
  assert.deepEqual(found[0]!.places.map((p) => p.variable ?? 'file'), ['file', 'GH_TOKEN']);
});

test('environment: not scanned unless given', () => {
  assert.equal(scanFiles([]).length, 0);
});
