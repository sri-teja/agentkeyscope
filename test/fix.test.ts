import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SECRET, type Finding } from '../src/finder/scan.ts';
import { awsAttachCommand, awsDenyPolicy, cloudflareReadOnlyGroups, cloudflareTokenLink, fixFor, githubTokenLink } from '../src/fix/plan.ts';
import { settingsChanges } from '../src/fix/settings.ts';
import type { CheckResult } from '../src/checkers/types.ts';

const f = (detector: string, file = '/w/app/.env', provider = 'X'): Finding => ({
  detector, provider, label: 'key', masked: 'm', fingerprint: 'f', checkable: true, places: [{ file, line: 1 }], [SECRET]: 's',
});
const ok = (r: Partial<CheckResult>): CheckResult => ({ status: 'valid', canDestroy: [], canRead: [], notes: [], ...r });

test('GitHub link uses the documented template parameters', () => {
  const u = new URL(githubTokenLink('a'.repeat(50), { contents: 'write' }));
  assert.equal(u.origin + u.pathname, 'https://github.com/settings/personal-access-tokens/new');
  assert.equal(u.searchParams.get('name')!.length, 40);
  assert.equal(u.searchParams.get('expires_in'), '30');
  assert.equal(u.searchParams.get('contents'), 'write');
});

test('Cloudflare link carries read-only permission groups', () => {
  const groups = cloudflareReadOnlyGroups(['Workers Scripts Write', 'D1 Write', 'Zone Read', 'Something Else']);
  assert.deepEqual(groups, [{ key: 'workers_scripts', type: 'read' }, { key: 'd1', type: 'read' }, { key: 'zone', type: 'read' }]);
  const u = new URL(cloudflareTokenLink('t', groups));
  assert.equal(u.searchParams.get('to'), '/:account/api-tokens');
  assert.deepEqual(JSON.parse(u.searchParams.get('permissionGroupKeys')!), groups);
});

test('AWS: deny policy lists exactly the allowed destructive actions', () => {
  const check = ok({ identity: 'arn:aws:iam::123:user/ci/deployer', canDestroy: ['Can delete S3 buckets (s3:DeleteBucket)', 'Can delete RDS databases (rds:DeleteDBInstance)'] });
  const [step] = fixFor(f('aws-access-key-id'), check, 'app', '/h');
  assert.deepEqual(JSON.parse(step!.attach!.content).Statement[0].Action, ['s3:DeleteBucket', 'rds:DeleteDBInstance']);
  assert.match(step!.command!, /put-user-policy --user-name deployer /);
  assert.equal(JSON.parse(awsDenyPolicy(['x:Y'])).Statement[0].Effect, 'Deny');
});

test('AWS: role sessions get a role policy, root keys get deleted', () => {
  assert.match(awsAttachCommand('arn:aws:sts::1:assumed-role/Dev/me')!, /put-role-policy --role-name Dev /);
  assert.match(fixFor(f('aws-access-key-id'), ok({ identity: 'arn:aws:iam::1:root' }), 'app', '/h')[0]!.title, /root/);
});

test('a revoked key only needs deleting', () => {
  assert.match(fixFor(f('github-oauth'), ok({ status: 'invalid' }), 'app', '/h')[0]!.title, /no longer works/);
});

test('gh login: drop risky scopes only when it has them', () => {
  const risky = fixFor(f('github-oauth'), ok({ canDestroy: ['Can delete repositories (scope: delete_repo)'] }), 'app', '/h');
  assert.ok(risky.some((s) => s.command?.startsWith('gh auth refresh --remove-scopes')));
  const tame = fixFor(f('github-oauth'), ok({ canDestroy: ['Push to 2 repos: a, b'] }), 'app', '/h');
  assert.ok(!tame.some((s) => s.command));
});

test('settings: Claude Code deny rules plus sandbox, merged into existing settings', () => {
  const existing = JSON.stringify({ model: 'x', permissions: { deny: ['Read(./.env)'], allow: ['Bash(ls)'] } });
  const [c] = settingsChanges([f('x', '/w/app/.env'), f('x', '/w/app/api/.env.local'), f('x', '/h/.aws/credentials'), f('x', '/w/app/.mcp.json')], {
    root: '/w/app', home: '/h', agents: ['claude-code'], readFile: (p) => (p === '/w/app/.claude/settings.json' ? existing : null),
  });
  const after = JSON.parse(c!.after);
  assert.equal(after.model, 'x');
  assert.deepEqual(after.permissions.allow, ['Bash(ls)']);
  assert.deepEqual(after.permissions.deny, ['Read(./.env)', 'Read(./api/.env.local)', 'Read(~/.aws/credentials)']);
  assert.equal(after.sandbox.enabled, true);
});

test('settings: unparseable settings are left alone; Cursor gets ignore lines', () => {
  const changes = settingsChanges([f('x', '/w/app/.env')], {
    root: '/w/app', home: '/h', agents: ['claude-code', 'cursor'], readFile: (p) => (p.endsWith('settings.json') ? '{ broken' : p.endsWith('.cursorignore') ? 'node_modules' : null),
  });
  assert.equal(changes.length, 1);
  assert.equal(changes[0]!.after, 'node_modules\n# Added by agentkeyscope: files holding keys\n/.env\n');
});

test('settings: nothing to change when already covered', () => {
  const s = JSON.stringify({ permissions: { deny: ['Read(./.env)'] }, sandbox: { enabled: true } });
  assert.equal(settingsChanges([f('x')], { root: '/w/app', home: '/h', agents: ['claude-code'], readFile: () => s }).length, 0);
});

test('a key in an MCP config gets its own step', () => {
  const steps = fixFor(f('github-pat-classic', '/w/app/.mcp.json'), null, 'app', '/h');
  assert.match(steps.at(-1)!.title, /MCP server/);
});

test('environment: fix says how to start the agent without the variable', () => {
  const key: Finding = { ...f('github-pat-classic'), places: [{ file: '(environment)', line: 0, variable: 'GITHUB_TOKEN' }] };
  const step = fixFor(key, null, 'app', '/h').find((s) => s.title.includes('shell'))!;
  assert.equal(step.command, 'env -u GITHUB_TOKEN claude');
  assert.equal(fixFor(key, ok({ status: 'invalid' }), 'app', '/h').some((s) => s.title.includes('shell')), false);
});
