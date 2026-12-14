import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SECRET, type Finding } from '../src/finder/scan.ts';
import { anchor, matches } from '../src/agents/glob.ts';
import { detectAgents, type AgentEnv } from '../src/agents/index.ts';
import { reach, toMarkdown } from '../src/agents/report.ts';

const root = '/w/app';
const home = '/h';
const rep = (c: string, n: number) => c.repeat(n);

const finding = (file: string, secret = 'ghp' + '_' + rep('A', 36)): Finding => ({
  detector: 'github-pat-classic', provider: 'GitHub', label: 'Personal access token', masked: 'ghp_…AAAA',
  fingerprint: 'f', checkable: true, places: [{ file, line: 1 }], [SECRET]: secret,
});

function env(files: Record<string, string>, dirs: string[] = []): AgentEnv {
  return { root, home, readFile: (p) => files[p] ?? null, exists: (p) => p in files || dirs.includes(p) };
}
const agent = (e: AgentEnv, id: string) => detectAgents(e).find((a) => a.id === id)!;

test('glob: gitignore-style anchoring', () => {
  assert.ok(matches(anchor('.env', root), '/w/app/.env'));
  assert.ok(matches(anchor('.env', root), '/w/app/apps/web/.env'));
  assert.ok(matches(anchor('.env*', root), '/w/app/.env.local'));
  assert.ok(matches(anchor('secrets/', root), '/w/app/secrets/a.json'));
  assert.ok(!matches(anchor('/config.json', root), '/w/app/sub/config.json'));
  assert.ok(matches(anchor('./.env', root), '/w/app/.env'));
  assert.ok(!matches(anchor('.env', root), '/w/app/.envrc'));
});

test('only installed agents are detected', () => {
  const ids = detectAgents(env({}, ['/h/.claude', '/h/.codex'])).map((a) => a.id);
  assert.deepEqual(ids, ['claude-code', 'codex']);
});

test('Claude Code: Read deny with sandbox off is still reachable through the shell', () => {
  const e = env({ '/w/app/.claude/settings.json': JSON.stringify({ permissions: { deny: ['Read(./.env)'] } }) }, ['/h/.claude']);
  const acc = agent(e, 'claude-code').access(finding('/w/app/.env'));
  assert.ok(acc.reachable);
  assert.match(acc.how, /shell/);
});

test('Claude Code: Read deny with the sandbox on blocks it', () => {
  const e = env({ '/h/.claude/settings.json': JSON.stringify({ permissions: { deny: ['Read(**/.env)'] }, sandbox: { enabled: true } }) }, ['/h/.claude']);
  assert.equal(agent(e, 'claude-code').access(finding('/w/app/.env')).reachable, false);
});

test('Claude Code: absolute and home deny paths', () => {
  const e = env({ '/h/.claude/settings.json': JSON.stringify({ permissions: { deny: ['Read(~/.aws/**)', 'Read(//etc/secret)'] }, sandbox: { enabled: true } }) }, ['/h/.claude']);
  const a = agent(e, 'claude-code');
  assert.equal(a.access(finding('/h/.aws/credentials')).reachable, false);
  assert.equal(a.access(finding('/etc/secret')).reachable, false);
  assert.equal(a.access(finding('/w/app/.env')).reachable, true);
});

test('MCP server holding the key is named, even with deny rules', () => {
  const secret = 'ghp' + '_' + rep('B', 36);
  const cfg = JSON.stringify({ mcpServers: { github: { env: { GITHUB_TOKEN: secret } } } });
  const e = env({ '/h/.claude.json': cfg, '/h/.claude/settings.json': JSON.stringify({ permissions: { deny: ['Read'] }, sandbox: { enabled: true } }) }, ['/h/.claude']);
  assert.equal(agent(e, 'claude-code').access(finding('/h/.claude.json', secret)).how, 'used directly by MCP server "github"');
});

test('Cursor: .cursorignore does not stop terminal commands', () => {
  const e = env({ '/w/app/.cursorignore': '# keys\n.env\n' }, ['/h/.cursor']);
  const acc = agent(e, 'cursor').access(finding('/w/app/.env'));
  assert.ok(acc.reachable);
  assert.match(acc.how, /cursorignore/);
});

test('Codex: reads sandbox mode and TOML MCP servers', () => {
  const secret = 'ghp' + '_' + rep('C', 36);
  const toml = `sandbox_mode = "workspace-write"\n\n[mcp_servers.gh]\ncommand = "x"\n[mcp_servers.gh.env]\nTOKEN = "${secret}"\n\n[profiles.x]\nmodel = "y"\n`;
  const a = agent(env({ '/h/.codex/config.toml': toml }, ['/h/.codex']), 'codex');
  assert.deepEqual(a.settings, ['sandbox: workspace-write', 'shell network off', '1 MCP server']);
  assert.equal(a.access(finding('/h/.codex/config.toml', secret)).how, 'used directly by MCP server "gh"');
});

test('report sums destructive permissions of working keys only', () => {
  const a = agent(env({}, ['/h/.claude']), 'claude-code');
  const f1 = finding('/w/app/.env');
  const f2 = finding('/w/app/b.env', 'ghp' + '_' + rep('D', 36));
  const results = new Map([
    [f1, { status: 'valid' as const, canDestroy: ['Push to 3 repos'], canRead: [], notes: [] }],
    [f2, { status: 'invalid' as const, canDestroy: ['Push to 9 repos'], canRead: [], notes: [] }],
  ]);
  const [r] = reach([a], [f1, f2], results);
  assert.deepEqual(r!.canDestroy, ['GitHub: Push to 3 repos']);
  const md = toMarkdown([r!], true, (f) => f.places[0]!.file);
  assert.match(md, /## Claude Code/);
  assert.ok(!md.includes(rep('A', 36)));
});

const envFinding = (): Finding => ({ ...finding('(environment)'), places: [{ file: '(environment)', line: 0, variable: 'GITHUB_TOKEN' }] });

test('environment: Claude Code with deny rules and sandbox on still inherits it', () => {
  const e = env({ '/w/app/.claude/settings.json': JSON.stringify({ permissions: { deny: ['Read(**)'] }, sandbox: { enabled: true } }) }, ['/h/.claude']);
  const acc = agent(e, 'claude-code').access(envFinding());
  assert.ok(acc.reachable);
  assert.match(acc.how, /inherits/);
});

test('environment: Cursor and Codex inherit it', () => {
  const e = env({}, ['/h/.cursor', '/h/.codex']);
  assert.match(agent(e, 'cursor').access(envFinding()).how, /inherits/);
  assert.match(agent(e, 'codex').access(envFinding()).how, /shell_environment_policy/);
});
