// Local agent settings that make keys harder to reach. Computed as a list of
// file changes; written only when the user passes --apply.

import { join, relative } from 'node:path';
import type { Finding } from '../finder/scan.ts';

export interface FileChange {
  file: string;
  /** Plain-words lines describing the change. */
  summary: string[];
  before: string | null;
  after: string;
}

export interface SettingsEnv {
  root: string;
  home: string;
  readFile: (p: string) => string | null;
  /** Which agents are installed, by id. */
  agents: string[];
}

/** Files to keep agents out of: where the keys sit, minus agent and MCP configs the agent itself needs. */
function keyFiles(findings: Finding[], env: SettingsEnv) {
  const project = new Set<string>();
  const home = new Set<string>();
  for (const f of findings)
    for (const p of f.places) {
      if (/(^|\/)(\.mcp\.json|\.claude\.json|mcp\.json|settings(\.local)?\.json|config\.toml)$/.test(p.file)) continue;
      if (p.file.startsWith(env.root + '/')) project.add(relative(env.root, p.file));
      else if (p.file.startsWith(env.home + '/')) home.add(relative(env.home, p.file));
    }
  return { project: [...project].sort(), home: [...home].sort() };
}

function claudeCodeChange(files: { project: string[]; home: string[] }, env: SettingsEnv): FileChange | null {
  const file = join(env.root, '.claude', 'settings.json');
  const before = env.readFile(file);
  let settings: any = {};
  if (before !== null) {
    try {
      settings = JSON.parse(before);
    } catch {
      return null; // Don't rewrite a file we can't parse.
    }
  }
  const deny: string[] = settings.permissions?.deny ?? [];
  const wanted = [...files.project.map((p) => `Read(./${p})`), ...files.home.map((p) => `Read(~/${p})`)];
  const added = wanted.filter((r) => !deny.includes(r));
  const sandboxOn = settings.sandbox?.enabled === true;
  if (!added.length && sandboxOn) return null;

  settings.permissions = { ...(settings.permissions ?? {}), deny: [...deny, ...added] };
  settings.sandbox = { ...(settings.sandbox ?? {}), enabled: true };
  const summary = added.map((r) => `deny ${r}`);
  if (!sandboxOn) summary.push('turn the sandbox on, so shell commands follow the same rules');
  return { file, summary, before, after: JSON.stringify(settings, null, 2) + '\n' };
}

function cursorChange(files: { project: string[] }, env: SettingsEnv): FileChange | null {
  const file = join(env.root, '.cursorignore');
  const before = env.readFile(file);
  const have = new Set((before ?? '').split('\n').map((l) => l.trim().replace(/^\//, '')));
  const added = files.project.filter((p) => !have.has(p));
  if (!added.length) return null;
  const base = before ?? '';
  const after = base + (base && !base.endsWith('\n') ? '\n' : '') + '# Added by agentkeyscope: files holding keys\n' + added.map((p) => `/${p}`).join('\n') + '\n';
  return {
    file,
    summary: [...added.map((p) => `ignore /${p}`), "note: Cursor's agent terminal can still read ignored files"],
    before,
    after,
  };
}

export function settingsChanges(findings: Finding[], env: SettingsEnv): FileChange[] {
  const files = keyFiles(findings, env);
  if (!files.project.length && !files.home.length) return [];
  const out: FileChange[] = [];
  if (env.agents.includes('claude-code')) {
    const c = claudeCodeChange(files, env);
    if (c) out.push(c);
  }
  if (env.agents.includes('cursor')) {
    const c = cursorChange(files, env);
    if (c) out.push(c);
  }
  return out;
}
