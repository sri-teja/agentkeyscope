// What each installed coding agent can reach.
//
// The model is deliberately conservative: a key counts as reachable unless
// the agent's own settings clearly block it. Shell access usually gets
// around file-level rules, so those are reported as "denied, but bypassable".

import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { SECRET, type Finding } from '../finder/scan.ts';
import { anchor, matches } from './glob.ts';

export interface Access {
  reachable: boolean;
  /** How the agent gets at it, in plain words. */
  how: string;
}

export interface AgentModel {
  id: 'claude-code' | 'cursor' | 'codex';
  name: string;
  /** Plain-words summary of the settings that matter. */
  settings: string[];
  access(f: Finding): Access;
}

export interface AgentEnv {
  root: string;
  home?: string;
  readFile: (path: string) => string | null;
  exists?: (path: string) => boolean;
}

function readJson(env: AgentEnv, path: string): any {
  try {
    return JSON.parse(env.readFile(path) ?? 'null');
  } catch {
    return null;
  }
}

/** Inherited variables reach the agent's shell whatever its file rules say. */
const INHERITS = 'in the environment it inherits when started from this shell';
const inEnv = (f: Finding) => f.places.some((p) => p.variable);

/** Name of the MCP server whose config holds this secret, if any. */
function mcpServerFor(secret: string | undefined, servers: Record<string, unknown>): string | null {
  if (!secret) return null;
  for (const [name, cfg] of Object.entries(servers)) if (JSON.stringify(cfg).includes(secret)) return name;
  return null;
}

/** MCP servers in a TOML file: each [mcp_servers.<name>] section as raw text. */
function tomlMcpServers(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  const re = /^\[mcp_servers\.([^\].]+)[^\]]*\]\s*$/gm;
  const heads = [...text.matchAll(re)];
  heads.forEach((h, i) => {
    const start = h.index! + h[0].length;
    const nextTable = text.slice(start).search(/^\[(?!mcp_servers\.[^\].]+\.)/m);
    const end = Math.min(heads[i + 1]?.index ?? text.length, nextTable < 0 ? text.length : start + nextTable);
    out[h[1]!] = (out[h[1]!] ?? '') + text.slice(start, end);
  });
  return out;
}

const tomlValue = (text: string, key: string) =>
  text.match(new RegExp(`^\\s*${key}\\s*=\\s*"?([^"\\n]+)"?`, 'm'))?.[1]?.trim();

function claudeCode(env: AgentEnv, home: string): AgentModel {
  const { root } = env;
  const settingsFiles = [join(home, '.claude', 'settings.json'), join(root, '.claude', 'settings.json'), join(root, '.claude', 'settings.local.json')];
  const settings = settingsFiles.map((p) => readJson(env, p)).filter(Boolean);
  const denyRules: string[] = settings.flatMap((s: any) => (s.permissions?.deny ?? []).filter((r: unknown) => typeof r === 'string'));
  const readDeny = denyRules
    .map((r) => r.match(/^Read(?:\((.*)\))?$/))
    .filter((m): m is RegExpMatchArray => !!m)
    .map((m) => {
      const p = m[1] ?? '**';
      if (p.startsWith('//')) return p.slice(1);
      if (p.startsWith('~/')) return join(home, p.slice(2));
      return anchor(p, root);
    });
  const sandbox = settings.some((s: any) => s.sandbox?.enabled === true);

  const global = readJson(env, join(home, '.claude.json'));
  const servers: Record<string, unknown> = {
    ...(global?.mcpServers ?? {}),
    ...(global?.projects?.[root]?.mcpServers ?? {}),
    ...(readJson(env, join(root, '.mcp.json'))?.mcpServers ?? {}),
  };

  return {
    id: 'claude-code',
    name: 'Claude Code',
    settings: [
      `${readDeny.length} Read deny rule${readDeny.length === 1 ? '' : 's'}`,
      `sandbox ${sandbox ? 'on' : 'off'}`,
      `${Object.keys(servers).length} MCP server${Object.keys(servers).length === 1 ? '' : 's'}`,
    ],
    access(f) {
      const server = mcpServerFor(f[SECRET], servers);
      if (server) return { reachable: true, how: `used directly by MCP server "${server}"` };
      const open = f.places.find((p) => !p.variable && !readDeny.some((d) => matches(d, p.file)));
      if (open) return { reachable: true, how: 'can read the file' };
      if (inEnv(f)) return { reachable: true, how: INHERITS };
      if (!sandbox) return { reachable: true, how: 'Read is denied, but shell commands can still read it (sandbox off)' };
      return { reachable: false, how: 'blocked by Read deny rules with the sandbox on' };
    },
  };
}

function cursor(env: AgentEnv, home: string): AgentModel {
  const { root } = env;
  const ignore = (env.readFile(join(root, '.cursorignore')) ?? '')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#') && !l.startsWith('!'))
    .map((l) => anchor(l, root));
  const servers: Record<string, unknown> = {
    ...(readJson(env, join(home, '.cursor', 'mcp.json'))?.mcpServers ?? {}),
    ...(readJson(env, join(root, '.cursor', 'mcp.json'))?.mcpServers ?? {}),
  };
  return {
    id: 'cursor',
    name: 'Cursor',
    settings: [`${ignore.length} .cursorignore rule${ignore.length === 1 ? '' : 's'}`, `${Object.keys(servers).length} MCP server${Object.keys(servers).length === 1 ? '' : 's'}`],
    access(f) {
      const server = mcpServerFor(f[SECRET], servers);
      if (server) return { reachable: true, how: `used directly by MCP server "${server}"` };
      const inProject = f.places.find((p) => p.file.startsWith(root + '/') && !ignore.some((g) => matches(g, p.file)));
      if (inProject) return { reachable: true, how: 'can read the file' };
      if (inEnv(f)) return { reachable: true, how: INHERITS };
      return { reachable: true, how: f.places.some((p) => p.file.startsWith(root + '/')) ? 'in .cursorignore, but agent terminal commands can still read it' : 'agent terminal commands can read it' };
    },
  };
}

function codex(env: AgentEnv, home: string): AgentModel {
  const text = env.readFile(join(home, '.codex', 'config.toml')) ?? '';
  const mode = tomlValue(text, 'sandbox_mode') ?? 'default';
  const network = /^\s*network_access\s*=\s*true/m.test(text);
  const servers = tomlMcpServers(text);
  const noNet = mode !== 'danger-full-access' && !network;
  return {
    id: 'codex',
    name: 'Codex',
    settings: [`sandbox: ${mode}`, `shell network ${noNet ? 'off' : 'on'}`, `${Object.keys(servers).length} MCP server${Object.keys(servers).length === 1 ? '' : 's'}`],
    access(f) {
      const server = mcpServerFor(f[SECRET], servers);
      if (server) return { reachable: true, how: `used directly by MCP server "${server}"` };
      if (inEnv(f) && f.places.every((p) => p.variable)) return { reachable: true, how: `${INHERITS}, unless its shell_environment_policy filters it out` };
      return {
        reachable: true,
        how: noNet ? 'can read the file (its shell has no network unless you allow it)' : 'can read the file',
      };
    },
  };
}

/** Agents that look installed on this machine. */
export function detectAgents(env: AgentEnv): AgentModel[] {
  const home = env.home ?? homedir();
  const exists = env.exists ?? existsSync;
  const out: AgentModel[] = [];
  if (exists(join(home, '.claude')) || exists(join(home, '.claude.json'))) out.push(claudeCode(env, home));
  if (exists(join(home, '.cursor')) || exists('/Applications/Cursor.app')) out.push(cursor(env, home));
  if (exists(join(home, '.codex'))) out.push(codex(env, home));
  return out;
}
