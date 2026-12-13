// Guard hooks for Claude Code, Codex and Cursor. Each reads the pending tool
// call on stdin and, for a destructive provider call, asks (Claude Code) or
// refuses (Codex and Cursor, whose hooks can't reliably ask).
// Any error lets the call through: a broken guard must never break the agent.

import { join } from 'node:path';
import { checkCommand, checkMcp, type Hit } from './rules.ts';

export type Mode = 'ask' | 'deny';
export type AgentId = 'claude-code' | 'codex' | 'cursor';

export const AGENT_NAMES: Record<AgentId, string> = { 'claude-code': 'Claude Code', codex: 'Codex', cursor: 'Cursor' };

/** Hits for a shell command (string or argv array) or an MCP call. */
function hitsFor(kind: 'shell' | 'mcp', name: string, payload: unknown): Hit[] {
  if (kind === 'shell') {
    const command = Array.isArray(payload) ? payload.join(' ') : payload;
    return typeof command === 'string' ? checkCommand(command) : [];
  }
  return checkMcp(name, payload);
}

const whatOf = (hits: Hit[]) => [...new Set(hits.map((h) => h.why))].join('; ');
const denyText = (what: string) => `agentkeyscope guard blocked this: it ${what}. Ask the user to run it themselves if it is really intended.`;

/** Claude Code and Codex share the PreToolUse format. Codex supports only deny. */
export function decide(input: any, mode: Mode, agent: AgentId = 'claude-code'): object | null {
  const tool: string = input?.tool_name ?? '';
  let hits: Hit[] = [];
  if (tool === 'Bash') hits = hitsFor('shell', tool, input?.tool_input?.command);
  else if (tool.startsWith('mcp__')) hits = hitsFor('mcp', tool, input?.tool_input);
  if (!hits.length) return null;
  const decision: Mode = agent === 'codex' ? 'deny' : mode;
  const what = whatOf(hits);
  const reason = decision === 'deny' ? denyText(what) : `agentkeyscope guard: this ${what}. Allow only if you meant it.`;
  return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: decision, permissionDecisionReason: reason } };
}

/** Cursor's beforeShellExecution / beforeMCPExecution. Always deny: "ask" is unreliable across Cursor versions. */
export function decideCursor(input: any): object | null {
  let hits: Hit[] = [];
  if (input?.hook_event_name === 'beforeShellExecution' || (typeof input?.command === 'string' && !input?.tool_name)) {
    hits = hitsFor('shell', 'shell', input?.command);
  } else if (input?.hook_event_name === 'beforeMCPExecution' || input?.tool_name) {
    let args: unknown = input?.tool_input;
    if (typeof args === 'string') {
      try {
        args = JSON.parse(args);
      } catch {
        // keep the raw string; checkMcp scans its text either way
      }
    }
    const server = String(input?.server ?? 'mcp').replace(/[^A-Za-z0-9_-]/g, '_');
    hits = hitsFor('mcp', `mcp__${server}__${input?.tool_name ?? ''}`, args);
  }
  if (!hits.length) return { permission: 'allow' };
  const msg = denyText(whatOf(hits));
  // Both casings: Cursor's docs and builds have used each.
  return { permission: 'deny', user_message: msg, agent_message: msg, userMessage: msg, agentMessage: msg };
}

export async function runHook(mode: Mode, agent: AgentId): Promise<void> {
  try {
    const chunks: Buffer[] = [];
    for await (const c of process.stdin) chunks.push(c as Buffer);
    const input = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    const out = agent === 'cursor' ? decideCursor(input) : decide(input, mode, agent);
    if (out) process.stdout.write(JSON.stringify(out));
  } catch {
    // Let the call through; the agent's own permissions still apply.
  }
}

const isGuard = (h: any) => typeof h?.command === 'string' && /\bguard\b/.test(h.command) && /agentkeyscope|cli\.(?:ts|js)/.test(h.command);

/** Claude Code / Codex settings: hooks.PreToolUse groups with a matcher. */
export function withGuard(settings: any, command: string): { settings: any; changed: boolean } {
  const s = settings && typeof settings === 'object' ? structuredClone(settings) : {};
  s.hooks ??= {};
  const groups: any[] = (s.hooks.PreToolUse ??= []);
  const entry = { type: 'command', command, timeout: 10 };
  for (const g of groups) {
    const i = (g.hooks ?? []).findIndex(isGuard);
    if (i >= 0) {
      const same = g.hooks[i].command === command && g.matcher === 'Bash|mcp__.*';
      g.hooks[i] = entry;
      g.matcher = 'Bash|mcp__.*';
      return { settings: s, changed: !same };
    }
  }
  groups.push({ matcher: 'Bash|mcp__.*', hooks: [entry] });
  return { settings: s, changed: true };
}

/** Cursor hooks.json: { version: 1, hooks: { event: [{ command }] } }. */
export function withCursorGuard(config: any, command: string): { settings: any; changed: boolean } {
  const s = config && typeof config === 'object' ? structuredClone(config) : {};
  s.version ??= 1;
  s.hooks ??= {};
  let changed = false;
  for (const event of ['beforeShellExecution', 'beforeMCPExecution']) {
    const list: any[] = (s.hooks[event] ??= []);
    const i = list.findIndex(isGuard);
    if (i < 0) {
      list.push({ command });
      changed = true;
    } else if (list[i].command !== command) {
      list[i] = { ...list[i], command };
      changed = true;
    }
  }
  return { settings: s, changed };
}

/** Where each agent keeps its hooks, for one project or for the user. */
export function hookFile(agent: AgentId, root: string, home: string, user: boolean): string {
  const base = user ? home : root;
  if (agent === 'cursor') return join(base, '.cursor', 'hooks.json');
  if (agent === 'codex') return join(base, '.codex', 'hooks.json');
  return join(base, '.claude', 'settings.json');
}
