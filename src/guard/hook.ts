// Claude Code PreToolUse hook: reads the pending tool call on stdin and,
// for destructive provider calls, asks you first (or refuses, in deny mode).
// Any error lets the call through: a broken guard must never break the agent.

import { join } from 'node:path';
import { checkCommand, checkMcp, type Hit } from './rules.ts';

export type Mode = 'ask' | 'deny';

export interface HookInput {
  tool_name?: string;
  tool_input?: any;
}

export function decide(input: HookInput, mode: Mode): object | null {
  const tool = input.tool_name ?? '';
  let hits: Hit[] = [];
  if (tool === 'Bash' && typeof input.tool_input?.command === 'string') hits = checkCommand(input.tool_input.command);
  else if (tool.startsWith('mcp__')) hits = checkMcp(tool, input.tool_input);
  if (!hits.length) return null;
  const what = [...new Set(hits.map((h) => h.why))].join('; ');
  const reason =
    mode === 'deny'
      ? `agentkeyscope guard blocked this: it ${what}. Ask the user to run it themselves if it is really intended.`
      : `agentkeyscope guard: this ${what}. Allow only if you meant it.`;
  return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: mode, permissionDecisionReason: reason } };
}

export async function runHook(mode: Mode): Promise<void> {
  try {
    const chunks: Buffer[] = [];
    for await (const c of process.stdin) chunks.push(c as Buffer);
    const out = decide(JSON.parse(Buffer.concat(chunks).toString('utf8')), mode);
    if (out) process.stdout.write(JSON.stringify(out));
  } catch {
    // Let the call through; Claude Code's own permissions still apply.
  }
}

/** Add (or update) the guard hook in a Claude Code settings object. */
export function withGuard(settings: any, command: string): { settings: any; changed: boolean } {
  const s = settings && typeof settings === 'object' ? structuredClone(settings) : {};
  s.hooks ??= {};
  const groups: any[] = (s.hooks.PreToolUse ??= []);
  const entry = { type: 'command', command, timeout: 10 };
  for (const g of groups) {
    const i = (g.hooks ?? []).findIndex((h: any) => typeof h.command === 'string' && /agentkeyscope|cli\.(?:ts|js)["']?\s+guard/.test(h.command) && /\bguard\b/.test(h.command));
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

export const settingsPath = (root: string, home: string, user: boolean) =>
  user ? join(home, '.claude', 'settings.json') : join(root, '.claude', 'settings.json');
