// The blast-radius view: for each agent, the keys it can reach and, when
// --check ran, what those keys could destroy.

import type { Finding } from '../finder/scan.ts';
import type { CheckResult } from '../checkers/types.ts';
import type { AgentModel } from './index.ts';

export interface AgentReach {
  agent: string;
  settings: string[];
  keys: Array<{ finding: Finding; how: string; check: CheckResult | null }>;
  blocked: Array<{ finding: Finding; how: string }>;
  /** Destructive abilities across every reachable, working key. */
  canDestroy: string[];
}

export function reach(agents: AgentModel[], findings: Finding[], results: Map<Finding, CheckResult | null>): AgentReach[] {
  return agents.map((a) => {
    const r: AgentReach = { agent: a.name, settings: a.settings, keys: [], blocked: [], canDestroy: [] };
    for (const f of findings) {
      const acc = a.access(f);
      if (!acc.reachable) {
        r.blocked.push({ finding: f, how: acc.how });
        continue;
      }
      const check = results.get(f) ?? null;
      r.keys.push({ finding: f, how: acc.how, check });
      if (check && check.status !== 'invalid') for (const d of check.canDestroy) r.canDestroy.push(`${f.provider}: ${d}`);
    }
    return r;
  });
}

export function toMarkdown(rows: AgentReach[], checked: boolean, where: (f: Finding) => string): string {
  const out: string[] = ['# What your coding agents can reach', ''];
  if (!checked) out.push('_Run with `--check` to see what each key can do._', '');
  for (const r of rows) {
    out.push(`## ${r.agent}`, '', `Settings: ${r.settings.join(', ')}.`, '');
    if (!r.keys.length) out.push('No reachable keys found.', '');
    else {
      out.push(`Can reach ${r.keys.length} key${r.keys.length === 1 ? '' : 's'}.`, '');
      out.push('| Provider | Key | Where | How |', '| --- | --- | --- | --- |');
      for (const k of r.keys) out.push(`| ${k.finding.provider} | ${k.finding.label} \`${k.finding.masked}\` | ${where(k.finding)} | ${k.how} |`);
      out.push('');
    }
    if (r.canDestroy.length) {
      out.push('**Could destroy or change:**', '');
      for (const d of r.canDestroy) out.push(`- ${d}`);
      out.push('');
    }
    if (r.blocked.length) {
      out.push('Blocked:', '');
      for (const b of r.blocked) out.push(`- ${b.finding.provider} ${b.finding.label}: ${b.how}`);
      out.push('');
    }
  }
  return out.join('\n');
}
