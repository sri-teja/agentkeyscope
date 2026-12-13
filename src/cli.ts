#!/usr/bin/env node
// agentkeyscope: see what your coding agent can reach.
// Runs locally and never sends credentials anywhere except, with --check,
// to the provider that issued them, using read-only calls.

import { parseArgs } from 'node:util';
import { resolve, relative } from 'node:path';
import { homedir } from 'node:os';
import { projectFiles, homeLocations } from './finder/locations.ts';
import { scanFiles, type Finding } from './finder/scan.ts';
import { check } from './checkers/index.ts';
import type { CheckResult } from './checkers/types.ts';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname } from 'node:path';
import { fixFor } from './fix/plan.ts';
import { settingsChanges, type FileChange } from './fix/settings.ts';
import { detectAgents } from './agents/index.ts';
import { reach, toMarkdown, type AgentReach } from './agents/report.ts';

const HELP = `agentkeyscope: see what your coding agent can reach

Usage:
  agentkeyscope scan [folder]   Find credentials an agent working in [folder] could read
                                (default: current folder, plus well-known files in your home folder)
  agentkeyscope fix [folder]    Show how to narrow each key, and the agent settings that would
                                keep agents away from them (add --check for exact steps)

Options:
  --check      Also ask each provider what the credential can do (read-only calls,
               sent only to the provider that issued it)
  --no-home    Only scan the project folder
  --json       Print findings as JSON
  --md <file>  Also write the per-agent report as Markdown
  --apply      With fix: write the agent settings changes it shows
  -h, --help   Show this help

Secrets are never printed in full. Without --check, nothing leaves your machine.
fix never changes anything at a provider: it gives you links and commands to run yourself.`;

function pretty(path: string, root: string): string {
  const home = homedir();
  if (path.startsWith(root + '/')) return relative(root, path);
  if (path.startsWith(home + '/')) return '~/' + relative(home, path);
  return path;
}

const STATUS: Record<CheckResult['status'], string> = {
  valid: 'works',
  invalid: 'rejected (revoked or expired)',
  unknown: 'not verified',
  error: 'check failed',
};

function printReport(findings: Finding[], results: Map<Finding, CheckResult | null>, root: string, scannedFiles: number, checked: boolean) {
  console.log(`\nagentkeyscope scanned ${scannedFiles} files an agent in ${pretty(root, root)} could read.\n`);
  if (findings.length === 0) {
    console.log('No credentials found.');
    return;
  }
  const dangerous = [...results.values()].filter((r) => r && r.status !== 'invalid' && r.canDestroy.length).length;
  console.log(`Found ${findings.length} credential${findings.length === 1 ? '' : 's'}${checked ? `; ${dangerous} can delete or change things` : ''}.\n`);
  const pad = ''.padEnd(13);
  for (const f of findings) {
    const where = f.places.map((p) => `${pretty(p.file, root)}:${p.line}`).join(', ');
    console.log(`  ${f.provider.padEnd(13)} ${f.label}`);
    console.log(`  ${pad} ${f.masked}  [${f.fingerprint}]  in ${where}`);
    const r = results.get(f);
    if (!checked) {
      if (f.checkable) console.log(`  ${pad} run with --check to see what it can do`);
    } else if (r) {
      console.log(`  ${pad} ${STATUS[r.status]}${r.identity ? `: ${r.identity}` : ''}`);
      for (const d of r.canDestroy) console.log(`  ${pad}   ✗ ${d}`);
      for (const c of r.canRead) console.log(`  ${pad}   · ${c}`);
      for (const n of r.notes) console.log(`  ${pad}   ${n}`);
    } else if (f.detector === 'aws-secret-access-key') {
      console.log(`  ${pad} checked together with its access key ID`);
    } else {
      console.log(`  ${pad} permissions not checked yet for ${f.provider}`);
    }
    console.log('');
  }
}

async function main(argv: string[]) {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      check: { type: 'boolean', default: false },
      'no-home': { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
      md: { type: 'string' },
      apply: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
  const [command, folder] = positionals;
  if (values.help || !command) {
    console.log(HELP);
    return;
  }
  if (command !== 'scan' && command !== 'fix') {
    console.error(`Unknown command: ${command}\n\n${HELP}`);
    process.exitCode = 2;
    return;
  }
  const root = resolve(folder ?? '.');
  const files = projectFiles(root);
  if (!values['no-home']) files.push(...homeLocations().map((l) => l.path));
  const findings = scanFiles(files);

  const results = new Map<Finding, CheckResult | null>();
  if (values.check) for (const f of findings) results.set(f, await check(f));

  // Agent settings come from the project, plus the home folder unless --no-home.
  const noHome = values['no-home'];
  const agents = detectAgents({
    root,
    readFile: (p) => {
      if (noHome && !p.startsWith(root + '/')) return null;
      try {
        return readFileSync(p, 'utf8');
      } catch {
        return null;
      }
    },
  });
  if (command === 'fix') {
    printFix(findings, results, root, agents.map((a) => a.id), values.apply, noHome);
    return;
  }
  const byAgent = reach(agents, findings, results);
  const where = (f: Finding) => f.places.map((p) => `${pretty(p.file, root)}:${p.line}`).join(', ');

  if (values.json) {
    const out = findings.map((f) => ({ ...f, check: results.get(f) ?? null }));
    const agentsOut = byAgent.map((a) => ({ ...a, keys: a.keys.map((k) => ({ fingerprint: k.finding.fingerprint, how: k.how })), blocked: a.blocked.map((b) => ({ fingerprint: b.finding.fingerprint, how: b.how })) }));
    console.log(JSON.stringify({ root, scannedFiles: files.length, findings: out, agents: agentsOut }, null, 2));
  } else {
    printReport(findings, results, root, files.length, values.check);
    if (findings.length) printAgents(byAgent, values.check);
  }
  if (values.md) {
    writeFileSync(values.md, toMarkdown(byAgent, values.check, where));
    if (!values.json) console.log(`Wrote ${values.md}`);
  }
}

function printAgents(rows: AgentReach[], checked: boolean) {
  if (!rows.length) {
    console.log('No coding agents detected (looked for Claude Code, Cursor and Codex).\n');
    return;
  }
  console.log('By agent:\n');
  for (const r of rows) {
    const destroy = checked ? `, ${r.canDestroy.length} destructive permission${r.canDestroy.length === 1 ? '' : 's'}` : '';
    console.log(`  ${r.agent.padEnd(13)} reaches ${r.keys.length} of ${r.keys.length + r.blocked.length} keys${destroy}  (${r.settings.join(', ')})`);
    for (const k of r.keys) console.log(`  ${''.padEnd(13)}   ${k.finding.provider} ${k.finding.masked}: ${k.how}`);
    for (const b of r.blocked) console.log(`  ${''.padEnd(13)}   blocked: ${b.finding.provider} ${b.finding.masked}`);
    console.log('');
  }
}

function printFix(findings: Finding[], results: Map<Finding, CheckResult | null>, root: string, agentIds: string[], apply: boolean, noHome: boolean) {
  const home = homedir();
  const keys = findings.filter((f) => f.detector !== 'aws-secret-access-key');
  if (!keys.length) {
    console.log('\nNo credentials found. Nothing to fix.');
    return;
  }
  console.log(`\nHow to narrow ${keys.length} key${keys.length === 1 ? '' : 's'} an agent in ${pretty(root, root)} could reach.`);
  if (!results.size) console.log('Run with --check for steps based on what each key can actually do.');
  console.log('agentkeyscope changes nothing at your providers: open the links and run the commands yourself.\n');
  const pad = ''.padEnd(4);
  keys.forEach((f, i) => {
    console.log(`${String(i + 1).padStart(2)}. ${f.provider}: ${f.label} ${f.masked}  (${f.places.map((p) => pretty(p.file, root)).join(', ')})`);
    for (const step of fixFor(f, results.get(f) ?? null, basename(root), home)) {
      console.log(`${pad}→ ${step.title}`);
      if (step.link) console.log(`${pad}  ${step.link}`);
      if (step.attach) console.log(step.attach.content.split('\n').map((l) => `${pad}  ${l}`).join('\n'));
      if (step.command) console.log(`${pad}  $ ${step.command}`);
      for (const n of step.notes ?? []) console.log(`${pad}  ${n}`);
    }
    console.log('');
  });

  const changes = settingsChanges(findings, {
    root,
    home,
    agents: agentIds,
    readFile: (p) => {
      try {
        return readFileSync(p, 'utf8');
      } catch {
        return null;
      }
    },
  });
  if (!changes.length) return;
  console.log(apply ? 'Agent settings changed:\n' : 'Agent settings to change (run again with --apply to write them):\n');
  for (const c of changes) printChange(c, root, apply);
  if (noHome) console.log('Home-folder files were not scanned (--no-home), so they have no rules here.\n');
}

function printChange(c: FileChange, root: string, apply: boolean) {
  console.log(`  ${pretty(c.file, root)}${c.before === null ? ' (new file)' : ''}`);
  for (const s of c.summary) console.log(`    ${s}`);
  if (apply) {
    mkdirSync(dirname(c.file), { recursive: true });
    writeFileSync(c.file, c.after);
  }
  console.log('');
}

await main(process.argv.slice(2));
