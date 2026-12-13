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

const HELP = `agentkeyscope: see what your coding agent can reach

Usage:
  agentkeyscope scan [folder]   Find credentials an agent working in [folder] could read
                                (default: current folder, plus well-known files in your home folder)

Options:
  --check      Also ask each provider what the credential can do (read-only calls,
               sent only to the provider that issued it)
  --no-home    Only scan the project folder
  --json       Print findings as JSON
  -h, --help   Show this help

Secrets are never printed in full. Without --check, nothing leaves your machine.`;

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
      help: { type: 'boolean', short: 'h', default: false },
    },
  });
  const [command, folder] = positionals;
  if (values.help || !command) {
    console.log(HELP);
    return;
  }
  if (command !== 'scan') {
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

  if (values.json) {
    const out = findings.map((f) => ({ ...f, check: results.get(f) ?? null }));
    console.log(JSON.stringify({ root, scannedFiles: files.length, findings: out }, null, 2));
  } else {
    printReport(findings, results, root, files.length, values.check);
  }
}

await main(process.argv.slice(2));
