#!/usr/bin/env node
// agentkeyscope: see what your coding agent can reach.
// Runs locally and never sends credentials anywhere.

import { parseArgs } from 'node:util';
import { resolve, relative } from 'node:path';
import { homedir } from 'node:os';
import { projectFiles, homeLocations } from './finder/locations.ts';
import { scanFiles, type Finding } from './finder/scan.ts';

const HELP = `agentkeyscope: see what your coding agent can reach

Usage:
  agentkeyscope scan [folder]   Find credentials an agent working in [folder] could read
                                (default: current folder, plus well-known files in your home folder)

Options:
  --no-home    Only scan the project folder
  --json       Print findings as JSON
  -h, --help   Show this help

Secrets are never printed in full and never leave your machine.`;

function pretty(path: string, root: string): string {
  const home = homedir();
  if (path.startsWith(root + '/')) return relative(root, path);
  if (path.startsWith(home + '/')) return '~/' + relative(home, path);
  return path;
}

function printReport(findings: Finding[], root: string, scannedFiles: number) {
  const checkable = findings.filter((f) => f.checkable).length;
  console.log(`\nagentkeyscope scanned ${scannedFiles} files an agent in ${pretty(root, root) || root} could read.\n`);
  if (findings.length === 0) {
    console.log('No credentials found.');
    return;
  }
  console.log(`Found ${findings.length} credential${findings.length === 1 ? '' : 's'} (${checkable} with permission checks coming in v1):\n`);
  for (const f of findings) {
    const where = f.places.map((p) => `${pretty(p.file, root)}:${p.line}`).join(', ');
    const status = f.checkable ? 'permissions: check coming in v1' : 'permissions: not checked yet';
    console.log(`  ${f.provider.padEnd(13)} ${f.label}`);
    console.log(`  ${''.padEnd(13)} ${f.masked}  [${f.fingerprint}]  ${status}`);
    console.log(`  ${''.padEnd(13)} in ${where}\n`);
  }
}

function main(argv: string[]) {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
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
  if (values.json) console.log(JSON.stringify({ root, scannedFiles: files.length, findings }, null, 2));
  else printReport(findings, root, files.length);
}

main(process.argv.slice(2));
