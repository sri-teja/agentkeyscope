// Read files, run the detectors, and merge the same credential found in
// several places. Secrets never leave this module unmasked: findings carry a
// masked form and a short fingerprint, never the full value.

import { readFileSync, statSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { detectors as defaultDetectors, type Detector } from './detectors.ts';
import { MAX_FILE_BYTES } from './locations.ts';

export interface Place {
  /** A file path, or ENV_SOURCE for the live environment. */
  file: string;
  line: number;
  /** Set when the credential is in an environment variable. */
  variable?: string;
}

/** Stands in for a file path when a credential is in the environment. */
export const ENV_SOURCE = '(environment)';

/**
 * The environment as `NAME=value` lines, one variable per line, so the same
 * detectors work on it (including those keyed on a variable name, like
 * AWS_SECRET_ACCESS_KEY=). Line n holds names[n - 1].
 */
export function envText(env: Record<string, string | undefined>): { text: string; names: string[] } {
  const names = Object.keys(env)
    .filter((k) => env[k])
    .sort();
  const text = names.map((k) => `${k}=${env[k]!.replace(/\r?\n/g, ' ')}`).join('\n');
  return { text, names };
}

/**
 * The raw secret, kept on the finding under a symbol so permission checkers
 * can use it in memory. JSON.stringify and console output skip symbol keys,
 * so it never appears in reports.
 */
export const SECRET: unique symbol = Symbol('secret');

export interface Finding {
  [SECRET]?: string;
  detector: string;
  provider: string;
  label: string;
  /** First and last 4 characters only. */
  masked: string;
  /** First 12 hex characters of the SHA-256 of the secret, to tell keys apart. */
  fingerprint: string;
  /** True when v1 can look up this credential's permissions. */
  checkable: boolean;
  places: Place[];
}

export function mask(secret: string): string {
  if (secret.length <= 12) return '*'.repeat(secret.length);
  return `${secret.slice(0, 4)}…${secret.slice(-4)}`;
}

export function fingerprint(secret: string): string {
  return createHash('sha256').update(secret).digest('hex').slice(0, 12);
}

function lineAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

/** Find credentials in one piece of text. Returns one entry per match. */
export function scanText(
  text: string,
  file: string,
  list: Detector[] = defaultDetectors,
): Array<Omit<Finding, 'places'> & { place: Place; secret: string }> {
  const out: Array<Omit<Finding, 'places'> & { place: Place; secret: string }> = [];
  for (const d of list) {
    if (d.pathHint && !d.pathHint.test(file)) continue;
    d.pattern.lastIndex = 0;
    for (const m of text.matchAll(d.pattern)) {
      const secret = m[1] ?? m[0];
      if (d.validate && !d.validate(secret)) continue;
      const start = (m.index ?? 0) + m[0].indexOf(secret);
      out.push({
        detector: d.id,
        provider: d.provider,
        label: d.label,
        masked: mask(secret),
        fingerprint: fingerprint(secret),
        checkable: d.checked,
        place: { file, line: lineAt(text, start) },
        secret,
      });
    }
  }
  return out;
}

/**
 * Scan files, and the environment when given, and merge duplicates of the
 * same credential across places.
 */
export function scanFiles(files: string[], list: Detector[] = defaultDetectors, env?: Record<string, string | undefined>): Finding[] {
  const byKey = new Map<string, Finding>();
  const sources: Array<() => ReturnType<typeof scanText>> = files.map((file) => () => {
    let text: string;
    try {
      if (statSync(file).size > MAX_FILE_BYTES) return [];
      text = readFileSync(file, 'utf8');
    } catch {
      return [];
    }
    return scanText(text, file, list);
  });
  if (env) {
    const { text, names } = envText(env);
    sources.push(() => scanText(text, ENV_SOURCE, list).map((h) => ({ ...h, place: { file: ENV_SOURCE, line: 0, variable: names[h.place.line - 1] } })));
  }
  for (const source of sources) {
    for (const hit of source()) {
      const key = `${hit.detector}:${hit.fingerprint}`;
      const existing = byKey.get(key);
      if (existing) {
        if (!existing.places.some((p) => p.file === hit.place.file && p.line === hit.place.line && p.variable === hit.place.variable)) {
          existing.places.push(hit.place);
        }
      } else {
        const { place, secret, ...rest } = hit;
        byKey.set(key, { ...rest, places: [place], [SECRET]: secret });
      }
    }
  }
  return [...byKey.values()].sort(
    (a, b) => Number(b.checkable) - Number(a.checkable) || a.provider.localeCompare(b.provider),
  );
}
