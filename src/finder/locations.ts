// Where an agent can find credentials: the project it works in, plus the
// well-known files in the home folder that CLIs and agents write.

import { readdirSync, statSync, existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, extname } from 'node:path';

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', '.nuxt', '.svelte-kit',
  'vendor', '.venv', 'venv', '__pycache__', 'target', '.turbo', '.cache', 'coverage',
]);

const SKIP_EXT = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.svg', '.pdf', '.zip', '.gz',
  '.tar', '.woff', '.woff2', '.ttf', '.otf', '.mp4', '.mov', '.mp3', '.wasm',
  '.lock', '.map', '.min.js', '.so', '.dylib', '.exe', '.bin', '.sqlite', '.db',
]);

export const MAX_FILE_BYTES = 1_000_000;
const MAX_FILES = 20_000;
const MAX_DEPTH = 8;

/** Files inside a project folder, skipping dependencies, build output and binaries. */
export function projectFiles(root: string): string[] {
  const out: string[] = [];
  const walk = (dir: string, depth: number) => {
    if (depth > MAX_DEPTH || out.length >= MAX_FILES) return;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const p = join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) walk(p, depth + 1);
      } else if (e.isFile() && !SKIP_EXT.has(extname(e.name).toLowerCase())) {
        try {
          if (statSync(p).size <= MAX_FILE_BYTES) out.push(p);
        } catch {
          /* unreadable: skip */
        }
        if (out.length >= MAX_FILES) return;
      }
    }
  };
  walk(root, 0);
  return out;
}

export interface HomeLocation {
  path: string;
  what: string;
}

/** Credential files outside the project that CLIs and agents commonly leave readable. */
export function homeLocations(home = homedir()): HomeLocation[] {
  const h = (...p: string[]) => join(home, ...p);
  const all: HomeLocation[] = [
    // Cloud and hosting CLIs
    { path: h('.aws', 'credentials'), what: 'AWS CLI credentials' },
    { path: h('.config', 'gcloud', 'application_default_credentials.json'), what: 'Google Cloud login' },
    { path: h('.config', 'gcloud', 'credentials.db'), what: 'Google Cloud CLI credentials' },
    { path: h('.config', 'gh', 'hosts.yml'), what: 'GitHub CLI login' },
    { path: h('.wrangler', 'config', 'default.toml'), what: 'Cloudflare Wrangler login' },
    { path: h('Library', 'Preferences', '.wrangler', 'config', 'default.toml'), what: 'Cloudflare Wrangler login' },
    { path: h('.config', '.wrangler', 'config', 'default.toml'), what: 'Cloudflare Wrangler login' },
    { path: h('.supabase', 'access-token'), what: 'Supabase CLI login' },
    { path: h('.netrc'), what: 'netrc logins' },
    { path: h('.npmrc'), what: 'npm credentials' },
    { path: h('.docker', 'config.json'), what: 'Docker registry logins' },
    // Agent and MCP configs (tokens often pasted into env blocks)
    { path: h('.claude.json'), what: 'Claude Code config and MCP servers' },
    { path: h('.claude', 'settings.json'), what: 'Claude Code settings' },
    { path: h('Library', 'Application Support', 'Claude', 'claude_desktop_config.json'), what: 'Claude desktop MCP servers' },
    { path: h('.cursor', 'mcp.json'), what: 'Cursor MCP servers' },
    { path: h('.codex', 'config.toml'), what: 'Codex config and MCP servers' },
    { path: h('.gemini', 'settings.json'), what: 'Gemini CLI settings' },
    // Shell history and profiles (tokens typed or exported by hand)
    { path: h('.zsh_history'), what: 'zsh history' },
    { path: h('.bash_history'), what: 'bash history' },
    { path: h('.zshrc'), what: 'zsh profile' },
    { path: h('.bashrc'), what: 'bash profile' },
    { path: h('.profile'), what: 'shell profile' },
    { path: h('.config', 'fish', 'fish_history'), what: 'fish history' },
  ];
  return all.filter((l) => existsSync(l.path));
}
