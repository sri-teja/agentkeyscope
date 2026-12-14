// Fix steps per credential. Nothing here talks to a provider: each step is a
// prefilled link, a command for you to run, or a policy to attach yourself.

import type { Finding } from '../finder/scan.ts';
import type { CheckResult } from '../checkers/types.ts';

export interface FixStep {
  /** One line: what to do. */
  title: string;
  /** Optional detail lines, a link, or a command. */
  link?: string;
  command?: string;
  /** Text to save and attach (for example an IAM policy). */
  attach?: { label: string; content: string };
  notes?: string[];
}

export function githubTokenLink(name: string, perms: Record<string, 'read' | 'write'>): string {
  const q = new URLSearchParams({ name: name.slice(0, 40), description: 'Created from an agentkeyscope fix', expires_in: '30', ...perms });
  return `https://github.com/settings/personal-access-tokens/new?${q}`;
}

export function cloudflareTokenLink(name: string, groups: Array<{ key: string; type: 'read' | 'edit' }>): string {
  const q = new URLSearchParams({ permissionGroupKeys: JSON.stringify(groups), name });
  return `https://dash.cloudflare.com/?to=/:account/api-tokens&${q}`;
}

/** Cloudflare permission group names (from token policies) to template keys. */
const CF_GROUP_KEYS: Array<[RegExp, string]> = [
  [/^Workers Scripts/i, 'workers_scripts'],
  [/^Workers KV Storage/i, 'workers_kv_storage'],
  [/^Workers Routes/i, 'workers_routes'],
  [/^Workers R2 Storage/i, 'workers_r2'],
  [/^D1/i, 'd1'],
  [/^Pages/i, 'page'],
  [/^Queues/i, 'queues'],
  [/^DNS/i, 'dns'],
  [/^Zone Settings/i, 'zone_settings'],
  [/^Zone /i, 'zone'],
  [/^Account Settings/i, 'account_settings'],
];

export function cloudflareReadOnlyGroups(names: string[]): Array<{ key: string; type: 'read' }> {
  const keys = new Set<string>();
  for (const n of names) for (const [re, key] of CF_GROUP_KEYS) if (re.test(n)) { keys.add(key); break; }
  if (!keys.size) keys.add('workers_scripts');
  return [...keys].map((key) => ({ key, type: 'read' as const }));
}

/** IAM actions an AWS check reported as allowed, e.g. "Can delete S3 buckets (s3:DeleteBucket)". */
const actionsFrom = (r: CheckResult) => r.canDestroy.map((d) => d.match(/\(([a-z0-9-]+:[A-Za-z]+)\)$/)?.[1]).filter((a): a is string => !!a);

export function awsDenyPolicy(actions: string[]): string {
  return JSON.stringify(
    { Version: '2012-10-17', Statement: [{ Sid: 'AgentKeyscopeDenyDestructive', Effect: 'Deny', Action: actions, Resource: '*' }] },
    null,
    2,
  );
}

export function awsAttachCommand(arn: string): string | null {
  const user = arn.match(/^arn:aws:iam::\d+:user\/(?:.*\/)?([^/]+)$/)?.[1];
  if (user) return `aws iam put-user-policy --user-name ${user} --policy-name AgentKeyscopeDenyDestructive --policy-document file://agentkeyscope-deny.json`;
  const role = arn.match(/^arn:aws:sts::\d+:assumed-role\/([^/]+)\//)?.[1];
  if (role) return `aws iam put-role-policy --role-name ${role} --policy-name AgentKeyscopeDenyDestructive --policy-document file://agentkeyscope-deny.json`;
  return null;
}

const inHome = (f: Finding, home: string) => f.places.every((p) => p.file.startsWith(home + '/'));

const MCP_CONFIG = /(^|\/)(\.mcp\.json|\.claude\.json|mcp\.json|config\.toml|claude_desktop_config\.json)$/;

/** Fix steps for one finding. `check` is null when --check was not used. */
export function fixFor(f: Finding, check: CheckResult | null, project: string, home: string): FixStep[] {
  const steps = baseFix(f, check, project, home);
  const vars = f.places.flatMap((p) => (p.variable ? [p.variable] : []));
  if (check?.status !== 'invalid' && vars.length) {
    steps.push({
      title: 'Keep it out of the shell you start agents from',
      command: `env ${vars.map((v) => `-u ${v}`).join(' ')} claude`,
      notes: [
        `It is exported as ${vars.map((v) => `$${v}`).join(', ')}, so every agent started from this shell inherits it. File rules and .cursorignore cannot hide it.`,
        'Start the agent without it as above (replace claude with your agent), or load it only for the command that needs it, e.g. op run -- <command>, instead of exporting it.',
      ],
    });
  }
  if (check?.status !== 'invalid' && f.places.some((p) => MCP_CONFIG.test(p.file))) {
    steps.push({
      title: 'It is also handed to an MCP server: give that server its own narrow key',
      notes: ['Agent settings cannot hide a key that a server is given directly. Use a separate key with only what that server needs.'],
    });
  }
  return steps;
}

function baseFix(f: Finding, check: CheckResult | null, project: string, home: string): FixStep[] {
  if (check?.status === 'invalid') {
    return [{ title: 'This key no longer works: delete it from the files listed.' }];
  }
  const tokenName = `${project} agent`;
  switch (f.detector) {
    case 'github-oauth': {
      const steps: FixStep[] = [];
      if (!check || check.canDestroy.some((d) => /delete_repo|admin:org|workflow/.test(d))) {
        steps.push({
          title: 'Drop the riskiest scopes from your gh login',
          command: 'gh auth refresh --remove-scopes delete_repo,admin:org,workflow',
          notes: ['gh needs the repo scope for most commands, so that one stays.'],
        });
      }
      steps.push({
        title: 'For agents, use a token limited to the repos they work on',
        link: githubTokenLink(tokenName, { contents: 'write', pull_requests: 'write' }),
        notes: ['On that page choose "Only select repositories" and pick this project. Then give the agent this token (GH_TOKEN) instead of your login.'],
      });
      return steps;
    }
    case 'github-pat-classic':
    case 'github-app':
    case 'github-pat-fine-grained': {
      const steps: FixStep[] = [
        {
          title: 'Replace it with a fine-grained token for this repo only, expiring in 30 days',
          link: githubTokenLink(tokenName, { contents: 'write', pull_requests: 'write' }),
          notes: ['Choose "Only select repositories" on that page. Then revoke the old token at https://github.com/settings/tokens.'],
        },
      ];
      return steps;
    }
    case 'cloudflare-api-token':
    case 'cloudflare-global-key': {
      const groups = cloudflareReadOnlyGroups(check ? [...check.canDestroy, ...check.canRead] : []);
      return [
        {
          title: f.detector === 'cloudflare-global-key' ? 'Replace the global key with a scoped API token' : 'Give agents a read-only token',
          link: cloudflareTokenLink(`${tokenName} (read-only)`, groups),
          notes: [
            'Restrict it to one account (and one zone, if it needs zones) on that page.',
            'Keep the token that deploys in CI secrets, not in files on your machine.',
            f.detector === 'cloudflare-global-key'
              ? 'Then roll the global key: My Profile > API Tokens > Global API Key > Change.'
              : 'Then roll or delete the old token: My Profile > API Tokens.',
          ],
        },
      ];
    }
    case 'cloudflare-wrangler-oauth':
      return [
        {
          title: 'Log Wrangler in with only the scopes this project deploys with',
          command: 'npx wrangler logout && npx wrangler login --scopes-list',
          notes: ['Pick the scopes you need from the list, then run `npx wrangler login --scopes <those scopes>`. Log out again when you are not deploying.'],
        },
      ];
    case 'aws-access-key-id': {
      if (check?.identity?.endsWith(':root')) {
        return [{ title: 'Delete the root access key', link: 'https://console.aws.amazon.com/iam/home#/security_credentials', notes: ['Use an IAM role or a scoped IAM user instead.'] }];
      }
      const actions = check ? actionsFrom(check) : [];
      if (!actions.length) {
        return [{ title: check ? 'No destructive actions allowed: nothing to fix here.' : 'Run with --check to see which destructive actions to block.' }];
      }
      const cmd = check?.identity ? awsAttachCommand(check.identity) : null;
      return [
        {
          title: `Block the ${actions.length} destructive action${actions.length === 1 ? '' : 's'} with an explicit deny`,
          attach: { label: 'agentkeyscope-deny.json', content: awsDenyPolicy(actions) },
          command: cmd ?? undefined,
          notes: ['An explicit deny wins over every allow, so the key keeps everything else it does today. Save the policy above as agentkeyscope-deny.json first.'],
        },
      ];
    }
    case 'gcp-service-account':
      return [
        {
          title: 'Give the service account a narrower role, then rotate the key',
          link: 'https://console.cloud.google.com/iam-admin/iam',
          notes: [
            'Swap broad roles (Owner, Editor) for the specific roles the app uses.',
            'Better: drop the key file and let the agent impersonate the account (`gcloud auth application-default login --impersonate-service-account=...`).',
          ],
        },
      ];
    case 'gcp-user-refresh-token':
      return [
        {
          title: "Revoke the application-default login when you don't need it",
          command: 'gcloud auth application-default revoke',
          notes: ['Your whole Google Cloud access sits in this file. Log in again only for the task at hand.'],
        },
      ];
    case 'supabase-service-role':
    case 'supabase-secret-key':
      return [
        {
          title: 'Keep the service key out of files the agent reads',
          notes: [
            'Use the anon / publishable key locally so row-level security applies.',
            'Put the service key only in your server or CI environment, then roll it in the dashboard (Project Settings > API Keys).',
          ],
        },
      ];
    case 'supabase-access-token':
      return [{ title: 'Log the Supabase CLI out when you are not deploying', command: 'npx supabase logout' }];
    default:
      return [
        {
          title: inHome(f, home) ? 'Remove it if unused, or block agents from that file' : 'Move it out of the project folder, or block agents from that file',
          notes: [`Then rotate it in the ${f.provider} dashboard.`],
        },
      ];
  }
}
