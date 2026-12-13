import { readFileSync } from 'node:fs';
import { SECRET, type Finding } from '../finder/scan.ts';
import { checkAws } from './aws.ts';
import { checkCloudflareGlobalKey, checkCloudflareToken, checkWranglerLogin } from './cloudflare.ts';
import { checkGcpServiceAccount, checkGcpUserLogin, checkGoogleApiKey } from './gcp.ts';
import { checkGitHub } from './github.ts';
import { checkSupabaseAccessToken, checkSupabaseSecretKey, checkSupabaseServiceRole } from './supabase.ts';
import { result, type CheckContext, type Checker, type CheckResult } from './types.ts';

export const checkers: Record<string, Checker> = {
  'cloudflare-api-token': checkCloudflareToken,
  'cloudflare-global-key': checkCloudflareGlobalKey,
  'cloudflare-wrangler-oauth': checkWranglerLogin,
  'github-pat-classic': checkGitHub,
  'github-pat-fine-grained': checkGitHub,
  'github-oauth': checkGitHub,
  'github-app': checkGitHub,
  'aws-access-key-id': checkAws,
  'gcp-service-account': checkGcpServiceAccount,
  'gcp-user-refresh-token': checkGcpUserLogin,
  'google-api-key': checkGoogleApiKey,
  'supabase-service-role': checkSupabaseServiceRole,
  'supabase-secret-key': checkSupabaseSecretKey,
  'supabase-access-token': checkSupabaseAccessToken,
};

export const defaultContext = (): CheckContext => ({
  fetch: (url, init) => fetch(url, init),
  readFile: (p) => {
    try {
      return readFileSync(p, 'utf8');
    } catch {
      return null;
    }
  },
  now: () => new Date(),
});

/** Run the matching checker. Findings without one (or without a kept secret) get no result. */
export async function check(f: Finding, ctx: CheckContext = defaultContext()): Promise<CheckResult | null> {
  const checker = checkers[f.detector];
  const secret = f[SECRET];
  if (!checker || !secret) return null;
  try {
    return await checker(f, secret, ctx);
  } catch (e) {
    return result({ status: 'error', notes: [`Check failed: ${(e as Error).message}`] });
  }
}
