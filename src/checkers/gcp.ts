// Google Cloud / Firebase: get a short-lived access token from the found
// credential, then ask testIamPermissions which destructive permissions it
// holds. testIamPermissions only reports; it changes nothing.

import { createSign } from 'node:crypto';
import { form, request } from './http.ts';
import { result, type Checker, type CheckContext, type CheckResult } from './types.ts';

const DANGEROUS_PERMISSIONS: Array<[string, string]> = [
  ['resourcemanager.projects.delete', 'delete the whole project'],
  ['iam.serviceAccountKeys.create', 'create new service-account keys (keep access after you revoke this one)'],
  ['storage.buckets.delete', 'delete Cloud Storage buckets'],
  ['storage.objects.delete', 'delete files in Cloud Storage'],
  ['cloudsql.instances.delete', 'delete Cloud SQL databases'],
  ['datastore.entities.delete', 'delete Firestore / Datastore documents'],
  ['run.services.delete', 'delete Cloud Run services'],
  ['compute.instances.delete', 'delete VMs'],
  ['secretmanager.versions.access', 'read secrets in Secret Manager'],
];

const RM = 'https://cloudresourcemanager.googleapis.com/v1';
const b64url = (s: string | Buffer) => Buffer.from(s).toString('base64url');

async function testProject(ctx: CheckContext, token: string, project: string, r: CheckResult) {
  const res = await request(ctx.fetch, `${RM}/projects/${encodeURIComponent(project)}:testIamPermissions`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ permissions: DANGEROUS_PERMISSIONS.map(([p]) => p) }),
  });
  if (res.status !== 200) {
    r.notes.push(`Could not test permissions on project ${project} (${res.status}).`);
    return;
  }
  const granted = new Set<string>(res.json?.permissions ?? []);
  for (const [perm, plain] of DANGEROUS_PERMISSIONS) {
    if (granted.has(perm)) r.canDestroy.push(`${project}: can ${plain}`);
  }
  r.canRead.push(`Project ${project}`);
}

export const checkGcpServiceAccount: Checker = async (f, _secret, ctx) => {
  let key: any = null;
  for (const p of f.places) {
    try {
      key = JSON.parse(ctx.readFile(p.file) ?? '');
      if (key?.type === 'service_account') break;
    } catch {
      key = null;
    }
  }
  if (!key?.private_key || !key?.client_email) {
    return result({ status: 'unknown', notes: ['Not a complete service-account key file, so it was not checked.'] });
  }
  const now = Math.floor(ctx.now().getTime() / 1000);
  const tokenUri = 'https://oauth2.googleapis.com/token';
  const unsigned = `${b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }))}.${b64url(
    JSON.stringify({ iss: key.client_email, scope: 'https://www.googleapis.com/auth/cloud-platform', aud: tokenUri, iat: now, exp: now + 600 }),
  )}`;
  let assertion: string;
  try {
    assertion = `${unsigned}.${b64url(createSign('RSA-SHA256').update(unsigned).sign(key.private_key))}`;
  } catch {
    return result({ status: 'error', notes: ['The private key in this file could not be read.'] });
  }
  const tok = await request(ctx.fetch, tokenUri, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }),
  });
  if (!tok.json?.access_token) return result({ status: 'invalid', notes: ['Google rejected the key (deleted or disabled).'] });
  const r = result({ status: 'valid', identity: key.client_email });
  if (key.project_id) await testProject(ctx, tok.json.access_token, key.project_id, r);
  return r;
};

export const checkGcpUserLogin: Checker = async (f, refreshToken, ctx) => {
  // client_id / client_secret sit beside the refresh token in gcloud's files.
  let clientId: string | undefined;
  let clientSecret: string | undefined;
  for (const p of f.places) {
    const text = ctx.readFile(p.file) ?? '';
    clientId ??= text.match(/"client_id"\s*:\s*"([^"]+)"/)?.[1];
    clientSecret ??= text.match(/"client_secret"\s*:\s*"([^"]+)"/)?.[1];
  }
  if (!clientId || !clientSecret) return result({ status: 'unknown', notes: ['No OAuth client found beside the refresh token, so it was not checked.'] });

  const tok = await request(ctx.fetch, 'https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form({ grant_type: 'refresh_token', client_id: clientId, client_secret: clientSecret, refresh_token: refreshToken }),
  });
  const token = tok.json?.access_token as string | undefined;
  if (!token) return result({ status: 'invalid', notes: ['Google rejected the refresh token (signed out or revoked).'] });

  const auth = { authorization: `Bearer ${token}` };
  const who = await request(ctx.fetch, 'https://openidconnect.googleapis.com/v1/userinfo', { headers: auth });
  const r = result({ status: 'valid', identity: who.json?.email ? `Google user ${who.json.email}` : 'Google user login' });
  r.notes.push('Acts as you, with every role you hold in Google Cloud.');
  const projects = await request(ctx.fetch, `${RM}/projects?pageSize=20`, { headers: auth });
  const list: any[] = projects.json?.projects ?? [];
  for (const p of list.slice(0, 10)) await testProject(ctx, token, p.projectId, r);
  if (list.length > 10) r.notes.push(`Checked 10 of ${list.length} projects.`);
  return r;
};

export const checkGoogleApiKey: Checker = async () =>
  result({
    status: 'unknown',
    notes: ["API keys can't report their own restrictions. Check them in the Cloud console under APIs & Services > Credentials."],
  });
