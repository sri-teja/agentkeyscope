// AWS: who the key is (STS GetCallerIdentity), then whether it may perform a
// short list of destructive actions (IAM SimulatePrincipalPolicy). Both are
// read-only calls; nothing is created, changed or deleted.

import { form, request } from './http.ts';
import { signedHeaders, type AwsCreds } from './sigv4.ts';
import { result, type Checker, type CheckContext } from './types.ts';

const DANGEROUS_ACTIONS: Array<[string, string]> = [
  ['s3:DeleteBucket', 'delete S3 buckets'],
  ['s3:DeleteObject', 'delete files in S3'],
  ['rds:DeleteDBInstance', 'delete RDS databases'],
  ['dynamodb:DeleteTable', 'delete DynamoDB tables'],
  ['ec2:TerminateInstances', 'terminate EC2 servers'],
  ['lambda:DeleteFunction', 'delete Lambda functions'],
  ['iam:CreateAccessKey', 'create new access keys (keep access after you revoke this one)'],
  ['secretsmanager:GetSecretValue', 'read secrets in Secrets Manager'],
];

/** Find the secret (and session token) that belongs to an access key ID in the same file. */
export function pairAwsCreds(text: string, keyId: string): AwsCreds | null {
  const at = text.indexOf(keyId);
  if (at < 0) return null;
  // Look in the same INI profile or nearby env lines: the next 600 characters, then the previous 600.
  const after = text.slice(at, at + 600);
  const before = text.slice(Math.max(0, at - 600), at);
  const secretRe = /(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)["']?\s*[=:]\s*["']?([A-Za-z0-9/+]{40})/;
  const tokenRe = /(?:aws_session_token|AWS_SESSION_TOKEN)["']?\s*[=:]\s*["']?([A-Za-z0-9/+=]{100,})/;
  const secret = after.match(secretRe)?.[1] ?? before.match(secretRe)?.[1];
  if (!secret) return null;
  const sessionToken = after.match(tokenRe)?.[1] ?? before.match(tokenRe)?.[1];
  return { accessKeyId: keyId, secretAccessKey: secret, sessionToken };
}

async function awsCall(ctx: CheckContext, host: string, service: string, params: Record<string, string>, creds: AwsCreds) {
  const body = form(params);
  const headers = signedHeaders({ method: 'POST', host, region: 'us-east-1', service, body, creds, date: ctx.now() });
  return request(ctx.fetch, `https://${host}/`, { method: 'POST', headers, body });
}

const tag = (xml: string, name: string) => xml.match(new RegExp(`<${name}>([^<]*)</${name}>`))?.[1];

/** Turn an assumed-role session ARN into the role ARN IAM can simulate. */
export function simulatableArn(arn: string): string {
  const m = arn.match(/^arn:aws:sts::(\d+):assumed-role\/([^/]+)\//);
  return m ? `arn:aws:iam::${m[1]}:role/${m[2]}` : arn;
}

export const checkAws: Checker = async (f, keyId, ctx) => {
  let creds: AwsCreds | null = null;
  for (const p of f.places) {
    creds = pairAwsCreds(ctx.readFile(p.file) ?? '', keyId);
    if (creds) break;
  }
  if (!creds) return result({ status: 'unknown', notes: ['No secret access key found next to this key ID, so it was not checked.'] });

  const who = await awsCall(ctx, 'sts.amazonaws.com', 'sts', { Action: 'GetCallerIdentity', Version: '2011-06-15' }, creds);
  if (who.status === 403 || who.status === 401) return result({ status: 'invalid', notes: ['AWS rejected the key (deactivated, deleted or expired).'] });
  const arn = tag(who.text, 'Arn');
  if (who.status !== 200 || !arn) return result({ status: 'error', notes: [`AWS answered ${who.status}.`] });

  const r = result({ status: 'valid', identity: arn });
  if (arn.endsWith(':root')) {
    r.canDestroy.push('Everything in the AWS account: this is the root user');
    r.notes.push('Root access keys should not exist; delete them and use an IAM role or user.');
    return r;
  }

  const source = simulatableArn(arn);
  for (const [action, plain] of DANGEROUS_ACTIONS) {
    const sim = await awsCall(
      ctx,
      'iam.amazonaws.com',
      'iam',
      { Action: 'SimulatePrincipalPolicy', Version: '2010-05-08', PolicySourceArn: source, 'ActionNames.member.1': action },
      creds,
    );
    if (sim.status !== 200) {
      r.notes.push("Destructive access unknown: this key isn't allowed to look up its own permissions (iam:SimulatePrincipalPolicy).");
      break;
    }
    if (tag(sim.text, 'EvalDecision') === 'allowed') r.canDestroy.push(`Can ${plain} (${action})`);
  }
  return r;
};
