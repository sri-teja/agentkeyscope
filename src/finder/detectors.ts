// Patterns that recognise credentials in text.
//
// `checked: true` marks providers whose permissions v1 will look up
// (Cloudflare, GitHub, AWS, Google Cloud, Supabase). Everything else is
// still found and reported, marked as "permissions not checked yet".

export interface Detector {
  id: string;
  provider: string;
  label: string;
  /** Must be a global regex. If it has a capture group, group 1 is the secret. */
  pattern: RegExp;
  checked: boolean;
  /** Only run on files whose path matches. */
  pathHint?: RegExp;
  /** Extra check on the matched secret; return false to drop the match. */
  validate?: (secret: string) => boolean;
}

const word = (s: string) => `(?<![A-Za-z0-9_])${s}(?![A-Za-z0-9_])`;

function jwtPayload(token: string): Record<string, unknown> | null {
  const part = token.split('.')[1];
  if (!part) return null;
  try {
    return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

export const detectors: Detector[] = [
  // ── Cloudflare ────────────────────────────────────────────────────────
  {
    id: 'cloudflare-api-token',
    provider: 'Cloudflare',
    label: 'API token',
    pattern: /\b(?:CLOUDFLARE_API_TOKEN|CF_API_TOKEN|CLOUDFLARE_TOKEN)["']?\s*[=:]\s*["']?([A-Za-z0-9_-]{40,})["']?/g,
    checked: true,
  },
  {
    id: 'cloudflare-global-key',
    provider: 'Cloudflare',
    label: 'Global API key (full account access)',
    pattern: /\b(?:CLOUDFLARE_API_KEY|CF_API_KEY)["']?\s*[=:]\s*["']?([a-f0-9]{37})["']?/g,
    checked: true,
  },
  {
    id: 'cloudflare-wrangler-oauth',
    provider: 'Cloudflare',
    label: 'Wrangler login (OAuth token)',
    pattern: /\boauth_token\s*=\s*"([^"\s]{20,})"/g,
    pathHint: /wrangler/i,
    checked: true,
  },

  // ── GitHub ────────────────────────────────────────────────────────────
  {
    id: 'github-pat-classic',
    provider: 'GitHub',
    label: 'Personal access token (classic)',
    pattern: new RegExp(word('(ghp_[A-Za-z0-9]{36})'), 'g'),
    checked: true,
  },
  {
    id: 'github-pat-fine-grained',
    provider: 'GitHub',
    label: 'Personal access token (fine-grained)',
    pattern: new RegExp(word('(github_pat_[A-Za-z0-9_]{82})'), 'g'),
    checked: true,
  },
  {
    id: 'github-oauth',
    provider: 'GitHub',
    label: 'OAuth token (e.g. gh CLI login)',
    pattern: new RegExp(word('(gho_[A-Za-z0-9]{36})'), 'g'),
    checked: true,
  },
  {
    id: 'github-app',
    provider: 'GitHub',
    label: 'App token',
    pattern: new RegExp(word('((?:ghu|ghs|ghr)_[A-Za-z0-9]{36})'), 'g'),
    checked: true,
  },

  // ── AWS ───────────────────────────────────────────────────────────────
  {
    id: 'aws-access-key-id',
    provider: 'AWS',
    label: 'Access key ID',
    pattern: new RegExp(word('((?:AKIA|ASIA)[A-Z0-9]{16})'), 'g'),
    checked: true,
  },
  {
    id: 'aws-secret-access-key',
    provider: 'AWS',
    label: 'Secret access key',
    pattern: /\b(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)["']?\s*[=:]\s*["']?([A-Za-z0-9/+]{40})["']?/g,
    checked: true,
  },

  // ── Google Cloud / Firebase ───────────────────────────────────────────
  {
    id: 'gcp-service-account',
    provider: 'Google Cloud',
    label: 'Service account key',
    pattern: /"private_key_id"\s*:\s*"([a-f0-9]{40})"/g,
    checked: true,
  },
  {
    id: 'gcp-user-refresh-token',
    provider: 'Google Cloud',
    label: 'User login refresh token (gcloud)',
    pattern: /"refresh_token"\s*:\s*"(1\/\/[A-Za-z0-9_-]{20,})"/g,
    checked: true,
  },
  {
    id: 'google-api-key',
    provider: 'Google Cloud',
    label: 'API key',
    pattern: new RegExp(word('(AIza[0-9A-Za-z_-]{35})'), 'g'),
    checked: true,
  },

  // ── Supabase ──────────────────────────────────────────────────────────
  {
    id: 'supabase-service-role',
    provider: 'Supabase',
    label: 'Service role key (bypasses row-level security)',
    pattern: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/g,
    checked: true,
    validate: (t) => {
      const p = jwtPayload(t);
      return p?.role === 'service_role' && p?.iss === 'supabase';
    },
  },
  {
    id: 'supabase-secret-key',
    provider: 'Supabase',
    label: 'Secret API key',
    pattern: new RegExp(word('(sb_secret_[A-Za-z0-9_-]{20,})'), 'g'),
    checked: true,
  },
  {
    id: 'supabase-access-token',
    provider: 'Supabase',
    label: 'Personal access token (all projects)',
    pattern: new RegExp(word('(sbp_[a-f0-9]{40})'), 'g'),
    checked: true,
  },

  // ── Found, not yet checked ────────────────────────────────────────────
  { id: 'stripe-live', provider: 'Stripe', label: 'Live secret or restricted key', pattern: new RegExp(word('((?:sk|rk)_live_[A-Za-z0-9]{20,})'), 'g'), checked: false },
  { id: 'stripe-test', provider: 'Stripe', label: 'Test secret key', pattern: new RegExp(word('(sk_test_[A-Za-z0-9]{20,})'), 'g'), checked: false },
  { id: 'razorpay', provider: 'Razorpay', label: 'Key ID', pattern: new RegExp(word('(rzp_(?:live|test)_[A-Za-z0-9]{14})'), 'g'), checked: false },
  { id: 'anthropic', provider: 'Anthropic', label: 'API key', pattern: new RegExp(word('(sk-ant-[A-Za-z0-9_-]{20,})'), 'g'), checked: false },
  { id: 'openai', provider: 'OpenAI', label: 'API key', pattern: new RegExp(word('(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,})'), 'g'), checked: false },
  { id: 'twilio', provider: 'Twilio', label: 'API key SID', pattern: new RegExp(word('(SK[0-9a-f]{32})'), 'g'), checked: false },
  { id: 'sendgrid', provider: 'SendGrid', label: 'API key', pattern: new RegExp(word('(SG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43})'), 'g'), checked: false },
  { id: 'shopify', provider: 'Shopify', label: 'Access token', pattern: new RegExp(word('(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})'), 'g'), checked: false },
  { id: 'databricks', provider: 'Databricks', label: 'Personal access token', pattern: new RegExp(word('(dapi[a-f0-9]{32}(?:-\\d)?)'), 'g'), checked: false },
  { id: 'slack', provider: 'Slack', label: 'Token', pattern: new RegExp(word('(xox[abprs]-[A-Za-z0-9-]{10,})'), 'g'), checked: false },
  { id: 'neon', provider: 'Neon', label: 'API key', pattern: new RegExp(word('(napi_[a-z0-9]{64})'), 'g'), checked: false },
  { id: 'fly', provider: 'Fly.io', label: 'Access token', pattern: /\b(FlyV1 fm[12]_[A-Za-z0-9+/=_,-]{20,})/g, checked: false },
  { id: 'vercel', provider: 'Vercel', label: 'Access token', pattern: /\bVERCEL_TOKEN["']?\s*[=:]\s*["']?([A-Za-z0-9]{24,})["']?/g, checked: false },
  { id: 'railway', provider: 'Railway', label: 'API token', pattern: /\bRAILWAY_(?:API_)?TOKEN["']?\s*[=:]\s*["']?([A-Za-z0-9-]{30,})["']?/g, checked: false },
  { id: 'npm', provider: 'npm', label: 'Access token (can publish packages)', pattern: new RegExp(word('(npm_[A-Za-z0-9]{36})'), 'g'), checked: false },
  { id: 'private-key', provider: 'Private key', label: 'PEM private key', pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----\s*([A-Za-z0-9+/=]{40,})/g, checked: false },
];
