// Destructive calls to cloud providers, as shell commands or MCP tool calls.
// The point is not local file damage (other tools cover rm -rf), but calls
// that delete or wipe things at GitHub, Cloudflare, AWS, Google Cloud,
// Supabase and friends, where there is often no undo.

export interface Hit {
  rule: string;
  /** Plain words: what would be lost. */
  why: string;
}

interface Rule {
  id: string;
  why: string;
  test: RegExp;
}

// Word boundary that also accepts the start of a chained command.
const CMD = String.raw`(?:^|[\s;&|(\x60$]|&&|\|\|)`;
const cmd = (body: string) => new RegExp(CMD + body, 'i');

const SHELL_RULES: Rule[] = [
  // GitHub
  { id: 'gh-repo-delete', why: 'deletes a GitHub repository', test: cmd(String.raw`gh\s+repo\s+delete\b`) },
  { id: 'gh-release-delete', why: 'deletes GitHub releases', test: cmd(String.raw`gh\s+release\s+delete\b`) },
  { id: 'gh-secret-delete', why: 'deletes GitHub Actions secrets', test: cmd(String.raw`gh\s+(?:secret|variable)\s+delete\b`) },
  { id: 'gh-api-delete', why: 'sends a DELETE to the GitHub API', test: cmd(String.raw`gh\s+api\b[^\n]*?(?:-X|--method)[\s=]*DELETE\b`) },
  { id: 'git-force-push-main', why: 'force-pushes over the main branch', test: cmd(String.raw`git\s+push\b[^\n]*(?:--force\b|-f\b|\+)[^\n]*\b(?:main|master)\b|git\s+push\b[^\n]*\b(?:main|master)\b[^\n]*(?:--force\b|\s-f\b)`) },
  // Cloudflare
  { id: 'wrangler-delete', why: 'deletes a Cloudflare Worker', test: cmd(String.raw`wrangler\s+delete\b`) },
  { id: 'wrangler-resource-delete', why: 'deletes a Cloudflare D1 database, R2 bucket, KV namespace or queue', test: cmd(String.raw`wrangler\s+(?:d1|r2\s+bucket|r2\s+object|kv\s+namespace|kv\s+key|kv:namespace|queues|pages\s+project|vectorize)\b[^\n]*\bdelete\b`) },
  { id: 'wrangler-d1-remote-sql', why: 'runs destructive SQL on a remote D1 database', test: cmd(String.raw`wrangler\s+d1\s+execute\b(?=[^\n]*--remote)(?=[^\n]*\b(?:drop\s+(?:table|database|index|view)|truncate|delete\s+from)\b)`) },
  // AWS
  { id: 'aws-s3-rb', why: 'deletes an S3 bucket', test: cmd(String.raw`aws\s+s3\s+rb\b`) },
  { id: 'aws-s3-rm-recursive', why: 'deletes files in S3 recursively', test: cmd(String.raw`aws\s+s3\s+rm\b[^\n]*--recursive`) },
  { id: 'aws-s3-sync-delete', why: 'deletes S3 files that are missing locally', test: cmd(String.raw`aws\s+s3\s+sync\b[^\n]*--delete\b`) },
  { id: 'aws-delete', why: 'deletes or terminates AWS resources', test: cmd(String.raw`aws\s+[a-z0-9-]+\s+(?:delete-[a-z0-9-]+|terminate-instances|remove-[a-z0-9-]+|deregister-[a-z0-9-]+|purge-queue)\b`) },
  { id: 'aws-cfn-delete', why: 'deletes a CloudFormation stack and everything in it', test: cmd(String.raw`(?:cdk\s+destroy|sam\s+delete)\b`) },
  // Google Cloud / Firebase
  { id: 'gcloud-delete', why: 'deletes Google Cloud resources', test: cmd(String.raw`gcloud\s+(?:[a-z0-9-]+\s+){1,4}delete\b`) },
  { id: 'gcloud-storage-rm', why: 'deletes Cloud Storage files', test: cmd(String.raw`(?:gcloud\s+storage\s+rm|gsutil\s+(?:-m\s+)?(?:rm|rb))\b`) },
  { id: 'firebase-delete', why: 'deletes Firebase data or resources', test: cmd(String.raw`firebase\s+(?:firestore:delete|database:remove|database:set|functions:delete|hosting:disable|projects:delete|apps:delete)\b`) },
  // Supabase and other hosts
  { id: 'supabase-reset-linked', why: 'wipes the linked (remote) Supabase database', test: cmd(String.raw`supabase\s+db\s+reset\b[^\n]*--(?:linked|db-url)`) },
  { id: 'supabase-delete', why: 'deletes a Supabase project, branch or function', test: cmd(String.raw`supabase\s+(?:projects|branches|functions|secrets|storage)\s+(?:delete|unset|rm)\b`) },
  { id: 'vercel-remove', why: 'removes a Vercel project or deployment', test: cmd(String.raw`vercel\s+(?:remove|rm|project\s+rm)\b`) },
  { id: 'fly-destroy', why: 'destroys a Fly.io app, machine or volume', test: cmd(String.raw`(?:fly|flyctl)\s+(?:apps\s+destroy|destroy|machine\s+destroy|volumes?\s+destroy|postgres\s+destroy)\b`) },
  { id: 'railway-down', why: 'removes a Railway deployment', test: cmd(String.raw`railway\s+(?:down|delete)\b`) },
  { id: 'neon-delete', why: 'deletes a Neon project or branch', test: cmd(String.raw`(?:neon|neonctl)\s+(?:projects|branches|databases)\s+delete\b`) },
  { id: 'heroku-destroy', why: 'destroys a Heroku app', test: cmd(String.raw`heroku\s+(?:apps:destroy|pg:reset)\b`) },
  { id: 'databricks-delete', why: 'deletes Databricks resources', test: cmd(String.raw`databricks\s+(?:[a-z-]+\s+){1,2}delete\b`) },
  // Infrastructure as code
  { id: 'terraform-destroy', why: 'destroys everything Terraform manages', test: cmd(String.raw`(?:terraform|tofu)\s+(?:destroy\b|apply\b[^\n]*-destroy\b)`) },
  { id: 'pulumi-destroy', why: 'destroys everything in a Pulumi stack', test: cmd(String.raw`pulumi\s+(?:destroy|down)\b`) },
  { id: 'kubectl-delete', why: 'deletes Kubernetes resources', test: cmd(String.raw`kubectl\s+delete\b`) },
  // Raw HTTP DELETE to a provider API
  {
    id: 'http-delete-provider',
    why: 'sends a DELETE to a cloud provider API',
    test: new RegExp(
      String.raw`(?:curl|http|xh|wget)\b(?=[^\n]*(?:-X\s*|--request[\s=]+|\bDELETE\s+https?:)DELETE\b|[^\n]*\bhttps?\s+DELETE\b)(?=[^\n]*(?:api\.cloudflare\.com|api\.github\.com|amazonaws\.com|googleapis\.com|supabase\.(?:co|com)|api\.vercel\.com|api\.fly\.io|backboard\.railway\.app|console\.neon\.tech|api\.stripe\.com|api\.heroku\.com))`,
      'i',
    ),
  },
  // SQL that wipes data, sent through a database client
  {
    id: 'sql-drop',
    why: 'drops or empties tables in a database',
    test: new RegExp(String.raw`(?:psql|mysql|mongosh|sqlcmd|turso|pscale)\b[^\n]*\b(?:drop\s+(?:table|database|schema)|truncate\s+(?:table\s+)?\w|dropDatabase\(|\.drop\(\))`, 'i'),
  },
];

const MCP_DESTRUCTIVE_TOOL = /(?:^|_)(?:delete|drop|destroy|remove|purge|terminate|wipe|reset|truncate)(?:_|$)/i;
const SQL_DESTRUCTIVE = /\b(?:drop\s+(?:table|database|schema|index|view)|truncate\s+(?:table\s+)?\w|delete\s+from\s+\w+\s*(?:;|$))/i;

/** Check a shell command. */
export function checkCommand(command: string): Hit[] {
  return SHELL_RULES.filter((r) => r.test.test(command)).map((r) => ({ rule: r.id, why: r.why }));
}

/** Check an MCP tool call: destructive tool names, or destructive SQL in its input. */
export function checkMcp(toolName: string, input: unknown): Hit[] {
  const [, server = '', tool = toolName] = toolName.match(/^mcp__([^_]+(?:_[^_]+)*?)__(.+)$/) ?? [];
  const hits: Hit[] = [];
  if (MCP_DESTRUCTIVE_TOOL.test(tool)) hits.push({ rule: 'mcp-destructive-tool', why: `calls "${tool}" on the ${server || 'MCP'} server` });
  const text = JSON.stringify(input ?? {});
  if (SQL_DESTRUCTIVE.test(text.replace(/\\n/g, ' '))) hits.push({ rule: 'mcp-destructive-sql', why: `sends SQL that drops or deletes data through the ${server || 'MCP'} server` });
  return hits;
}
