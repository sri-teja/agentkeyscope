import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkCommand, checkMcp } from '../src/guard/rules.ts';

const BLOCK = [
  'gh repo delete me/app --yes',
  'gh api -X DELETE repos/me/app',
  'gh api --method=DELETE /repos/me/app/releases/1',
  'cd app && git push --force origin main',
  'git push origin +main',
  'npx wrangler delete my-worker',
  'wrangler d1 delete app-prod',
  'wrangler r2 bucket delete app-files',
  'wrangler d1 execute app-prod --remote --command "DROP TABLE users"',
  'npx wrangler d1 execute app-prod --command="DELETE FROM users;" --remote',
  'aws s3 rb s3://bucket --force',
  'aws s3 rm s3://bucket/ --recursive',
  'aws s3 sync . s3://bucket --delete',
  'aws rds delete-db-instance --db-instance-identifier prod',
  'aws ec2 terminate-instances --instance-ids i-1',
  'aws dynamodb delete-table --table-name t',
  'cdk destroy --force',
  'gcloud projects delete my-proj',
  'gcloud sql instances delete prod',
  'gcloud run services delete api --region us',
  'gsutil -m rm -r gs://bucket',
  'gcloud storage rm -r gs://bucket',
  'firebase firestore:delete --all-collections',
  'supabase db reset --linked',
  'supabase projects delete abc',
  'vercel remove my-app --yes',
  'fly apps destroy my-app',
  'terraform destroy -auto-approve',
  'terraform apply -destroy',
  'pulumi destroy --yes',
  'kubectl delete ns prod',
  'curl -X DELETE https://api.cloudflare.com/client/v4/accounts/1/d1/database/2 -H "x"',
  'curl --request DELETE "https://api.github.com/repos/me/app"',
  'psql $DATABASE_URL -c "DROP TABLE users"',
  'echo ok; neonctl branches delete main',
];
const ALLOW = [
  'gh repo view me/app',
  'gh api repos/me/app',
  'git push origin main',
  'git push --force origin feature-x',
  'npx wrangler deploy',
  'wrangler d1 execute app-dev --local --command "DROP TABLE users"',
  'wrangler d1 execute app-prod --remote --command "SELECT * FROM users"',
  'aws s3 ls s3://bucket',
  'aws s3 cp file s3://bucket/',
  'aws iam simulate-principal-policy --policy-source-arn x',
  'gcloud projects list',
  'supabase db reset',
  'terraform plan',
  'kubectl get pods',
  'curl https://api.github.com/user',
  'curl -X DELETE http://localhost:8787/api/items/1',
  'rm -rf node_modules',
  'grep -r "delete" src/',
  'npm test',
];

test('destructive provider commands are caught', () => {
  for (const c of BLOCK) assert.ok(checkCommand(c).length > 0, `should catch: ${c}`);
});

test('everyday commands pass', () => {
  for (const c of ALLOW) assert.deepEqual(checkCommand(c), [], `should allow: ${c}`);
});

test('MCP: destructive tool names and SQL', () => {
  assert.equal(checkMcp('mcp__github__delete_repository', {})[0]?.rule, 'mcp-destructive-tool');
  assert.equal(checkMcp('mcp__cloudflare__d1_database_delete', {})[0]?.rule, 'mcp-destructive-tool');
  assert.equal(checkMcp('mcp__supabase__execute_sql', { query: 'drop table users;' })[0]?.rule, 'mcp-destructive-sql');
  assert.deepEqual(checkMcp('mcp__supabase__execute_sql', { query: 'select * from users' }), []);
  assert.deepEqual(checkMcp('mcp__github__list_repositories', {}), []);
  assert.deepEqual(checkMcp('mcp__linear__get_issue', { id: 'deleted-items' }), []);
});

import { decide, decideCursor, withCursorGuard, withGuard } from '../src/guard/hook.ts';

test('hook: asks by default, denies in deny mode, ignores safe calls', () => {
  const bash = { tool_name: 'Bash', tool_input: { command: 'gh repo delete me/app --yes' } };
  assert.equal((decide(bash, 'ask') as any).hookSpecificOutput.permissionDecision, 'ask');
  assert.equal((decide(bash, 'deny') as any).hookSpecificOutput.permissionDecision, 'deny');
  assert.equal(decide({ tool_name: 'Bash', tool_input: { command: 'ls' } }, 'ask'), null);
  assert.equal(decide({ tool_name: 'Read', tool_input: { file_path: '/delete' } }, 'ask'), null);
});

test('install: merges into existing hooks and does not duplicate', () => {
  const existing = { model: 'x', hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'dcg' }] }] } };
  const cmd = '"/usr/bin/node" "/x/agentkeyscope/dist/cli.js" guard';
  const a = withGuard(existing, cmd);
  assert.ok(a.changed);
  assert.equal(a.settings.model, 'x');
  assert.equal(a.settings.hooks.PreToolUse.length, 2);
  assert.equal(existing.hooks.PreToolUse.length, 1, 'input not mutated');
  const b = withGuard(a.settings, cmd);
  assert.equal(b.changed, false);
  const c = withGuard(a.settings, cmd + ' --deny');
  assert.ok(c.changed);
  assert.equal(c.settings.hooks.PreToolUse.length, 2);
  assert.equal(c.settings.hooks.PreToolUse[1].hooks[0].command, cmd + ' --deny');
});

test('Codex: always deny (its hooks cannot ask); argv commands are joined', () => {
  const out: any = decide({ tool_name: 'Bash', tool_input: { command: ['aws', 's3', 'rb', 's3://b'] } }, 'ask', 'codex');
  assert.equal(out.hookSpecificOutput.permissionDecision, 'deny');
  assert.deepEqual(Object.keys(out.hookSpecificOutput).sort(), ['hookEventName', 'permissionDecision', 'permissionDecisionReason']);
});

test('Cursor: shell and MCP payloads, deny with both message casings', () => {
  const shell: any = decideCursor({ hook_event_name: 'beforeShellExecution', command: 'terraform destroy', cwd: '', workspace_roots: ['/w'] });
  assert.equal(shell.permission, 'deny');
  assert.ok(shell.user_message && shell.userMessage && shell.agent_message && shell.agentMessage);
  const mcp: any = decideCursor({ hook_event_name: 'beforeMCPExecution', server: 'supabase', tool_name: 'execute_sql', tool_input: '{"query":"DROP TABLE users"}' });
  assert.equal(mcp.permission, 'deny');
  assert.match(mcp.agent_message, /supabase/);
  assert.deepEqual(decideCursor({ hook_event_name: 'beforeShellExecution', command: 'npm test' }), { permission: 'allow' });
  assert.deepEqual(decideCursor({ hook_event_name: 'beforeMCPExecution', server: 'github', tool_name: 'list_issues', tool_input: '{}' }), { permission: 'allow' });
});

test('Cursor install: both events, merged, no duplicates', () => {
  const cmd = '"/n" "/x/agentkeyscope/dist/cli.js" guard --agent cursor';
  const a = withCursorGuard({ version: 1, hooks: { beforeShellExecution: [{ command: 'other' }] } }, cmd);
  assert.deepEqual(a.settings.hooks.beforeShellExecution, [{ command: 'other' }, { command: cmd }]);
  assert.deepEqual(a.settings.hooks.beforeMCPExecution, [{ command: cmd }]);
  assert.equal(withCursorGuard(a.settings, cmd).changed, false);
});
