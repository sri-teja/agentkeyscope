# AgentKeyscope

**See what your coding agent can reach.**

Coding agents read whatever files they can open. If an API key with full access sits in a `.env` file, a config file or your shell history, your agent can use it, and one wrong guess can delete a production database. AgentKeyscope finds the credentials an agent could read, shows what each one can do, and helps you narrow them.

> Status: early. Find, check, fix and guard all work today; see the [roadmap](#roadmap) for what's next.

## Try it

Needs Node.js 22.18+.

```bash
npm install -g agentkeyscope
agentkeyscope scan                 # the current folder, well-known files in your home folder, and your environment
agentkeyscope scan ~/code/app --no-home --no-env
agentkeyscope scan --check         # also ask each provider what each key can do
agentkeyscope scan --json
```

Or without installing: `npx agentkeyscope scan`. Install it globally before `guard install`, so the hook points at a stable copy.

Example output with `--check`:

```
  GitHub        OAuth token (e.g. gh CLI login)
                gho_…3kQz  [8f2c1a90b7de]  in ~/.config/gh/hosts.yml:3
                works: GitHub user octo
                  ✗ Can write to every repo you can access, including private ones (scope: repo)
                  ✗ Admin on 41 repos (settings, secrets, deletion): octo/api, octo/web and 39 more
                  · Scopes: repo, workflow, read:org

  Cloudflare    API token
                aaaa…aaaa  [e33cdf9c7f71]  in .env:1
                works: Cloudflare API token
                  ✗ Workers Scripts Write
                  ✗ D1 Write
                  · Zone Read
```

## By agent

After the list of keys, the report shows which ones each installed agent (Claude Code, Cursor, Codex) can reach, and how:

```
  Claude Code   reaches 1 of 1 keys  (1 Read deny rule, sandbox off, 1 MCP server)
                  GitHub ghp_…ZZZZ: used directly by MCP server "github"
```

It reads each agent's own settings: Claude Code deny rules and sandbox, `.cursorignore`, Codex sandbox mode, and every MCP server config. A key counts as reachable unless the settings really block it, since shell commands usually get around file-level rules. Add `--md report.md` to save the report as Markdown.

## Fix

```bash
agentkeyscope fix --check          # steps for each key, based on what it can do
agentkeyscope fix --check --apply  # also write the agent settings it suggests
```

`fix` never changes anything at a provider. For each key it gives you one of these:

- **GitHub:** a link that opens a prefilled fine-grained token (this repo, 30 days), or a `gh auth refresh --remove-scopes` command for your gh login.
- **Cloudflare:** a link that opens a prefilled read-only token for agents. The deploy token belongs in CI.
- **AWS:** an explicit-deny IAM policy for exactly the destructive actions the check found, plus the command to attach it.
- **Google Cloud, Supabase, Wrangler:** the command or dashboard step to narrow or log out.

With `--apply` it also writes local agent settings. For Claude Code, that's Read deny rules for each file holding a key in `.claude/settings.json`, plus turning the sandbox on so shell commands follow the same rules. For Cursor, it's `.cursorignore` lines. Existing settings are merged, never replaced.

## Guard

```bash
agentkeyscope guard install          # this project, for every agent installed
agentkeyscope guard install --user   # every project
agentkeyscope guard install --agent cursor
agentkeyscope guard test "gh repo delete me/app --yes"
```

Adds a hook to each installed agent that runs before every shell command and MCP tool call. When the agent is about to delete or wipe something at a provider, the hook steps in:

| Agent | Hook file | What happens |
| --- | --- | --- |
| Claude Code | `.claude/settings.json` (PreToolUse) | Asks you first. `--deny` refuses instead. |
| Cursor | `.cursor/hooks.json` (beforeShellExecution, beforeMCPExecution) | Refuses. Cursor's "ask" answer behaves differently across versions, so it isn't used. |
| Codex | `.codex/hooks.json` (PreToolUse) | Refuses. Codex hooks can't ask yet. Trust the hook in `/hooks` first: Codex skips new hooks until you do. |

With `--user`, the hooks go in the same files under your home folder (`$CODEX_HOME` for Codex if set).

It catches, among others: `gh repo delete` and `gh api -X DELETE`, force-pushing main, `wrangler delete` and destructive SQL on a `--remote` D1 database, `aws s3 rb` and `aws … delete-*`, `gcloud … delete`, `supabase db reset --linked`, `terraform destroy`, `kubectl delete`, `curl -X DELETE` to provider APIs, `DROP TABLE` through database clients, and MCP tools named `delete_*` or `drop_*` or sending destructive SQL.

It is a safety net, not a sandbox: a determined command can be written in ways it won't recognise, and the agents themselves say some tool paths skip hooks. It doesn't cover local file damage like `rm -rf`. If the guard itself fails, the call goes ahead and the agent's own permissions still apply.

## Where it looks

- **Your project folder:** every text file, skipping dependencies, build output and binaries.
- **Your home folder:** cloud CLI logins (AWS, Google Cloud, GitHub, Cloudflare Wrangler, Supabase), `.netrc`, `.npmrc`, Docker logins, agent and MCP configs (Claude Code, Claude desktop, Cursor, Codex, Gemini CLI), and shell history and profiles.
- **Your environment:** the variables of the shell you run it in, which is what an agent started from that shell inherits. Run it where you start your agent. `--no-env` skips this.

### What counts as a key

Anything that lets a program act as you at a service:

| Kind | What it is | Example |
| --- | --- | --- |
| API key or token | A string you create in a dashboard and paste into config | `sk_live_…`, `ghp_…`, a Cloudflare API token |
| OAuth token | Saved by a CLI when you log in, often valid for months | `gh auth login`, `wrangler login`, `gcloud auth login` |
| Service account file | A JSON file a server uses to log in to Google Cloud or Firebase | `firebase-adminsdk-….json` |
| Private key | A PEM or `.p8` file used to sign or decrypt | TLS keys, Apple keys, bank API keys |
| Secret in config | A password in a connection string, or a token in an MCP server's `env` block | `postgres://user:pass@…` |

### In `.env` or a vault?

- **`.env`:** a file, so `scan` finds it. Keeping it out of git stops leaks to GitHub, not to an agent working in the same folder.
- **A vault** (1Password, Keychain, HashiCorp Vault, Doppler, AWS Secrets Manager): while a secret stays in the vault, no file read reaches it. That's the safest place, and `scan` doesn't need to look inside.
- **Exported:** once `op run`, `doppler run`, direnv or an `export` line puts a secret in your shell, every agent started from that shell inherits it, whatever its file rules say. `scan` reports these as `$NAME (environment)`, and `fix` shows how to start the agent without them.
- **A logged-in CLI:** a signed-in `op`, `vault` or `gh` hands out secrets on request, e.g. `gh auth token`. Not checked yet.
- **CI and servers:** secrets that live only there never sit on your laptop. Out of scope.

## What it checks

`--check` is opt-in. Each credential goes only to the provider that issued it, and only these read-only calls are made. The tool refuses any other host.

| Provider | Calls | Tells you |
| --- | --- | --- |
| GitHub | `GET /user`, `GET /user/repos` | Who the token is, its scopes, repos it can push to or administer |
| Cloudflare | `GET /user/tokens/verify`, `GET /user/tokens/{id}`; if that's not allowed, `GET` lists of accounts, Workers, D1, R2 and zones. Wrangler logins: read from its config file, no call | Permission groups, or what it can list |
| AWS | STS `GetCallerIdentity`, IAM `SimulatePrincipalPolicy` | The identity, and whether it may delete buckets, databases, servers or functions |
| Google Cloud / Firebase | OAuth token exchange, `projects.testIamPermissions` (and `projects.list` for user logins) | Whether it may delete the project, buckets, databases, services or read secrets |
| Supabase | `GET /rest/v1/` on the key's project, `GET /v1/projects` for access tokens | Tables it can wipe past row-level security, projects it can delete |

Also found and flagged, without permission checks yet: Stripe, Razorpay, Anthropic, OpenAI, Twilio, SendGrid, Shopify, Databricks, Slack, Neon, Fly.io, Vercel, Railway, npm and PEM private keys.

## Promises

- **Local first.** A plain scan makes no network calls. With `--check`, each credential is sent only to its own provider, using the read-only calls listed above.
- **Never printed in full.** Output shows the first and last 4 characters and a short fingerprint.
- **Nothing changes without your yes.** Future fixes and guards are shown first and need your approval.
- **No telemetry.** No usage data is sent anywhere.
- **No runtime dependencies,** so the code you audit is the code that runs.

## Roadmap

1. **Find** credentials an agent can read (done)
2. **Check** what each one can do, using read-only provider calls (done)
3. **Show** the blast radius per agent: what Claude Code, Cursor or Codex could delete or leak (done)
4. **Fix** with narrowly scoped replacement tokens where the provider allows it (done)
5. **Guard** with a hook in Claude Code, Cursor and Codex that stops destructive provider API calls (done)
6. **MCP server and Claude Code plugin** so your agent can audit its own access

## Development

Requires Node.js 22.18 or later (runs TypeScript directly).

```bash
npm install
npm test
npm run scan -- . --no-home
```

## Licence and trademark

Code is released under the [MIT licence](LICENSE). The AgentKeyscope name and logo are not covered by the licence; please don't use them for forks or derived products in a way that suggests they are the official project.
